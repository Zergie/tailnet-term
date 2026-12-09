//! Runs one non-interactive PowerShell or cmd.exe command on plain pipes, like
//! `ssh host command`.

use std::{
    fs::File,
    io::{self, Read, Write},
    path::Path,
    sync::mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError},
    thread,
    time::{Duration, Instant},
};

use super::{
    conpty::{self, Child, Job},
    session::{MAX_FRAME_PAYLOAD, Output},
};

/// Fixed PowerShell arguments in front of the command, which runs as `powershell -Command`
/// runs it. Without `-NonInteractive`, prompts such as `Read-Host` read standard input, as with
/// ssh.
const ARGUMENTS: &str = "-NoLogo -NoProfile -Command";

/// PowerShell arguments for a shell that reads its commands from standard input, as a shell
/// does over ssh without a terminal: no prompts and no echo.
const SHELL_ARGUMENTS: &str = "-NoLogo -NoProfile -Command -";

/// cmd.exe arguments for a shell that reads its commands from standard input. `/Q` turns off
/// the echo of each command; cmd.exe still prints its banner and prompts, as for any piped input.
const CMD_SHELL_ARGUMENTS: &str = "/D /Q";

/// Statements that only prepare the session: no progress output, no escape sequences from
/// PowerShell 7 (it runs in a hidden console), UTF-8 output, and a 9999-column hidden console
/// buffer (about the widest Windows accepts) so Format-List and Format-Table neither wrap nor cut
/// output at the default 120 columns.
const SETUP: &str = "$ProgressPreference = 'SilentlyContinue'; \
    if ($PSStyle) { $PSStyle.OutputRendering = 'PlainText' }; \
    [Console]::OutputEncoding = $OutputEncoding = [Text.UTF8Encoding]::new($false); \
    try { $Host.UI.RawUI.BufferSize = [Management.Automation.Host.Size]::new(9999, 50) } catch {}; ";

/// Runs after `SETUP`, before the command: remembers the latest error for `EPILOGUE`.
const REMEMBER_ERROR: &str = "$__tailnet_error = if ($Error.Count) { $Error[0] }; ";

/// Statements that run after the command, on their own line so a trailing comment cannot hide
/// them. The exit code is an explicit `exit N`, else the exit code of the last statement when it
/// was a failed native program (as with `ssh host program.exe`), else 1 when the last statement
/// failed, else 0. A failed cmdlet records a new error; a failed program does not, so a stale
/// `$LASTEXITCODE` from an earlier program is not reported.
const EPILOGUE: &str = "\nif (-not $?) { \
    if ($LASTEXITCODE -and [object]::ReferenceEquals($Error[0], $__tailnet_error)) \
    { exit $LASTEXITCODE } else { exit 1 } }";

/// Quotes `text` as one command line argument that the C runtime parsing of the shell restores
/// unchanged, including its quotes and backslashes.
fn quote_argument(text: &str) -> String {
    let mut quoted = String::with_capacity(text.len() + 2);
    quoted.push('"');
    let mut backslashes = 0;
    for character in text.chars() {
        match character {
            '\\' => backslashes += 1,
            '"' => {
                quoted.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                quoted.push('"');
                backslashes = 0;
            }
            _ => {
                quoted.extend(std::iter::repeat_n('\\', backslashes));
                quoted.push(character);
                backslashes = 0;
            }
        }
    }
    quoted.extend(std::iter::repeat_n('\\', backslashes * 2));
    quoted.push('"');
    quoted
}

/// How long to wait for the output pipes to close after the command exited. Background
/// processes that inherited the pipes would otherwise keep the session open.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(1);

enum Event {
    Output(Output),
    Eof,
}

/// A running command. Field order is drop order: the job kills the whole process tree first.
pub struct Exec {
    events: Receiver<Event>,
    open_streams: usize,
    exited: Option<(Instant, u32)>,
    done: bool,
    stdin: Option<SyncSender<Vec<u8>>>,
    _job: Job,
    child: Child,
}

impl Exec {
    /// Runs one command, as `ssh host command` does.
    pub fn spawn(shell: &Path, command: &str) -> io::Result<Self> {
        let arguments = match Shell::existing(shell)? {
            Shell::PowerShell => format!(
                "{ARGUMENTS} {}",
                quote_argument(&format!("{SETUP}{REMEMBER_ERROR}{command}{EPILOGUE}"))
            ),
            Shell::Cmd => cmd_arguments(command)?,
        };
        Self::start(shell, &arguments, None)
    }

    /// Runs the shell without a terminal, reading its commands from standard input, as ssh does
    /// for a session whose standard input is not a terminal. The exit code is the shell's own.
    pub fn spawn_shell(shell: &Path) -> io::Result<Self> {
        match Shell::existing(shell)? {
            Shell::PowerShell => {
                Self::start(shell, SHELL_ARGUMENTS, Some(format!("{SETUP}\r\n").into_bytes()))
            }
            Shell::Cmd => Self::start(shell, CMD_SHELL_ARGUMENTS, None),
        }
    }

    /// Starts `shell` on pipes and writes `input` to its standard input first.
    fn start(shell: &Path, arguments: &str, input: Option<Vec<u8>>) -> io::Result<Self> {
        let (
            conpty::Piped {
                job,
                child,
                stdout,
                stderr,
            },
            stdin,
        ) = conpty::spawn_piped(shell, arguments)?;
        let (sender, events) = mpsc::sync_channel(8);
        forward(stdout, sender.clone(), Output::Stdout);
        forward(stderr, sender, Output::Stderr);
        let stdin = feed(stdin);
        if let Some(input) = input {
            // The queue is still empty, so this does not block.
            let _ = stdin.send(input);
        }
        Ok(Self {
            events,
            open_streams: 2,
            exited: None,
            done: false,
            stdin: Some(stdin),
            _job: job,
            child,
        })
    }

    /// Queues input for the command's standard input. A full queue hands the bytes back to retry
    /// later; input after the command stopped reading is dropped, as with a broken pipe.
    pub fn write_stdin(&mut self, bytes: Vec<u8>) -> Option<Vec<u8>> {
        match self.stdin.as_ref()?.try_send(bytes) {
            Err(TrySendError::Full(bytes)) => Some(bytes),
            _ => None,
        }
    }

    /// Ends the command's standard input once the queued input was written.
    pub fn close_stdin(&mut self) {
        self.stdin = None;
    }

    /// Returns the next output, then `Output::Exit` once the command has exited and its output
    /// was drained, then `None` forever.
    pub fn poll(&mut self) -> io::Result<Option<Output>> {
        if self.done {
            return Ok(None);
        }
        while self.open_streams > 0 {
            match self.events.try_recv() {
                Ok(Event::Output(output)) => return Ok(Some(output)),
                Ok(Event::Eof) => self.open_streams -= 1,
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => self.open_streams = 0,
            }
        }
        if self.exited.is_none()
            && let Some(code) = self.child.exit_code()?
        {
            self.exited = Some((Instant::now(), code));
        }
        match self.exited {
            Some((since, code)) if self.open_streams == 0 || since.elapsed() >= DRAIN_TIMEOUT => {
                self.done = true;
                Ok(Some(Output::Exit(code)))
            }
            _ => Ok(None),
        }
    }
}

/// The shells single-command mode can run a command with.
#[derive(Debug, PartialEq, Eq)]
enum Shell {
    PowerShell,
    Cmd,
}

impl Shell {
    fn existing(shell: &Path) -> io::Result<Self> {
        if !shell.is_absolute() || !shell.is_file() {
            return Err(io::Error::other(
                "the PowerShell executable must be an existing absolute path",
            ));
        }
        Self::of(shell)
    }

    fn of(shell: &Path) -> io::Result<Self> {
        let name = shell.file_name().unwrap_or_default();
        if name.eq_ignore_ascii_case("powershell.exe") || name.eq_ignore_ascii_case("pwsh.exe") {
            Ok(Self::PowerShell)
        } else if name.eq_ignore_ascii_case("cmd.exe") {
            Ok(Self::Cmd)
        } else {
            // Other shells would get arguments they do not understand and might report success
            // without running the command.
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "single-command mode requires powershell.exe, pwsh.exe or cmd.exe as the server shell",
            ))
        }
    }
}

/// Arguments that run `command` exactly as `cmd /c` does. `/S` strips only the outer quotes,
/// so the command keeps its own; `/D` skips AutoRun commands.
fn cmd_arguments(command: &str) -> io::Result<String> {
    if command.contains(['\r', '\n', '\0']) {
        // cmd.exe would silently ignore everything after a line break.
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cmd.exe runs single-line commands only",
        ));
    }
    Ok(format!("/D /S /C \"{command}\""))
}

fn forward(mut pipe: File, sender: SyncSender<Event>, wrap: fn(Vec<u8>) -> Output) {
    thread::spawn(move || {
        let mut buffer = [0; MAX_FRAME_PAYLOAD];
        loop {
            match pipe.read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => {
                    if sender.send(Event::Output(wrap(buffer[..count].to_vec()))).is_err() {
                        return;
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                // A broken pipe is the normal end once every writer has exited.
                Err(_) => break,
            }
        }
        let _ = sender.send(Event::Eof);
    });
}

/// Writes queued input to the command's standard input on its own thread, so a command that
/// does not read cannot block the session. The pipe closes when the sender is dropped.
fn feed(mut pipe: File) -> SyncSender<Vec<u8>> {
    let (sender, input) = mpsc::sync_channel::<Vec<u8>>(8);
    thread::spawn(move || {
        while let Ok(bytes) = input.recv() {
            if pipe.write_all(&bytes).is_err() {
                break;
            }
        }
    });
    sender
}

#[cfg(test)]
mod tests {
    use super::*;

    fn powershell() -> Option<std::path::PathBuf> {
        let root = std::env::var_os("SystemRoot")?;
        let path = Path::new(&root).join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
        path.is_file().then_some(path)
    }

    /// Installed PowerShell 7 from PATH, if any.
    fn pwsh() -> Option<std::path::PathBuf> {
        std::env::split_paths(&std::env::var_os("PATH")?)
            .map(|dir| dir.join("pwsh.exe"))
            .find(|path| path.is_file())
    }

    /// Every installed PowerShell; Windows PowerShell is always expected.
    fn shells() -> Vec<std::path::PathBuf> {
        let mut shells = vec![powershell().expect("Windows PowerShell is installed")];
        shells.extend(pwsh());
        shells
    }

    fn cmd() -> std::path::PathBuf {
        let root = std::env::var_os("SystemRoot").unwrap();
        Path::new(&root).join(r"System32\cmd.exe")
    }

    /// Runs `command`, writes `input` to its standard input and closes it.
    fn run_with_input(shell: &Path, command: &str, input: &[u8]) -> (Vec<u8>, Vec<u8>, u32) {
        let mut exec = Exec::spawn(shell, command).unwrap();
        let mut pending = Some(input.to_vec()).filter(|input| !input.is_empty());
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            assert!(Instant::now() < deadline, "command did not finish");
            if let Some(bytes) = pending.take() {
                pending = exec.write_stdin(bytes);
            }
            if pending.is_none() {
                exec.close_stdin();
            }
            match exec.poll().unwrap() {
                Some(Output::Stdout(bytes)) => stdout.extend(bytes),
                Some(Output::Stderr(bytes)) => stderr.extend(bytes),
                Some(Output::Exit(code)) => return (stdout, stderr, code),
                None => thread::sleep(Duration::from_millis(5)),
            }
        }
    }

    fn run_in(shell: &Path, command: &str) -> (Vec<u8>, Vec<u8>, u32) {
        run_with_input(shell, command, b"")
    }

    #[test]
    fn flushes_formatted_command_output_before_exit() {
        for shell in shells() {
            let (stdout, stderr, code) = run_in(&shell, "Get-Location");
            assert_eq!(code, 0, "{shell:?}: {stderr:?}");
            assert!(String::from_utf8(stdout).unwrap().contains("Path"), "{shell:?}");
        }
    }

    /// Wide values stay on one line and wide tables keep all columns, as the README promises.
    #[test]
    fn formats_powershell_output_without_wrapping() {
        for shell in shells() {
            let (stdout, stderr, code) = run_in(
                &shell,
                r#"[pscustomobject]@{ A = "x" * 300 } | Format-List; [pscustomobject]@{ A = "y" * 300; B = "tail" } | Format-Table"#,
            );
            assert_eq!(code, 0, "{shell:?}: {stderr:?}");
            let text = String::from_utf8(stdout).unwrap();
            assert!(text.contains(&"x".repeat(300)), "{shell:?}: {text}");
            assert!(text.contains(&"y".repeat(300)) && text.contains("tail"), "{shell:?}: {text}");
        }
    }

    #[test]
    fn recognizes_supported_shells() {
        let shell = |path| Shell::of(Path::new(path)).ok();
        assert_eq!(shell(r"C:\Program Files\PowerShell\7\PWSH.EXE"), Some(Shell::PowerShell));
        assert_eq!(shell(r"C:\Windows\System32\Cmd.exe"), Some(Shell::Cmd));
        let root = std::env::var_os("SystemRoot").unwrap();
        let other = Path::new(&root).join(r"System32\where.exe");
        let error = Exec::spawn(&other, "exit 5").err().expect("other shells are rejected");
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    }

    /// cmd.exe runs the command as `cmd /c` does and its bytes arrive unchanged.
    #[test]
    fn runs_cmd_commands_like_cmd_c() {
        let cmd = cmd();
        assert_eq!(run_in(&cmd, "exit 5").2, 5);
        assert_eq!(run_in(&cmd, "ver >nul && exit /b 3").2, 3);
        assert_ne!(run_in(&cmd, r"dir C:\does-not-exist-tailnet-term").2, 0);
        let (stdout, stderr, code) =
            run_in(&cmd, r#"echo "a b"| findstr "a" & echo ABC! ^^ & echo err 1>&2"#);
        assert_eq!(code, 0);
        assert_eq!(String::from_utf8(stdout).unwrap(), "\"a b\"\r\nABC! ^ \r\n");
        assert_eq!(String::from_utf8(stderr).unwrap(), "err \r\n");
        let (stdout, _, _) = run_in(&cmd, "echo [%TS_AUTH_KEY%][%SystemRoot%]");
        let root = std::env::var("SystemRoot").unwrap();
        assert_eq!(
            String::from_utf8(stdout).unwrap(),
            format!("[%TS_AUTH_KEY%][{root}]\r\n")
        );
        let error = Exec::spawn(&cmd, "echo a\necho b").err().expect("multi-line is rejected");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    /// Output that is not valid UTF-8 is not repaired.
    #[test]
    fn passes_cmd_output_bytes_through() {
        let (stdout, _, _) = run_in(&cmd(), "echo x");
        assert_eq!(stdout, b"x\r\n");
        let name = std::env::temp_dir().join("tailnet-term-raw.tmp");
        // Not UTF-8: a lone 0xE9 followed by a line break.
        std::fs::write(&name, b"caf\xe9\r\n").unwrap();
        let (stdout, _, _) = run_in(&cmd(), &format!("type \"{}\"", name.display()));
        std::fs::remove_file(&name).unwrap();
        assert_eq!(stdout, b"caf\xe9\r\n");
    }

    #[test]
    fn keeps_the_command_on_its_own_lines() {
        for shell in shells() {
            let (stdout, _, code) = run_in(&shell, "Write-Output ok # comment");
            assert_eq!((stdout, code), (b"ok\r\n".to_vec(), 0), "{shell:?}");
        }
    }

    /// The exit codes `ssh host command` reports.
    #[test]
    fn reports_the_exit_code_of_powershell_command() {
        for shell in shells() {
            let code = |command| run_in(&shell, command).2;
            assert_eq!(code("exit 7"), 7, "{shell:?}");
            assert_eq!(code("Write-Output ok"), 0, "{shell:?}");
            // A failed native program reports its own exit code; a failed cmdlet is 1.
            assert_eq!(code("cmd /c exit 5"), 5, "{shell:?}");
            assert_eq!(code("cmd /c exit 3; Get-Item C:\\does-not-exist-tailnet-term"), 1, "{shell:?}");
            assert_eq!(code("cmd /c exit 5 # comment"), 5, "{shell:?}");
            assert_eq!(code("Get-Item C:\\does-not-exist-tailnet-term"), 1, "{shell:?}");
            // An earlier failure does not count.
            assert_eq!(code("cmd /c exit 3; Write-Output after"), 0, "{shell:?}");
            assert_eq!(code("cmd /c exit 3; exit $LASTEXITCODE"), 3, "{shell:?}");
            assert_eq!(code("throw 'x'"), 1, "{shell:?}");
            assert_eq!(code("if ($true) {"), 1, "{shell:?}");
            let (_, stderr, code) = run_in(&shell, "Write-Error boom");
            let stderr = String::from_utf8(stderr).unwrap();
            assert_eq!(code, 1, "{shell:?}");
            assert!(stderr.contains("boom") && !stderr.contains("CLIXML"), "{stderr}");
        }
    }

    #[test]
    fn separates_streams_as_utf8() {
        for shell in shells() {
            let (stdout, stderr, code) = run_in(&shell, "'äöü'; [Console]::Error.WriteLine('err')");
            assert_eq!(code, 0, "{shell:?}");
            assert_eq!(String::from_utf8(stdout).unwrap(), "äöü\r\n");
            assert_eq!(String::from_utf8(stderr).unwrap(), "err\r\n");
        }
    }

    #[test]
    fn keeps_long_lines_and_large_output() {
        for shell in shells() {
            let (stdout, _, code) = run_in(&shell, "'x' * 500; 1..20000");
            assert_eq!(code, 0, "{shell:?}");
            let text = String::from_utf8(stdout).unwrap();
            let mut lines = text.lines();
            assert_eq!(lines.next().unwrap().len(), 500);
            assert_eq!(lines.clone().count(), 20000);
            assert_eq!(lines.last(), Some("20000"));
        }
    }

    #[test]
    fn output_has_no_escape_sequences() {
        for shell in shells() {
            let (stdout, stderr, code) =
                run_in(&shell, "Get-Item C:\\ | Format-Table; Write-Error boom");
            assert_eq!(code, 1, "{shell:?}");
            assert!(!stdout.contains(&0x1b), "{shell:?}: {}", String::from_utf8_lossy(&stdout));
            assert!(!stderr.contains(&0x1b), "{shell:?}: {}", String::from_utf8_lossy(&stderr));
            assert!(String::from_utf8_lossy(&stderr).contains("boom"), "{shell:?}");
        }
    }

    #[test]
    fn hides_tailscale_credentials() {
        // SAFETY: tests in this module do not read this variable concurrently.
        unsafe { std::env::set_var("TS_AUTH_KEY", "tskey-test") };
        for shell in shells() {
            let (stdout, _, _) =
                run_in(&shell, "\"[$env:TS_AUTH_KEY]\"; cmd /c echo [%TS_AUTH_KEY%]");
            assert_eq!(String::from_utf8(stdout).unwrap(), "[]\r\n[%TS_AUTH_KEY%]\r\n");
        }
    }

    /// Quotes, backslashes and line breaks reach PowerShell as typed.
    #[test]
    fn keeps_quotes_backslashes_and_line_breaks() {
        for shell in shells() {
            let command = r#"Write-Output 'a "b" c\'; Write-Output "d\"
Write-Output 'e'"#;
            let (stdout, stderr, code) = run_in(&shell, command);
            assert_eq!(
                (String::from_utf8_lossy(&stdout).as_ref(), code),
                ("a \"b\" c\\\r\nd\\\r\ne\r\n", 0),
                "{shell:?}: {}",
                String::from_utf8_lossy(&stderr)
            );
        }
    }

    #[test]
    fn quotes_arguments() {
        assert_eq!(quote_argument(r#"a "b" c\"#), r#""a \"b\" c\\""#);
        assert_eq!(quote_argument(r"C:\x\y"), r#""C:\x\y""#);
        assert_eq!(quote_argument(r#"\"x"#), r#""\\\"x""#);
    }

    /// Standard input reaches the command and ends when the client's input ends.
    #[test]
    fn forwards_standard_input() {
        let (stdout, _, code) = run_with_input(&cmd(), "findstr .", b"one\r\ntwo\r\n");
        assert_eq!((stdout, code), (b"one\r\ntwo\r\n".to_vec(), 0));
        for shell in shells() {
            let (stdout, _, code) =
                run_with_input(&shell, "[Console]::In.ReadToEnd().ToUpper()", b"ab\r\ncd\r\n");
            assert_eq!((stdout, code), (b"AB\r\nCD\r\n\r\n".to_vec(), 0), "{shell:?}");
        }
    }

    /// Prompts read standard input, as over ssh, and end at end of input instead of waiting.
    #[test]
    fn prompts_read_standard_input() {
        for shell in shells() {
            let (stdout, _, code) =
                run_with_input(&shell, "$n = Read-Host 'Name'; \"hi $n\"", b"Bob\r\n");
            let text = String::from_utf8(stdout).unwrap();
            assert!(text.ends_with("hi Bob\r\n") && code == 0, "{shell:?}: {text:?} {code}");
            let (_, _, code) = run_in(&shell, "Get-Item");
            assert_ne!(code, 0, "{shell:?}");
        }
    }

    /// Without a command, the shell reads its commands from standard input without prompts or
    /// echo, and its output is plain UTF-8.
    #[test]
    fn runs_a_shell_on_standard_input() {
        let run = |shell: &Path, input: &[u8]| {
            let mut exec = Exec::spawn_shell(shell).unwrap();
            assert!(exec.write_stdin(input.to_vec()).is_none());
            exec.close_stdin();
            let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
            let deadline = Instant::now() + Duration::from_secs(60);
            loop {
                assert!(Instant::now() < deadline, "shell did not finish");
                match exec.poll().unwrap() {
                    Some(Output::Stdout(bytes)) => stdout.extend(bytes),
                    Some(Output::Stderr(bytes)) => stderr.extend(bytes),
                    Some(Output::Exit(code)) => {
                        return (String::from_utf8(stdout).unwrap(), stderr, code);
                    }
                    None => thread::sleep(Duration::from_millis(5)),
                }
            }
        };
        for shell in shells() {
            // PowerShell ends a multi-line statement read from standard input at a blank line.
            let (stdout, stderr, code) = run(
                &shell,
                b"[char]0xE4\r\nif ($true) {\r\n'x' * 300\r\n}\r\n\r\nWrite-Error boom\r\nexit 3\r\n",
            );
            assert_eq!(stdout, format!("ä\r\n{}\r\n", "x".repeat(300)), "{shell:?}");
            assert!(String::from_utf8_lossy(&stderr).contains("boom"), "{shell:?}");
            assert_eq!(code, 3, "{shell:?}");
            assert_eq!(run(&shell, b"'ok'\r\n").2, 0, "{shell:?}");
        }
        let (stdout, _, code) = run(&cmd(), b"echo hi\r\nexit /b 4\r\n");
        assert!(stdout.contains("hi\r\n") && !stdout.contains("echo hi"), "{stdout:?}");
        assert_eq!(code, 4);
    }
}
