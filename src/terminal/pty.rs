use std::{
    error::Error,
    io::{self, Read, Write},
    path::Path,
    sync::mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError},
    thread,
};

#[cfg(feature = "diagnostics")]
use std::time::Duration;

use super::conpty::{self, Child, Job, Pty};
use super::session::Frame;

enum Console {
    ConPty(conpty::Console),
    #[cfg(feature = "classic-pty")]
    Classic,
}

fn with_console<T>(pty: Pty<T>, wrap: fn(T) -> Console) -> Pty<Console> {
    let Pty {
        job,
        child,
        console,
        output,
        input,
    } = pty;
    Pty {
        job,
        child,
        console: wrap(console),
        output,
        input,
    }
}

/// Field order is drop order: the job kills the process tree before the pseudoconsole closes.
pub struct Shell {
    input: SyncSender<Frame>,
    output: Receiver<Vec<u8>>,
    _job: Job,
    child: Child,
    terminal: Console,
}

impl Shell {
    pub fn spawn(executable: &Path) -> Result<Self, Box<dyn Error>> {
        if !executable.is_absolute() || !executable.is_file() {
            return Err("the shell executable must be an existing absolute path".into());
        }
        let Pty {
            job,
            child,
            console,
            output: mut reader,
            input: mut writer,
        } = open_console(executable)?;
        #[cfg(feature = "classic-pty")]
        let classic = matches!(console, Console::Classic);
        let (input, input_rx) = mpsc::sync_channel::<Frame>(8);
        let (output_tx, output) = mpsc::sync_channel(8);
        thread::spawn(move || {
            // Bytes, including 0x03, go to the pseudoconsole unchanged. Conhost turns 0x03 into
            // CTRL_C_EVENT while the foreground program has processed input enabled and delivers
            // it as a key otherwise (for example to PSReadLine or full-screen programs).
            while let Ok(frame) = input_rx.recv() {
                #[cfg(feature = "classic-pty")]
                if classic {
                    let mut message = Vec::new();
                    frame.encode(&mut message);
                    if let Err(error) = writer.write_all(&message) {
                        eprintln!("Terminal input: {error}");
                        break;
                    }
                    continue;
                }
                let Frame::Data(bytes) = frame else { continue };
                if let Err(error) = writer.write_all(&bytes).and_then(|()| writer.flush()) {
                    eprintln!("Terminal input: {error}");
                    break;
                }
            }
        });
        thread::spawn(move || {
            let mut buffer = [0; 1024];
            let mut forwards_output = true;
            while let Ok(count) = reader.read(&mut buffer) {
                if count == 0 {
                    break;
                }
                if forwards_output {
                    forwards_output = output_tx.send(buffer[..count].to_vec()).is_ok();
                }
            }
        });
        Ok(Self {
            input,
            output,
            _job: job,
            child,
            terminal: console,
        })
    }

    /// Queues a frame for the console. A full queue hands the frame back to retry later.
    pub fn send(&self, frame: Frame) -> Result<Option<Frame>, Box<dyn Error>> {
        match (&self.terminal, frame) {
            (Console::ConPty(console), Frame::Resize { columns, rows }) => {
                console.resize(columns, rows)?;
                Ok(None)
            }
            (_, frame) => offer(&self.input, frame),
        }
    }

    pub fn output(&self) -> Result<Option<Vec<u8>>, TryRecvError> {
        match self.output.try_recv() {
            Ok(bytes) => Ok(Some(bytes)),
            Err(TryRecvError::Empty) => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub fn exited(&mut self) -> Result<bool, Box<dyn Error>> {
        Ok(self.child.exited()?)
    }

    /// The shell's exit code, once it has exited. The supervisor that hosts the shell exits with
    /// it.
    pub fn exit_code(&self) -> io::Result<Option<u32>> {
        self.child.exit_code()
    }
}

fn offer(input: &SyncSender<Frame>, frame: Frame) -> Result<Option<Frame>, Box<dyn Error>> {
    match input.try_send(frame) {
        Ok(()) => Ok(None),
        Err(TrySendError::Full(frame)) => Ok(Some(frame)),
        Err(TrySendError::Disconnected(_)) => Err("PowerShell input closed".into()),
    }
}

fn open_console(executable: &Path) -> io::Result<Pty<Console>> {
    #[cfg(feature = "classic-pty")]
    if std::env::var_os("TAILNET_TERM_FORCE_CLASSIC_PTY").as_deref() == Some("1".as_ref()) {
        return conpty::spawn_console_helper(executable).map(|pty| with_console(pty, |()| Console::Classic));
    }
    match conpty::open(executable) {
        Ok(pty) => Ok(with_console(pty, Console::ConPty)),
        #[cfg(feature = "classic-pty")]
        Err(error) if error.kind() == io::ErrorKind::Unsupported => {
            conpty::spawn_console_helper(executable).map(|pty| with_console(pty, |()| Console::Classic))
        }
        Err(error) => Err(error),
    }
}

#[cfg(feature = "diagnostics")]
pub fn probe(executable: &Path) -> Result<(), Box<dyn Error>> {
    let shell = Shell::spawn(executable)?;
    #[cfg(feature = "classic-pty")]
    if matches!(&shell.terminal, Console::Classic) && executable.file_name().is_some_and(|name| {
        name.to_string_lossy().eq_ignore_ascii_case("cmd.exe")
    }) {
        return probe_cmd(shell, executable);
    }
    wait_for(&shell, b">")?;
    send(
        &shell,
        b"$prefix='tailnet-'; Write-Output ($prefix + 'pty-ok')\r",
    )?;
    wait_for(&shell, b"tailnet-pty-ok")?;
    println!("PASS: PowerShell command chain returned its result");
    send(&shell, b"Write-Output ('history-' + 'ok')\r")?;
    wait_for(&shell, b"history-ok")?;
    // Drop the rest of that command's output so only the recalled command can match.
    thread::sleep(Duration::from_millis(500));
    while let Ok(Some(_)) = shell.output() {}
    send(&shell, b"\x1b[A\r")?;
    wait_for(&shell, b"history-ok")?;
    println!("PASS: the Up arrow recalled the previous command");
    #[cfg(feature = "classic-pty")]
    if matches!(&shell.terminal, Console::Classic) {
        send(&shell, "Write-Outp\t ('tab-' + 'äöü')\r".as_bytes())?;
        wait_for(&shell, "tab-äöü".as_bytes())?;
        println!("PASS: PowerShell completed a command with Tab and preserved Unicode");
    }
    send(
        &shell,
        b"Write-Output ('interrupt-'+'armed'); Start-Sleep -Seconds 60\r",
    )?;
    wait_for(&shell, b"interrupt-armed")?;
    thread::sleep(Duration::from_millis(350));
    send(&shell, b"\x03")?;
    wait_for(&shell, b">")?;
    send(&shell, b"Write-Output ('interrupt-'+'ok')\r")?;
    wait_for(&shell, b"interrupt-ok")?;
    println!("PASS: the terminal executed a PowerShell command chain and accepted Ctrl+C");
    send(
        &shell,
        b"Write-Output ('native-'+'armed'); ping.exe -t -w 1000 127.0.0.1\r",
    )?;
    wait_for(&shell, b"native-armed")?;
    thread::sleep(Duration::from_millis(1500));
    send(&shell, b"\x03")?;
    wait_for(&shell, b">")?;
    send(&shell, b"Write-Output ('native-'+'ok')\r")?;
    wait_for(&shell, b"native-ok")?;
    println!("PASS: Ctrl+C interrupted a native console program");
    send(&shell, b"abc\x03")?;
    thread::sleep(Duration::from_millis(350));
    send(&shell, b"Write-Output ('idle-'+'ok')\r")?;
    wait_for(&shell, b"idle-ok")?;
    println!("PASS: the terminal cleared the pending input line");
    shell.send(Frame::Resize { columns: 132, rows: 43 })?;
    thread::sleep(Duration::from_millis(200));
    send(
        &shell,
        b"Write-Output ('size-' + $Host.UI.RawUI.WindowSize.Width + 'x' + $Host.UI.RawUI.WindowSize.Height)\r",
    )?;
    wait_for(&shell, b"size-132x43")?;
    println!("PASS: terminal resize reached PowerShell");
    send(
        &shell,
        b"$p = Start-Process -PassThru -WindowStyle Hidden ping.exe '-t 127.0.0.1'; Write-Output ('detached-pid-' + $p.Id + '-e' + 'nd')\r",
    )?;
    let output = wait_for(&shell, b"-end")?;
    let pid = detached_pid(&output).ok_or("detached child PID not found")?;
    drop(shell);
    let started = std::time::Instant::now();
    while process_alive(pid) {
        if started.elapsed() > Duration::from_secs(5) {
            return Err(format!("detached child {pid} survived the session").into());
        }
        thread::sleep(Duration::from_millis(100));
    }
    println!("PASS: session teardown killed a detached child process");
    check_exit_code(&Shell::spawn(executable)?, b"exit 3\r", 3)?;
    println!("PASS: the shell's exit code reached the session");
    Ok(())
}

/// Sends `input`, which ends the shell, and checks that the session reports `expected`.
#[cfg(feature = "diagnostics")]
fn check_exit_code(shell: &Shell, input: &[u8], expected: u32) -> Result<(), Box<dyn Error>> {
    wait_for(shell, b">")?;
    send(shell, input)?;
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        while let Ok(Some(_)) = shell.output() {}
        if let Some(code) = shell.exit_code()? {
            return if code == expected {
                Ok(())
            } else {
                Err(format!("exit code {code}, expected {expected}").into())
            };
        }
        if std::time::Instant::now() >= deadline {
            return Err("the shell did not exit".into());
        }
        thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(all(feature = "diagnostics", feature = "classic-pty"))]
fn probe_cmd(shell: Shell, executable: &Path) -> Result<(), Box<dyn Error>> {
    wait_for(&shell, b">")?;
    send(&shell, b"echo classic-cmd-%CMDEXTVERSION%\r")?;
    wait_for(&shell, b"classic-cmd-2")?;
    send(&shell, b"\x1b[A\r")?;
    wait_for(&shell, b"classic-cmd-2")?;
    println!("PASS: cmd.exe executed a command and recalled it with the Up arrow");
    send(&shell, "echo %CMDEXTVERSION%-äöü\r".as_bytes())?;
    wait_for(&shell, "2-äöü".as_bytes())?;
    println!("PASS: cmd.exe preserved Unicode input and output");
    let system = std::env::var("SystemRoot")?;
    let completion = format!("dir /b {system}\\System32\\findst\t\r");
    send(&shell, completion.as_bytes())?;
    wait_for(&shell, b"findstr.exe")?;
    println!("PASS: cmd.exe completed a file name with Tab");
    send(&shell, b"ping.exe -t 127.0.0.1\r")?;
    wait_for(&shell, b"TTL=")?;
    send(&shell, b"\x03")?;
    std::thread::sleep(Duration::from_millis(250));
    send(&shell, b"echo interrupted-%CMDEXTVERSION%\r")?;
    wait_for(&shell, b"interrupted-2")?;
    println!("PASS: Ctrl+C interrupted a native cmd.exe program");
    shell.send(Frame::Resize { columns: 132, rows: 43 })?;
    send(&shell, b"for /L %i in (1,1,300) do @echo scroll-%i\r")?;
    let output = wait_for(&shell, b"scroll-300")?;
    if !output.windows(b"scroll-100".len()).any(|window| window == b"scroll-100") {
        return Err("cmd.exe lost intermediate scrollback".into());
    }
    println!("PASS: cmd.exe streamed rapid multi-line output after resize");
    send(&shell, b"exit\r")?;
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !shell.child.exited()? {
        if std::time::Instant::now() >= deadline {
            return Err("cmd.exe did not exit".into());
        }
        while let Ok(Some(_)) = shell.output() {}
        thread::sleep(Duration::from_millis(20));
    }
    println!("PASS: cmd.exe exited cleanly");
    check_exit_code(&Shell::spawn(executable)?, b"exit 3\r", 3)?;
    println!("PASS: the shell's exit code reached the session");
    Ok(())
}

#[cfg(feature = "diagnostics")]
fn detached_pid(output: &[u8]) -> Option<u32> {
    let text = String::from_utf8_lossy(output);
    let marker = "detached-pid-";
    text.match_indices(marker).find_map(|(index, _)| {
        let rest = &text[index + marker.len()..];
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        rest[digits.len()..]
            .starts_with("-end")
            .then(|| digits.parse().ok())
            .flatten()
    })
}

#[cfg(feature = "diagnostics")]
fn process_alive(pid: u32) -> bool {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, WAIT_TIMEOUT},
        System::Threading::{OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject},
    };
    // A failed open means the process no longer exists (or is inaccessible).
    unsafe {
        let handle = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
        if handle.is_null() {
            return false;
        }
        let alive = WaitForSingleObject(handle, 0) == WAIT_TIMEOUT;
        CloseHandle(handle);
        alive
    }
}

#[cfg(feature = "diagnostics")]
fn send(shell: &Shell, input: &[u8]) -> Result<(), Box<dyn Error>> {
    if shell.send(Frame::Data(input.to_vec()))?.is_some() {
        return Err("PowerShell input queue unexpectedly full".into());
    }
    Ok(())
}

#[cfg(feature = "diagnostics")]
fn wait_for(shell: &Shell, expected: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut output = Vec::new();
    let start = std::time::Instant::now();
    while start.elapsed() < Duration::from_secs(10) {
        match shell.output() {
            Ok(Some(chunk)) => output.extend_from_slice(&chunk),
            Ok(None) => {}
            Err(error) => return Err(error.into()),
        }
        let visible = if expected.contains(&0x1b) {
            output.clone()
        } else {
            strip_ansi_escapes::strip(&output)
        };
        if visible
            .windows(expected.len())
            .any(|slice| slice == expected)
        {
            return Ok(visible);
        }
        thread::sleep(Duration::from_millis(20));
    }
    Err(format!(
        "Terminal did not return {:?}; received {:?}",
        String::from_utf8_lossy(expected),
        String::from_utf8_lossy(&output)
    )
    .into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_queue_hands_a_resize_back_instead_of_dropping_it() {
        let (queue, _receiver) = mpsc::sync_channel(1);
        assert!(offer(&queue, Frame::Data(b"x".to_vec())).unwrap().is_none());
        let resize = Frame::Resize { columns: 100, rows: 30 };
        let Some(Frame::Resize { columns: 100, rows: 30 }) = offer(&queue, resize).unwrap() else {
            panic!("the full queue must return the resize for a retry");
        };
    }
}
