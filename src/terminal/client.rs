use std::{
    error::Error,
    io::{self, IsTerminal, Read, Write},
    net::{Ipv4Addr, Shutdown, SocketAddrV4, TcpStream},
    ptr::{null, null_mut},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError},
    },
    thread,
    time::{Duration, Instant},
};

use ring::signature::Ed25519KeyPair;
use windows_sys::Win32::{
    Foundation::HANDLE,
    System::Console::{
        CONSOLE_SCREEN_BUFFER_INFO, ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT,
        ENABLE_VIRTUAL_TERMINAL_INPUT, ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleMode,
        GetConsoleScreenBufferInfo, GetStdHandle, ReadConsoleW, STD_INPUT_HANDLE,
        STD_OUTPUT_HANDLE, SetConsoleMode,
    },
};

use super::{
    auth,
    session::{self, ACCEPTED, Frame, MAGIC, REJECTED, SERVER_FAILURE},
};

const RESIZE_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Exit code when the connection ends without the command's exit code (as ssh uses 255).
pub const CONNECTION_LOST: u32 = 255;

/// Finds arguments the client cannot use. These are usage errors, found before connecting.
pub fn check_arguments(target: Ipv4Addr, command: Option<&str>) -> Result<(), String> {
    if target.octets()[0] != 100 || !(64..=127).contains(&target.octets()[1]) {
        return Err("server must be a Tailnet IPv4 address in 100.64.0.0/10".into());
    }
    if command.is_some_and(|command| command.len() > session::MAX_COMMAND_LEN) {
        return Err(format!(
            "the command is longer than {} bytes",
            session::MAX_COMMAND_LEN
        ));
    }
    Ok(())
}

/// Runs `command` on the server, or opens an interactive session when `command` is `None`, and
/// returns the exit code of the command or shell, as ssh does. The arguments must have passed
/// `check_arguments`.
pub fn run(
    target: Ipv4Addr,
    key: &Ed25519KeyPair,
    command: Option<String>,
) -> Result<u32, Box<dyn Error>> {
    match command {
        Some(command) => {
            let (stream, _) = connect(target, key, &Frame::Exec(command))?;
            execute(stream)
        }
        None if io::stdin().is_terminal() => interactive(target, key),
        None => {
            // ssh's message and behavior: the shell reads its commands from standard input.
            let _ = writeln!(
                io::stderr(),
                "Pseudo-terminal will not be allocated because stdin is not a terminal."
            );
            let (stream, _) = connect(target, key, &Frame::PipedShell)?;
            execute(stream)
        }
    }
}

/// Relays exec-mode input and output. Standard input goes to the command until it ends, as with
/// ssh. The connection is never half-closed: the server treats a closed connection as
/// cancellation.
fn execute(mut stream: TcpStream) -> Result<u32, Box<dyn Error>> {
    let writer = Arc::new(Mutex::new(stream.try_clone()?));
    thread::spawn(move || {
        // A failed read or write ends the input like end of file: the command may not read it.
        let _ = send_standard_input(&writer);
        let _ = send_frame(&writer, &Frame::Hangup);
    });
    let mut decoder = session::OutputDecoder::default();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    let mut buffer = [0; 8192];
    loop {
        let count = match stream.read(&mut buffer) {
            Ok(0) => {
                let _ = writeln!(stderr, "Error: connection closed before the command finished");
                return Ok(CONNECTION_LOST);
            }
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => {
                let _ = writeln!(stderr, "Error: {error}");
                return Ok(CONNECTION_LOST);
            }
        };
        decoder.extend(&buffer[..count]);
        while let Some(output) = decoder.next_output()? {
            match output {
                session::Output::Stdout(bytes) => {
                    stdout.write_all(&bytes)?;
                    stdout.flush()?;
                }
                session::Output::Stderr(bytes) => {
                    stderr.write_all(&bytes)?;
                    stderr.flush()?;
                }
                session::Output::Exit(code) => return Ok(code),
            }
        }
    }
}

/// Connects, authenticates and sends `request`. Returns the stream once the server accepted.
fn connect(
    target: Ipv4Addr,
    key: &Ed25519KeyPair,
    request: &Frame,
) -> Result<(TcpStream, Instant), Box<dyn Error>> {
    let address = SocketAddrV4::new(target, crate::echo::PORT).into();
    let timing = std::env::var_os("TS_TERMINAL_TIMING").is_some();
    let started = Instant::now();
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(10))?;
    let connected = Instant::now();
    if timing {
        eprintln!("TCP connected: {} ms", (connected - started).as_millis());
    }
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    let mut handshake = [0; MAGIC.len() + 32];
    stream.read_exact(&mut handshake)?;
    if handshake[..MAGIC.len()] != *MAGIC {
        return Err("server did not send a compatible terminal challenge".into());
    }
    let nonce = handshake[MAGIC.len()..].try_into()?;
    let mut hello = auth::sign(&key, target, &nonce).to_vec();
    request.encode(&mut hello);
    stream.write_all(&hello)?;
    let mut status = [0];
    stream.read_exact(&mut status)?;
    match status[0] {
        ACCEPTED => {}
        REJECTED => return Err("the terminal server rejected the client key".into()),
        SERVER_FAILURE => return Err("the terminal server could not start PowerShell".into()),
        other => return Err(format!("unexpected terminal server response {other}").into()),
    }
    let authenticated = Instant::now();
    if timing {
        eprintln!(
            "Authentication: {} ms",
            (authenticated - connected).as_millis()
        );
    }
    // The timeouts cover only the handshake. A session may wait longer for the server to take
    // input, and a timed-out write would end it as if the input had closed.
    stream.set_read_timeout(None)?;
    stream.set_write_timeout(None)?;
    // Probes detect a vanished server without limiting how long a command may stay silent.
    enable_keepalive(&stream)?;
    Ok((stream, authenticated))
}

/// Makes the OS probe an idle connection every 5 s after 15 s of silence and fail reads once
/// the peer stayed unresponsive (Windows gives up after 10 unanswered probes).
fn enable_keepalive(stream: &TcpStream) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{SIO_KEEPALIVE_VALS, WSAIoctl, tcp_keepalive};

    let settings = tcp_keepalive {
        onoff: 1,
        keepalivetime: 15_000,
        keepaliveinterval: 5_000,
    };
    let mut returned = 0;
    let result = unsafe {
        WSAIoctl(
            stream.as_raw_socket() as usize,
            SIO_KEEPALIVE_VALS,
            (&raw const settings).cast(),
            size_of::<tcp_keepalive>() as u32,
            null_mut(),
            0,
            &mut returned,
            null_mut(),
            None,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn send_standard_input(writer: &Mutex<TcpStream>) -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut buffer = [0; session::MAX_FRAME_PAYLOAD];
    loop {
        match input.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(count) => send_data(writer, &buffer[..count])?,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

/// Runs an interactive session on the console and returns the shell's exit code. Standard input
/// must be a console. As with ssh, standard output may be redirected: the terminal output is
/// passed on unchanged and the console window gives the terminal size.
fn interactive(target: Ipv4Addr, key: &Ed25519KeyPair) -> Result<u32, Box<dyn Error>> {
    let timing = std::env::var_os("TS_TERMINAL_TIMING").is_some();
    let (mut stream, authenticated) = connect(target, key, &Frame::Shell)?;

    let _input_mode = ConsoleMode::keyboard()?;
    let _output_mode = io::stdout()
        .is_terminal()
        .then(ConsoleMode::display)
        .transpose()?;
    let writer = Arc::new(Mutex::new(stream.try_clone()?));
    // The console's screen buffer, also when standard output is redirected.
    if let Ok(screen) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("CONOUT$")
    {
        let mut size = console_size(&screen);
        if let Some((columns, rows)) = size {
            send_frame(&writer, &Frame::Resize { columns, rows })?;
        }
        let writer = Arc::clone(&writer);
        thread::spawn(move || {
            loop {
                thread::sleep(RESIZE_POLL_INTERVAL);
                let current = console_size(&screen);
                if let Some((columns, rows)) = current
                    && current != size
                {
                    size = current;
                    if send_frame(&writer, &Frame::Resize { columns, rows }).is_err() {
                        break;
                    }
                }
            }
        });
    }
    {
        let writer = Arc::clone(&writer);
        thread::spawn(move || {
            let how = match send_keyboard_input(&writer) {
                Ok(()) => Shutdown::Write,
                Err(_) => Shutdown::Both,
            };
            if let Ok(stream) = writer.lock() {
                let _ = stream.shutdown(how);
            }
        });
    }
    if timing && stream.peek(&mut [0])? != 0 {
        eprintln!(
            "First shell output: {} ms after authentication",
            authenticated.elapsed().as_millis()
        );
    }
    let result = copy_terminal_output(&mut stream, &mut io::stdout().lock());
    // ssh's messages at the end of a session with a terminal.
    let mut stderr = io::stderr();
    let exit_code = match result {
        _ if DISCONNECTED.load(Ordering::Relaxed) => CONNECTION_LOST,
        Ok(Some(code)) => code,
        Ok(None) => {
            let _ = writeln!(stderr, "Connection to {target} closed by remote host.");
            CONNECTION_LOST
        }
        Err(error) => {
            let _ = writeln!(stderr, "Error: {error}");
            CONNECTION_LOST
        }
    };
    let _ = writeln!(stderr, "Connection to {target} closed.");
    Ok(exit_code)
}

fn send_frame(writer: &Mutex<TcpStream>, frame: &Frame) -> io::Result<()> {
    let mut bytes = Vec::new();
    frame.encode(&mut bytes);
    write_frames(writer, &bytes)
}

fn send_data(writer: &Mutex<TcpStream>, data: &[u8]) -> io::Result<()> {
    let mut bytes = Vec::with_capacity(data.len() + 3);
    session::encode_data(data, &mut bytes);
    write_frames(writer, &bytes)
}

/// Writes whole frames under the lock so the input and resize threads never interleave.
fn write_frames(writer: &Mutex<TcpStream>, bytes: &[u8]) -> io::Result<()> {
    let mut stream = writer
        .lock()
        .map_err(|_| io::Error::other("terminal writer lock poisoned"))?;
    stream.write_all(bytes)
}

/// Copies the server's terminal output to `output` until the shell's exit code arrives. Returns
/// `None` when the connection ends without one.
fn copy_terminal_output(
    input: &mut impl Read,
    output: &mut impl Write,
) -> io::Result<Option<u32>> {
    let mut buffer = [0; 8192];
    let mut decoder = session::OutputDecoder::default();
    let mut filter = OutputFilter::default();
    let mut filtered = Vec::with_capacity(buffer.len());
    loop {
        let count = match input.read(&mut buffer) {
            Ok(0) => {
                output.write_all(filter.finish())?;
                output.flush()?;
                return Ok(None);
            }
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        decoder.extend(&buffer[..count]);
        while let Some(item) = decoder.next_output().map_err(io::Error::other)? {
            match item {
                session::Output::Stdout(bytes) => {
                    filtered.clear();
                    filter.filter(&bytes, &mut filtered);
                    output.write_all(&filtered)?;
                    output.flush()?;
                }
                session::Output::Stderr(_) => {}
                session::Output::Exit(code) => {
                    output.write_all(filter.finish())?;
                    output.flush()?;
                    return Ok(Some(code));
                }
            }
        }
    }
}

/// The server's pseudoconsole asks its terminal for win32-input-mode. Passed on, the request
/// switches the local console to report each typed character as a win32 key sequence. When the
/// local terminal delivers an arrow key as the characters `ESC [ A` (terminals that host the
/// client through a pseudoconsole do), the server then receives three plain characters and
/// PowerShell shows `^[[A`. Without it, the console sends standard VT key sequences, which the
/// server parses.
const WIN32_INPUT_MODE: &[u8] = b"\x1b[?9001h";

/// Removes `WIN32_INPUT_MODE` from terminal output, including when split across reads.
#[derive(Default)]
struct OutputFilter {
    held: Vec<u8>,
}

impl OutputFilter {
    fn filter(&mut self, bytes: &[u8], output: &mut Vec<u8>) {
        let mut data = std::mem::take(&mut self.held);
        data.extend_from_slice(bytes);
        let mut rest = &data[..];
        while let Some(start) = rest.iter().position(|&byte| byte == 0x1B) {
            output.extend_from_slice(&rest[..start]);
            rest = &rest[start..];
            if rest.starts_with(WIN32_INPUT_MODE) {
                rest = &rest[WIN32_INPUT_MODE.len()..];
            } else if WIN32_INPUT_MODE.starts_with(rest) {
                // Possibly the start of the request: wait for the next read.
                self.held = rest.to_vec();
                return;
            } else {
                output.push(0x1B);
                rest = &rest[1..];
            }
        }
        output.extend_from_slice(rest);
    }

    fn finish(&mut self) -> &[u8] {
        &self.held
    }
}

/// Reads the console directly. Unlike `std::io::stdin`, `ReadConsoleW` without a read-control
/// structure returns Ctrl+Z (0x1A) as an ordinary character instead of end of input.
fn send_keyboard_input(writer: &Mutex<TcpStream>) -> io::Result<()> {
    let (keys, received) = mpsc::channel();
    thread::spawn(move || {
        // The standard input handle belongs to this process's console and stays open.
        let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
        let mut units = [0u16; 512];
        let mut decoder = Utf16Decoder::default();
        // A failed read means the console is gone or unreadable: the real end of input.
        while let Ok(count) = read_console(handle, &mut units) {
            if count == 0 {
                // Woken without input (no line editing or Ctrl+C processing is active).
                thread::sleep(Duration::from_millis(10));
                continue;
            }
            let mut bytes = Vec::with_capacity(count * 3);
            decoder.decode(&units[..count], &mut bytes);
            if !bytes.is_empty() && keys.send(bytes).is_err() {
                break;
            }
        }
    });
    let mut escape = LocalEscape::new();
    let (mut filtered, mut local) = (Vec::new(), Vec::new());
    forward_keys(&received, ESCAPE_WAIT, |bytes| {
        filtered.clear();
        local.clear();
        let disconnect = escape.filter(bytes, &mut filtered, &mut local);
        if !local.is_empty() {
            let mut stderr = io::stderr();
            let _ = stderr.write_all(&local).and_then(|()| stderr.flush());
        }
        if disconnect {
            DISCONNECTED.store(true, Ordering::Relaxed);
            return Err(io::Error::other("disconnected by the escape character"));
        }
        send_data(writer, &filtered)
    })?;
    send_frame(writer, &Frame::Hangup)
}

/// Set when the user ended the session with `~.`.
static DISCONNECTED: AtomicBool = AtomicBool::new(false);

/// ssh's escape help, limited to the escapes this client supports.
const ESCAPE_HELP: &[u8] = b"~?\r\n\
Supported escape sequences:\r\n \
~.   - terminate connection\r\n \
~C   - open a command line\r\n \
~#   - list forwarded connections\r\n \
~?   - this message\r\n \
~~   - send the escape character by typing it twice\r\n\
(Note that escapes are only recognized immediately after newline.)\r\n";

/// ssh's escape character, recognized at the start of a line: `~.` ends the session, `~?` and
/// `~#` print what ssh prints, `~C` reports the command line as disabled (ssh's default), and
/// `~~` sends one `~`. ssh's escapes that need features this client lacks (`~B`, `~R`, `~V`,
/// `~v`, `~^Z`, `~&`) are reported as not available. Any other character after `~` is sent with
/// it.
struct LocalEscape {
    line_start: bool,
    tilde: bool,
}

impl LocalEscape {
    fn new() -> Self {
        Self { line_start: true, tilde: false }
    }

    /// Appends the bytes to send to `output` and the messages for the user to `local`. Returns
    /// `true` when the user asked to disconnect.
    fn filter(&mut self, bytes: &[u8], output: &mut Vec<u8>, local: &mut Vec<u8>) -> bool {
        for &byte in bytes {
            if self.tilde {
                self.tilde = false;
                // A handled escape leaves the line start in place, as in ssh.
                match byte {
                    b'.' => {
                        local.extend_from_slice(b"~.\r\n");
                        return true;
                    }
                    b'?' => {
                        local.extend_from_slice(ESCAPE_HELP);
                        continue;
                    }
                    b'#' => {
                        local.extend_from_slice(
                            b"The following connections are open:\r\n  #0 client-session\r\n",
                        );
                        continue;
                    }
                    b'C' => {
                        local.extend_from_slice(b"commandline disabled\r\n");
                        continue;
                    }
                    b'B' | b'R' | b'V' | b'v' | b'&' | 0x1A => {
                        let name: &[u8] = if byte == 0x1A { b"^Z" } else { &[byte] };
                        local.push(b'~');
                        local.extend_from_slice(name);
                        local.extend_from_slice(b" escape not available\r\n");
                        continue;
                    }
                    b'~' => {
                        output.push(byte);
                        self.line_start = false;
                        continue;
                    }
                    _ => output.push(b'~'),
                }
            } else if self.line_start && byte == b'~' {
                self.tilde = true;
                continue;
            }
            output.push(byte);
            self.line_start = byte == b'\r' || byte == b'\n';
        }
        false
    }
}

/// How long an unfinished escape sequence waits for the rest of its bytes.
const ESCAPE_WAIT: Duration = Duration::from_millis(50);

/// Forwards keyboard bytes, keeping each escape sequence in one write.
///
/// A console may return an arrow key's ESC and `[A` from separate reads. The server's
/// pseudoconsole reads an ESC that ends a write as the Escape key, so the remote shell would see
/// `[A` as text. An unfinished sequence waits up to `wait` for its remaining bytes; a lone Escape
/// key press is sent once that time has passed.
fn forward_keys(
    keys: &Receiver<Vec<u8>>,
    wait: Duration,
    mut send: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<()> {
    let mut pending = Vec::new();
    loop {
        let next = if pending.is_empty() {
            keys.recv().map_err(|_| RecvTimeoutError::Disconnected)
        } else {
            keys.recv_timeout(wait)
        };
        let held = match next {
            Ok(bytes) => {
                pending.extend_from_slice(&bytes);
                unfinished_escape(&pending)
            }
            Err(RecvTimeoutError::Timeout) => 0,
            Err(RecvTimeoutError::Disconnected) => {
                if !pending.is_empty() {
                    send(&pending)?;
                }
                return Ok(());
            }
        };
        if pending.len() > held {
            send(&pending[..pending.len() - held])?;
            pending.drain(..pending.len() - held);
        }
    }
}

/// Length of an escape sequence that `bytes` ends with but does not complete.
fn unfinished_escape(bytes: &[u8]) -> usize {
    let Some(start) = bytes.iter().rposition(|&byte| byte == 0x1B) else {
        return 0;
    };
    let tail = &bytes[start..];
    let unfinished = match tail {
        [_] => true,
        // SS3 (ESC O A) takes one more byte.
        [_, b'O'] => true,
        // CSI is unfinished while only parameter and intermediate bytes follow.
        [_, b'[', rest @ ..] => rest.iter().all(|byte| (0x20..0x40).contains(byte)),
        _ => false,
    };
    if unfinished { tail.len() } else { 0 }
}

fn read_console(handle: HANDLE, units: &mut [u16]) -> io::Result<usize> {
    let mut read = 0;
    // The buffer is borrowed for the call; the length is in UTF-16 units.
    if unsafe {
        ReadConsoleW(
            handle,
            units.as_mut_ptr().cast(),
            units.len() as u32,
            &mut read,
            null(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(read as usize)
}

/// Converts console UTF-16 to UTF-8, keeping a high surrogate split across reads.
#[derive(Default)]
struct Utf16Decoder {
    high_surrogate: Option<u16>,
}

impl Utf16Decoder {
    fn decode(&mut self, units: &[u16], output: &mut Vec<u8>) {
        let mut pending: Vec<u16> = self.high_surrogate.take().into_iter().collect();
        pending.extend_from_slice(units);
        if let Some(&last) = pending.last()
            && (0xD800..0xDC00).contains(&last)
        {
            self.high_surrogate = pending.pop();
        }
        let mut utf8 = [0; 4];
        for character in char::decode_utf16(pending) {
            let character = character.unwrap_or(char::REPLACEMENT_CHARACTER);
            output.extend_from_slice(character.encode_utf8(&mut utf8).as_bytes());
        }
    }
}

/// The visible window size of the console screen buffer `screen`.
fn console_size(screen: &std::fs::File) -> Option<(u16, u16)> {
    use std::os::windows::io::AsRawHandle;

    let mut info = CONSOLE_SCREEN_BUFFER_INFO::default();
    // `screen` stays open for the call.
    if unsafe { GetConsoleScreenBufferInfo(screen.as_raw_handle(), &mut info) } == 0 {
        return None;
    }
    window_size(
        info.srWindow.Left,
        info.srWindow.Top,
        info.srWindow.Right,
        info.srWindow.Bottom,
    )
}

fn window_size(left: i16, top: i16, right: i16, bottom: i16) -> Option<(u16, u16)> {
    let columns = u16::try_from(i32::from(right) - i32::from(left) + 1).ok()?;
    let rows = u16::try_from(i32::from(bottom) - i32::from(top) + 1).ok()?;
    (columns > 0 && rows > 0).then_some((columns, rows))
}

struct ConsoleMode {
    handle: HANDLE,
    previous: u32,
}

impl ConsoleMode {
    fn keyboard() -> io::Result<Self> {
        Self::set(STD_INPUT_HANDLE, |mode| {
            (mode | ENABLE_VIRTUAL_TERMINAL_INPUT)
                & !(ENABLE_PROCESSED_INPUT | ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT)
        })
    }

    fn display() -> io::Result<Self> {
        Self::set(STD_OUTPUT_HANDLE, |mode| {
            mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING
        })
    }

    fn set(which: u32, update: impl FnOnce(u32) -> u32) -> io::Result<Self> {
        let mut previous = 0;
        // The handle belongs to the parent console and stays open for this process.
        unsafe {
            let handle = GetStdHandle(which);
            if GetConsoleMode(handle, &mut previous) == 0
                || SetConsoleMode(handle, update(previous)) == 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(Self { handle, previous })
        }
    }
}

impl Drop for ConsoleMode {
    fn drop(&mut self) {
        unsafe {
            SetConsoleMode(self.handle, self.previous);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[test]
    fn keepalive_is_enabled_on_the_connection() {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{SO_KEEPALIVE, SOL_SOCKET, getsockopt};

        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let enabled = |stream: &TcpStream| {
            let mut value = 0u32;
            let mut length = 4i32;
            let result = unsafe {
                getsockopt(
                    stream.as_raw_socket() as usize,
                    SOL_SOCKET,
                    SO_KEEPALIVE,
                    (&raw mut value).cast(),
                    &mut length,
                )
            };
            assert_eq!(result, 0);
            value != 0
        };
        assert!(!enabled(&stream));
        enable_keepalive(&stream).unwrap();
        assert!(enabled(&stream));
    }

    #[test]
    fn rejects_unusable_arguments_before_connecting() {
        let tailnet = Ipv4Addr::new(100, 64, 0, 1);
        assert!(check_arguments(tailnet, None).is_ok());
        let longest = "x".repeat(session::MAX_COMMAND_LEN);
        assert!(check_arguments(tailnet, Some(&longest)).is_ok());
        assert!(check_arguments(Ipv4Addr::new(192, 168, 1, 5), None).is_err());
        assert!(check_arguments(Ipv4Addr::new(100, 128, 0, 1), None).is_err());
        assert!(check_arguments(tailnet, Some(&format!("{longest}x"))).is_err());
    }

    #[test]
    fn displays_echo_before_reading_more_input() {
        let visible = RefCell::new(Vec::new());
        let mut output = io::LineWriter::new(VisibleOutput(&visible));
        let mut sent = false;
        let mut input = EchoInput(&visible, &mut sent);
        assert_eq!(copy_terminal_output(&mut input, &mut output).unwrap(), None);
    }

    #[test]
    fn returns_the_shell_exit_code() {
        let mut bytes = Vec::new();
        session::Output::Stdout(b"bye\x1b[?9001h".to_vec()).encode(&mut bytes);
        session::Output::Exit(3).encode(&mut bytes);
        let mut shown = Vec::new();
        let code = copy_terminal_output(&mut &bytes[..], &mut shown).unwrap();
        assert_eq!((shown, code), (b"bye".to_vec(), Some(3)));
    }

    #[test]
    fn decodes_console_input_including_control_characters() {
        let mut decoder = Utf16Decoder::default();
        let mut output = Vec::new();
        decoder.decode(&[0x1A], &mut output);
        assert_eq!(output, [0x1A]);
        output.clear();
        decoder.decode(&[u16::from(b'a'), 0x03, 0x1A], &mut output);
        assert_eq!(output, b"a\x03\x1a");
    }

    #[test]
    fn keeps_surrogate_pairs_split_across_reads() {
        let mut decoder = Utf16Decoder::default();
        let mut output = Vec::new();
        let units: Vec<u16> = "x\u{1F600}".encode_utf16().collect();
        decoder.decode(&units[..2], &mut output);
        assert_eq!(output, b"x");
        decoder.decode(&units[2..], &mut output);
        assert_eq!(output, "x\u{1F600}".as_bytes());
        output.clear();
        decoder.decode(&[0xDC00, u16::from(b'b')], &mut output);
        assert_eq!(output, "\u{FFFD}b".as_bytes());
    }

    #[test]
    fn removes_win32_input_mode_request() {
        let stream = b"\x1b[?9001h\x1b[?1004h\x1b[2JPS> \x1b[?9001h\x1b[A";
        let expected = b"\x1b[?1004h\x1b[2JPS> \x1b[A";
        for cut in 0..=stream.len() {
            let mut filter = OutputFilter::default();
            let mut output = Vec::new();
            filter.filter(&stream[..cut], &mut output);
            filter.filter(&stream[cut..], &mut output);
            output.extend_from_slice(filter.finish());
            assert_eq!(output, expected, "split at {cut}");
        }
        let mut filter = OutputFilter::default();
        let mut output = Vec::new();
        filter.filter(b"x\x1b[?90", &mut output);
        assert_eq!(output, b"x");
        assert_eq!(filter.finish(), b"\x1b[?90");
    }

    #[test]
    fn finds_unfinished_escape_sequences() {
        assert_eq!(unfinished_escape(b"abc"), 0);
        assert_eq!(unfinished_escape(b"a\x1b"), 1);
        assert_eq!(unfinished_escape(b"\x1b["), 2);
        assert_eq!(unfinished_escape(b"x\x1b[1;5"), 5);
        assert_eq!(unfinished_escape(b"\x1bO"), 2);
        assert_eq!(unfinished_escape(b"\x1b[A"), 0);
        assert_eq!(unfinished_escape(b"\x1bOA"), 0);
        assert_eq!(unfinished_escape(b"\x1b[38;72;0;1;288;1_"), 0);
        assert_eq!(unfinished_escape(b"\x1ba"), 0);
        assert_eq!(unfinished_escape(b"\x1b[A\x1b[3"), 3);
    }

    #[test]
    fn keeps_split_escape_sequences_together() {
        let (keys, received) = mpsc::channel();
        for chunk in [&b"ab\x1b"[..], b"[", b"Acd"] {
            keys.send(chunk.to_vec()).unwrap();
        }
        drop(keys);
        let mut sent = Vec::new();
        forward_keys(&received, Duration::from_secs(5), |bytes| {
            sent.push(bytes.to_vec());
            Ok(())
        })
        .unwrap();
        assert_eq!(sent, [b"ab".to_vec(), b"\x1b[Acd".to_vec()]);
    }

    #[test]
    fn sends_lone_escape_after_waiting() {
        let (keys, received) = mpsc::channel();
        keys.send(b"\x1b".to_vec()).unwrap();
        let sender = thread::spawn(move || {
            thread::sleep(Duration::from_millis(200));
            keys.send(b"x".to_vec()).unwrap();
        });
        let mut sent = Vec::new();
        forward_keys(&received, Duration::from_millis(20), |bytes| {
            sent.push(bytes.to_vec());
            Ok(())
        })
        .unwrap();
        sender.join().unwrap();
        assert_eq!(sent, [b"\x1b".to_vec(), b"x".to_vec()]);
    }

    #[test]
    fn handles_the_ssh_escape_character() {
        let run_local = |chunks: &[&[u8]]| {
            let mut escape = LocalEscape::new();
            let (mut sent, mut local) = (Vec::new(), Vec::new());
            for chunk in chunks {
                if escape.filter(chunk, &mut sent, &mut local) {
                    return (sent, true, local);
                }
            }
            (sent, false, local)
        };
        let run = |chunks: &[&[u8]]| {
            let (sent, disconnect, _) = run_local(chunks);
            (sent, disconnect)
        };
        assert_eq!(run(&[b"a~.b"]), (b"a~.b".to_vec(), false));
        assert_eq!(run(&[b"ab\r~."]), (b"ab\r".to_vec(), true));
        assert_eq!(run(&[b"~", b"."]), (Vec::new(), true));
        assert_eq!(run(&[b"~~x\r~", b"~y"]), (b"~x\r~y".to_vec(), false));
        assert_eq!(run(&[b"\r~x"]), (b"\r~x".to_vec(), false));
        assert_eq!(run_local(&[b"~."]).2, b"~.\r\n");
        // Handled escapes send nothing and keep the line start, as in ssh.
        let (sent, disconnect, local) = run_local(&[b"~?~#~C~B~\x1a~."]);
        assert_eq!((sent, disconnect), (Vec::new(), true));
        let local = String::from_utf8(local).unwrap();
        assert!(local.starts_with("~?\r\nSupported escape sequences:\r\n ~.   - "), "{local}");
        assert!(local.contains("The following connections are open:\r\n"), "{local}");
        assert!(local.contains("commandline disabled\r\n"), "{local}");
        assert!(local.contains("~B escape not available\r\n"), "{local}");
        assert!(local.ends_with("~^Z escape not available\r\n~.\r\n"), "{local}");
        assert_eq!(run(&[b"x~?"]), (b"x~?".to_vec(), false));
    }

    #[test]
    fn computes_visible_window_size() {
        assert_eq!(window_size(0, 10, 119, 39), Some((120, 30)));
        assert_eq!(window_size(5, 0, 4, 0), None);
    }

    struct EchoInput<'a>(&'a RefCell<Vec<u8>>, &'a mut bool);

    impl Read for EchoInput<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if *self.1 {
                assert_eq!(self.0.borrow().as_slice(), b"a");
                return Ok(0);
            }
            *self.1 = true;
            let mut frame = Vec::new();
            session::Output::Stdout(b"a".to_vec()).encode(&mut frame);
            buffer[..frame.len()].copy_from_slice(&frame);
            Ok(frame.len())
        }
    }

    struct VisibleOutput<'a>(&'a RefCell<Vec<u8>>);

    impl Write for VisibleOutput<'_> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.borrow_mut().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
}
