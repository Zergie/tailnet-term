use std::process::{Command, Stdio};

/// Reporting an error must not panic when stderr is a pipe whose reader has gone away.
#[test]
fn error_report_survives_closed_stderr() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_tailnet-term"))
        .args(["client", "100.64.0.1", "no-such-key-file.key"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stderr.take());
    let status = child.wait().unwrap();
    // Like ssh, the client reports its own errors with 255.
    assert_eq!(status.code(), Some(255), "expected a plain failure, not a panic");
}
