//! `setup`: prepare a client key and print the complete server command.

use std::{error::Error, net::Ipv4Addr, path::Path};

use crate::{ephemeral_key, local_ip, terminal::auth};

pub const DEFAULT_SHELL: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";

pub fn run(args: Vec<String>) -> Result<(), Box<dyn Error>> {
    let (key_file, shell, tags) = parse(args)?;
    // The auth key comes first; a rerun after a later failure reuses the key file.
    let auth_key = ephemeral_key::create_key(tags)?;
    let (public_key, reused) = auth::load_or_generate(Path::new(&key_file))?;
    if reused {
        eprintln!("Using existing key {key_file}");
    }
    let ip = local_ip::tailnet_ip()?;
    let exe = exe_token()?;
    println!("{}", server_line(&auth_key, &exe, ip, &auth::hex(&public_key), &shell));
    eprintln!(
        "Then run on this PC: {exe} client <SERVER_IP> {}",
        quote(&key_file)
    );
    Ok(())
}

fn parse(args: Vec<String>) -> Result<(String, String, Vec<String>), &'static str> {
    let mut args = args.into_iter();
    let key_file = args.next().ok_or("setup requires the private key file path")?;
    let shell = args.next().unwrap_or_else(|| DEFAULT_SHELL.to_owned());
    Ok((key_file, shell, args.collect()))
}

fn exe_token() -> Result<String, Box<dyn Error>> {
    let path = std::env::current_exe()?;
    let name = path
        .file_name()
        .ok_or("executable has no file name")?
        .to_string_lossy();
    Ok(exe_for(&name))
}

fn exe_for(name: &str) -> String {
    let path = format!(".\\{name}");
    let quoted = quote(&path);
    if quoted == path { path } else { format!("& {quoted}") }
}

fn server_line(auth_key: &str, exe: &str, ip: Ipv4Addr, public_key: &str, shell: &str) -> String {
    format!(
        "$env:TS_AUTH_KEY={}; {exe} server {ip} {public_key} {}",
        single_quote(auth_key),
        quote(shell)
    )
}

/// Returns `value` unchanged when PowerShell reads it as one bare word, else single-quoted.
fn quote(value: &str) -> String {
    const SPECIAL: &str = "'\"`$;&|(){}[]@#,<>\u{2018}\u{2019}\u{201A}\u{201B}\u{201C}\u{201D}\u{201E}";
    if !value.is_empty() && !value.chars().any(|c| c.is_whitespace() || SPECIAL.contains(c)) {
        value.to_owned()
    } else {
        single_quote(value)
    }
}

fn single_quote(value: &str) -> String {
    let mut result = String::with_capacity(value.len() + 2);
    result.push('\'');
    for c in value.chars() {
        // PowerShell treats the typographic single quotes like `'`; doubling escapes them.
        if matches!(c, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}') {
            result.push(c);
        }
        result.push(c);
    }
    result.push('\'');
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|&value| value.to_owned()).collect()
    }

    #[test]
    fn parses_key_file_with_default_shell() {
        let (key, shell, tags) = parse(strings(&[r".\client.key"])).unwrap();
        assert_eq!((key.as_str(), shell.as_str()), (r".\client.key", DEFAULT_SHELL));
        assert!(tags.is_empty());
    }

    #[test]
    fn parses_shell_and_tags_in_fixed_order() {
        let (_, shell, tags) =
            parse(strings(&["k", r"C:\pwsh.exe", "tag:a", "tag:b"])).unwrap();
        assert_eq!(shell, r"C:\pwsh.exe");
        assert_eq!(tags, strings(&["tag:a", "tag:b"]));
        let (_, shell, tags) = parse(strings(&["k", "C:\\pwsh.exe"])).unwrap();
        assert_eq!(shell, r"C:\pwsh.exe");
        assert!(tags.is_empty());
    }

    #[test]
    fn requires_a_key_file() {
        assert!(parse(Vec::new()).is_err());
    }

    #[test]
    fn quotes_only_when_needed() {
        assert_eq!(quote(DEFAULT_SHELL), DEFAULT_SHELL);
        assert_eq!(
            quote(r"C:\Program Files\PowerShell\7\pwsh.exe"),
            r"'C:\Program Files\PowerShell\7\pwsh.exe'"
        );
        assert_eq!(quote(r"C:\Tools\it's\pwsh.exe"), r"'C:\Tools\it''s\pwsh.exe'");
        for special in [r"C:\$work\a", "a;b", "a&b", "a(b"] {
            assert_eq!(quote(special), format!("'{special}'"));
        }
        assert_eq!(quote(""), "''");
        assert_eq!(quote("it\u{2019}s"), "'it\u{2019}\u{2019}s'");
    }

    #[test]
    fn exe_token_adds_call_operator_only_when_quoted() {
        assert_eq!(exe_for("tailnet-term.exe"), r".\tailnet-term.exe");
        assert_eq!(exe_for("tailnet term.exe"), r"& '.\tailnet term.exe'");
    }

    #[test]
    fn formats_the_server_line() {
        let line = server_line(
            "tskey-auth-abc",
            r".\tailnet-term.exe",
            Ipv4Addr::new(100, 108, 6, 69),
            &"ab".repeat(32),
            r"C:\Program Files\PowerShell\7\pwsh.exe",
        );
        assert_eq!(
            line,
            format!(
                r"$env:TS_AUTH_KEY='tskey-auth-abc'; .\tailnet-term.exe server 100.108.6.69 {} 'C:\Program Files\PowerShell\7\pwsh.exe'",
                "ab".repeat(32)
            )
        );
    }
}
