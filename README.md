<img src="./assets/readme/hero.svg" width="100%" alt="Connection diagram showing a client with Tailscale connecting through a DERP relay to a Windows server with embedded Tailscale">

Open an interactive Windows shell over Tailscale, or run a single PowerShell command and get its output and exit code. The client uses an existing Tailscale installation. The server embeds its own Tailnet connection.

[Connect](#connect) · [Run a single command](#run-a-single-command) · [Build](#build) · [Windows Server 2016](#interactive-sessions-on-windows-server-2016)

## Connect

Build the [Windows x64 executables](#build) and place an executable on each machine. Use the legacy-support build on [Windows Server 2016](#interactive-sessions-on-windows-server-2016). Use matching client and server versions. Mixed versions fail with a compatibility error.

1. On the client, set Tailscale API credentials as for [`ephemeral-key`](#manual-setup) and run:

   ```powershell
   .\tailnet-term.exe setup .\client.key
   ```

   This creates a single-use ephemeral auth key, creates `client.key` (or reuses it if it exists) and prints the complete server command. Pass the server's shell path and auth-key tags after the key file if needed, for example `setup .\client.key 'C:\Program Files\PowerShell\7\pwsh.exe' tag:server`. The default shell is Windows PowerShell.
2. Paste the printed line into PowerShell on the server, in the folder that holds the executable. It sets `TS_AUTH_KEY` and starts the server. The auth key stays in that shell's history, and it works once and expires after 24 hours.
3. On the client, use the Tailnet IP printed by the server:

   ```powershell
   .\tailnet-term.exe client <server-tailnet-ip> .\client.key
   ```

Use `exit` to close the session, or type `~.` at the start of a line to disconnect from a hung session, as with ssh (`~~` sends a literal `~`, `~?` lists the escapes). The client exits with the shell's exit code, as ssh does, and prints `Connection to <ip> closed.` when the session ends. The console window sets the terminal size, also when standard output is redirected; the terminal output then arrives unchanged, escape sequences included. Reuse the state file (`terminal-tailnet-state.bin` in the server's working folder by default) when restarting the server. Tailscale removes an ephemeral node, as `setup` creates, some time after it went offline; then start the server with a new auth key in `TS_AUTH_KEY`, and it enrolls a new node in place of the one in the state file. Each connection starts a fresh shell session, and one client can connect at a time.

### Manual setup

Without Tailscale API credentials on the client, do the steps of `setup` yourself:

1. On the client, run `.\tailnet-term.exe keygen .\client.key` and copy the printed public key. Run `.\tailnet-term.exe ip` to print the client's Tailnet IPv4 address.
2. Get a Tailscale auth key, either from the admin console or with `.\tailnet-term.exe ephemeral-key [TAG...]` and `TAILSCALE_API_KEY` or `TAILSCALE_OAUTH_CLIENT_ID` and `TAILSCALE_OAUTH_CLIENT_SECRET` set.
3. On the server, set `TS_AUTH_KEY` to the auth key and start the server:

   ```powershell
   .\tailnet-term.exe server <client-tailnet-ip> <client-public-key> 'C:\Path\To\pwsh.exe' .\server.state
   ```

## Run a single command

Add a command after the key file to run it without a terminal, as with `ssh host command`:

```powershell
.\tailnet-term.exe client <server-tailnet-ip> .\client.key hostname
.\tailnet-term.exe client <server-tailnet-ip> .\client.key 'Get-ChildItem C:\ | Select-Object Name'
Get-Content .\names.txt | .\tailnet-term.exe client <server-tailnet-ip> .\client.key findstr Smith
```

The command and its arguments are joined with spaces and run by the server's shell. Quote the whole remote command so the local shell keeps its quotes, pipes and semicolons. Standard input goes to the command until it ends, and the command's stdout and stderr arrive separately, as bytes without terminal escape sequences or line wrapping. Like ssh, the client exits with the exit code of the remote shell command, and with 255 when the connection fails or ends early or on its own errors, such as a wrong argument. Closing the client stops the command.

PowerShell exit code: an explicit `exit N`, else the exit code of the last statement when it was a failed native program, else 1 when the last statement failed, else 0. PowerShell writes UTF-8. In PowerShell, read standard input with `[Console]::In`, not `$input`. Prompts such as `Read-Host` read standard input, as with ssh, so a command that prompts waits for input from a console; redirect standard input (for example `< NUL`) to avoid that. With `cmd.exe` the command runs as with `cmd /c`, must fit on one line, and its output arrives in the OEM code page as `cmd.exe` wrote it. Other server shells reject single commands.

Without a command and with standard input that is not a terminal, the client starts the server's shell without a terminal, as ssh does, and the shell reads its commands from standard input:

```powershell
Get-Content .\script.ps1 | .\tailnet-term.exe client <server-tailnet-ip> .\client.key
```

stdout and stderr arrive separately, without prompts or echo, and the client exits with the shell's exit code. PowerShell runs the input as `powershell -Command -` does: end a statement that spans several lines with a blank line, or PowerShell ignores the rest of the input. `cmd.exe` prints its banner and prompts, as for any piped input, but no echo of the commands.

Use single-command mode for scripts and agents.

## Build

Run `.\Build-TailnetTerm.ps1` to build two Windows x64 executables compressed with UPX in `target\release`.

| Interactive terminal | Executable |
| --- | --- |
| ConPTY | `tailnet-term.exe` |
| ConPTY with a classic Windows console fallback | `tailnet-term-legacy-support.exe` |

The script installs missing Rust and MSVC build tools when run online and downloads and verifies UPX. MSVC setup may request administrator approval. Use `-Offline` with cached tools and dependencies, or `-Upx <path>` to use a specific UPX executable. Both packed executables must stay under 1 MB.

### Interactive sessions on Windows Server 2016

Deploy `tailnet-term-legacy-support.exe` to the server. When ConPTY is unavailable,
the server starts a hidden classic Windows console in a helper process from the
same executable. The client uses the same command and protocol.

Pass the absolute path to `cmd.exe`, `pwsh.exe` or `powershell.exe` as the server's
shell and connect in interactive mode. The classic backend reads a finite console
screen buffer and does not implement mouse input or full alternate-screen
semantics.

Set `TAILNET_TERM_FORCE_CLASSIC_PTY=1` on a newer Windows server running the
`legacy-support` build to test the classic backend.

## Relay and reconnection

The server selects a DERP relay automatically. Set `TS_DERP_REGION` to a numeric region ID to override the selection.

The server keeps running when the client restarts or re-logs in to Tailscale, and it reconnects to Tailscale control and the DERP relay after network failures, retrying with a delay of up to 30 seconds. If the client disappears without closing its connection, the server drops the session after about a minute and accepts a new connection.

## Diagnostics

Developer probe commands are not part of the regular build. Build them with `cargo build --features diagnostics`:

- `control` checks the connection to Tailscale control (HTTPS key lookup, Noise handshake, HTTP/2).
- `relay <DERP-HOST>` checks the TLS connection and handshake with a DERP relay.
- `pty-check <SHELL>` runs a shell with the selected console backend and checks interactive input, output and process handling.

See [repository conventions and engineering priorities](AGENTS.md).

## License

This project is licensed under the [MIT License](LICENSE).
