<div align="center">

# agent-ssh-cli

A fast, safe SSH CLI built for AI agents — with a local visual config editor, native Rust execution, persistent SSH connection reuse, resumable transfers, and command guardrails.

Visual Config UI · Native Rust Speed · Persistent SSH Daemon · Resumable Transfers · Flexible Flag Order · Allowlist/Blocklist · Agent Skill

<p>
  <a href="https://github.com/sleepinginsummer/agent-ssh-cli"><img src="https://img.shields.io/badge/CLI-agentsshcli-2ea44f" alt="CLI agentsshcli"></a>
  <a href="https://github.com/sleepinginsummer/agent-ssh-cli/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-MITNC--1.0-red.svg" alt="License MITNC-1.0"></a>
  <a href="https://nodejs.org/"><img src="https://img.shields.io/badge/Node.js-%3E%3D18-339933?logo=node.js&logoColor=white" alt="Node.js >=18"></a>
  <a href="https://www.npmjs.com/"><img src="https://img.shields.io/badge/npm-%3E%3D8-CB3837?logo=npm&logoColor=white" alt="npm >=8"></a>
  <a href="https://github.com/sleepinginsummer/agent-ssh-cli"><img src="https://img.shields.io/badge/sys-win%2Fmac%2Flinux-0078D6" alt="sys win/mac/linux"></a>
  <a href="https://github.com/sleepinginsummer/agent-ssh-cli/releases"><img src="https://img.shields.io/badge/release-v0.10.0-blue" alt="release v0.10.0"></a>
  <a href="https://github.com/sleepinginsummer/agent-ssh-cli/pulls"><img src="https://img.shields.io/badge/PRs-welcome-brightgreen" alt="PRs welcome"></a>
</p>

[Key Highlights](#key-highlights) · [AI One-Click Install](#ai-one-click-installation) · [Manual Install](#manual-installation) · [Configuration](#configuration) · [Visual Config](#visual-configuration-editor) · [Uninstall](#uninstall-and-cleanup) · [License](#license)

[中文](README.md) | English

</div>

## Introduction

Letting AI agents manage remote servers usually hits three snags: **hand-editing JSON configs is error-prone, re-handshaking SSH on every command is slow, and models often fail just because they put a flag in the wrong position.**

Inspired by [classfang/ssh-mcp-server](https://github.com/classfang/ssh-mcp-server), `agent-ssh-cli` is a standalone Rust CLI designed for fast, predictable, and safe remote operations by AI agents.

## Key Highlights

| Highlight | What You Actually Get |
| --- | --- |
| **Visual Config Editor UI** | Run `agentsshcli edit-config` to open a local browser UI for servers, groups, tags, jump hosts, auth, and command rules — with one-click connection testing, host fingerprint prompts, and live JSON sync. |
| **Fast Response Speed** | Prebuilt **native Rust binary** + local background daemon that **reuses persistent SSH connections**, skipping repeated TCP/SSH handshakes across consecutive commands. |
| **Higher Tool-Call Success Rate** | Named flags work in **any position** before or after subcommands (`--json`, `--timeout`, `--no-cache`, etc.). In dual-model benchmarks (DeepSeek + Qwen4), first-turn argument accuracy jumped from **60.0%** to **95.0%** (**100%** on DeepSeek). |
| **Reliable File Transfers** | Both upload and download use `.part` staging files with **resumable transfers** and size verification for large files and recursive directories. |
| **Strict Security Controls** | Verifies `known_hosts` fingerprints before auth, supports per-server command allowlists/blocklists, non-interactive `sudo`/`su`, and encrypted local `secrets.json`. |

#### What it can do:
- Automate day-to-day ops: inspect logs, check processes, deploy apps and Docker containers.
- Manage infrastructure: edit Nginx configs, renew certificates, transfer files or pull logs.
- Delegate safely to AI: lock each server down with allowlists/blocklists so agents only run what you approve.

## Upload Reliability

Uploads are written to `<remotePath>.part` first, with resume metadata in `<remotePath>.part.meta`. After the temporary file size is verified, it is renamed to the final target path. If an upload is interrupted, running the same upload again resumes from the existing `.part` size when the local file metadata still matches.

For `--no-cache` uploads, use `Ctrl+C` to stop the current CLI process. In daemon mode, `agentsshcli stop-daemon` stops the connection-pool process, but it affects other tasks in the same daemon and is not a precise per-upload cancel operation.

## AI One-Click Installation

```text
Please read https://github.com/sleepinginsummer/agent-ssh-cli/blob/main/AI_INSTALL.md, follow the instructions to install the CLI, and add `SKILL.md`.
```

## Manual Installation
### Requirements

- Node.js `>= 18`
- npm `>= 8`
- Local network access to the target SSH server
- If private key authentication is used, the private key file must be readable by the current user
- Prebuilt platform packages support macOS arm64/x64, Linux x64/arm64, and Windows x64

### Installation Steps

1. Install globally:

```bash
npm install -g agent-ssh-cli
agentsshcli --help
```

2. Import SKILL.md:

Open [SKILL.md](SKILL.md) and add it to the agent.

## Configuration

Initialize the configuration. The format parameters are compatible with ssh-mcp-server:

```bash
mkdir -p ~/.agent-ssh-cli
```

Edit `~/.agent-ssh-cli/config.json` and fill in the real connection information. The default configuration file path can also be overridden with an environment variable:

You can change the configuration location with the following environment variable:
```bash
AGENT_SSH_CONFIG=/path/to/config.json
```

Use `agentsshcli list --group production` or `agentsshcli list --tag app` to filter connections. Combine both filters for their intersection; matching is case-sensitive. List output includes `group` and `tags`, with `null` and `[]` for uncategorized connections. The editor switches between all connections, groups, and tags, supports collapsible categories and classification search, and lets you select or enter a group and add/remove tags.
The configuration file is an array, and each item represents one server:

- `name`: Connection name, must be unique
- `group`: Optional single-level connection group
- `tags`: Optional string array; trims whitespace, removes empty entries and duplicates, and preserves case
- `host`: SSH host address
- `username`: SSH username
- `password` / `passwordRef` / `privateKey`: Authentication method; keep exactly one authentication type among password, password reference, and private key
- `port`: SSH port, defaults to `22`
- `passphrase`: Private key passphrase, only used with `privateKey`
- `socksProxy`: SOCKS5 proxy address, for example `socks5://127.0.0.1:1080`; the scheme can also be omitted as `127.0.0.1:1080`
- `jumpHost`: Jump host connection name, must reference another `name` in the config file
- `pty`: Whether to allocate a pseudo-terminal, defaults to `false`; it can also be enabled per command with `exec --pty`
- `maxOutputBytes`: Cap on output kept for a single `exec` (bytes), 64MB by default; excess is truncated and flagged as `"truncated": true` in `--json`
- `commandWhitelist`: Command whitelist regular expression array
- `commandBlacklist`: Command blacklist regular expression array

`commandWhitelist` and `commandBlacklist` use JavaScript `RegExp` syntax, not POSIX regular expressions. Write whitespace as `\\s`; do not use `[:space:]`.

See the full example in [example.config.json](example.config.json). Store real connection information in `~/.agent-ssh-cli/config.json`.

Every SSH connection (including editor tests, jump hosts, commands, and transfers) checks the server key against the local `~/.ssh/known_hosts` entry for its configured `host` and `port`. Unknown or changed keys are rejected before SSH credentials are sent and are never added automatically. When the editor encounters an unknown key, it displays the server address and SHA256 fingerprint in a confirmation dialog. “Trust and retry” checks the fingerprint again, records it in the local `known_hosts`, and retries the test. Cancelling records nothing; existing different keys cannot be overwritten. Jump hosts and target servers require separate confirmation. First-time trust carries a server impersonation risk; verifying the fingerprint through a trusted channel is recommended. The CLI also supports explicit confirmation with `agentsshcli trust-host --fingerprint 'SHA256:<confirmed fingerprint>' '<connection name>'`. For non-default ports, entries use the `[host]:port` format.

To reduce password leakage from configuration files, password authentication is passively encrypted the first time that server is used: after you write a plaintext `password`, the next `exec`, `upload`, or `download` for that server encrypts the password into `secrets.json` under the config directory, creates a local `secret.key`, then writes the config back with an empty `password` and a `passwordRef`. Later runs decrypt through `passwordRef`. To change the password, replace the empty `password` with the new plaintext password; the next connection overwrites the old encrypted value.

Use `exec --sudo` or `exec --su` with `privilegeEnabled: true` for non-interactive privilege escalation. Sudo uses dedicated credentials first, then the SSH password. If no password is available, it uses `sudo -n` to support remote `NOPASSWD` policies or a valid authentication cache; commands that require a password fail immediately without prompting. Su requires a dedicated target-user password.

Reference configuration

```json
[
  {
    "name": "password-server",
    "host": "192.0.2.10",
    "port": 22,
    "username": "root",
    "password": "",
    "passwordRef": "agentsshcli:password-server",
    "jumpHost": "jump-server",
    "commandBlacklist": [
      "(^|[;&|()\\s])rm(\\s|$)",
      "(^|[;&|()\\s])shutdown(\\s|$)",
      "(^|[;&|()\\s])reboot(\\s|$)"
    ]
  },
  {
    "name": "jump-server",
    "host": "198.51.100.20",
    "port": 22,
    "username": "ubuntu",
    "privateKey": "/path/to/jump_key",
    "passphrase": "******",
    "socksProxy": "socks5://127.0.0.1:1080"
  },
  {
    "name": "key-server",
    "host": "198.51.100.10",
    "port": 22,
    "username": "deploy",
    "privateKey": "/path/to/id_rsa",
    "passphrase": "******",
    "pty": false,
    "maxOutputBytes": 67108864,
    "commandWhitelist": [
      "^pwd$",
      "^ls(\\s|$)",
      "^cat\\s+/var/log/app\\.log$"
    ],
    "commandBlacklist": [
      "(^|[;&|()\\s])rm(\\s|$)",
      "(^|[;&|()\\s])shutdown(\\s|$)",
      "(^|[;&|()\\s])reboot(\\s|$)"
    ]
  }
]
```

Test command

```bash
agentsshcli list
agentsshcli exec --no-cache password-server "pwd"
agentsshcli exec --pty password-server "tty"
agentsshcli exec password-server --command-file ./script.sh --timeout 60000
```

### Visual Configuration Editor

`edit-config` serves a configuration editor on the loopback address for managing connections, groups and tags, routes and authentication, and command rules, with a live preview of `config.json`:

![Visual configuration editor](docs/images/config-editor.png)

Start the editor for the default configuration:

```bash
agentsshcli edit-config
```

Use a specific configuration file:

```bash
agentsshcli edit-config --config /path/to/config.json
```

Stop the editor serving that configuration file:

```bash
agentsshcli stop-editor --config /path/to/config.json
```

Editor behavior:

- The HTTP service only listens on `127.0.0.1` and opens the browser after startup; the URL fragment carries a temporary token, so do not copy it into logs, tickets, or chat.
- One editor service per configuration file; running `edit-config` again reopens the existing page.
- The service exits and clears its state file after 10 minutes without authenticated API calls or real page input; old URLs stop working immediately.
- The backend performs the final validation and concurrent-hash check; saving returns a conflict when the file changed in another process, so reload before editing.
- The JSON panel switches between global and current-connection scope plus preview and source views; applying source goes through the same validation as the form.
- "Test connection" uses the current draft (including unsaved passwords) and the jump host, verifies SSH connect and authentication, then disconnects; it never saves the config or runs remote commands, waits at most 15 seconds, and runs one test at a time.
- Passwords are only persisted as encrypted secrets plus `passwordRef`; duplicating a connection never copies password references or decrypted values.
- The privilege page accepts and reveals separate sudo and su passwords; the first input generates a dedicated reference per connection and saving persists only the encrypted secret. Without a dedicated sudo secret the field states that `--sudo` reuses the SSH password instead of showing it.
- `stop-editor` only stops the local configuration editor; it does not stop the SSH daemon, connection cache, or remote sessions.

Installation is complete.

## Uninstall and Cleanup

Update to the latest version:

```bash
npm install -g agent-ssh-cli@latest
```

Remove:

```bash
npm uninstall -g agent-ssh-cli
npm cache clean --force
# Delete the configuration file
rm -rf ~/.agent-ssh-cli
```

## License

[MITNC-1.0](LICENSE)

## Friendly Links

- [LINUX DO - A New Ideal Community](https://linux.do/)
