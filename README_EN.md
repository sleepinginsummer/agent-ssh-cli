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
  <a href="https://github.com/sleepinginsummer/agent-ssh-cli/releases"><img src="https://img.shields.io/badge/release-v0.11.0-blue" alt="release v0.11.0"></a>
  <a href="https://github.com/sleepinginsummer/agent-ssh-cli/pulls"><img src="https://img.shields.io/badge/PRs-welcome-brightgreen" alt="PRs welcome"></a>
</p>

[Key Highlights](#key-highlights) · [AI One-Click Install](#ai-one-click-installation) · [Manual Install](#manual-installation) · [Configuration & Web UI](#configuration) · [Uninstall](#uninstall-and-cleanup) · [License](#license)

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

You don't have to hand-write JSON from scratch — pick whichever way is easiest:

### Option 1: Open the Visual Web UI (Recommended)

Run one command to launch a local browser editor (listens on `127.0.0.1` only, exits automatically after 10 minutes of inactivity):

```bash
agentsshcli edit-config
```

![Visual configuration editor](docs/images/config-editor.png)

Fill in servers, groups, tags, jump hosts, SOCKS5 proxies, command allowlists/blocklists, and sudo/su settings in the form. You can test connections with one click, confirm `known_hosts` fingerprints in a dialog, and passwords are automatically encrypted into `secrets.json`.

### Option 2: Ask Your AI to Configure It

Once `SKILL.md` is loaded, just tell your agent:

```text
Help me add a new server in agentsshcli (or open `agentsshcli edit-config` so I can enter the password in the web UI).
```

> For passwords or key passphrases, prefer typing them in the `edit-config` web UI instead of pasting plaintext secrets into chat.

### Manual Editing (Optional)

Default config path: `~/.agent-ssh-cli/config.json` (override with `AGENT_SSH_CONFIG` or `--config <path>`). Run `agentsshcli init-config` to generate a starter file, or see [example.config.json](example.config.json) for all fields.

Minimal example:

```json
[
  {
    "name": "prod-app",
    "group": "production",
    "tags": ["app"],
    "host": "192.0.2.10",
    "port": 22,
    "username": "deploy",
    "privateKey": "/path/to/id_rsa",
    "blockedCommands": ["rm", "shutdown", "reboot"],
    "checkScripts": true
  }
]
```

New editor connections block `rm`, `shutdown` and `reboot` by default. Upgrade all clients before migrating legacy defaults. Custom regular expressions still match the full input. The editor checks text locally. With built-in rules enabled, `checkScripts` defaults to true and checks recognized Shell scripts over SFTP before execution. Unreadable or changed scripts are rejected. Prefer absolute paths. Static checks cannot guarantee runtime behavior, including aliases, other languages and file replacement after verification. Use server permissions to protect data. Transfers are unaffected.

Executable paths containing `/` are inspected even without a filename extension. The check reads the header, skips ELF bodies and inspects Shell scripts. Use `/opt/bin/cleanup-job` instead of `cleanup-job` because the checker does not search the remote `PATH`. It cannot inspect calls inside Python, Perl or awk, or read files on a second SSH target.

**Quick commands:**

```bash
agentsshcli list                              # List servers (supports --group / --tag)
agentsshcli exec prod-app "pwd"               # Run command (supports --sudo / --su / --pty / --json)
agentsshcli upload prod-app ./dist /srv/app   # Upload (supports --recursive and resume)
agentsshcli download prod-app /var/log/a.log ./a.log
agentsshcli stop-editor                       # Stop local config editor
agentsshcli stop-daemon                       # Stop background SSH connection cache
```

**Security notes:**
- Host keys are checked against `~/.ssh/known_hosts` before auth; confirm unknown fingerprints in the UI or via `agentsshcli trust-host --fingerprint 'SHA256:...' '<name>'`.
- Passwords are encrypted into `secrets.json` rather than kept in plaintext.

## End-to-end tests

Run `npm run test:e2e` from the source checkout. The same tests run under `npm test`. They use a local SSH fixture, in-memory SFTP and an isolated daemon. No remote host is required.

For a read-only check, run `npm run test:e2e:live -- "<connection>"`. It runs fixed `printf` commands in direct, cached and concurrent modes.

Use `npm run test:e2e:transfer -- --connection "<connection>"` only on a disposable host. This suite creates and removes remote files and stops the selected daemon. The legacy `test:e2e -- --connection` invocation runs the same write-enabled suite.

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
