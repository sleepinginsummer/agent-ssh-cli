use serde::{Deserialize, Serialize};

pub const SUDO_PROMPT_MARKER: &str = "__AGENTSSHCLI_SUDO_PASSWORD__";
pub const SUDO_REQUIRE_TTY_PROBE: &str = "sudo -n true";
pub const SU_PTY_PROBE: &str =
    "su --help 2>&1 | grep -Eq -- '(^|[[:space:],])-P([,[:space:]]|$)|--pty'";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PrivilegeMode {
    Sudo,
    Su,
}

pub struct CredentialFields {
    pub password: &'static str,
    pub password_ref: &'static str,
    pub reference_suffix: &'static str,
}

pub fn credential_fields(mode: PrivilegeMode) -> CredentialFields {
    match mode {
        PrivilegeMode::Sudo => CredentialFields {
            password: "sudoPassword",
            password_ref: "sudoPasswordRef",
            reference_suffix: ":sudo",
        },
        PrivilegeMode::Su => CredentialFields {
            password: "suPassword",
            password_ref: "suPasswordRef",
            reference_suffix: ":su",
        },
    }
}

pub fn validate_unix_username(user: &str) -> bool {
    let mut chars = user.chars();
    let valid_start = chars
        .next()
        .is_some_and(|ch| ch == '_' || ch.is_ascii_lowercase());
    valid_start
        && chars.all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_' || ch == '-')
}

pub fn shell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}

fn inner_command(command: &str) -> String {
    // 提权命令不支持交互 stdin。主动关闭 stdin 可避免 NOPASSWD 时密码流入目标程序。
    format!("exec </dev/null; {}", command)
}

pub fn sudo_command(user: &str, command: &str, use_pty: bool) -> String {
    let prompt = if use_pty { SUDO_PROMPT_MARKER } else { "" };
    format!(
        "sudo -S -p {} -u {} -- sh -c {}",
        shell_single_quote(prompt),
        user,
        shell_single_quote(&inner_command(command))
    )
}

// 未配置密码时使用非交互模式，远端需要认证则立即失败，不等待密码提示。
pub fn sudo_passwordless_command(user: &str, command: &str) -> String {
    format!(
        "sudo -n -u {} -- sh -c {}",
        user,
        shell_single_quote(&inner_command(command))
    )
}

pub fn su_pty_command(user: &str, command: &str) -> String {
    format!(
        "su -P -c {} {}",
        shell_single_quote(&inner_command(command)),
        user
    )
}

pub fn su_command(user: &str, command: &str) -> String {
    // 先用管道传密码；要求终端的旧版 su 由 exec.rs 分配 SSH PTY 并等待密码提示。
    format!(
        "su -c {} {}",
        shell_single_quote(&inner_command(command)),
        user
    )
}

pub fn sudo_requires_tty(stdout: &str, stderr: &str) -> bool {
    let message = format!("{}\n{}", stdout, stderr).to_ascii_lowercase();
    message.contains("requiretty")
        || message.contains("must have a tty")
        || message.contains("terminal is required")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_supported_unix_usernames() {
        assert!(validate_unix_username("root"));
        assert!(validate_unix_username("app-user_2"));
        assert!(!validate_unix_username("Root"));
        assert!(!validate_unix_username("root; id"));
        assert!(!validate_unix_username(""));
    }

    #[test]
    fn quotes_single_quotes_as_one_shell_argument() {
        assert_eq!(
            shell_single_quote("echo 'hello'"),
            "'echo '\"'\"'hello'\"'\"''"
        );
    }

    #[test]
    fn sudo_wraps_the_complete_command() {
        let command = sudo_command("root", "id && cat /root/file", false);
        assert_eq!(
            command,
            "sudo -S -p '' -u root -- sh -c 'exec </dev/null; id && cat /root/file'"
        );
    }

    #[test]
    fn passwordless_sudo_is_noninteractive_and_wraps_the_complete_command() {
        assert_eq!(
            sudo_passwordless_command("app-user", "id && echo 'hello'"),
            "sudo -n -u app-user -- sh -c 'exec </dev/null; id && echo '\"'\"'hello'\"'\"''"
        );
    }

    #[test]
    fn su_reads_password_from_pipe_without_pty_wrapper() {
        let command = su_command("oracle", "echo 'hello'");
        assert_eq!(
            command,
            "su -c 'exec </dev/null; echo '\"'\"'hello'\"'\"'' oracle"
        );
        assert!(!command.contains("script"));
    }
}

#[cfg(test)]
mod regression_invariants {
    use super::*;

    // 只解释两种安全片段：单引号内的原文、双引号内的单引号。绝不调用 shell。
    fn decode_word(mut word: &str) -> String {
        let mut original = String::new();
        while !word.is_empty() {
            if let Some(rest) = word.strip_prefix("\"'\"") {
                original.push('\'');
                word = rest;
            } else {
                let quoted = word.strip_prefix('\'').expect("发现未引用的字符");
                let (text, rest) = quoted.split_once('\'').expect("引用未闭合");
                original.push_str(text);
                word = rest;
            }
        }
        original
    }

    #[test]
    fn privilege_modes_preserve_one_closed_stdin_command() {
        let atoms = ["", "'", "\"", "\\", "\n", " $x", "`x`", ";", "中"];
        for a in atoms {
            for b in atoms {
                for c in atoms {
                    let cmd = format!("{a}{b}{c}");
                    for (line, prefix, suffix) in [
                        (su_command("app", &cmd), "su -c ", " app"),
                        (su_pty_command("app", &cmd), "su -P -c ", " app"),
                        (sudo_passwordless_command("app", &cmd), "sudo -n -u app -- sh -c ", ""),
                        (sudo_command("app", &cmd, false), "sudo -S -p '' -u app -- sh -c ", ""),
                        (sudo_command("app", &cmd, true), "sudo -S -p '__AGENTSSHCLI_SUDO_PASSWORD__' -u app -- sh -c ", ""),
                    ] {
                        let word = line.strip_prefix(prefix).unwrap().strip_suffix(suffix).unwrap();
                        assert_eq!(decode_word(word), format!("exec </dev/null; {cmd}"), "{line:?}");
                    }
                }
            }
        }
    }
}
