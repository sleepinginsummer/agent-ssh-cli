//! 只跳过已知选项。短选项允许合并，带值选项消耗当前词的剩余部分或下一个词。
use super::{uncertain, word, AppResult, Check, Word};

// 依次列出无值短选项、有值短选项、无值长选项、有值长选项。
fn options(name: &str) -> (&'static str, &'static str, &'static str, &'static str) {
    match name {
        "taskset" => ("ac", "", "all-tasks cpu-list", ""),
        "chrt" => ("abdfimorR", "TPD", "all-tasks batch deadline fifo idle other rr reset-on-fork", "sched-runtime sched-period sched-deadline"),
        "runuser" => ("lmp", "uGgscw", "login preserve-environment pty", "user group supp-group shell command session-command whitelist-environment"),
        "setpriv" => ("", "", "nnp no-new-privs clear-groups keep-groups init-groups reset-env", "ruid euid rgid egid reuid regid groups inh-caps ambient-caps bounding-set securebits pdeathsig selinux-label apparmor-profile"),
        "strace" => ("ACcdDfFhikqrtTvVwxyzZ", "abeEIoOPsSuUX", "follow-forks summary-only summary absolute-timestamps relative-timestamps syscall-times", "output trace string-limit user env trace-path"),
        "unbuffer" => ("p", "", "", ""),
        "systemd-run" => ("GHPqt", "MupE", "user system scope wait pipe pty quiet collect remain-after-exit no-block send-sighup same-dir shell expand-environment=no", "unit property setenv uid gid slice description working-directory service-type machine on-active on-calendar"),
        "nsenter" => ("amuintpUCTrWFZ", "tSG", "all mount uts ipc net pid user cgroup time no-fork preserve-credentials root wd", "target setuid setgid wdns"),
        "unshare" => ("muinpUCTrcf", "RS", "mount uts ipc net pid user cgroup time fork map-root-user map-current-user mount-proc kill-child", "map-user map-group setgroups propagation root wd setuid setgid"),
        "fakeroot" => ("u", "ilfsb", "unknown-is-real", "load save lib fakem env"),
        "numactl" => ("al", "NCmip", "all localalloc show", "cpunodebind physcpubind membind interleave preferred preferred-many"),
        "script" => ("aeqfr", "cIOBTm", "append return quiet flush", "command log-in log-out log-io log-timing logging-format output-limit echo"),
        "parallel" => ("kru0Xmtv", "jNSILdn", "keep-order ungroup line-buffer will-cite plain bar progress verbose null", "jobs max-args max-lines sshlogin halt retries timeout results joblog colsep"),
        "ssh" => ("46AaCfGgKkMNnqsTtVvXxYy", "BbcDEeFIiJLlmOopQRSWw", "", ""),
        _ => unreachable!(),
    }
}

impl Check<'_> {
    pub(super) fn special(
        &mut self,
        name: &str,
        args: &[Word],
        depth: usize,
        from_xargs: bool,
    ) -> AppResult<()> {
        let next = depth + 1;
        if name == "alias" {
            for i in 0..args.len() {
                if let Some((_, body)) = word(args, i)?.split_once('=') {
                    self.shell(body, next)?;
                }
            }
            return Ok(());
        }
        if name == "trap" {
            if args.is_empty() || matches!(word(args, 0)?, "-p" | "-l") {
                return Ok(());
            }
            let action = word(args, usize::from(word(args, 0)? == "--"))?;
            return if matches!(action, "-" | "") {
                Ok(())
            } else {
                self.shell(action, next)
            };
        }

        let (flags, values, long_flags, long_values) = options(name);
        let mut rest = args;
        let mut user = false;
        let mut end_options = false;
        let mut body = None;
        while !rest.is_empty() {
            let opt = word(rest, 0)?;
            if opt == "--" {
                end_options = true;
                rest = &rest[1..];
                break;
            }
            if !opt.starts_with('-') || opt == "-" {
                // runuser 的 su 形式允许用户名出现在 -c 前面。
                if name == "runuser" && !user {
                    rest = &rest[1..];
                    continue;
                }
                break;
            }
            rest = &rest[1..];
            let (key, attached) = if let Some(long) = opt.strip_prefix("--") {
                if long_flags.split_whitespace().any(|flag| flag == long) {
                    continue;
                }
                let (key, attached) = long
                    .split_once('=')
                    .map_or((long, None), |(k, v)| (k, Some(v)));
                // 可选值只能通过等号传入，不能吞掉后面的程序名。
                if attached.is_some()
                    && matches!(
                        (name, key),
                        (
                            "nsenter",
                            "root"
                                | "wd"
                                | "mount"
                                | "uts"
                                | "ipc"
                                | "net"
                                | "pid"
                                | "user"
                                | "cgroup"
                                | "time"
                        ) | (
                            "unshare",
                            "mount-proc"
                                | "kill-child"
                                | "mount"
                                | "uts"
                                | "ipc"
                                | "net"
                                | "pid"
                                | "user"
                                | "cgroup"
                                | "time"
                        )
                    )
                {
                    continue;
                }
                if !long_values.split_whitespace().any(|flag| flag == key) {
                    return Err(uncertain());
                }
                (key, attached)
            } else {
                let mut arg = None;
                for (i, c) in opt.char_indices().skip(1) {
                    if values.contains(c) {
                        arg = Some((&opt[i..i + 1], (i + 1 < opt.len()).then_some(&opt[i + 1..])));
                        break;
                    }
                    if !flags.contains(c) {
                        return Err(uncertain());
                    }
                }
                let Some(arg) = arg else { continue };
                arg
            };
            let value = if let Some(value) = attached {
                value
            } else {
                let value = word(rest, 0)?;
                rest = &rest[1..];
                value
            };
            match (name, key) {
                ("runuser", "u" | "user") => user = true,
                ("runuser" | "script", "c" | "command" | "session-command") => {
                    if body.replace(value).is_some() {
                        return Err(uncertain());
                    }
                }
                ("systemd-run" | "strace", "E" | "env" | "setenv") => {
                    if let Some(path) = value.strip_prefix("BASH_ENV=") {
                        self.bash_env(path)?;
                    }
                }
                _ => (),
            }
        }
        if let Some(body) = body {
            return self.shell(body, next);
        }
        // script 的普通位置参数是日志文件，只有显式 -- 后才按命令处理。
        if (name == "runuser" && !user) || (name == "script" && !end_options) {
            return Err(uncertain());
        }
        if matches!(name, "taskset" | "chrt" | "ssh") {
            // CPU 掩码、调度优先级或目标主机。
            word(rest, 0)?;
            rest = &rest[1..];
            if rest.first().and_then(Option::as_deref) == Some("--") {
                rest = &rest[1..];
            }
        }
        if matches!(name, "ssh" | "parallel") {
            if name == "parallel" {
                let end = rest
                    .iter()
                    .position(|arg| {
                        matches!(arg.as_deref(), Some(":::" | "::::" | ":::+" | "::::+"))
                    })
                    .unwrap_or(rest.len());
                rest = &rest[..end];
            } else if word(rest, 0)?.starts_with('-') {
                return Err(uncertain());
            }
            // ssh 在远端重新交给 shell，参数边界不会保留。parallel 的输入列表不是命令。
            let command = rest
                .iter()
                .map(Option::as_deref)
                .collect::<Option<Vec<_>>>()
                .ok_or_else(uncertain)?
                .join(" ");
            if command.trim().is_empty() {
                return Err(uncertain());
            }
            return self.shell(&command, next);
        }
        self.wrapped(rest, next, from_xargs)
    }
}
