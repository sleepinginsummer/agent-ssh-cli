//! 只分析语法，不运行 Shell，也不展开本机变量。所有命令位置（含子命令）都要检查。
use crate::{AppError, AppResult};
use tree_sitter::{Node, Parser};

mod wrappers;

const RULES: &[&str] = &[
    "rm",
    "shutdown",
    "reboot",
    "poweroff",
    "halt",
    "mkfs",
    "dd",
    "shred",
    "truncate",
    "unlink",
    "find -delete",
];
const MAX_DEPTH: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ScriptPath {
    pub(crate) path: String,
    // 仅直接执行的文件可以按可执行文件识别，解释器读取的文件必须检查内容。
    pub(crate) executable: bool,
}

pub(crate) fn validate_rules(blocked: &[String]) -> AppResult<()> {
    if blocked.iter().any(|rule| !RULES.contains(&rule.as_str())) {
        return Err(AppError::new("blockedCommands 包含未知的高危命令"));
    }
    Ok(())
}

pub(crate) fn preview(
    blocked: &[String],
    check_scripts: bool,
    command: &str,
) -> AppResult<Vec<String>> {
    Ok(preview_files(blocked, check_scripts, command)?
        .into_iter()
        .map(|file| file.path)
        .collect())
}

pub(crate) fn preview_files(
    blocked: &[String],
    check_scripts: bool,
    command: &str,
) -> AppResult<Vec<ScriptPath>> {
    if blocked.is_empty() {
        return Ok(Vec::new());
    }
    let mut state = Check {
        blocked,
        check_scripts,
        paths: Vec::new(),
        changed_dir: false,
        remaining: 2 * 1024 * 1024,
    };
    state.shell(command, 0)?;
    if state.changed_dir && state.paths.iter().any(|file| !file.path.starts_with('/')) {
        return Err(AppError::new(
            "切换目录后无法可靠定位相对脚本，请使用绝对路径",
        ));
    }
    Ok(state.paths)
}

struct Check<'a> {
    blocked: &'a [String],
    check_scripts: bool,
    paths: Vec<ScriptPath>,
    changed_dir: bool,
    remaining: usize,
}

// None 表示含运行时展开。普通参数允许展开，命令名和需要读取的脚本路径则必须可确定。
type Word = Option<String>;
fn literal(raw: &str) -> Word {
    // 保留占位符以便拼接 parallel 模板，要求静态值的位置由 word 拒绝。
    if raw == "{}" {
        return Some(raw.to_owned());
    }
    let mut chars = raw.chars().peekable();
    let mut out = String::new();
    let mut quote = None;
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), c) if q == c => quote = None,
            (Some('\''), c) => out.push(c),
            (None, '\'' | '"') => quote = Some(c),
            (_, '\\') => {
                let next = chars.next()?;
                if next == '\n' {
                    continue;
                }
                if quote.is_some() && !matches!(next, '$' | '`' | '"' | '\\') {
                    out.push('\\');
                }
                out.push(next);
            }
            (_, '$' | '`') | (None, '*' | '?' | '[' | '{' | '}' | '<' | '>') => return None,
            (None, '~') if out.is_empty() => return None,
            _ => out.push(c),
        }
    }
    quote.is_none().then_some(out)
}

fn uncertain() -> AppError {
    AppError::new("无法确定实际执行的命令或脚本，拒绝执行")
}
fn word(words: &[Word], index: usize) -> AppResult<&str> {
    words
        .get(index)
        .and_then(Option::as_deref)
        .filter(|value| *value != "{}")
        .ok_or_else(uncertain)
}
fn base(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

impl Check<'_> {
    fn shell(&mut self, source: &str, depth: usize) -> AppResult<()> {
        if depth > MAX_DEPTH || source.len() > self.remaining || source.contains('\0') {
            return Err(AppError::new("命令过大、嵌套过深或包含空字符"));
        }
        self.remaining -= source.len();
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_bash::LANGUAGE.into())
            .map_err(|_| AppError::new("Shell 解析器初始化失败"))?;
        let tree = parser.parse(source, None).ok_or_else(uncertain)?;
        if tree.root_node().has_error() {
            return Err(AppError::new("Shell 语法不完整或不支持，拒绝执行"));
        }
        // 迭代遍历所有分支，包括函数体、管道、赋值和双引号中的命令替换。
        let mut cursor = tree.walk();
        loop {
            let node = cursor.node();
            if node.kind() == "variable_assignment" && self.check_scripts {
                let raw = &source[node.byte_range()];
                if let Some(value) = raw.strip_prefix("BASH_ENV=") {
                    self.bash_env(&literal(value).ok_or_else(uncertain)?)?;
                } else if raw.starts_with("BASH_ENV+=") || raw.starts_with("BASH_ENV[") {
                    return Err(uncertain());
                }
            }
            if node.kind() == "command" {
                self.inspect(node, source, depth).map_err(|e| {
                    AppError::new(format!("第 {} 行：{}", node.start_position().row + 1, e))
                })?;
            }
            if cursor.goto_first_child() {
                continue;
            }
            while !cursor.goto_next_sibling() {
                if !cursor.goto_parent() {
                    return Ok(());
                }
            }
        }
    }

    fn inspect(&mut self, node: Node<'_>, source: &str, depth: usize) -> AppResult<()> {
        let mut words = Vec::new();
        let mut previous: Option<std::ops::Range<usize>> = None;
        let mut cursor = node.walk();
        if cursor.goto_first_child() {
            loop {
                if matches!(cursor.field_name(), Some("name" | "argument")) {
                    let mut span = cursor.node().byte_range();
                    // 语法树可能把没有空格的反斜杠续行拆成两个词，Shell 实际会拼接。
                    if let Some(prev) = previous.take() {
                        let gap = &source[prev.end..span.start];
                        if !gap.is_empty() && gap.trim_start_matches("\\\n").is_empty() {
                            span.start = prev.start;
                        } else {
                            words.push(literal(&source[prev]));
                        }
                    }
                    previous = Some(span);
                }
                if !cursor.goto_next_sibling() {
                    break;
                }
            }
        }
        if let Some(span) = previous {
            words.push(literal(&source[span]));
        }
        self.command(&words, depth)
    }

    fn deny(&self, rule: &str) -> AppResult<()> {
        if self.blocked.iter().any(|item| item == rule) {
            return Err(AppError::new(format!(
                "命中高危命令黑名单 {rule}，拒绝执行"
            )));
        }
        Ok(())
    }

    fn bash_env(&mut self, path: &str) -> AppResult<()> {
        // Bash 加载前还会再次展开变量和命令替换，包括赋值时用单引号保护的内容。
        if self.check_scripts && !path.is_empty() {
            if path.contains(['$', '`']) {
                return Err(uncertain());
            }
            self.script(path, false)?;
        }
        Ok(())
    }

    fn script(&mut self, path: &str, executable: bool) -> AppResult<()> {
        if self.check_scripts {
            if path.is_empty() || path == "-" || path.contains(['\r', '\n']) {
                return Err(uncertain());
            }
            self.paths.push(ScriptPath {
                path: path.to_owned(),
                executable,
            });
        }
        Ok(())
    }

    fn command(&mut self, words: &[Word], depth: usize) -> AppResult<()> {
        self.wrapped(words, depth, false)
    }

    fn wrapped(&mut self, words: &[Word], depth: usize, from_xargs: bool) -> AppResult<()> {
        if depth > MAX_DEPTH {
            return Err(uncertain());
        }
        let path = word(words, 0)?;
        let name = base(path);
        let args = &words[1..];
        self.deny(name)?;
        if name.starts_with("mkfs.") {
            self.deny("mkfs")?;
        }
        if path.contains('/')
            || [".sh", ".bash", ".zsh", ".ksh"]
                .iter()
                .any(|ext| path.ends_with(ext))
        {
            self.script(path, true)?;
        }
        match name {
            "at" | "batch" => return Err(uncertain()),
            "taskset" | "setpriv" | "chrt" | "strace" | "unbuffer" | "systemd-run" | "nsenter"
            | "unshare" | "fakeroot" | "numactl" | "trap" | "alias" | "script" | "parallel"
            | "ssh" | "runuser" => {
                return self.special(name, args, depth, from_xargs);
            }
            "cd" | "pushd" | "popd" => self.changed_dir = true,
            "eval" => self.shell(
                &args
                    .iter()
                    .cloned()
                    .collect::<Option<Vec<_>>>()
                    .ok_or_else(uncertain)?
                    .join(" "),
                depth + 1,
            )?,
            "source" | "." if self.check_scripts => {
                let first = word(args, 0)?;
                self.script(if first == "--" { word(args, 1)? } else { first }, false)?;
            }
            "sh" | "bash" | "dash" | "ksh" | "zsh" | "ash" | "su" => {
                let mut i = 0;
                while i < args.len() {
                    let opt = word(args, i)?;
                    if opt == "--" {
                        i += 1;
                        break;
                    }
                    if opt == "--command"
                        || (opt.starts_with('-') && !opt.starts_with("--") && opt.contains('c'))
                    {
                        return self.shell(word(args, i + 1)?, depth + 1);
                    }
                    if let Some(body) = opt.strip_prefix("--command=") {
                        return self.shell(body, depth + 1);
                    }
                    if !opt.starts_with(['-', '+']) {
                        if name == "su" {
                            i += 1;
                            continue;
                        }
                        break;
                    }
                    if matches!(opt, "-o" | "-O") || (name == "su" && opt == "-s") {
                        i += 1;
                    } else if opt == "-"
                        || (name != "su" && !opt.starts_with("--") && opt.contains('s'))
                    {
                        return Err(uncertain());
                    } else if opt.starts_with("--")
                        && !matches!(opt, "--noprofile" | "--norc" | "--login" | "--posix")
                    {
                        return Err(uncertain());
                    }
                    i += 1;
                }
                if name == "su" {
                    return Ok(());
                }
                // 管道、重定向和 here-document 向解释器提供的程序无法按脚本路径复核。
                if i >= args.len() {
                    return Err(uncertain());
                }
                if !self.check_scripts {
                    return Ok(());
                }
                self.script(word(args, i)?, false)?;
            }
            "find" => {
                for (i, arg) in args.iter().enumerate() {
                    match arg.as_deref() {
                        Some("-delete") => self.deny("find -delete")?,
                        Some("-exec" | "-execdir" | "-ok" | "-okdir") => {
                            let rest = &args[i + 1..];
                            let end = rest
                                .iter()
                                .position(|x| matches!(x.as_deref(), Some(";" | "+")))
                                .unwrap_or(rest.len());
                            self.command(&rest[..end], depth + 1)?;
                        }
                        _ => (),
                    }
                }
            }
            "systemctl" => {
                for arg in args.iter().flatten() {
                    if matches!(arg.as_str(), "poweroff" | "reboot" | "halt") {
                        self.deny(arg)?;
                    }
                }
            }
            "command" if matches!(args.first().and_then(Option::as_deref), Some("-v" | "-V")) => (),
            "sudo" | "doas" | "env" | "command" | "builtin" | "exec" | "nohup" | "nice"
            | "timeout" | "xargs" | "busybox" | "time" | "setsid" | "stdbuf" | "ionice"
            | "chroot" | "flock" | "watch" => {
                let rest = unwrap_command(self, name, args)?;
                // xargs 会把输入追加到参数末尾，不能让它补出下一级命令名。
                if rest.is_empty()
                    && (matches!(name, "xargs" | "exec")
                        || (!from_xargs && matches!(name, "env" | "command" | "time")))
                {
                    return Ok(());
                }
                if matches!(name, "flock" | "watch") && rest.len() == 1 {
                    return self.shell(word(rest, 0)?, depth + 1);
                }
                return self.wrapped(rest, depth + 1, from_xargs || name == "xargs");
            }
            _ => (),
        }
        Ok(())
    }
}

// 仅消费已经明确语义的选项，避免把选项值误当成被包装的程序。
fn unwrap_command<'a>(
    check: &mut Check<'_>,
    name: &str,
    args: &'a [Word],
) -> AppResult<&'a [Word]> {
    let mut i = 0;
    while i < args.len() {
        let opt = word(args, i)?;
        if opt == "--" {
            i += 1;
            break;
        }
        if name == "sudo" && opt.contains('=') && !opt.starts_with('-') {
            if let Some(path) = opt.strip_prefix("BASH_ENV=") {
                check.bash_env(path)?;
            }
            i += 1;
            continue;
        }
        if !opt.starts_with('-') {
            break;
        }
        if name == "env" && opt == "-S" {
            return Err(uncertain());
        }
        let takes_value = match name {
            "sudo" | "doas" => {
                matches!(opt, "-u" | "-g" | "-h" | "-p" | "-C" | "--user" | "--group")
            }
            "env" => matches!(opt, "-u" | "--unset"),
            "xargs" => matches!(
                opt,
                "-I" | "-n"
                    | "-P"
                    | "-L"
                    | "-s"
                    | "-d"
                    | "-a"
                    | "-E"
                    | "--max-args"
                    | "--max-procs"
            ),
            "time" => matches!(opt, "-f" | "-o" | "--format" | "--output"),
            "timeout" => matches!(opt, "-s" | "-k" | "--signal" | "--kill-after"),
            "nice" => matches!(opt, "-n" | "--adjustment"),
            "ionice" => matches!(opt, "-c" | "-n"),
            "stdbuf" => matches!(opt, "-i" | "-o" | "-e"),
            "watch" => opt == "-n",
            "flock" => opt == "-w",
            "exec" => opt == "-a",
            _ => false,
        };
        if takes_value {
            i += 2;
            continue;
        }
        if !matches!(
            opt,
            "-n" | "-i"
                | "-H"
                | "-S"
                | "-E"
                | "-p"
                | "-f"
                | "-r"
                | "-0"
                | "-t"
                | "-v"
                | "-V"
                | "--no-run-if-empty"
                | "--foreground"
                | "--preserve-status"
        ) && !(name == "xargs" && ["-n", "-P", "-I"].iter().any(|flag| opt.starts_with(flag)))
            && !(name == "stdbuf"
                && opt.len() > 2
                && matches!(&opt.as_bytes()[1], b'i' | b'o' | b'e'))
        {
            return Err(uncertain());
        }
        i += 1;
    }
    if name == "env" {
        while i < args.len() {
            let Some((key, value)) = word(args, i)?.split_once('=') else {
                break;
            };
            if key == "BASH_ENV" {
                check.bash_env(value)?;
            }
            i += 1;
        }
    }
    if matches!(name, "timeout" | "chroot" | "flock") {
        i += 1;
    }
    args.get(i..).ok_or_else(uncertain)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn check(source: &str) -> AppResult<Vec<String>> {
        preview(&["rm".into()], true, source)
    }
    #[test]
    fn command_positions_including_nested_shells() {
        for source in [
            "rm x",
            "/usr/bin/rm x",
            "'rm' x",
            "\"rm\" x",
            "r''m x",
            r"\rm x",
            "A=b rm x",
            "sudo -u root /bin/rm x",
            "env A=b nohup rm x",
            "echo ok && rm x",
            "echo ok;rm",
            "ls | xargs -n 1 rm",
            "echo $(rm x)",
            "echo `rm x`",
            "echo \"$(rm x)\"",
            "bash -lc 'rm x'",
            "sh -c \"rm x\"",
            "su -c 'rm x'",
            "if true; then rm x; fi",
            "find . -exec rm {} +",
            "f() { rm x; }",
            "timeout 1 rm x",
            "busybox rm x",
            "echo ok\nrm x",
            "eval 'rm x'",
            "command -- rm x",
            "x=$(rm x)",
            "rm",
            "(rm x)",
            "r\\\nm x",
        ] {
            let err = check(source).expect_err(source);
            assert!(err.message.contains("rm"), "{source}: {err}");
        }
    }
    #[test]
    fn uncertain_commands_never_execute() {
        for source in [
            "x=rm;$x x",
            "echo x | sh",
            "bash -c \"$cmd\"",
            "rm${IFS}x",
            "{rm,-rf,x}",
            "echo 'oops",
            "bash $path",
            "cd /tmp && ./script.sh",
        ] {
            assert!(check(source).is_err(), "{source}");
        }
    }
    #[test]
    fn ordinary_arguments_are_data() {
        for source in [
            "git rm --cached file",
            "docker rm web",
            "grep rm file",
            "echo 'rm x'",
            "echo \"rm\"",
            "echo '$(rm x)'",
            "printf '%s' \"$name\"",
            "# rm x\nls",
            "bash -c 'echo rm'",
            "python -c 'print(1)'",
            "ls /tmp/rm/",
            "find . -delete",
            "cat <<'EOF'\nrm x\nEOF",
            "printf ok",
            "echo shutdown",
            "find . -name '*.txt'",
        ] {
            assert_eq!(
                check(source).unwrap_or_else(|e| panic!("{source}: {e}")),
                Vec::<String>::new()
            );
        }
    }
    #[test]
    fn wrappers_preserve_command_positions() {
        for prefix in [
            "taskset -c 0",
            "taskset 0x1",
            "runuser -u root --",
            "setpriv --reuid=1000 --clear-groups",
            "chrt -f 42",
            "strace -ff -o /tmp/log -e trace=file",
            "unbuffer -p",
            "systemd-run --user --scope -p MemoryMax=1G",
            "nsenter -t 1 -m -u -i -n -p --",
            "unshare -Ur --",
            "fakeroot --",
            "numactl --cpunodebind=0 -m 0",
            "script -q --",
            "parallel -j2",
            "ssh -p 22 user@host",
            "xargs -n1 env A=b time command --",
        ] {
            for command in ["rm", "/bin/rm", "sudo rm"] {
                let cmd = format!("{prefix} {command} file");
                assert!(
                    check(&cmd).expect_err(&cmd).message.contains("黑名单 rm"),
                    "{cmd}"
                );
            }
            for command in ["git rm file", "docker rm app", "echo rm"] {
                let cmd = format!("{prefix} {command}");
                assert!(check(&cmd).is_ok(), "{cmd}");
            }
        }
    }

    #[test]
    fn nested_wrappers_preserve_each_configured_rule() {
        for rule in RULES {
            let blocked = [rule.to_string()];
            for prefix in [
                "taskset 1 env",
                "runuser -u user -- unbuffer",
                "ssh host",
                "parallel -j 2",
            ] {
                let nested = format!("{prefix} {rule}");
                for scripts in [false, true] {
                    let err = preview(&blocked, scripts, &nested).expect_err(&nested);
                    assert!(err.message.contains(rule), "{nested}: {err}");
                    let data = format!("{prefix} echo {rule}");
                    assert!(preview(&blocked, scripts, &data).is_ok(), "{data}");
                }
            }
        }
    }

    #[test]
    fn nested_shell_bodies_and_data() {
        for cmd in [
            "trap 'echo ok; rm x' EXIT",
            "trap -- 'rm x' INT",
            "script -qc 'rm x' /dev/null",
            "script --command='rm x'",
            "alias clean='rm -f'",
            "alias a=ls b='sudo rm x'",
            "runuser root -c 'rm x'",
            "ssh host echo 'ok; rm x'",
            "parallel rm {} ::: file",
            "parallel 'rm {}' ::: file",
            "nsenter --root rm x",
            "xargs time -f '%e' rm x",
            "env -- BASH_ENV=/init rm x",
            "xargs -I {} env command rm {}",
        ] {
            assert!(
                check(cmd).expect_err(cmd).message.contains("黑名单 rm"),
                "{cmd}"
            );
        }
        for cmd in [
            "trap - EXIT",
            "trap '' INT",
            "trap 'echo rm' EXIT",
            "alias",
            "alias a='git rm'",
            "script -qc 'echo rm' /dev/null",
            "parallel echo {} ::: rm",
            "parallel 'echo {}' ::: rm",
            "ssh host 'docker rm app'",
            "env",
            "time",
            "command",
            "xargs",
            "xargs echo rm",
        ] {
            assert!(check(cmd).is_ok(), "{cmd}");
        }
        for cmd in [
            "xargs env",
            "xargs time",
            "xargs command",
            "xargs sudo env A=b",
            "xargs env time command --",
            "at now",
            "batch",
            "ssh host '$cmd'",
            "ssh host echo $arg",
            "trap \"$cmd\" EXIT",
            "alias a=$cmd",
            "script -qc \"$cmd\"",
            "script /tmp/log -qc 'rm x'",
            "parallel ::: rm",
            "parallel {} ::: rm",
            "parallel sudo {} ::: rm",
            "xargs -I {} {}",
            "xargs time -f '%e'",
            "xargs env -- BASH_ENV=/init",
        ] {
            assert!(check(cmd).is_err(), "{cmd}");
        }
    }

    #[test]
    fn script_paths_keep_execution_semantics() {
        let cmd = "/bin/bash /a; /bin/ls; /usr/bin/taskset 1 ./tool.sh; source /b; env BASH_ENV=/c bash -c true; BASH_ENV='/d' bash -c true; export BASH_ENV=/e; BASH_ENV=/f";
        let files = preview_files(&["rm".into()], true, cmd).unwrap();
        assert_eq!(
            files
                .iter()
                .map(|file| (file.path.as_str(), file.executable))
                .collect::<Vec<_>>(),
            [
                ("/bin/bash", true),
                ("/a", false),
                ("/bin/ls", true),
                ("/usr/bin/taskset", true),
                ("./tool.sh", true),
                ("/b", false),
                ("/c", false),
                ("/d", false),
                ("/e", false),
                ("/f", false)
            ]
        );
        assert_eq!(
            check(cmd).unwrap(),
            files.into_iter().map(|file| file.path).collect::<Vec<_>>()
        );
        assert!(preview(&["rm".into()], false, cmd).unwrap().is_empty());
        for cmd in [
            "BASH_ENV=$file bash -c true",
            "env BASH_ENV=$file bash -c true",
            "BASH_ENV='$HOME/init' bash -c true",
            "export BASH_ENV=$(echo init)",
            "BASH_ENV+=suffix",
        ] {
            assert!(check(cmd).is_err(), "{cmd}");
        }
        assert!(check("echo BASH_ENV=/data; BASH_ENV= bash -c true")
            .unwrap()
            .is_empty());
    }

    #[test]
    fn independent_rules_and_scripts() {
        for rule in RULES {
            let cmd = if *rule == "find -delete" {
                "find /tmp -delete"
            } else {
                rule
            };
            assert!(preview(&[rule.to_string()], true, cmd).is_err(), "{cmd}");
            assert!(preview(&[], true, cmd).is_ok());
        }
        assert!(validate_rules(&["typo".into()]).is_err());
        assert_eq!(
            check("sh 'a b.sh'; . ./c.sh; bash -c 'source /d'; ./e; sudo bash /f").unwrap(),
            ["a b.sh", "./c.sh", "/d", "./e", "/f"]
        );
        assert!(preview(&["rm".into()], false, "sh a.sh")
            .unwrap()
            .is_empty());
        assert!(preview(&["rm".into()], false, "sh -c 'rm x'").is_err());
        assert!(check("echo ok\n# comment\nrm x")
            .unwrap_err()
            .message
            .contains("第 3 行"));
    }
}
