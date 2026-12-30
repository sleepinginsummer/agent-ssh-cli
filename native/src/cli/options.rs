use super::{AppError, AppResult};
use std::collections::{HashMap, HashSet};

fn canonical(name: &str) -> &str {
    match name {
        "-c" => "--connection",
        "-d" => "--directory",
        "-t" => "--timeout",
        "-l" => "--local",
        "-r" => "--remote",
        "-h" => "--help",
        "-v" => "--version",
        _ => name,
    }
}

fn takes_value(name: &str) -> Option<bool> {
    match name {
        "--config" | "--cache-ttl" | "--connection" | "--command" | "--command-file"
        | "--directory" | "--timeout" | "--local" | "--remote" | "--group" | "--tag"
        | "--fingerprint" => Some(true),
        "--help" | "--version" | "--no-cache" | "--json" | "--pty" | "--no-pty" | "--sudo"
        | "--su" | "--recursive" => Some(false),
        _ => None,
    }
}

// 缺值时不能跨过分隔符，也不能把下一个开关当作值。
fn checked_value<T: AsRef<str>>(option: &str, value: Option<T>) -> AppResult<T> {
    value
        .filter(|item| {
            let s = item.as_ref();
            !s.starts_with("--") && canonical(s) == s
        })
        .ok_or_else(|| AppError::new(format!("{option} 缺少参数值")))
}

// 预判解析失败时的输出格式，跳过选项值和分隔符后的字面量。
pub(crate) fn wants_json(argv: &[String]) -> bool {
    let mut args = argv.iter();
    while let Some(item) = args.next() {
        match item.as_str() {
            "--" => break,
            "--json" => return true,
            name if takes_value(canonical(name)) == Some(true) => {
                if args.next().is_some_and(|s| s == "--") {
                    break;
                }
            }
            _ => {}
        }
    }
    false
}

// 只移动公开子命令。选项值即使恰好是子命令名，也必须和选项一起跳过。
pub(super) fn command_first(mut argv: Vec<String>) -> AppResult<Vec<String>> {
    let mut index = 0;
    while let Some(item) = argv.get(index) {
        if !item.starts_with('-') || item == "--" {
            break;
        }
        let name = canonical(item);
        index += match takes_value(name) {
            Some(true) => {
                checked_value(item, argv.get(index + 1))?;
                2
            }
            Some(false) => 1,
            None => return Err(AppError::new(format!("不支持的参数: {item}"))),
        };
    }
    if index != 0 {
        match argv.get(index).map(String::as_str) {
            Some(
                "exec" | "upload" | "download" | "list" | "trust-host" | "edit-config"
                | "stop-editor" | "stop-daemon",
            ) => argv[..=index].rotate_right(1),
            _ if matches!(canonical(&argv[0]), "--help" | "--version") => (),
            _ => return Err(AppError::new("缺少或不支持的子命令")),
        }
    }
    Ok(argv)
}

#[derive(Debug, Default)]
pub(super) struct Options {
    pub values: HashMap<String, String>,
    pub flags: HashSet<String>,
    pub positional: Vec<String>,
}

impl Options {
    pub fn parse(argv: Vec<String>, allowed: &[&str]) -> AppResult<Self> {
        let mut result = Self::default();
        let mut args = argv.into_iter();
        while let Some(item) = args.next() {
            if item == "--" {
                result.positional.extend(args);
                break;
            }
            if !item.starts_with('-') || item == "-" {
                result.positional.push(item);
                continue;
            }
            let name = canonical(&item);
            if !matches!(
                name,
                "--config" | "--cache-ttl" | "--no-cache" | "--help" | "--version"
            ) && !allowed.contains(&name)
            {
                return Err(AppError::new(format!("不支持的参数: {item}")));
            }
            let duplicate = if takes_value(name) == Some(true) {
                let value = checked_value(&item, args.next())?;
                result.values.insert(name.into(), value).is_some()
            } else {
                !result.flags.insert(name.into())
            };
            if duplicate {
                return Err(AppError::new(format!("参数重复声明: {name}")));
            }
        }
        Ok(result)
    }
}
