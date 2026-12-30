// CLI 层：参数结构体、help 文本、参数解析与子命令调度。
//
// 依赖方向：cli → config / daemon / exec / transfer；daemon 等下层模块不反向依赖本模块。

use crate::config::{
    default_config_path, ensure_privilege_enabled, find_connection, init_config, load_config,
    load_config_for_connection, load_config_for_execute, path_absolute_from,
    prepare_connection_config, prepare_privilege_config, resolve_jump_password_refs, resolve_pty,
    validate_command, Connection,
};
use crate::daemon::{
    request_daemon_execute, request_daemon_transfer, request_stop_daemon, run_daemon,
    DaemonClientConfig, DaemonExecRequest, DaemonTransferOperation, DaemonTransferRequest,
};
use crate::editor::{run_editor_service_args, start_editor, stop_editor};
use crate::exec::{command_with_directory, execute_remote_command, ExecOutput};
use crate::host_key::trust_host;
use crate::privilege::PrivilegeMode;
use crate::transfer::{download_dir, download_file, upload_dir, upload_file};
use crate::{AppError, AppResult, JSON_OUTPUT_MODE};
// CLI 解析结果 → daemon 客户端配置（daemon 只接收自己的 DTO，不认识 CLI 类型）。
fn daemon_client_config(global: &GlobalArgs) -> DaemonClientConfig {
    DaemonClientConfig {
        config_path: global.config_path.clone(),
        cache_ttl_ms: global.cache_ttl_ms,
    }
}

mod options;
pub(crate) use options::wants_json;
use options::Options;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::atomic::Ordering;

const VERSION: &str = env!("CARGO_PKG_VERSION");

const HELP_AGENTSSHCLI: &str = r#"
用法:
  agentsshcli list [--config <path>] [--group <group>] [--tag <tag>] [--json]
  agentsshcli exec [--config <path>] [--no-cache] [--cache-ttl <ms>] [--pty|--no-pty] [--sudo|--su] <connectionName> <command>
  agentsshcli exec [--config <path>] [--no-cache] [--cache-ttl <ms>] [--pty|--no-pty] [--sudo|--su] --connection <name> (--command <command>|--command-file <path>) [--directory <dir>] [--timeout <ms>]
  agentsshcli upload [--config <path>] [--no-cache] [--cache-ttl <ms>] <connectionName> <localPath> <remotePath>
  agentsshcli upload [--config <path>] [--no-cache] [--cache-ttl <ms>] --connection <name> --local <path> --remote <path>
  agentsshcli download [--config <path>] [--no-cache] [--cache-ttl <ms>] <connectionName> <remotePath> <localPath>
  agentsshcli download [--config <path>] [--no-cache] [--cache-ttl <ms>] --connection <name> --remote <path> --local <path>
  agentsshcli init-config
  agentsshcli trust-host [--config <path>] --fingerprint SHA256:<digest> <connectionName>
  agentsshcli edit-config [--config <path>]
  agentsshcli stop-editor [--config <path>]
  agentsshcli stop-daemon [--config <path>]
  agentsshcli help [list|exec|upload|download|trust-host|edit-config|stop-editor|stop-daemon]
  agentsshcli --help
  agentsshcli --version

说明:
  选项可放在子命令和位置参数前后，值紧跟选项。整条命令用引号包裹，-- 后只读位置参数。
  agent-ssh-cli Rust 原生入口。exec/upload/download 默认使用 Rust daemon 缓存 SSH 连接；传入 --no-cache 时才跳过缓存并直连。
"#;

const HELP_LIST: &str = r#"
用法:
  agentsshcli list [--config <path>] [--group <group>] [--tag <tag>] [--json]
  agentsshcli help list
  agentsshcli --version

说明:
  列出当前配置文件中的 SSH 连接。
  --group / --tag: 按分组或标签精确筛选（区分大小写）；同时传入时取交集。
"#;

const HELP_TRUST_HOST: &str = r#"
用法:
  agentsshcli trust-host [--config <path>] --fingerprint SHA256:<digest> <connectionName>
  agentsshcli help trust-host

说明:
  从配置的连接读取 SSH 主机公钥，与用户明确确认的 SHA256 指纹比对后登记到 ~/.ssh/known_hosts。
  首次信任须向用户说明风险并取得确认；推荐独立核实指纹，但不作为登记前置条件。
  不认证目标机、不执行远端命令；已有不同公钥时拒绝登记，不自动覆盖旧记录。
"#;
const HELP_EXEC: &str = r#"
用法:
  agentsshcli exec [--config <path>] [--no-cache] [--cache-ttl <ms>] [--pty|--no-pty] [--sudo|--su] [--json] <connectionName> <command>
  agentsshcli exec [--config <path>] [--no-cache] [--cache-ttl <ms>] [--pty|--no-pty] [--sudo|--su] [--json] --connection <name> (--command <command>|--command-file <path>) [--directory <dir>] [--timeout <ms>]
  agentsshcli help exec
  agentsshcli --version

说明:
  在远端执行命令。默认不分配伪终端，可通过 --pty 临时开启。
  --sudo/--su: 使用配置中的 sudo 或 su 凭据提权执行，两者互斥且要求 privilegeEnabled=true。
  --json: 输出结构化 JSON，字段为 exitCode/stdout/stderr/truncated。
"#;

const HELP_UPLOAD: &str = r#"
用法:
  agentsshcli upload [--config <path>] [--no-cache] [--cache-ttl <ms>] [--timeout <ms>] [--json] [--recursive] <connectionName> <localPath> <remotePath>
  agentsshcli upload [--config <path>] [--no-cache] [--cache-ttl <ms>] [--timeout <ms>] [--json] [--recursive] --connection <name> --local <path> --remote <path>
  agentsshcli help upload
  agentsshcli --version

说明:
  上传本地文件到远端。默认使用 daemon 缓存，可通过 --no-cache 直连。
  --timeout <ms>: 总超时毫秒值，默认不限制（大文件允许长时间运行）。
  --recursive: 递归上传目录，保持相对路径。
  --json: 输出结构化 JSON。
"#;
const HELP_DOWNLOAD: &str = r#"
用法:
  agentsshcli download [--config <path>] [--no-cache] [--cache-ttl <ms>] [--timeout <ms>] [--json] [--recursive] <connectionName> <remotePath> <localPath>
  agentsshcli download [--config <path>] [--no-cache] [--cache-ttl <ms>] [--timeout <ms>] [--json] [--recursive] --connection <name> --remote <path> --local <path>
  agentsshcli help download
  agentsshcli --version

说明:
  下载远端文件到本地。默认使用 daemon 缓存，可通过 --no-cache 直连。
  --timeout <ms>: 总超时毫秒值，默认不限制（大文件允许长时间运行）。
  --recursive: 递归下载目录，保持相对路径。
  --json: 输出结构化 JSON。
"#;

const HELP_STOP_DAEMON: &str = r#"
用法:
  agentsshcli stop-daemon [--config <path>]
  agentsshcli help stop-daemon

说明:
  停止当前配置文件对应的 SSH 缓存进程。这是连接池维护命令，不用于精确取消单个上传任务。
"#;

const HELP_EDIT_CONFIG: &str = r#"
用法:
  agentsshcli edit-config [--config <path>]
  agentsshcli stop-editor [--config <path>]
  agentsshcli help edit-config

说明:
  在本机回环地址启动配置编辑器并打开浏览器；stop-editor 停止对应配置文件的编辑器服务。
"#;

#[derive(Debug)]
struct GlobalArgs {
    config_path: PathBuf,
    help: bool,
    version: bool,
    no_cache: bool,
    cache_ttl_ms: Option<u64>,
    options: Options,
}

#[derive(Debug)]
struct ExecuteArgs {
    global: GlobalArgs,
    connection_name: String,
    command: String,
    command_file: Option<String>,
    directory: Option<String>,
    timeout_ms: u64,
    pty: Option<bool>,
    privilege: Option<PrivilegeMode>,
    json_output: bool,
}

// 传输子命令模式：决定位置参数顺序（upload 为 local → remote，download 为 remote → local）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransferMode {
    Upload,
    Download,
}

#[derive(Debug)]
struct TransferArgs {
    global: GlobalArgs,
    connection_name: String,
    local_path: String,
    remote_path: String,
    // None 表示不限制总超时（大文件传输默认不设限），传入 --timeout 时限制。
    timeout_ms: Option<u64>,
    recursive: bool,
    json_output: bool,
}

pub(crate) fn run(argv: Vec<String>) -> AppResult<()> {
    let argv = options::command_first(argv)?;
    let Some((command, args)) = argv.split_first() else {
        print_help("agentsshcli")?;
        return Ok(());
    };
    match command.as_str() {
        "--help" | "-h" => print_help("agentsshcli"),
        "--version" | "-v" | "version" => print_version(),
        "help" => print_help(args.first().map(String::as_str).unwrap_or("agentsshcli")),
        "init-config" => match args {
            [] => init_config(),
            [flag] if matches!(flag.as_str(), "--help" | "-h") => print_help("init-config"),
            [flag] if matches!(flag.as_str(), "--version" | "-v") => print_version(),
            _ => Err(AppError::new("init-config 仅支持 --help 或 --version")),
        },
        "list" => run_list(args.to_vec()),
        "trust-host" => run_trust_host(args.to_vec()),
        "exec" => run_exec(args.to_vec()),
        "upload" => run_upload(args.to_vec()),
        "download" => run_download(args.to_vec()),
        "edit-config" => run_edit_config(args.to_vec()),
        "stop-editor" => run_stop_editor(args.to_vec()),
        "stop-daemon" => run_stop_daemon(args.to_vec()),
        "__daemon" => run_daemon(args.to_vec()),
        "__editor" => run_editor_service_args(args.to_vec()),
        _ => Err(AppError::new(format!(
            "未知命令: {}，使用 agentsshcli --help 查看说明",
            command
        ))),
    }
}

fn print_version() -> AppResult<()> {
    println!("{}", VERSION);
    Ok(())
}

fn print_help(name: &str) -> AppResult<()> {
    let help = match name {
        "agentsshcli" => HELP_AGENTSSHCLI,
        "init-config" => HELP_AGENTSSHCLI,
        "list" | "sshls" => HELP_LIST,
        "exec" | "sshx" => HELP_EXEC,
        "trust-host" => HELP_TRUST_HOST,
        "upload" | "sshupload" => HELP_UPLOAD,
        "download" | "sshdownload" => HELP_DOWNLOAD,
        "edit-config" | "stop-editor" => HELP_EDIT_CONFIG,
        "stop-daemon" => HELP_STOP_DAEMON,
        _ => return Err(AppError::new(format!("未知帮助命令: {}", name))),
    };
    println!("{}", help.trim());
    Ok(())
}

fn parse_global_args(argv: Vec<String>, allowed: &[&str]) -> AppResult<GlobalArgs> {
    let mut options = Options::parse(argv, allowed)?;
    let config_path = match options.values.remove("--config") {
        Some(path) => PathBuf::from(path),
        None => default_config_path()?,
    };
    let cache_ttl_ms = options
        .values
        .remove("--cache-ttl")
        .map(|v| normalize_positive_u64(&v, "cache-ttl 必须是正整数毫秒值"))
        .transpose()?;
    Ok(GlobalArgs {
        config_path,
        help: options.flags.contains("--help"),
        version: options.flags.contains("--version"),
        no_cache: options.flags.contains("--no-cache"),
        cache_ttl_ms,
        options,
    })
}

fn normalize_positive_u64(value: &str, message: &str) -> AppResult<u64> {
    let parsed = value.parse::<u64>().map_err(|_| AppError::new(message))?;
    if parsed == 0 {
        return Err(AppError::new(message));
    }
    Ok(parsed)
}

fn ensure_no_extra_positionals(args: &[String]) -> AppResult<()> {
    if !args.is_empty() {
        return Err(AppError::new(format!(
            "存在多余的位置参数: {}",
            args.join(" ")
        )));
    }
    Ok(())
}

fn parse_execute_args(argv: Vec<String>) -> AppResult<ExecuteArgs> {
    let mut global = parse_global_args(
        argv,
        &[
            "--connection",
            "--command",
            "--command-file",
            "--directory",
            "--timeout",
            "--json",
            "--pty",
            "--no-pty",
            "--sudo",
            "--su",
        ],
    )?;
    if global.help || global.version {
        return Ok(ExecuteArgs {
            global,
            connection_name: String::new(),
            command: String::new(),
            command_file: None,
            directory: None,
            timeout_ms: 30000,
            pty: None,
            privilege: None,
            json_output: false,
        });
    }
    let options = &mut global.options;
    let mut args = std::mem::take(&mut options.positional).into_iter();
    let connection_option = options.values.remove("--connection");
    let command_option = options.values.remove("--command");
    let command_file = options.values.remove("--command-file");
    let directory = options.values.remove("--directory");
    let timeout_value = options.values.remove("--timeout");
    let json_output = options.flags.contains("--json");
    let pty = match (
        options.flags.contains("--pty"),
        options.flags.contains("--no-pty"),
    ) {
        (true, true) => return Err(AppError::new("--pty 和 --no-pty 只能选择一个")),
        (true, false) => Some(true),
        (false, true) => Some(false),
        _ => None,
    };
    let sudo = options.flags.contains("--sudo");
    let su = options.flags.contains("--su");
    let privilege = match (sudo, su) {
        (true, true) => return Err(AppError::new("--sudo 和 --su 只能选择一个")),
        (true, false) => Some(PrivilegeMode::Sudo),
        (false, true) => Some(PrivilegeMode::Su),
        (false, false) => None,
    };
    if command_option.is_some() && command_file.is_some() {
        return Err(AppError::new(
            "command 同时使用了 --command 和 --command-file，保留一种即可",
        ));
    }
    let connection_name = connection_option.or_else(|| args.next()).ok_or_else(|| {
        AppError::new("缺少必填参数 connectionName 或 command，使用 --help 查看说明")
    })?;
    let command = if command_file.is_some() {
        String::new()
    } else {
        command_option.or_else(|| args.next()).unwrap_or_default()
    };
    ensure_no_extra_positionals(args.as_slice())?;
    if command.is_empty() && command_file.is_none() {
        return Err(AppError::new(
            "缺少必填参数 connectionName 或 command，使用 --help 查看说明",
        ));
    }
    let timeout_ms = match timeout_value {
        Some(value) => normalize_positive_u64(&value, "timeout 必须是正整数毫秒值")?,
        None => 30000,
    };
    Ok(ExecuteArgs {
        global,
        connection_name,
        command,
        command_file,
        directory,
        timeout_ms,
        pty,
        privilege,
        json_output,
    })
}

fn parse_transfer_args(argv: Vec<String>, mode: TransferMode) -> AppResult<TransferArgs> {
    let mut global = parse_global_args(
        argv,
        &[
            "--connection",
            "--local",
            "--remote",
            "--timeout",
            "--json",
            "--recursive",
        ],
    )?;
    if global.help || global.version {
        return Ok(TransferArgs {
            global,
            connection_name: String::new(),
            local_path: String::new(),
            remote_path: String::new(),
            timeout_ms: None,
            recursive: false,
            json_output: false,
        });
    }
    let options = &mut global.options;
    let mut args = std::mem::take(&mut options.positional).into_iter();
    let timeout_value = options.values.remove("--timeout");
    let json_output = options.flags.contains("--json");
    let recursive = options.flags.contains("--recursive");
    // 具名字段不占位置，剩余路径按传输方向依次补齐。
    let mut field = |name: &str| options.values.remove(name).or_else(|| args.next());
    let connection_name = field("--connection");
    let (local_path, remote_path) = match mode {
        TransferMode::Upload => (field("--local"), field("--remote")),
        TransferMode::Download => {
            let remote = field("--remote");
            (field("--local"), remote)
        }
    };
    ensure_no_extra_positionals(args.as_slice())?;
    let Some(connection_name) = connection_name else {
        return Err(AppError::new("缺少必填参数，使用 --help 查看说明"));
    };
    let Some(local_path) = local_path else {
        return Err(AppError::new("缺少必填参数，使用 --help 查看说明"));
    };
    let Some(remote_path) = remote_path else {
        return Err(AppError::new("缺少必填参数，使用 --help 查看说明"));
    };
    let timeout_ms = match timeout_value {
        Some(value) => Some(normalize_positive_u64(
            &value,
            "timeout 必须是正整数毫秒值",
        )?),
        None => None,
    };
    Ok(TransferArgs {
        global,
        connection_name,
        local_path,
        remote_path,
        timeout_ms,
        recursive,
        json_output,
    })
}

fn run_list(argv: Vec<String>) -> AppResult<()> {
    let mut global = parse_global_args(argv, &["--group", "--tag", "--json"])?;
    let group = global.options.values.remove("--group");
    let tag = global.options.values.remove("--tag");
    if global.help {
        return print_help("list");
    }
    if global.version {
        return print_version();
    }
    let args = global.options.positional;
    for (flag, value) in [("--group", &group), ("--tag", &tag)] {
        if value.as_ref().is_some_and(|value| value.trim().is_empty()) {
            return Err(AppError::new(format!("{} 不能为空", flag)));
        }
    }
    if !args.is_empty() {
        return Err(AppError::new(format!(
            "agentsshcli list 不接受位置参数: {}",
            args.join(" ")
        )));
    }
    let configs = load_config(&global.config_path)?;
    let output: Vec<serde_json::Value> = configs
        .iter()
        .filter(|item| {
            group
                .as_ref()
                .is_none_or(|value| item.group.as_deref() == Some(value.trim()))
        })
        .filter(|item| {
            tag.as_ref()
                .is_none_or(|value| item.tags.iter().any(|tag| tag == value.trim()))
        })
        .map(|item| {
            let mut entry = serde_json::Map::new();
            entry.insert("name".to_string(), serde_json::json!(item.name));
            entry.insert("group".to_string(), serde_json::json!(item.group));
            entry.insert("tags".to_string(), serde_json::json!(item.tags));
            entry.insert("host".to_string(), serde_json::json!(item.host));
            entry.insert("port".to_string(), serde_json::json!(item.port));
            entry.insert("username".to_string(), serde_json::json!(item.username));
            if let Some(jump) = item.jump_host.as_deref() {
                entry.insert("jumpHost".to_string(), serde_json::json!(jump));
            }
            serde_json::Value::Object(entry)
        })
        .collect();
    println!("{}", serde_json::to_string_pretty(&output)?);
    Ok(())
}

fn run_trust_host(argv: Vec<String>) -> AppResult<()> {
    let mut global = parse_global_args(argv, &["--fingerprint"])?;
    if global.help {
        return print_help("trust-host");
    }
    if global.version {
        return print_version();
    }
    if global.no_cache || global.cache_ttl_ms.is_some() {
        return Err(AppError::new("trust-host 不支持 daemon 缓存参数"));
    }
    let fingerprint = global
        .options
        .values
        .remove("--fingerprint")
        .ok_or_else(|| AppError::new("trust-host 必须提供 --fingerprint"))?;
    let mut args = global.options.positional.into_iter();
    let connection_name = args
        .next()
        .ok_or_else(|| AppError::new("trust-host 缺少连接名"))?;
    ensure_no_extra_positionals(args.as_slice())?;
    let mut configs = load_config(&global.config_path)?;
    // 目标机只握手取钥，不读取其凭据；通过跳板机时仍需解密跳板机凭据。
    resolve_jump_password_refs(&global.config_path, &mut configs, &connection_name)?;
    let connection = find_connection(&configs, &connection_name)?;
    println!("{}", trust_host(&configs, connection, &fingerprint)?);
    Ok(())
}

fn editor_global_args(argv: Vec<String>, command: &str) -> AppResult<GlobalArgs> {
    let global = parse_global_args(argv, &[])?;
    let args = &global.options.positional;
    if global.no_cache || global.cache_ttl_ms.is_some() {
        return Err(AppError::new(format!(
            "agentsshcli {} 不支持 --no-cache 或 --cache-ttl",
            command
        )));
    }
    if !args.is_empty() {
        return Err(AppError::new(format!(
            "{} 不接受位置参数: {}",
            command,
            args.join(" ")
        )));
    }
    Ok(global)
}

fn run_edit_config(argv: Vec<String>) -> AppResult<()> {
    let global = editor_global_args(argv, "edit-config")?;
    if global.help {
        return print_help("edit-config");
    }
    if global.version {
        return print_version();
    }
    start_editor(&global.config_path)
}

fn run_stop_editor(argv: Vec<String>) -> AppResult<()> {
    let global = editor_global_args(argv, "stop-editor")?;
    if global.help {
        return print_help("stop-editor");
    }
    if global.version {
        return print_version();
    }
    stop_editor(&global.config_path)
}

fn run_stop_daemon(argv: Vec<String>) -> AppResult<()> {
    let global = parse_global_args(argv, &[])?;
    if global.help {
        return print_help("stop-daemon");
    }
    if global.version {
        return print_version();
    }
    if !global.options.positional.is_empty() {
        return Err(AppError::new(format!(
            "agentsshcli stop-daemon 不接受位置参数: {}",
            global.options.positional.join(" ")
        )));
    }
    if request_stop_daemon(&global.config_path)? {
        println!("SSH 缓存进程已停止");
    } else {
        println!("SSH 缓存进程未运行");
    }
    Ok(())
}

fn run_exec(argv: Vec<String>) -> AppResult<()> {
    let parsed = parse_execute_args(argv)?;
    if parsed.global.help {
        return print_help("exec");
    }
    if parsed.global.version {
        return print_version();
    }
    JSON_OUTPUT_MODE.store(parsed.json_output, Ordering::Relaxed);
    if parsed.privilege.is_some() {
        ensure_privilege_enabled(&parsed.global.config_path, &parsed.connection_name)?;
    }
    prepare_connection_config(&parsed.global.config_path, &parsed.connection_name)?;
    if let Some(mode) = parsed.privilege {
        prepare_privilege_config(&parsed.global.config_path, &parsed.connection_name, mode)?;
    }
    let configs = load_config_for_execute(
        &parsed.global.config_path,
        &parsed.connection_name,
        parsed.privilege,
    )?;
    let connection = find_connection(&configs, &parsed.connection_name)?;
    let command = resolve_execute_command(&configs, &parsed)?;
    validate_command(connection, &command)?;
    let remote_command = match parsed.directory {
        Some(ref directory) => command_with_directory(Some(directory), &command),
        None => command.clone(),
    };
    let output = if parsed.global.no_cache {
        execute_remote_command(
            &configs,
            connection,
            &remote_command,
            parsed.timeout_ms,
            resolve_pty(connection, parsed.pty),
            parsed.privilege,
        )?
    } else {
        let response = request_daemon_execute(&DaemonExecRequest {
            client: daemon_client_config(&parsed.global),
            connection_name: parsed.connection_name.clone(),
            command: command.clone(),
            directory: parsed.directory.clone(),
            timeout_ms: Some(parsed.timeout_ms),
            pty: parsed.pty,
            privilege: parsed.privilege,
        })?;
        ExecOutput {
            exit_code: response.exit_code.unwrap_or(0),
            stdout: response.stdout.unwrap_or_default(),
            stderr: response.stderr.unwrap_or_default(),
            truncated: response.truncated.unwrap_or(false),
        }
    };
    if parsed.json_output {
        // stdout/stderr 原样返回（含尾部换行），truncated 标记输出是否被 maxOutputBytes 截断。
        println!(
            "{}",
            serde_json::json!({"exitCode": output.exit_code, "stdout": output.stdout, "stderr": output.stderr, "truncated": output.truncated})
        );
        // JSON 模式下远端命令非零退出：进程退出码仍为 1（exitCode 字段已反映真实退出码），
        // 便于脚本按退出码判断成败；此处直接退出避免 main 重复输出错误 JSON。
        if output.exit_code != 0 {
            process::exit(1);
        }
    } else if output.exit_code != 0 {
        // 文本模式保持原有行为：stdout/stderr 与退出码一起作为错误信息输出。
        // 展示层做 trim，原始字节留给 --json。
        let mut parts = Vec::new();
        if !output.stdout.trim_end().is_empty() {
            parts.push(output.stdout.trim_end().to_string());
        }
        if !output.stderr.trim_end().is_empty() {
            parts.push(format!("[stderr]\n{}", output.stderr.trim_end()));
        }
        parts.push(format!("[exit code] {}", output.exit_code));
        return Err(AppError::new(parts.join("\n")));
    } else if !output.stdout.trim_end().is_empty() {
        println!("{}", output.stdout.trim_end());
    }
    if output.truncated && !parsed.json_output {
        eprintln!(
            "[提示] 输出超过 maxOutputBytes 上限（{} 字节），已截断",
            connection.max_output_bytes()
        );
    }
    Ok(())
}

fn run_upload(argv: Vec<String>) -> AppResult<()> {
    let parsed = parse_transfer_args(argv, TransferMode::Upload)?;
    if parsed.global.help {
        return print_help("upload");
    }
    if parsed.global.version {
        return print_version();
    }
    JSON_OUTPUT_MODE.store(parsed.json_output, Ordering::Relaxed);
    prepare_connection_config(&parsed.global.config_path, &parsed.connection_name)?;
    let configs = load_config_for_connection(&parsed.global.config_path, &parsed.connection_name)?;
    let connection = find_connection(&configs, &parsed.connection_name)?;
    if parsed.global.no_cache {
        let local_path = path_absolute_from(Path::new(&parsed.local_path), &env::current_dir()?)?;
        if parsed.recursive {
            upload_dir(
                &configs,
                connection,
                &local_path,
                &parsed.remote_path,
                parsed.timeout_ms,
            )?;
        } else {
            upload_file(
                &configs,
                connection,
                &local_path,
                &parsed.remote_path,
                parsed.timeout_ms,
            )?;
        }
    } else {
        request_daemon_transfer(&DaemonTransferRequest {
            client: daemon_client_config(&parsed.global),
            operation: DaemonTransferOperation::Upload,
            connection_name: parsed.connection_name.clone(),
            local_path: parsed.local_path.clone(),
            remote_path: parsed.remote_path.clone(),
            timeout_ms: parsed.timeout_ms,
            recursive: parsed.recursive,
        })?;
    }
    if parsed.json_output {
        println!(
            "{}",
            serde_json::json!({"exitCode": 0, "stdout": "File uploaded successfully", "stderr": ""})
        );
    } else {
        println!("File uploaded successfully");
    }
    Ok(())
}

fn run_download(argv: Vec<String>) -> AppResult<()> {
    let parsed = parse_transfer_args(argv, TransferMode::Download)?;
    if parsed.global.help {
        return print_help("download");
    }
    if parsed.global.version {
        return print_version();
    }
    JSON_OUTPUT_MODE.store(parsed.json_output, Ordering::Relaxed);
    prepare_connection_config(&parsed.global.config_path, &parsed.connection_name)?;
    let configs = load_config_for_connection(&parsed.global.config_path, &parsed.connection_name)?;
    let connection = find_connection(&configs, &parsed.connection_name)?;
    if parsed.global.no_cache {
        let local_path = path_absolute_from(Path::new(&parsed.local_path), &env::current_dir()?)?;
        if let Some(parent) = local_path.parent() {
            fs::create_dir_all(parent)?;
        }
        if parsed.recursive {
            download_dir(
                &configs,
                connection,
                &parsed.remote_path,
                &local_path,
                parsed.timeout_ms,
            )?;
        } else {
            download_file(
                &configs,
                connection,
                &parsed.remote_path,
                &local_path,
                parsed.timeout_ms,
            )?;
        }
    } else {
        request_daemon_transfer(&DaemonTransferRequest {
            client: daemon_client_config(&parsed.global),
            operation: DaemonTransferOperation::Download,
            connection_name: parsed.connection_name.clone(),
            local_path: parsed.local_path.clone(),
            remote_path: parsed.remote_path.clone(),
            timeout_ms: parsed.timeout_ms,
            recursive: parsed.recursive,
        })?;
    }
    if parsed.json_output {
        println!(
            "{}",
            serde_json::json!({"exitCode": 0, "stdout": "File downloaded successfully", "stderr": ""})
        );
    } else {
        println!("File downloaded successfully");
    }
    Ok(())
}

fn resolve_execute_command(_configs: &[Connection], parsed: &ExecuteArgs) -> AppResult<String> {
    let Some(command_file) = parsed.command_file.as_ref() else {
        return Ok(parsed.command.clone());
    };
    let path = path_absolute_from(Path::new(command_file), &env::current_dir()?)?;
    // 命令文件只做路径解析，不套用上传/下载的本地路径白名单。
    // 命令文件按 UTF-8 读取，避免二进制内容或错误编码被误当作远端 shell 命令执行。
    fs::read_to_string(&path).map_err(|error| {
        AppError::new(format!(
            "读取 command-file 失败: {}，{}",
            path.display(),
            error
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn missing_value_cannot_skip_separator_or_control_flags() {
        for value in ["--", "--help", "--version", "-h", "-v", "--sudo"] {
            let prefix =
                options::command_first(strings(&["--config", value, "exec", "server", "id"]))
                    .unwrap_err();
            assert!(prefix.to_string().contains("--config 缺少参数值"));
            let suffix =
                parse_execute_args(strings(&["server", "id", "--config", value, "--json"]))
                    .unwrap_err();
            assert!(suffix.to_string().contains("--config 缺少参数值"));
        }
    }

    #[test]
    fn help_and_version_disable_execution_except_after_separator() {
        for flag in ["--help", "-h", "--version", "-v"] {
            for items in [
                vec![flag, "exec", "server", "id"],
                vec!["exec", "server", "id", flag],
            ] {
                let mut argv = options::command_first(strings(&items)).unwrap();
                assert_eq!(argv.remove(0), "exec");
                let parsed = parse_execute_args(argv).unwrap();
                assert!(parsed.global.help || parsed.global.version);
                assert!(parsed.command.is_empty());
            }
            let literal = parse_execute_args(strings(&["server", "--", flag])).unwrap();
            assert_eq!(literal.command, flag);
            assert!(!literal.global.help && !literal.global.version);
        }
    }

    #[test]
    fn json_error_mode_skips_values_and_literal_tail() {
        assert!(wants_json(&strings(&["--group", "list", "list", "--json"])));
        for items in [
            vec!["exec", "--command", "--json"],
            vec!["exec", "server", "--", "--json"],
            vec!["upload", "-l", "--", "--json"],
        ] {
            assert!(!wants_json(&strings(&items)));
        }
    }

    #[test]
    fn list_accepts_filter_values_before_global_and_boolean_flags() {
        let (_dir, path) = crate::test_support::write_config(
            r#"[{"name":"server","host":"host","username":"root","privateKey":"key","group":"生产环境","tags":["应用"]}]"#,
        );
        for flags in [
            vec![
                "--group",
                "生产环境",
                "--config",
                path.to_str().unwrap(),
                "--tag",
                "应用",
                "--json",
            ],
            vec![
                "--tag",
                "应用",
                "--json",
                "--config",
                path.to_str().unwrap(),
                "--group",
                "生产环境",
            ],
        ] {
            assert!(run_list(flags.into_iter().map(String::from).collect()).is_ok());
        }
        run(strings(&[
            "--group",
            "生产环境",
            "--json",
            "list",
            "--tag",
            "应用",
            "--config",
            path.to_str().unwrap(),
        ]))
        .unwrap();
        for flags in [
            vec!["--group"],
            vec!["--tag", ""],
            vec!["--tag", "a", "--tag", "b"],
        ] {
            assert!(run_list(flags.into_iter().map(String::from).collect()).is_err());
        }
    }

    #[test]
    fn trust_host_requires_one_explicit_fingerprint() {
        let missing = run_trust_host(vec!["server".into()]).unwrap_err();
        assert!(missing.to_string().contains("必须提供 --fingerprint"));
        let parsed = parse_global_args(
            strings(&["server", "--fingerprint", "SHA256:dummy"]),
            &["--fingerprint"],
        )
        .unwrap();
        assert_eq!(parsed.options.values["--fingerprint"], "SHA256:dummy");
        let duplicate = run_trust_host(vec![
            "--fingerprint".into(),
            "SHA256:dummy".into(),
            "--fingerprint".into(),
            "SHA256:dummy".into(),
            "server".into(),
        ])
        .unwrap_err();
        assert!(duplicate.to_string().contains("参数重复声明"));
    }

    #[test]
    fn parse_exec_allows_cache_mode() {
        let parsed = parse_execute_args(vec!["server".into(), "pwd".into()]).unwrap();
        assert!(!parsed.global.no_cache);
        assert_eq!(parsed.connection_name, "server");
        assert_eq!(parsed.command, "pwd");
    }

    #[test]
    fn parse_exec_supports_named_arguments() {
        let parsed = parse_execute_args(vec![
            "--no-cache".into(),
            "--pty".into(),
            "--connection".into(),
            "server".into(),
            "--command".into(),
            "pwd".into(),
            "--timeout".into(),
            "1000".into(),
        ])
        .unwrap();
        assert_eq!(parsed.connection_name, "server");
        assert_eq!(parsed.command, "pwd");
        assert_eq!(parsed.timeout_ms, 1000);
        assert_eq!(parsed.pty, Some(true));
    }

    #[test]
    fn parse_exec_supports_privilege_modes_and_rejects_conflict() {
        let sudo = parse_execute_args(vec!["--sudo".into(), "server".into(), "id".into()]).unwrap();
        assert_eq!(sudo.privilege, Some(PrivilegeMode::Sudo));

        let su = parse_execute_args(vec!["--su".into(), "server".into(), "id".into()]).unwrap();
        assert_eq!(su.privilege, Some(PrivilegeMode::Su));

        let error = parse_execute_args(vec![
            "--sudo".into(),
            "--su".into(),
            "server".into(),
            "id".into(),
        ])
        .unwrap_err();
        assert!(error.to_string().contains("--sudo 和 --su"));
    }

    #[test]
    fn parse_exec_supports_json_flag() {
        let parsed =
            parse_execute_args(vec!["--json".into(), "server".into(), "pwd".into()]).unwrap();
        assert!(parsed.json_output);
    }

    #[test]
    fn parse_global_flags_any_order_before_positional() {
        // 全局参数（--no-cache）与子命令参数（--json）可在连接名前任意顺序混排。
        let parsed = parse_execute_args(vec![
            "--json".into(),
            "--no-cache".into(),
            "server".into(),
            "pwd".into(),
        ])
        .unwrap();
        assert!(parsed.json_output);
        assert!(parsed.global.no_cache);
        assert_eq!(parsed.connection_name, "server");
        assert_eq!(parsed.command, "pwd");
    }

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn exec_options_around_command_and_positionals() {
        let mut argv = options::command_first(strings(&[
            "--config",
            "list",
            "-t",
            "42",
            "--pty",
            "exec",
            "server",
            "--json",
            "echo --su --config",
            "--no-cache",
        ]))
        .unwrap();
        assert_eq!(argv.remove(0), "exec");
        let parsed = parse_execute_args(argv).unwrap();
        assert_eq!(parsed.global.config_path, PathBuf::from("list"));
        assert_eq!(parsed.timeout_ms, 42);
        assert_eq!(parsed.pty, Some(true));
        assert!(parsed.global.no_cache && parsed.json_output);
        assert_eq!(parsed.command, "echo --su --config");
        assert_eq!(parsed.privilege, None);
    }

    #[test]
    fn parse_exec_does_not_swallow_flag_inside_quoted_command() {
        // 命令内容整体作为一个 token 时（引号包裹），其中的 --json 不被解析为参数。
        let parsed = parse_execute_args(vec!["server".into(), "echo --json".into()]).unwrap();
        assert!(!parsed.json_output);
        assert_eq!(parsed.command, "echo --json");
    }

    #[test]
    fn named_values_and_separator_are_opaque() {
        let parsed = parse_execute_args(strings(&[
            "-c",
            "server",
            "--cache-ttl",
            "55",
            "--",
            "--sudo",
        ]))
        .unwrap();
        assert_eq!(parsed.command, "--sudo");
        assert_eq!(parsed.privilege, None);
        assert_eq!(parsed.global.cache_ttl_ms, Some(55));
        let parsed = parse_execute_args(strings(&[
            "--command",
            "echo --json --no-cache",
            "server",
            "-d",
            "a --pty",
            "--su",
        ]))
        .unwrap();
        assert!(!parsed.json_output && !parsed.global.no_cache);
        assert_eq!(parsed.directory.as_deref(), Some("a --pty"));
        assert_eq!(parsed.privilege, Some(PrivilegeMode::Su));
        assert_eq!(parsed.pty, None);
    }

    #[test]
    fn reject_ambiguous_or_invalid_arguments() {
        for items in [
            vec!["server", "id", "--sudo", "--su"],
            vec!["--pty", "server", "id", "--no-pty"],
            vec!["--config", "a", "server", "id", "--config", "b"],
            vec!["-c", "a", "id", "--connection", "b"],
            vec!["server", "id", "--no-cache", "--no-cache"],
            vec!["server", "id", "--unknown"],
            vec!["server", "id", "-x"],
            vec!["server", "id", "--recursive"],
            vec!["server", "id", "--timeout"],
            vec!["server", "--command", "--sudo", "id"],
            vec!["server", "--command", "-h"],
            vec!["server", "id", "--config", "--json", "path"],
            vec!["server", "id", "--command-file", "script"],
            vec!["server", "--", "id", "--json"],
        ] {
            assert!(parse_execute_args(strings(&items)).is_err(), "{items:?}");
        }
        for cmd in ["__daemon", "__editor", "init-config", "--", "unknown"] {
            assert!(options::command_first(strings(&["--json", cmd, "exec"])).is_err());
        }
    }

    #[test]
    fn transfer_options_preserve_paths_and_direction() {
        for mode in [TransferMode::Upload, TransferMode::Download] {
            let parsed = parse_transfer_args(
                strings(&[
                    "server",
                    "a --json",
                    "--recursive",
                    "b",
                    "--json",
                    "-t",
                    "9",
                ]),
                mode,
            )
            .unwrap();
            assert!(parsed.json_output && parsed.recursive);
            assert_eq!(parsed.timeout_ms, Some(9));
            let expected = if mode == TransferMode::Upload {
                ("a --json", "b")
            } else {
                ("b", "a --json")
            };
            assert_eq!(
                (parsed.local_path.as_str(), parsed.remote_path.as_str()),
                expected
            );
            let parsed = parse_transfer_args(
                strings(&[
                    "-l",
                    "a --recursive",
                    "--no-cache",
                    "server",
                    "--",
                    "--json",
                ]),
                mode,
            )
            .unwrap();
            assert_eq!(parsed.remote_path, "--json");
            assert!(!parsed.json_output && !parsed.recursive);
        }
    }

    #[test]
    fn parse_transfer_supports_recursive_flag() {
        let parsed = parse_transfer_args(
            vec![
                "--recursive".into(),
                "server".into(),
                "/tmp/a".into(),
                "/tmp/b".into(),
            ],
            TransferMode::Upload,
        )
        .unwrap();
        assert!(parsed.recursive);
    }

    #[test]
    fn parse_transfer_supports_json_flag() {
        let parsed = parse_transfer_args(
            vec![
                "--json".into(),
                "server".into(),
                "/tmp/a".into(),
                "/tmp/b".into(),
            ],
            TransferMode::Upload,
        )
        .unwrap();
        assert!(parsed.json_output);
    }

    #[test]
    fn parse_exec_rejects_conflicting_pty_flags() {
        let err = parse_execute_args(vec![
            "--pty".into(),
            "--no-pty".into(),
            "server".into(),
            "pwd".into(),
        ])
        .unwrap_err();
        assert!(err.to_string().contains("--pty 和 --no-pty"));
    }

    #[test]
    fn parse_download_positional_order_remote_then_local() {
        // download 位置参数语义为 <connectionName> <remotePath> <localPath>。
        let parsed = parse_transfer_args(
            vec!["server".into(), "/remote/file".into(), "/local/file".into()],
            TransferMode::Download,
        )
        .unwrap();
        assert_eq!(parsed.remote_path, "/remote/file");
        assert_eq!(parsed.local_path, "/local/file");
    }

    #[test]
    fn parse_transfer_named_args_keep_semantics_for_both_modes() {
        // --remote 必须落在 remote_path、--local 落在 local_path；download 曾把两者互换，
        // 导致远端 stat 打到本地路径上（表现为「读取远端文件信息失败: No such file」）。
        let download = parse_transfer_args(
            vec![
                "--connection".into(),
                "server".into(),
                "--remote".into(),
                "/remote/file".into(),
                "--local".into(),
                "/local/file".into(),
            ],
            TransferMode::Download,
        )
        .unwrap();
        assert_eq!(download.remote_path, "/remote/file");
        assert_eq!(download.local_path, "/local/file");

        let upload = parse_transfer_args(
            vec![
                "--connection".into(),
                "server".into(),
                "--local".into(),
                "/local/file".into(),
                "--remote".into(),
                "/remote/file".into(),
            ],
            TransferMode::Upload,
        )
        .unwrap();
        assert_eq!(upload.remote_path, "/remote/file");
        assert_eq!(upload.local_path, "/local/file");
    }

    #[test]
    fn parse_transfer_mixed_named_and_positional() {
        // 命名参数占用 connection 后，位置参数顺延给 local/remote（原 resolve_value 语义）。
        let parsed = parse_transfer_args(
            vec![
                "--connection".into(),
                "server".into(),
                "/tmp/a".into(),
                "/tmp/b".into(),
            ],
            TransferMode::Upload,
        )
        .unwrap();
        assert_eq!(parsed.connection_name, "server");
        assert_eq!(parsed.local_path, "/tmp/a");
        assert_eq!(parsed.remote_path, "/tmp/b");
    }

    #[test]
    fn parse_transfer_defaults_timeout_to_none() {
        let parsed = parse_transfer_args(
            vec!["server".into(), "/tmp/a".into(), "/tmp/b".into()],
            TransferMode::Upload,
        )
        .unwrap();
        assert_eq!(parsed.connection_name, "server");
        assert_eq!(parsed.timeout_ms, None);
    }

    #[test]
    fn parse_transfer_supports_timeout_option() {
        let parsed = parse_transfer_args(
            vec![
                "--timeout".into(),
                "120000".into(),
                "--connection".into(),
                "server".into(),
                "--local".into(),
                "/tmp/a".into(),
                "--remote".into(),
                "/tmp/b".into(),
            ],
            TransferMode::Download,
        )
        .unwrap();
        assert_eq!(parsed.timeout_ms, Some(120000));
    }

    #[test]
    fn parse_transfer_rejects_zero_timeout() {
        let err = parse_transfer_args(
            vec![
                "--timeout".into(),
                "0".into(),
                "server".into(),
                "/tmp/a".into(),
                "/tmp/b".into(),
            ],
            TransferMode::Upload,
        )
        .unwrap_err();
        assert!(err.to_string().contains("timeout 必须是正整数毫秒值"));
    }

    #[test]
    fn parse_exec_supports_command_file() {
        let parsed = parse_execute_args(vec![
            "--connection".into(),
            "server".into(),
            "--command-file".into(),
            "script.sh".into(),
        ])
        .unwrap();
        assert_eq!(parsed.connection_name, "server");
        assert_eq!(parsed.command_file.as_deref(), Some("script.sh"));
        assert_eq!(parsed.command, "");
    }

    #[test]
    fn parse_exec_rejects_mixed_command_sources() {
        let err = parse_execute_args(vec![
            "--connection".into(),
            "server".into(),
            "--command".into(),
            "pwd".into(),
            "--command-file".into(),
            "script.sh".into(),
        ])
        .unwrap_err();
        assert!(err.to_string().contains("--command 和 --command-file"));
    }

    #[test]
    fn resolve_exec_reads_multiline_command_file() {
        let original_dir = env::current_dir().unwrap();
        let dir = tempdir().unwrap();
        let command_file = dir.path().join("script.sh");
        fs::write(&command_file, "echo start\necho end\n").unwrap();
        env::set_current_dir(dir.path()).unwrap();
        let parsed = parse_execute_args(vec![
            "--connection".into(),
            "server".into(),
            "--command-file".into(),
            "script.sh".into(),
        ])
        .unwrap();
        let command = resolve_execute_command(&[], &parsed).unwrap();
        env::set_current_dir(original_dir).unwrap();
        assert_eq!(command, "echo start\necho end\n");
    }

    #[test]
    fn editor_args_reject_daemon_cache_flags_and_positionals() {
        let cache_error = editor_global_args(vec!["--no-cache".into()], "edit-config").unwrap_err();
        assert!(cache_error.to_string().contains("不支持 --no-cache"));

        let positional_error = editor_global_args(vec!["extra".into()], "edit-config").unwrap_err();
        assert!(positional_error.to_string().contains("不接受位置参数"));
    }
}
