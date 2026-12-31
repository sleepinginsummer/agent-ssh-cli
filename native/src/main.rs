mod cli;
mod config;
mod daemon;
mod editor;
mod exec;
mod host_key;
mod policy;
mod script_check;
mod privilege;
mod runtime;
mod ssh;
mod transfer;

use std::env;
use std::process;
use std::sync::atomic::{AtomicBool, Ordering};

// 命令/连接错误。unknown_host_key 供编辑器展示待确认的服务器指纹；
// timeout 单独标记“操作超时”，daemon 据此避免重跑可能已经产生副作用的命令。
#[derive(Debug, Clone)]
struct AppError {
    message: String,
    unknown_host_key: Option<host_key::UnknownHostKey>,
    timeout: bool,
    // 失败时命令是否确定没有下发到远端（连接/通道建立阶段）。daemon 只有在这种情况下
    // 才敢自动重连重发；其余错误远端可能已经执行过，重试会重复产生副作用。
    not_executed: bool,
}

type AppResult<T> = Result<T, AppError>;

impl AppError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            unknown_host_key: None,
            timeout: false,
            not_executed: false,
        }
    }

    // 命令确定没有下发到远端时使用：调用方可以安全重试。
    fn not_executed(message: impl Into<String>) -> Self {
        Self {
            not_executed: true,
            ..Self::new(message)
        }
    }

    fn timeout(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            unknown_host_key: None,
            timeout: true,
            not_executed: false,
        }
    }

    // 调用方用它区分“连接坏了，可以重试”和“超时了，远端可能已经执行过”。
    fn is_timeout(&self) -> bool {
        self.timeout
    }

    // 只有明确标记过的错误才代表“命令没下发”，其余一律按“可能已执行”处理。
    fn is_not_executed(&self) -> bool {
        self.not_executed
    }
}

impl std::fmt::Display for AppError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for AppError {}

impl From<std::io::Error> for AppError {
    fn from(error: std::io::Error) -> Self {
        Self::new(error.to_string())
    }
}

impl From<serde_json::Error> for AppError {
    fn from(error: serde_json::Error) -> Self {
        Self::new(error.to_string())
    }
}

impl From<url::ParseError> for AppError {
    fn from(error: url::ParseError) -> Self {
        Self::new(error.to_string())
    }
}

static JSON_OUTPUT_MODE: AtomicBool = AtomicBool::new(false);

fn main() {
    let argv: Vec<String> = env::args().skip(1).collect();
    // 预扫描 --json：参数解析阶段的错误也按 JSON 格式输出（解析成功后会以 parsed 为准覆盖）。
    if cli::wants_json(&argv) {
        JSON_OUTPUT_MODE.store(true, Ordering::Relaxed);
    }
    if let Err(error) = cli::run(argv) {
        if JSON_OUTPUT_MODE.load(Ordering::Relaxed) {
            eprintln!(
                "{}",
                serde_json::json!({"exitCode": 1, "stdout": "", "stderr": error.to_string()})
            );
        } else {
            eprintln!("{}", error);
        }
        process::exit(1);
    }
}

#[cfg(test)]
mod test_support;
