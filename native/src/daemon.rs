// daemon 与连接缓存：Unix socket / Windows 命名管道协议、进程生命周期、连接池与请求分发。
//
// 依赖 `ssh`/`exec`/`transfer`/`runtime` 完成实际动作；CLI 侧只通过下方四个 pub(crate) 入口交互。

use crate::exec::{
    command_with_directory, execute_remote_command_with_privilege_async, ProbeCache,
};
use crate::runtime::block_with_timeout;
use crate::ssh::{connect_russh, RusshClient};
use crate::transfer::{
    download_dir_with_session_async, download_file_with_session_async,
    upload_dir_with_session_async, upload_file_with_session_async,
};
use crate::privilege::PrivilegeMode;
use crate::{AppError, AppResult};
use crate::config::{canonical_or_absolute, find_connection, load_config, lock_file_exclusive, path_absolute, path_absolute_from, project_root, resolve_jump_password_refs, resolve_password_ref_for_connection, resolve_privilege_credentials, resolve_pty, unlock_file, validate_command, validate_jump_hosts, ConfigSnapshot, Connection};

use russh::{client, Disconnect};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
#[cfg(windows)]
use crate::config::home_dir;
#[cfg(windows)]
use interprocess::local_socket::{
    prelude::*, GenericNamespaced, ListenerOptions, Stream as LocalSocketStream,
};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DaemonRequest {
    operation: String,
    config_path: PathBuf,
    cwd: PathBuf,
    connection_name: String,
    command: Option<String>,
    directory: Option<String>,
    timeout: Option<u64>,
    local_path: Option<String>,
    remote_path: Option<String>,
    cache_ttl_ms: Option<u64>,
    pty: Option<bool>,
    privilege: Option<PrivilegeMode>,
    recursive: Option<bool>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub(crate) struct DaemonResponse {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) stdout: Option<String>,
    // exec 专用：命令真实退出码与 stderr（成功路径也可能非零，如 exit 1 的命令）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) exit_code: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) stderr: Option<String>,
    // exec 专用：输出是否因超过 maxOutputBytes 被截断。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) truncated: Option<bool>,
    // daemon 生命周期专用：请求它退出。不能用 stdout 当哨兵值——exec 的输出可以是任意
    // 内容（`echo stop` 就会命中），旧实现因此会把正常的命令结果当成退出信号。
    #[serde(default, skip_serializing_if = "is_false")]
    stop: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

struct PoolEntry {
    session: client::Handle<RusshClient>,
    last_used_at: Instant,
    ttl_ms: u64,
    // 提权探测结论：同一远端主机不变，随池化连接一起复用，省掉每条命令的探测往返。
    probes: ProbeCache,
}

// 一次请求需要的连接信息：连接参数 + 建连时用到的完整配置 + 池键 + 可复用的会话。
struct PreparedRequest {
    connection: Connection,
    configs: Vec<Connection>,
    key: String,
    entry: Option<PoolEntry>,
}

// 跨请求线程共享的可变状态。
struct DaemonInner {
    config_snapshot: ConfigSnapshot,
    configs: Vec<Connection>,
    connections: HashMap<String, PoolEntry>,
}

struct DaemonState {
    runtime: tokio::runtime::Runtime,
    // 只有 Windows 的 wake_listener 会读它（Unix 主循环自带轮询，不需要主动唤醒）。
    #[cfg_attr(unix, allow(dead_code))]
    socket_path: PathBuf,
    inner: Mutex<DaemonInner>,
    // 在途请求数：大于 0 时不允许空闲退出，避免把请求连同进程一起结束。
    active_requests: AtomicUsize,
    stop_requested: AtomicBool,
}

// 在途请求计数守卫：Drop 时扣减，保证请求线程 panic 也不会让计数永久漏掉。
struct ActiveRequest {
    state: Arc<DaemonState>,
}

impl Drop for ActiveRequest {
    fn drop(&mut self) {
        self.state.active_requests.fetch_sub(1, Ordering::SeqCst);
    }
}

impl DaemonState {
    fn new(config_path: &Path, socket_path: &Path) -> AppResult<Self> {
        Ok(Self {
            runtime: tokio::runtime::Runtime::new()
                .map_err(|error| AppError::new(format!("创建 tokio runtime 失败: {}", error)))?,
            socket_path: socket_path.to_path_buf(),
            inner: Mutex::new(DaemonInner {
                config_snapshot: ConfigSnapshot::read(config_path)?,
                configs: load_config(config_path)?,
                connections: HashMap::new(),
            }),
            active_requests: AtomicUsize::new(0),
            stop_requested: AtomicBool::new(false),
        })
    }

    // 某个请求线程 panic 不该让 daemon 卡死：毒化的锁直接取回内部数据继续用。
    fn lock_inner(&self) -> MutexGuard<'_, DaemonInner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn begin_request(state: &Arc<DaemonState>) -> ActiveRequest {
        state.active_requests.fetch_add(1, Ordering::SeqCst);
        ActiveRequest {
            state: Arc::clone(state),
        }
    }

    // 收尾时等在途请求结束：进程直接退出会把正在上传/下载的连接掐断。
    fn wait_for_requests(&self, timeout_ms: u64) {
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        while self.active_requests() > 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(DAEMON_POLL_INTERVAL_MS));
        }
    }

    fn active_requests(&self) -> usize {
        self.active_requests.load(Ordering::SeqCst)
    }

    fn pool_is_empty(&self) -> bool {
        self.lock_inner().connections.is_empty()
    }

    fn request_stop(&self) {
        self.stop_requested.store(true, Ordering::SeqCst);
        self.wake_listener();
    }

    fn stop_requested(&self) -> bool {
        self.stop_requested.load(Ordering::SeqCst)
    }

    // 池里的会话不再使用时主动断开。russh 的 Handle::drop 只打日志、不关会话，
    // 只从池里删掉会让本地和远端的连接一直挂到 inactivity_timeout 才回收。
    fn disconnect_entry(&self, entry: PoolEntry) {
        self.runtime.spawn(async move {
            let _ = entry
                .session
                .disconnect(Disconnect::ByApplication, "", "English")
                .await;
        });
    }

    fn expire_connections(&self) {
        let expired: Vec<PoolEntry> = {
            let mut inner = self.lock_inner();
            let keys: Vec<String> = inner
                .connections
                .iter()
                .filter(|(_, entry)| {
                    entry.last_used_at.elapsed() >= Duration::from_millis(entry.ttl_ms)
                })
                .map(|(key, _)| key.clone())
                .collect();
            keys.into_iter()
                .filter_map(|key| inner.connections.remove(&key))
                .collect()
        };
        for entry in expired {
            self.disconnect_entry(entry);
        }
    }

    fn close_all_connections(&self) {
        let entries: Vec<PoolEntry> = self
            .lock_inner()
            .connections
            .drain()
            .map(|(_, entry)| entry)
            .collect();
        for entry in entries {
            self.disconnect_entry(entry);
        }
    }

    // 准备一次请求：校验配置归属、按需重载配置、解析凭据、取出可复用的会话。
    // 配置文件的 stat/读取/解析/解密都在锁外完成（见 prepare_config_reload），
    // 持锁期间只做内存操作；凭据解密结果写回 inner.configs 后后续请求直接复用。
    fn prepare_request(
        &self,
        bound_config_path: &Path,
        request: &DaemonRequest,
    ) -> AppResult<PreparedRequest> {
        let request_config_path = path_absolute(&request.config_path)?;
        if request_config_path != bound_config_path {
            return Err(AppError::new("SSH 缓存进程拒绝访问非绑定配置文件"));
        }
        let reload = prepare_config_reload(self, bound_config_path)?;
        let mut inner = self.lock_inner();
        if let Some((snapshot, configs)) = reload {
            inner.config_snapshot = snapshot;
            if let Some(configs) = configs {
                // 内容变了：旧池键可能对应已失效的连接，整池清空后按需重建。
                inner.configs = configs;
                inner.connections.clear();
            }
        }
        resolve_password_ref_for_connection(
            bound_config_path,
            &mut inner.configs,
            &request.connection_name,
        )?;
        resolve_jump_password_refs(
            bound_config_path,
            &mut inner.configs,
            &request.connection_name,
        )?;
        if let Some(mode) = request.privilege {
            resolve_privilege_credentials(
                bound_config_path,
                &mut inner.configs,
                &request.connection_name,
                mode,
            )?;
        }
        validate_jump_hosts(&inner.configs)?;
        let connection = find_connection(&inner.configs, &request.connection_name)?.clone();
        if request.operation == "execute" {
            let command = request
                .command
                .as_deref()
                .ok_or_else(|| AppError::new("daemon execute 缺少 command"))?;
            validate_command(&connection, command)?;
        }
        let key = build_connection_key(bound_config_path, &inner.configs, &connection);
        let entry = inner.connections.remove(&key);
        let configs = inner.configs.clone();
        Ok(PreparedRequest {
            connection,
            configs,
            key,
            entry,
        })
    }

    fn connect_entry(
        &self,
        prepared: &PreparedRequest,
        request: &DaemonRequest,
        ttl_ms: u64,
    ) -> AppResult<PoolEntry> {
        let session = self.run_with_timeout(
            request.timeout.unwrap_or(DAEMON_CONNECT_TIMEOUT_MS),
            connect_russh(&prepared.configs, &prepared.connection),
        )?;
        Ok(PoolEntry {
            session,
            last_used_at: Instant::now(),
            ttl_ms,
            probes: ProbeCache::default(),
        })
    }

    fn put_connection(&self, key: String, entry: PoolEntry) {
        // 正在停止就不再回池，直接断开，避免退出前又留下一条连接。
        if self.stop_requested() {
            self.disconnect_entry(entry);
            return;
        }
        let replaced = self.lock_inner().connections.insert(key, entry);
        if let Some(replaced) = replaced {
            // 同一条连接被并发请求各自建了一条：保留后回池的那条，多余的主动断开，
            // 否则它会被静默丢弃，白占一条到 inactivity_timeout 才回收的连接。
            self.disconnect_entry(replaced);
        }
    }

    #[cfg(unix)]
    fn wake_listener(&self) {
        // Unix 主循环每 DAEMON_POLL_INTERVAL_MS 轮询一次，不需要额外唤醒。
    }

    #[cfg(windows)]
    fn wake_listener(&self) {
        // Windows 主线程阻塞在 accept 上：用一个自连接把它叫醒，让退出判定有机会执行。
        if let Ok(stream) = connect_pipe(&self.socket_path) {
            drop(stream);
        }
    }

    fn run_with_timeout<T, F>(&self, timeout_ms: u64, future: F) -> AppResult<T>
    where
        F: std::future::Future<Output = AppResult<T>>,
    {
        block_with_timeout(&self.runtime, timeout_ms, future)
    }
}

const DEFAULT_CACHE_TTL_MS: u64 = 180_000;
const DAEMON_START_TIMEOUT_MS: u64 = 3_000;
const DAEMON_REQUEST_TIMEOUT_MS: u64 = 86_400_000;
const DAEMON_RESPONSE_LENGTH_BYTES: usize = 8;
const DAEMON_CONNECT_TIMEOUT_MS: u64 = 30_000;
// 空闲退出判定与 accept 轮询的间隔：太小浪费 CPU，太大则空闲退出和 stop 的响应变慢。
const DAEMON_POLL_INTERVAL_MS: u64 = 100;
// stop 之后等在途请求收尾的最长时间，避免把正在进行的传输直接掐断。
const DAEMON_STOP_DRAIN_MS: u64 = 5_000;

// CLI 侧调用 daemon 的请求 DTO：daemon 不认识 CLI 解析层类型（Args），只接收这里的字段。
pub(crate) struct DaemonClientConfig {
    pub(crate) config_path: PathBuf,
    pub(crate) cache_ttl_ms: Option<u64>,
}

pub(crate) struct DaemonExecRequest {
    pub(crate) client: DaemonClientConfig,
    pub(crate) connection_name: String,
    pub(crate) command: String,
    pub(crate) directory: Option<String>,
    pub(crate) timeout_ms: Option<u64>,
    pub(crate) pty: Option<bool>,
    pub(crate) privilege: Option<PrivilegeMode>,
}

#[derive(Clone, Copy)]
pub(crate) enum DaemonTransferOperation {
    Upload,
    Download,
}

impl DaemonTransferOperation {
    fn as_str(self) -> &'static str {
        match self {
            DaemonTransferOperation::Upload => "upload",
            DaemonTransferOperation::Download => "download",
        }
    }
}

pub(crate) struct DaemonTransferRequest {
    pub(crate) client: DaemonClientConfig,
    pub(crate) operation: DaemonTransferOperation,
    pub(crate) connection_name: String,
    pub(crate) local_path: String,
    pub(crate) remote_path: String,
    pub(crate) timeout_ms: Option<u64>,
    pub(crate) recursive: bool,
}

fn cache_ttl(client: &DaemonClientConfig) -> u64 {
    client.cache_ttl_ms.unwrap_or(DEFAULT_CACHE_TTL_MS)
}

/// 停止本机 daemon；返回是否真的有一个在跑的 daemon 被停掉。
///
/// stop 是幂等操作：daemon 没在跑时 connect 会直接失败（socket 或命名管道不存在），
/// 这里返回 `Ok(false)` 而不是把底层 IO 错误抛给调用方——否则用户看到的是
/// “No such file or directory (os error 2)”，既看不懂也不代表真的出错。
/// 遗留的 socket 文件不需要在这里清理，下次启动时 `ensure_daemon` 会处理。
pub(crate) fn request_stop_daemon(config_path: &Path) -> AppResult<bool> {
    let config_path = path_absolute(config_path)?;
    let socket_path = get_socket_path(&config_path)?;
    let Ok(mut stream) = connect_socket(&socket_path, DAEMON_REQUEST_TIMEOUT_MS) else {
        return Ok(false);
    };
    let request = serde_json::json!({
        "operation": "stop",
        "configPath": config_path,
        "cwd": env::current_dir()?,
        "connectionName": "__daemon__"
    });
    let line = format!("{}\n", serde_json::to_string(&request)?);
    stream.write_all(line.as_bytes())?;
    stream.flush()?;
    validate_daemon_response(read_daemon_response(&mut stream)?)?;
    Ok(true)
}

pub(crate) fn request_daemon_execute(request: &DaemonExecRequest) -> AppResult<DaemonResponse> {
    let config_path = path_absolute(&request.client.config_path)?;
    let payload = serde_json::json!({
        "operation": "execute",
        "configPath": config_path,
        "cwd": env::current_dir()?,
        "connectionName": request.connection_name,
        "command": request.command,
        "directory": request.directory,
        "timeout": request.timeout_ms,
        "cacheTtlMs": cache_ttl(&request.client),
        "pty": request.pty,
        "privilege": request.privilege,
    });
    request_daemon(&config_path, &payload)
}

pub(crate) fn request_daemon_transfer(request: &DaemonTransferRequest) -> AppResult<()> {
    let config_path = path_absolute(&request.client.config_path)?;
    let payload = serde_json::json!({
        "operation": request.operation.as_str(),
        "configPath": config_path,
        "cwd": env::current_dir()?,
        "connectionName": request.connection_name,
        "localPath": request.local_path,
        "remotePath": request.remote_path,
        "timeout": request.timeout_ms,
        "recursive": request.recursive,
        "cacheTtlMs": cache_ttl(&request.client),
    });
    request_daemon(&config_path, &payload)?;
    Ok(())
}

fn request_daemon(config_path: &Path, request: &serde_json::Value) -> AppResult<DaemonResponse> {
    let socket_path = get_socket_path(config_path)?;
    ensure_daemon(&socket_path, config_path)?;
    let mut stream = connect_socket(&socket_path, DAEMON_REQUEST_TIMEOUT_MS)?;
    let line = format!("{}\n", serde_json::to_string(request)?);
    stream.write_all(line.as_bytes())?;
    stream.flush()?;
    let response = read_daemon_response(&mut stream);
    if matches_empty_daemon_response(&response) {
        let operation = request
            .get("operation")
            .and_then(|item| item.as_str())
            .unwrap_or_default();
        if !is_idempotent_operation(operation) {
            return Err(AppError::new(format!(
                "SSH 缓存进程在处理 {} 请求时退出，无法确认远端是否已执行；为避免重复执行不再自动重发，请先核对远端状态",
                operation
            )));
        }
        ensure_daemon(&socket_path, config_path)?;
        let mut retry_stream = connect_socket(&socket_path, DAEMON_REQUEST_TIMEOUT_MS)?;
        retry_stream.write_all(line.as_bytes())?;
        retry_stream.flush()?;
        let retry_response = read_daemon_response(&mut retry_stream)?;
        return validate_daemon_response(retry_response);
    }
    validate_daemon_response(response?)
}

fn validate_daemon_response(response: DaemonResponse) -> AppResult<DaemonResponse> {
    if !response.ok {
        return Err(AppError::new(
            response
                .message
                .unwrap_or_else(|| "SSH 缓存进程执行失败".to_string()),
        ));
    }
    Ok(response)
}

// 只有幂等操作才能安全重发：daemon 若在“命令已执行、响应未回”时退出，
// 重发 execute/upload/download 会把同一操作做两遍。
fn is_idempotent_operation(operation: &str) -> bool {
    matches!(operation, "ping" | "stop")
}

fn matches_empty_daemon_response(response: &AppResult<DaemonResponse>) -> bool {
    matches!(response, Err(error) if error.to_string() == "SSH 缓存进程提前关闭连接")
}

struct DaemonStartLock {
    file: File,
}

impl DaemonStartLock {
    fn acquire(socket_path: &Path) -> AppResult<Self> {
        let lock_path = socket_path.with_extension("lock");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .open(lock_path)?;
        lock_file_exclusive(&file)?;
        Ok(Self { file })
    }
}

impl Drop for DaemonStartLock {
    fn drop(&mut self) {
        let _ = unlock_file(&self.file);
    }
}

fn daemon_is_healthy(socket_path: &Path) -> bool {
    let Ok(mut stream) = connect_socket(socket_path, 500) else {
        return false;
    };
    if stream.write_all(b"{\"operation\":\"ping\"}\n").is_err() {
        return false;
    }
    matches!(read_line_from_socket(&mut stream), Ok(line) if !line.is_empty())
}

fn ensure_daemon(socket_path: &Path, config_path: &Path) -> AppResult<()> {
    if daemon_is_healthy(socket_path) {
        return Ok(());
    }

    // daemon 冷启动必须跨进程串行化；持锁后再次探活，避免并发方重复拉起进程。
    let _start_lock = DaemonStartLock::acquire(socket_path)?;
    if daemon_is_healthy(socket_path) {
        return Ok(());
    }

    unlink_socket_path(socket_path)?;
    let log_path = daemon_log_path(config_path)?;
    spawn_daemon(socket_path, config_path, &log_path)?;
    wait_for_daemon(socket_path, &log_path)
}

fn spawn_daemon(socket_path: &Path, config_path: &Path, log_path: &Path) -> AppResult<()> {
    let exe = env::current_exe()?;
    let _ = fs::remove_file(log_path);
    let stderr = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
        .map_err(|error| {
            AppError::new(format!(
                "打开 SSH 缓存进程日志失败: {}，{}",
                log_path.display(),
                error
            ))
        })?;
    let mut command = Command::new(exe);
    command
        .arg("__daemon")
        .arg("--socket")
        .arg(socket_path)
        .arg("--config")
        .arg(config_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr))
        .current_dir(project_root()?);
    command.spawn()?;
    Ok(())
}

fn wait_for_daemon(socket_path: &Path, log_path: &Path) -> AppResult<()> {
    let start = Instant::now();
    let mut last_error = None;
    while start.elapsed() < Duration::from_millis(DAEMON_START_TIMEOUT_MS) {
        match connect_socket(socket_path, 500).and_then(|mut stream| {
            stream.write_all(b"{\"operation\":\"ping\"}\n")?;
            stream.flush()?;
            let line = read_line_from_socket(&mut stream)?;
            if line.is_empty() {
                Err(AppError::new("SSH 缓存进程提前关闭连接"))
            } else {
                Ok(())
            }
        }) {
            Ok(()) => return Ok(()),
            Err(error) => {
                last_error = Some(error.to_string());
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
    let mut message = format!(
        "启动 SSH 缓存进程失败: {}，日志: {}",
        last_error.unwrap_or_else(|| "未知错误".to_string()),
        log_path.display()
    );
    if let Some(stderr) = read_daemon_log_tail(log_path) {
        message.push_str(&format!("，stderr: {}", stderr));
    }
    Err(AppError::new(message))
}

fn get_daemon_dir() -> AppResult<PathBuf> {
    #[cfg(unix)]
    let uid = unsafe { libc::getuid() }.to_string();
    #[cfg(not(unix))]
    let uid = "nouid".to_string();
    let dir = env::temp_dir().join(format!("agent-ssh-cli-{}", uid));
    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    Ok(dir)
}

fn daemon_log_path(config_path: &Path) -> AppResult<PathBuf> {
    let resolved = path_absolute(config_path)?;
    let parent = resolved
        .parent()
        .ok_or_else(|| AppError::new("配置文件路径缺少父目录，无法创建 SSH 缓存进程日志"))?;
    let mut hasher = Sha256::new();
    hasher.update(resolved.to_string_lossy().as_bytes());
    let digest = format!("{:x}", hasher.finalize());
    Ok(parent.join(format!("agentsshcli-daemon-{}.log", &digest[..12])))
}

fn read_daemon_log_tail(log_path: &Path) -> Option<String> {
    let raw = fs::read_to_string(log_path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    const MAX_LOG_CHARS: usize = 1200;
    let tail: String = trimmed
        .chars()
        .rev()
        .take(MAX_LOG_CHARS)
        .collect::<String>()
        .chars()
        .rev()
        .collect();
    Some(tail)
}

fn get_socket_path(config_path: &Path) -> AppResult<PathBuf> {
    let resolved = path_absolute(config_path)?;
    let mut hasher = Sha256::new();
    hasher.update(resolved.to_string_lossy().as_bytes());
    let digest = format!("{:x}", hasher.finalize());
    #[cfg(windows)]
    {
        let user_key = env::var("USERPROFILE")
            .or_else(|_| env::var("USERNAME"))
            .unwrap_or_else(|_| {
                home_dir()
                    .unwrap_or_else(|| PathBuf::from("nouser"))
                    .display()
                    .to_string()
            });
        let mut user_hasher = Sha256::new();
        user_hasher.update(user_key.as_bytes());
        let user_digest = format!("{:x}", user_hasher.finalize());
        return Ok(PathBuf::from(format!(
            "agent-ssh-cli-{}-{}",
            &user_digest[..12],
            &digest[..24]
        )));
    }
    #[cfg(unix)]
    {
        Ok(get_daemon_dir()?.join(format!("{}.sock", &digest[..24])))
    }
}

fn unlink_socket_path(socket_path: &Path) -> AppResult<()> {
    #[cfg(windows)]
    {
        let _ = socket_path;
        return Ok(());
    }
    #[cfg(unix)]
    match fs::remove_file(socket_path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

// socket 文件身份（设备号 + inode）：并发启动时路径可能已被另一个 daemon 重新绑定，
// 退出前必须靠它判断“这个文件还是不是我绑定的那个”。
#[cfg(unix)]
fn socket_file_identity(socket_path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(socket_path)
        .ok()
        .map(|metadata| (metadata.dev(), metadata.ino()))
}

// 只删自己绑定的 socket 文件：路径已被其他 daemon 接管时保持原样，
// 否则后来的 daemon 会变成“进程还活着但没人连得上”。
// Windows 的命名管道随进程消失，没有这个问题，也不需要这套判断。
#[cfg(unix)]
fn unlink_owned_socket(socket_path: &Path, bound: Option<(u64, u64)>) -> AppResult<()> {
    if bound.is_some() && socket_file_identity(socket_path) == bound {
        unlink_socket_path(socket_path)?;
    }
    Ok(())
}

#[cfg(unix)]
fn connect_socket(socket_path: &Path, timeout_ms: u64) -> AppResult<UnixStream> {
    let stream = UnixStream::connect(socket_path)?;
    let timeout = Some(Duration::from_millis(timeout_ms));
    stream.set_read_timeout(timeout)?;
    stream.set_write_timeout(timeout)?;
    Ok(stream)
}

#[cfg(windows)]
fn connect_pipe(socket_path: &Path) -> AppResult<LocalSocketStream> {
    let pipe_name = windows_pipe_name_from_path(socket_path);
    let name = pipe_name
        .as_str()
        .to_ns_name::<GenericNamespaced>()
        .map_err(|error| AppError::new(format!("Windows named pipe 名称非法: {}", error)))?;
    LocalSocketStream::connect(name).map_err(|error| AppError::new(error.to_string()))
}

#[cfg(windows)]
fn connect_socket(socket_path: &Path, _timeout_ms: u64) -> AppResult<LocalSocketStream> {
    connect_pipe(socket_path)
}

#[cfg(windows)]
fn windows_pipe_name_from_path(socket_path: &Path) -> String {
    socket_path
        .to_string_lossy()
        .replace('\\', "-")
        .replace(':', "")
        .replace('/', "-")
}

// 请求行按块读取：逐字节 read 在频繁的 ping/健康检查下系统调用开销太高。
// 每条连接只处理一个请求，读到 '\n' 之后不再复用这条流，因此不需要保留多余字节。
fn read_line_from_socket<S: Read>(stream: &mut S) -> AppResult<String> {
    // 请求行包含命令正文，正常远小于这个上限；超限说明对端异常，直接拒绝。
    const MAX_REQUEST_LINE_BYTES: usize = 8 * 1024 * 1024;
    let mut bytes = Vec::new();
    let mut chunk = [0_u8; 1024];
    loop {
        let count = stream.read(&mut chunk)?;
        if count == 0 {
            break;
        }
        if let Some(index) = chunk[..count].iter().position(|byte| *byte == b'\n') {
            bytes.extend_from_slice(&chunk[..index]);
            break;
        }
        bytes.extend_from_slice(&chunk[..count]);
        if bytes.len() > MAX_REQUEST_LINE_BYTES {
            return Err(AppError::new("SSH 缓存进程请求过大"));
        }
    }
    String::from_utf8(bytes)
        .map_err(|error| AppError::new(format!("SSH 缓存进程响应非法: {}", error)))
}

fn read_daemon_response<S: Read>(stream: &mut S) -> AppResult<DaemonResponse> {
    let mut header = [0_u8; DAEMON_RESPONSE_LENGTH_BYTES];
    match stream.read_exact(&mut header) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(AppError::new("SSH 缓存进程提前关闭连接"));
        }
        Err(error) => return Err(error.into()),
    }
    let length_text = std::str::from_utf8(&header)
        .map_err(|error| AppError::new(format!("SSH 缓存进程响应长度非法: {}", error)))?;
    let length = usize::from_str_radix(length_text, 16)
        .map_err(|error| AppError::new(format!("SSH 缓存进程响应长度非法: {}", error)))?;
    let mut body = vec![0_u8; length];
    stream
        .read_exact(&mut body)
        .map_err(|error| AppError::new(format!("SSH 缓存进程响应未读完整: {}", error)))?;
    serde_json::from_slice(&body)
        .map_err(|error| AppError::new(format!("SSH 缓存进程响应非法: {}", error)))
}

fn write_daemon_response<S: Write>(stream: &mut S, response: &DaemonResponse) -> AppResult<()> {
    let body = serde_json::to_vec(response)?;
    if body.len() > u32::MAX as usize {
        return Err(AppError::new("SSH 缓存进程响应过大"));
    }
    // 响应使用固定 8 字节十六进制长度前缀，客户端按长度读满后再解析 JSON。
    let header = format!("{:08x}", body.len());
    stream.write_all(header.as_bytes())?;
    stream.write_all(&body)?;
    stream.flush()?;
    Ok(())
}

#[cfg(unix)]
pub(crate) fn run_daemon(argv: Vec<String>) -> AppResult<()> {
    let (socket_path, config_path) = parse_daemon_args(argv)?;
    let listener = UnixListener::bind(&socket_path)?;
    fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600))?;
    // 记住自己绑定的 socket 文件身份：并发启动时另一个 daemon 可能已占用同一路径，
    // 退出时只能删自己那个，否则会把后来的 daemon 变成“活着但没人连得上”。
    let bound_socket = socket_file_identity(&socket_path);
    let bound_config_path = path_absolute(&config_path)?;
    let state = Arc::new(DaemonState::new(&bound_config_path, &socket_path)?);
    listener.set_nonblocking(true)?;
    let mut last_activity_at = Instant::now();
    loop {
        match listener.accept() {
            Ok((mut stream, _)) => {
                if let Err(error) = stream.set_nonblocking(false) {
                    eprintln!("SSH 缓存进程设置连接模式失败: {}", error);
                    continue;
                }
                last_activity_at = Instant::now();
                // 每个连接一个线程：某个请求在跑时，探活和下一个请求照样能被处理。
                let guard = DaemonState::begin_request(&state);
                let state = Arc::clone(&state);
                let bound_config_path = bound_config_path.clone();
                std::thread::spawn(move || {
                    let _guard = guard;
                    serve_connection(&mut stream, &bound_config_path, &state);
                });
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(DAEMON_POLL_INTERVAL_MS));
                state.expire_connections();
                if state.stop_requested()
                    || (state.active_requests() == 0
                        && state.pool_is_empty()
                        && last_activity_at.elapsed()
                            >= Duration::from_millis(DEFAULT_CACHE_TTL_MS))
                {
                    break;
                }
            }
            Err(error) => return Err(error.into()),
        }
    }
    state.wait_for_requests(DAEMON_STOP_DRAIN_MS);
    state.close_all_connections();
    unlink_owned_socket(&socket_path, bound_socket)?;
    Ok(())
}

#[cfg(windows)]
pub(crate) fn run_daemon(argv: Vec<String>) -> AppResult<()> {
    let (socket_path, config_path) = parse_daemon_args(argv)?;
    let pipe_name = windows_pipe_name_from_path(&socket_path);
    let name = pipe_name
        .as_str()
        .to_ns_name::<GenericNamespaced>()
        .map_err(|error| AppError::new(format!("Windows named pipe 名称非法: {}", error)))?;
    let listener = ListenerOptions::new().name(name).create_sync()?;
    let bound_config_path = path_absolute(&config_path)?;
    let state = Arc::new(DaemonState::new(&bound_config_path, &socket_path)?);
    loop {
        match listener.accept() {
            Ok(mut stream) => {
                let guard = DaemonState::begin_request(&state);
                let state = Arc::clone(&state);
                let bound_config_path = bound_config_path.clone();
                std::thread::spawn(move || {
                    let _guard = guard;
                    serve_connection(&mut stream, &bound_config_path, &state);
                });
            }
            Err(error) => return Err(AppError::new(error.to_string())),
        }
        // 命名管道只能阻塞等待连接：过期连接在下一次连接时顺带清理，
        // 空闲退出也只能在 accept 返回后判定（Windows 需要显式 stop 才会退出）。
        state.expire_connections();
        if state.stop_requested() {
            break;
        }
    }
    state.wait_for_requests(DAEMON_STOP_DRAIN_MS);
    state.close_all_connections();
    Ok(())
}

fn parse_daemon_args(argv: Vec<String>) -> AppResult<(PathBuf, PathBuf)> {
    let mut socket_path = None;
    let mut config_path = None;
    let mut iter = argv.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--socket" => socket_path = iter.next().map(PathBuf::from),
            "--config" => config_path = iter.next().map(PathBuf::from),
            _ => {}
        }
    }
    let socket_path = socket_path.ok_or_else(|| AppError::new("daemon 缺少 --socket 参数"))?;
    let config_path = config_path.ok_or_else(|| AppError::new("daemon 缺少 --config 参数"))?;
    Ok((socket_path, config_path))
}

#[derive(Clone, Copy)]
struct DaemonExecuteOptions {
    pty: bool,
    privilege: Option<PrivilegeMode>,
    timeout_ms: u64,
}
fn handle_daemon_execute(
    state: &DaemonState,
    entry: &mut PoolEntry,
    configs: &[Connection],
    connection: &Connection,
    remote_command: &str,
    options: DaemonExecuteOptions,
) -> AppResult<DaemonResponse> {
    let execute_result = state.run_with_timeout(
        options.timeout_ms,
        execute_remote_command_with_privilege_async(
            &entry.session,
            connection,
            remote_command,
            options.pty,
            options.privilege,
            &entry.probes,
        ),
    );
    // 只有确定命令还没下发到远端时才重连重发。超时和会话中途断开都可能意味着
    // 命令已经执行并产生了副作用（写文件、改数据），重跑会把非幂等命令执行两遍。
    let output = match execute_result {
        Ok(output) => output,
        Err(error) if !error.is_not_executed() => {
            // 超时说明命令大概率已经开始执行；其余断连同样无法确认远端状态。
            let hint = if error.is_timeout() {
                "命令可能已在远端开始执行"
            } else {
                "远端是否已执行无法确认"
            };
            return Err(AppError::new(format!(
                "{}；{}，为避免重复执行不再自动重试，请先核对远端状态",
                error, hint
            )));
        }
        Err(error) => {
            let _ = state.run_with_timeout(options.timeout_ms, async {
                entry
                    .session
                    .disconnect(Disconnect::ByApplication, "", "English")
                    .await
                    .map_err(|error| AppError::new(format!("断开失效 SSH 缓存连接失败: {}", error)))
            });
            let session =
                state.run_with_timeout(options.timeout_ms, connect_russh(configs, connection))?;
            let output = state
                .run_with_timeout(
                    options.timeout_ms,
                    execute_remote_command_with_privilege_async(
                        &session,
                        connection,
                        remote_command,
                        options.pty,
                        options.privilege,
                        &entry.probes,
                    ),
                )
                .map_err(|retry_error| {
                    AppError::new(format!("{}；已重连重试仍失败: {}", error, retry_error))
                })?;
            entry.session = session;
            output
        }
    };
    Ok(DaemonResponse {
        ok: true,
        message: None,
        stdout: Some(output.stdout),
        exit_code: Some(output.exit_code),
        stderr: Some(output.stderr),
        truncated: output.truncated.then_some(true),
        ..Default::default()
    })
}

// 处理一次连接：读一个请求、执行、写回响应。任何失败都只影响这次连接——
// 客户端提前断开（EPIPE）或请求非法都不允许把整个 daemon 带走。
fn serve_connection<S: Read + Write>(
    stream: &mut S,
    bound_config_path: &Path,
    state: &DaemonState,
) {
    match handle_daemon_stream(stream, bound_config_path, state) {
        Ok(Some(response)) => {
            let stop = response.stop;
            if let Err(error) = write_daemon_response(stream, &response) {
                eprintln!("SSH 缓存进程写回包失败（客户端可能已断开）: {}", error);
            }
            if stop {
                state.request_stop();
            }
        }
        // 客户端连上就断开（例如探活超时后放弃），没有请求需要处理，也不必回包。
        Ok(None) => {}
        Err(error) => {
            let response = DaemonResponse {
                ok: false,
                message: Some(error.to_string()),
                ..Default::default()
            };
            if let Err(write_error) = write_daemon_response(stream, &response) {
                eprintln!(
                    "SSH 缓存进程写回包失败（客户端可能已断开）: {}",
                    write_error
                );
            }
        }
    }
}

fn handle_daemon_stream<S: Read + Write>(
    stream: &mut S,
    bound_config_path: &Path,
    state: &DaemonState,
) -> AppResult<Option<DaemonResponse>> {
    let line = read_line_from_socket(stream)?;
    if line.trim().is_empty() {
        return Ok(None);
    }
    let raw_value: serde_json::Value = serde_json::from_str(&line)?;
    match raw_value.get("operation").and_then(|item| item.as_str()) {
        Some("ping") => {
            return Ok(Some(DaemonResponse {
                ok: true,
                ..Default::default()
            }))
        }
        Some("stop") => {
            return Ok(Some(DaemonResponse {
                ok: true,
                stop: true,
                ..Default::default()
            }))
        }
        _ => {}
    }
    let request: DaemonRequest = serde_json::from_value(raw_value)?;
    handle_daemon_request(state, bound_config_path, &request).map(Some)
}

fn handle_daemon_request(
    state: &DaemonState,
    bound_config_path: &Path,
    request: &DaemonRequest,
) -> AppResult<DaemonResponse> {
    let ttl_ms = request_ttl_ms(request)?;
    let mut prepared = state.prepare_request(bound_config_path, request)?;
    // 池里没有可复用的会话时才建连；建连不持锁，不会挡住其他请求。
    let mut entry = match prepared.entry.take() {
        Some(entry) => entry,
        None => state.connect_entry(&prepared, request, ttl_ms)?,
    };
    entry.ttl_ms = ttl_ms;
    match dispatch_daemon_operation(
        state,
        &mut entry,
        &prepared.configs,
        &prepared.connection,
        request,
    ) {
        Ok(response) => {
            // 用完回存缓存池，刷新活跃时间后再执行 ttl 驱逐判定。
            entry.last_used_at = Instant::now();
            state.put_connection(prepared.key, entry);
            Ok(response)
        }
        Err(error) => {
            // 失败的会话不回池，并主动断开，避免本地和远端各留一条僵尸连接。
            state.disconnect_entry(entry);
            Err(error)
        }
    }
}

fn request_ttl_ms(request: &DaemonRequest) -> AppResult<u64> {
    let ttl_ms = request.cache_ttl_ms.unwrap_or(DEFAULT_CACHE_TTL_MS);
    if ttl_ms == 0 {
        return Err(AppError::new("cache-ttl 必须是正整数毫秒值"));
    }
    Ok(ttl_ms)
}

// 校验请求作用域并刷新配置/凭据，返回本次操作使用的连接快照。

fn dispatch_daemon_operation(
    state: &DaemonState,
    entry: &mut PoolEntry,
    configs: &[Connection],
    connection: &Connection,
    request: &DaemonRequest,
) -> AppResult<DaemonResponse> {
    match request.operation.as_str() {
        "execute" => {
            let command = request
                .command
                .as_deref()
                .ok_or_else(|| AppError::new("daemon execute 缺少 command"))?;
            let remote_command = command_with_directory(request.directory.as_deref(), command);
            handle_daemon_execute(
                state,
                entry,
                configs,
                connection,
                &remote_command,
                DaemonExecuteOptions {
                    pty: resolve_pty(connection, request.pty),
                    privilege: request.privilege,
                    timeout_ms: request.timeout.unwrap_or(30000),
                },
            )
        }
        "upload" => handle_daemon_upload(state, entry, connection, request),
        "download" => handle_daemon_download(state, entry, connection, request),
        _ => Err(AppError::new(format!(
            "不支持的 daemon 操作: {}",
            request.operation
        ))),
    }
}

fn handle_daemon_upload(
    state: &DaemonState,
    entry: &mut PoolEntry,
    connection: &Connection,
    request: &DaemonRequest,
) -> AppResult<DaemonResponse> {
    let local = request
        .local_path
        .as_deref()
        .ok_or_else(|| AppError::new("daemon upload 缺少 localPath"))?;
    let remote = request
        .remote_path
        .as_deref()
        .ok_or_else(|| AppError::new("daemon upload 缺少 remotePath"))?;
    let local_path = path_absolute_from(Path::new(local), &request.cwd)?;
    let recursive = request.recursive.unwrap_or(false);
    let session_ref = &entry.session;
    let upload_future = Box::pin(async move {
        if recursive {
            upload_dir_with_session_async(session_ref, connection, &local_path, remote).await
        } else {
            upload_file_with_session_async(session_ref, connection, &local_path, remote).await
        }
    });
    match request.timeout {
        Some(timeout_ms) => state.run_with_timeout(timeout_ms, upload_future)?,
        None => state.runtime.block_on(upload_future)?,
    }
    Ok(DaemonResponse {
        ok: true,
        ..Default::default()
    })
}

fn handle_daemon_download(
    state: &DaemonState,
    entry: &mut PoolEntry,
    connection: &Connection,
    request: &DaemonRequest,
) -> AppResult<DaemonResponse> {
    let local = request
        .local_path
        .as_deref()
        .ok_or_else(|| AppError::new("daemon download 缺少 localPath"))?;
    let remote = request
        .remote_path
        .as_deref()
        .ok_or_else(|| AppError::new("daemon download 缺少 remotePath"))?;
    let local_path = path_absolute_from(Path::new(local), &request.cwd)?;
    if let Some(parent) = local_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let recursive = request.recursive.unwrap_or(false);
    let session_ref = &entry.session;
    let download_future = Box::pin(async move {
        if recursive {
            download_dir_with_session_async(session_ref, connection, remote, &local_path).await
        } else {
            download_file_with_session_async(session_ref, connection, remote, &local_path).await
        }
    });
    match request.timeout {
        Some(timeout_ms) => state.run_with_timeout(timeout_ms, download_future)?,
        None => state.runtime.block_on(download_future)?,
    }
    Ok(DaemonResponse {
        ok: true,
        ..Default::default()
    })
}

// 在锁外判断配置是否需要重载：先做一次廉价的 stat，只有元信息变了才读文件算哈希，
// 哈希也变了才真正解析并解密凭据。返回值由调用方持锁安装，避免把文件 IO 放进临界区。
fn prepare_config_reload(
    state: &DaemonState,
    config_path: &Path,
) -> AppResult<Option<(ConfigSnapshot, Option<Vec<Connection>>)>> {
    let stale = {
        let inner = state.lock_inner();
        !inner.config_snapshot.metadata_matches(config_path)?
    };
    if !stale {
        return Ok(None);
    }
    let snapshot = ConfigSnapshot::read(config_path)?;
    // 元信息变了但内容没变（例如 touch）：只刷新快照，不动已建好的连接池。
    let same_content = state.lock_inner().config_snapshot.hash == snapshot.hash;
    let configs = if same_content {
        None
    } else {
        Some(load_config(config_path)?)
    };
    Ok(Some((snapshot, configs)))
}

fn build_connection_key(
    config_path: &Path,
    configs: &[Connection],
    connection: &Connection,
) -> String {
    let auth = if let Some(private_key) = &connection.private_key {
        format!(
            "privateKey:{}:{}",
            private_key,
            sensitive_hash(connection.passphrase.as_deref().unwrap_or(""))
        )
    } else {
        format!(
            "password:{}",
            sensitive_hash(connection.password.as_deref().unwrap_or(""))
        )
    };
    let jump = connection
        .jump_host
        .as_deref()
        .and_then(|name| find_connection(configs, name).ok())
        .map(connection_fingerprint)
        .unwrap_or_else(|| "no-jump".to_string());
    let raw = format!(
        "{}|{}|{}|{}|{}|{:?}|{:?}|{}|{}",
        path_absolute(config_path)
            .unwrap_or_else(|_| canonical_or_absolute(config_path.to_path_buf()))
            .display(),
        connection.name,
        connection.host,
        connection.port,
        connection.username,
        connection.socks_proxy,
        connection.jump_host,
        jump,
        auth
    );
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    format!("{:x}", hasher.finalize())
}

fn connection_fingerprint(connection: &Connection) -> String {
    let auth = if let Some(private_key) = &connection.private_key {
        format!(
            "privateKey:{}:{}",
            private_key,
            sensitive_hash(connection.passphrase.as_deref().unwrap_or(""))
        )
    } else {
        format!(
            "password:{}",
            sensitive_hash(connection.password.as_deref().unwrap_or(""))
        )
    };
    format!(
        "{}|{}|{}|{}|{:?}|{}",
        connection.name,
        connection.host,
        connection.port,
        connection.username,
        connection.socks_proxy,
        auth
    )
}

fn sensitive_hash(value: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(value.as_bytes());
    format!("{:x}", hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tempfile::tempdir;

    // 空响应重发的白名单：只有 ping/stop 可以重发，其余一律报错（避免重复执行命令或传输）。
    #[test]
    fn only_idempotent_operations_are_retried_after_empty_response() {
        assert!(is_idempotent_operation("ping"));
        assert!(is_idempotent_operation("stop"));
        for operation in ["execute", "upload", "download", ""] {
            assert!(!is_idempotent_operation(operation), "{operation}");
        }
    }

    #[test]
    fn stop_daemon_reports_not_running_without_socket() {
        // 没有 daemon 在跑时 connect 必然失败：stop 应返回“未运行”而不是抛底层 IO 错误。
        let dir = tempdir().unwrap();
        let config_path = dir.path().join("config.json");
        assert!(!request_stop_daemon(&config_path).unwrap());
    }

    #[test]
    fn daemon_response_round_trips_exec_fields() {
        // exec 专用字段（exit_code/stderr）序列化往返一致，防协议回归。
        let response = DaemonResponse {
            ok: true,
            message: None,
            stdout: Some("out".to_string()),
            exit_code: Some(3),
            stderr: Some("err".to_string()),
            ..Default::default()
        };
        let mut bytes = Vec::new();
        write_daemon_response(&mut bytes, &response).unwrap();
        let parsed = read_daemon_response(&mut bytes.as_slice()).unwrap();
        assert_eq!(parsed.exit_code, Some(3));
        assert_eq!(parsed.stderr.as_deref(), Some("err"));
        assert_eq!(parsed.stdout.as_deref(), Some("out"));
    }


    #[test]
    fn daemon_response_frame_round_trips_large_stdout() {
        let response = DaemonResponse {
            ok: true,
            message: None,
            stdout: Some("A".repeat(200_000)),
            ..Default::default()
        };
        let mut bytes = Vec::new();
        write_daemon_response(&mut bytes, &response).unwrap();
        let parsed = read_daemon_response(&mut bytes.as_slice()).unwrap();
        assert_eq!(parsed.stdout.as_deref(), response.stdout.as_deref());
    }

    #[test]
    fn stop_flag_is_explicit_and_independent_of_stdout() {
        // 回归：exec 的输出可以是任意内容（`echo stop` 就是一行 "stop"），
        // 只有显式的 stop 字段才表示“请 daemon 退出”。
        let exec = DaemonResponse {
            ok: true,
            stdout: Some("stop".to_string()),
            ..Default::default()
        };
        let mut bytes = Vec::new();
        write_daemon_response(&mut bytes, &exec).unwrap();
        assert!(!read_daemon_response(&mut bytes.as_slice()).unwrap().stop);

        let stop = DaemonResponse {
            ok: true,
            stop: true,
            ..Default::default()
        };
        let mut bytes = Vec::new();
        write_daemon_response(&mut bytes, &stop).unwrap();
        assert!(read_daemon_response(&mut bytes.as_slice()).unwrap().stop);
    }

    // 回归：并发启动时 socket 路径可能已被新 daemon 重新绑定，
    // 旧 daemon 退出只允许删自己绑定的那个文件。
    #[cfg(unix)]
    #[test]
    fn unlink_owned_socket_keeps_foreign_socket_file() {
        let dir = tempdir().unwrap();
        let socket_path = dir.path().join("daemon.sock");
        fs::write(&socket_path, b"").unwrap();
        let bound = socket_file_identity(&socket_path);
        assert!(bound.is_some());

        // 用另一个文件顶替路径，模拟“路径已被新 daemon 接管”。
        let replacement = dir.path().join("replacement");
        fs::write(&replacement, b"").unwrap();
        fs::remove_file(&socket_path).unwrap();
        fs::rename(&replacement, &socket_path).unwrap();

        unlink_owned_socket(&socket_path, bound).unwrap();
        assert!(socket_path.exists());

        // 身份一致时才真正删除。
        unlink_owned_socket(&socket_path, socket_file_identity(&socket_path)).unwrap();
        assert!(!socket_path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn daemon_start_lock_serializes_concurrent_starters() {
        let dir = tempdir().unwrap();
        let socket_path = dir.path().join("daemon.sock");
        let first_lock = DaemonStartLock::acquire(&socket_path).unwrap();
        let (sender, receiver) = std::sync::mpsc::channel();

        let worker = std::thread::spawn(move || {
            let _second_lock = DaemonStartLock::acquire(&socket_path).unwrap();
            sender.send(()).unwrap();
        });

        assert!(receiver.recv_timeout(Duration::from_millis(100)).is_err());
        drop(first_lock);
        receiver.recv_timeout(Duration::from_secs(1)).unwrap();
        worker.join().unwrap();
    }
}
