// 配置与凭据：连接配置读写与校验、secret 密钥库、明文凭据迁移、配置快照与命令黑白名单。

mod editor_transaction;
use crate::privilege::{credential_fields, validate_unix_username, PrivilegeMode};
use crate::{AppError, AppResult};
use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand_core::{OsRng, RngCore};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::env;
use std::fs::{self, File, OpenOptions};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(windows)]
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

const DEFAULT_CONFIG_DIR: &str = ".agent-ssh-cli";
const DEFAULT_CONFIG_FILE: &str = "config.json";
const SECRET_KEY_FILE: &str = "secret.key";
const SECRETS_FILE: &str = "secrets.json";
const MIGRATION_LOCK_FILE: &str = ".password-migration.lock";
const SECRETS_VERSION: u8 = 1;
const PASSWORD_REF_PREFIX: &str = "agentsshcli:";

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawConnection {
    name: Option<String>,
    group: Option<String>,
    tags: Option<Vec<String>>,
    host: Option<String>,
    port: Option<u16>,
    username: Option<String>,
    password: Option<String>,
    password_ref: Option<String>,
    private_key: Option<String>,
    passphrase: Option<String>,
    socks_proxy: Option<String>,
    jump_host: Option<String>,
    pty: Option<bool>,
    privilege_enabled: Option<bool>,
    sudo_user: Option<String>,
    sudo_password: Option<String>,
    sudo_password_ref: Option<String>,
    su_user: Option<String>,
    su_password: Option<String>,
    su_password_ref: Option<String>,
    max_output_bytes: Option<u64>,
    command_whitelist: Option<Vec<String>>,
    command_blacklist: Option<Vec<String>>,
    #[serde(default)]
    blocked_commands: Vec<String>,
    check_scripts: Option<bool>,
}

#[derive(Debug, Clone)]
struct PatternRule {
    regex: Regex,
}

#[derive(Debug, Clone)]
pub(crate) struct Connection {
    pub(crate) name: String,
    pub(crate) group: Option<String>,
    pub(crate) tags: Vec<String>,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) username: String,
    pub(crate) password: Option<String>,
    password_ref: Option<String>,
    pub(crate) private_key: Option<String>,
    pub(crate) passphrase: Option<String>,
    pub(crate) socks_proxy: Option<String>,
    pub(crate) jump_host: Option<String>,
    pty: Option<bool>,
    privilege_enabled: bool,
    pub(crate) sudo_user: String,
    pub(crate) sudo_password: Option<String>,
    sudo_password_ref: Option<String>,
    pub(crate) su_user: String,
    pub(crate) su_password: Option<String>,
    su_password_ref: Option<String>,
    // 单次命令保留的输出上限；None 表示用 exec 模块的默认值。
    max_output_bytes: Option<u64>,
    command_whitelist: Vec<PatternRule>,
    command_blacklist: Vec<PatternRule>,
    pub(crate) blocked_commands: Vec<String>,
    pub(crate) check_scripts: bool,
}

impl Connection {
    // 单次命令保留的输出上限：未配置时用默认值，避免一条大输出命令把 daemon 撑爆。
    pub(crate) fn max_output_bytes(&self) -> u64 {
        self.max_output_bytes
            .unwrap_or(crate::exec::DEFAULT_MAX_OUTPUT_BYTES)
    }
}

// 默认配置路径。HOME 与 USERPROFILE 都缺失时不回退到当前目录：
// 那样会读到 ./ 下的另一份配置（或悄悄新建一份），用户完全无从察觉。
pub(crate) fn default_config_path() -> AppResult<PathBuf> {
    if let Ok(value) = env::var("AGENT_SSH_CONFIG") {
        if !value.trim().is_empty() {
            return Ok(PathBuf::from(value));
        }
    }
    let home = home_dir().ok_or_else(|| {
        AppError::new(
            "无法确定用户主目录（HOME/USERPROFILE 均未设置）；请设置环境变量或用 AGENT_SSH_CONFIG 指定配置路径",
        )
    })?;
    Ok(home.join(DEFAULT_CONFIG_DIR).join(DEFAULT_CONFIG_FILE))
}

// home_dir 仅由 windows 分支的 socket 目录逻辑跨模块使用。
pub(crate) fn home_dir() -> Option<PathBuf> {
    env::var_os("HOME")
        .map(PathBuf::from)
        .or_else(|| env::var_os("USERPROFILE").map(PathBuf::from))
}

pub(crate) fn project_root() -> AppResult<PathBuf> {
    let exe = env::current_exe()?;
    let exe = exe.canonicalize().unwrap_or(exe);
    let mut current = exe.parent();
    while let Some(dir) = current {
        if dir.join("package.json").exists() && dir.join("example.config.json").exists() {
            return Ok(dir.to_path_buf());
        }
        current = dir.parent();
    }
    Ok(env::current_dir()?)
}

pub(crate) fn init_config() -> AppResult<()> {
    let target = default_config_path()?;
    if target.exists() {
        return Err(AppError::new(format!(
            "{} 已存在，未覆盖",
            target.display()
        )));
    }
    let source = project_root()?.join("example.config.json");
    fs::create_dir_all(
        target
            .parent()
            .ok_or_else(|| AppError::new("默认配置路径缺少父目录"))?,
    )?;
    fs::copy(&source, &target).map_err(|error| {
        AppError::new(format!(
            "复制默认配置失败: {} -> {}，{}",
            source.display(),
            target.display(),
            error
        ))
    })?;
    println!("已创建 {}", target.display());
    Ok(())
}

fn is_non_empty(value: &Option<String>) -> bool {
    value.as_ref().is_some_and(|item| !item.trim().is_empty())
}

fn ensure_regex_array(
    values: Option<Vec<String>>,
    field_name: &str,
    index: usize,
) -> AppResult<Vec<PatternRule>> {
    values
        .unwrap_or_default()
        .into_iter()
        .map(|pattern| {
            if pattern.trim().is_empty() {
                return Err(AppError::new(format!(
                    "ssh-config.json 第 {} 项的 {} 必须只包含非空字符串",
                    index + 1,
                    field_name
                )));
            }
            let regex = Regex::new(&pattern).map_err(|error| {
                AppError::new(format!(
                    "ssh-config.json 第 {} 项的 {} 含有非法正则: {}，{}",
                    index + 1,
                    field_name,
                    pattern,
                    error
                ))
            })?;
            Ok(PatternRule { regex })
        })
        .collect()
}

fn normalize_privilege_user(
    value: Option<String>,
    default: &str,
    field_name: &str,
    index: usize,
) -> AppResult<String> {
    let user = value.unwrap_or_else(|| default.to_string());
    if !validate_unix_username(&user) {
        return Err(AppError::new(format!(
            "ssh-config.json 第 {} 项的 {} 不是合法的 Unix 用户名",
            index + 1,
            field_name
        )));
    }
    Ok(user)
}

// 连接归一化按「端点 / 认证 / 可选引用 / 提权」分组，helper 各自负责字段校验与错误信息，
// normalize_entry 只做组装，避免单个函数堆叠十余个分支。
struct NormalizedEndpoint {
    name: String,
    host: String,
    port: u16,
    username: String,
}

struct NormalizedAuth {
    password: Option<String>,
    password_ref: Option<String>,
    private_key: Option<String>,
}

struct NormalizedPrivilege {
    enabled: bool,
    sudo_user: String,
    sudo_password: Option<String>,
    sudo_password_ref: Option<String>,
    su_user: String,
    su_password: Option<String>,
    su_password_ref: Option<String>,
}

// 分类只用于展示与筛选：空白标签忽略，去重时保留用户输入顺序和大小写。
fn normalize_tags(tags: Option<Vec<String>>) -> Vec<String> {
    let mut seen = HashSet::new();
    tags.unwrap_or_default()
        .into_iter()
        .map(|tag| tag.trim().to_string())
        .filter(|tag| !tag.is_empty() && seen.insert(tag.clone()))
        .collect()
}
fn normalize_entry(entry: RawConnection, index: usize) -> AppResult<Connection> {
    let endpoint = normalize_endpoint(&entry, index)?;
    let auth = normalize_auth(&entry, index)?;
    validate_optional_refs(&entry, index, &endpoint.name)?;
    let privilege = normalize_privilege(&entry, index)?;
    let max_output_bytes = normalize_max_output_bytes(entry.max_output_bytes, index)?;
    crate::policy::validate_rules(&entry.blocked_commands)?;
    Ok(Connection {
        name: endpoint.name,
        group: entry
            .group
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty()),
        tags: normalize_tags(entry.tags),
        host: endpoint.host,
        port: endpoint.port,
        username: endpoint.username,
        password: auth.password,
        password_ref: auth.password_ref,
        private_key: auth.private_key,
        passphrase: entry.passphrase,
        socks_proxy: entry.socks_proxy,
        jump_host: entry.jump_host,
        pty: entry.pty,
        privilege_enabled: privilege.enabled,
        sudo_user: privilege.sudo_user,
        sudo_password: privilege.sudo_password,
        sudo_password_ref: privilege.sudo_password_ref,
        su_user: privilege.su_user,
        su_password: privilege.su_password,
        su_password_ref: privilege.su_password_ref,
        max_output_bytes,
        command_whitelist: ensure_regex_array(entry.command_whitelist, "commandWhitelist", index)?,
        command_blacklist: ensure_regex_array(entry.command_blacklist, "commandBlacklist", index)?,
        blocked_commands: entry.blocked_commands,
        check_scripts: entry.check_scripts.unwrap_or(true),
    })
}

// 输出上限留空表示用默认值；显式写 0 没有意义，按非法值拒绝。
fn normalize_max_output_bytes(value: Option<u64>, index: usize) -> AppResult<Option<u64>> {
    match value {
        Some(0) => Err(AppError::new(format!(
            "ssh-config.json 第 {} 项的 maxOutputBytes 必须大于 0",
            index + 1
        ))),
        other => Ok(other),
    }
}

fn normalize_endpoint(entry: &RawConnection, index: usize) -> AppResult<NormalizedEndpoint> {
    let required = |value: &Option<String>, field: &str| -> AppResult<String> {
        value
            .clone()
            .filter(|item| !item.trim().is_empty())
            .ok_or_else(|| {
                AppError::new(format!(
                    "ssh-config.json 第 {} 项缺少合法的 {}",
                    index + 1,
                    field
                ))
            })
    };
    let port = entry.port.unwrap_or(22);
    if port == 0 {
        return Err(AppError::new(format!(
            "ssh-config.json 第 {} 项的 port 非法",
            index + 1
        )));
    }
    Ok(NormalizedEndpoint {
        name: required(&entry.name, "name")?,
        host: required(&entry.host, "host")?,
        port,
        username: required(&entry.username, "username")?,
    })
}

fn normalize_auth(entry: &RawConnection, index: usize) -> AppResult<NormalizedAuth> {
    let has_password = is_non_empty(&entry.password);
    let has_password_ref = is_non_empty(&entry.password_ref);
    let has_private_key = is_non_empty(&entry.private_key);
    let auth_count = [has_password || has_password_ref, has_private_key]
        .iter()
        .filter(|item| **item)
        .count();
    if auth_count == 0 {
        return Err(AppError::new(format!(
            "ssh-config.json 第 {} 项必须配置 password、passwordRef 或 privateKey 其中之一",
            index + 1
        )));
    }
    if auth_count > 1 {
        return Err(AppError::new(format!(
            "ssh-config.json 第 {} 项同时配置了多个认证方式，只允许保留一种",
            index + 1
        )));
    }
    if entry
        .password_ref
        .as_ref()
        .is_some_and(|value| value.trim().is_empty())
    {
        return Err(AppError::new(format!(
            "ssh-config.json 第 {} 项的 passwordRef 必须是非空字符串",
            index + 1
        )));
    }
    Ok(NormalizedAuth {
        password: entry.password.clone().filter(|_| has_password),
        password_ref: entry.password_ref.clone().filter(|_| has_password_ref),
        private_key: entry.private_key.clone().filter(|_| has_private_key),
    })
}

fn validate_optional_refs(entry: &RawConnection, index: usize, name: &str) -> AppResult<()> {
    for (value, field_name) in [
        (&entry.passphrase, "passphrase"),
        (&entry.socks_proxy, "socksProxy"),
        (&entry.jump_host, "jumpHost"),
    ] {
        if value.as_ref().is_some_and(|item| item.trim().is_empty()) {
            return Err(AppError::new(format!(
                "ssh-config.json 第 {} 项的 {} 必须是非空字符串",
                index + 1,
                field_name
            )));
        }
    }
    if matches!(
        entry.jump_host.as_deref().map(str::trim),
        Some(value) if value == name
    ) {
        return Err(AppError::new(format!(
            "ssh-config.json 第 {} 项的 jumpHost 不能指向自身",
            index + 1
        )));
    }
    for (value, field_name) in [
        (&entry.sudo_password_ref, "sudoPasswordRef"),
        (&entry.su_password_ref, "suPasswordRef"),
    ] {
        if value.as_ref().is_some_and(|item| item.trim().is_empty()) {
            return Err(AppError::new(format!(
                "ssh-config.json 第 {} 项的 {} 必须是非空字符串",
                index + 1,
                field_name
            )));
        }
    }
    Ok(())
}

fn normalize_privilege(entry: &RawConnection, index: usize) -> AppResult<NormalizedPrivilege> {
    let non_blank = |value: &Option<String>| value.clone().filter(|item| !item.trim().is_empty());
    Ok(NormalizedPrivilege {
        enabled: entry.privilege_enabled.unwrap_or(false),
        sudo_user: normalize_privilege_user(entry.sudo_user.clone(), "root", "sudoUser", index)?,
        sudo_password: non_blank(&entry.sudo_password),
        sudo_password_ref: entry.sudo_password_ref.clone(),
        su_user: normalize_privilege_user(entry.su_user.clone(), "root", "suUser", index)?,
        su_password: non_blank(&entry.su_password),
        su_password_ref: entry.su_password_ref.clone(),
    })
}

fn normalize_connections(parsed: Vec<RawConnection>) -> AppResult<Vec<Connection>> {
    if parsed.is_empty() {
        return Err(AppError::new("ssh-config.json 不能为空"));
    }
    let configs: Vec<Connection> = parsed
        .into_iter()
        .enumerate()
        .map(|(index, item)| normalize_entry(item, index))
        .collect::<AppResult<Vec<_>>>()?;
    let mut seen = HashSet::new();
    for config in &configs {
        if !seen.insert(config.name.clone()) {
            return Err(AppError::new(format!(
                "ssh-config.json 存在重复的连接名: {}",
                config.name
            )));
        }
    }
    validate_jump_hosts(&configs)?;
    Ok(configs)
}

pub(crate) fn load_config(config_path: &Path) -> AppResult<Vec<Connection>> {
    let raw = fs::read_to_string(config_path)?;
    let parsed: Vec<RawConnection> = serde_json::from_str(&raw)
        .map_err(|error| AppError::new(format!("ssh-config.json 解析失败: {}", error)))?;
    normalize_connections(parsed)
}

pub(crate) fn load_config_for_connection(
    config_path: &Path,
    connection_name: &str,
) -> AppResult<Vec<Connection>> {
    let mut configs = load_config(config_path)?;
    let _ = find_connection(&configs, connection_name)?;
    resolve_password_ref_for_connection(config_path, &mut configs, connection_name)?;
    resolve_jump_password_refs(config_path, &mut configs, connection_name)?;
    validate_jump_hosts(&configs)?;
    Ok(configs)
}

pub(crate) fn load_config_for_execute(
    config_path: &Path,
    connection_name: &str,
    privilege: Option<PrivilegeMode>,
) -> AppResult<Vec<Connection>> {
    let mut configs = load_config_for_connection(config_path, connection_name)?;
    if let Some(mode) = privilege {
        resolve_privilege_credentials(config_path, &mut configs, connection_name, mode)?;
    }
    Ok(configs)
}

pub(crate) fn ensure_privilege_enabled(config_path: &Path, connection_name: &str) -> AppResult<()> {
    let configs = load_config(config_path)?;
    let connection = find_connection(&configs, connection_name)?;
    if !connection.privilege_enabled {
        return Err(AppError::new(format!(
            "连接 {} 未开启 privilegeEnabled，拒绝提权执行",
            connection_name
        )));
    }
    Ok(())
}

pub(crate) fn validate_jump_hosts(configs: &[Connection]) -> AppResult<()> {
    for connection in configs {
        let Some(jump_name) = connection.jump_host.as_deref() else {
            continue;
        };
        let jump = find_connection(configs, jump_name)?;
        if jump.jump_host.is_some() {
            return Err(AppError::new(format!(
                "连接 {} 的 jumpHost {} 不能再配置 jumpHost，当前仅支持单级跳板机",
                connection.name, jump_name
            )));
        }
    }
    Ok(())
}

#[derive(Debug, Serialize, Deserialize, Default)]
struct SecretsFile {
    version: u8,
    items: HashMap<String, SecretItem>,
}

#[derive(Debug, Serialize, Deserialize)]
struct SecretItem {
    nonce: String,
    ciphertext: String,
}

fn config_dir(config_path: &Path) -> AppResult<PathBuf> {
    let absolute = path_absolute(config_path)?;
    absolute
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| AppError::new("配置路径缺少父目录"))
}

fn secret_key_path(config_path: &Path) -> AppResult<PathBuf> {
    Ok(config_dir(config_path)?.join(SECRET_KEY_FILE))
}

fn secrets_path(config_path: &Path) -> AppResult<PathBuf> {
    Ok(config_dir(config_path)?.join(SECRETS_FILE))
}

struct MigrationLock {
    file: File,
}

impl MigrationLock {
    fn acquire(config_path: &Path) -> AppResult<Self> {
        let path = config_dir(config_path)?.join(MIGRATION_LOCK_FILE);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .open(&path)?;
        lock_file_exclusive(&file)?;
        Ok(Self { file })
    }
}

impl Drop for MigrationLock {
    fn drop(&mut self) {
        let _ = unlock_file(&self.file);
    }
}

#[cfg(unix)]
pub(crate) fn lock_file_exclusive(file: &File) -> AppResult<()> {
    let fd = std::os::fd::AsRawFd::as_raw_fd(file);
    let rc = unsafe { libc::flock(fd, libc::LOCK_EX) };
    if rc == 0 {
        Ok(())
    } else {
        Err(AppError::new(format!(
            "获取本地文件锁失败: {}",
            std::io::Error::last_os_error()
        )))
    }
}

#[cfg(unix)]
pub(crate) fn unlock_file(file: &File) -> AppResult<()> {
    let fd = std::os::fd::AsRawFd::as_raw_fd(file);
    let rc = unsafe { libc::flock(fd, libc::LOCK_UN) };
    if rc == 0 {
        Ok(())
    } else {
        Err(AppError::new(format!(
            "释放本地文件锁失败: {}",
            std::io::Error::last_os_error()
        )))
    }
}

#[cfg(not(unix))]
pub(crate) fn lock_file_exclusive(_file: &File) -> AppResult<()> {
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn unlock_file(_file: &File) -> AppResult<()> {
    Ok(())
}

fn load_or_create_secret_key(config_path: &Path) -> AppResult<[u8; 32]> {
    let path = secret_key_path(config_path)?;
    if path.exists() {
        let encoded = fs::read_to_string(&path)?;
        let bytes = BASE64_STANDARD
            .decode(encoded.trim())
            .map_err(|error| AppError::new(format!("读取本地密码密钥失败: {}", error)))?;
        let key: [u8; 32] = bytes
            .try_into()
            .map_err(|_| AppError::new("本地密码密钥长度非法"))?;
        return Ok(key);
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut key = [0_u8; 32];
    OsRng.fill_bytes(&mut key);
    write_private_file(&path, BASE64_STANDARD.encode(key).as_bytes())?;
    Ok(key)
}

fn load_local_secret_key(config_path: &Path) -> AppResult<[u8; 32]> {
    let path = secret_key_path(config_path)?;
    let encoded = fs::read_to_string(&path).map_err(|error| {
        AppError::new(format!(
            "读取本地密码密钥失败: {}，{}",
            path.display(),
            error
        ))
    })?;
    let bytes = BASE64_STANDARD
        .decode(encoded.trim())
        .map_err(|error| AppError::new(format!("读取本地密码密钥失败: {}", error)))?;
    bytes
        .try_into()
        .map_err(|_| AppError::new("本地密码密钥长度非法"))
}

fn load_secrets(config_path: &Path) -> AppResult<SecretsFile> {
    let path = secrets_path(config_path)?;
    if !path.exists() {
        return Ok(SecretsFile {
            version: SECRETS_VERSION,
            items: HashMap::new(),
        });
    }
    let raw = fs::read_to_string(&path)?;
    let secrets: SecretsFile = serde_json::from_str(&raw)
        .map_err(|error| AppError::new(format!("secrets.json 解析失败: {}", error)))?;
    if secrets.version != SECRETS_VERSION {
        return Err(AppError::new("secrets.json 版本不支持"));
    }
    Ok(secrets)
}

fn save_secrets(config_path: &Path, secrets: &SecretsFile) -> AppResult<()> {
    let path = secrets_path(config_path)?;
    let raw = serde_json::to_vec_pretty(secrets)?;
    write_private_file(&path, &raw)
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    #[link_name = "ReplaceFileW"]
    fn replace_file_w(
        replaced_file_name: *const u16,
        replacement_file_name: *const u16,
        backup_file_name: *const u16,
        replace_flags: u32,
        exclude: *mut std::ffi::c_void,
        reserved: *mut std::ffi::c_void,
    ) -> i32;
}

#[cfg(unix)]
fn replace_file(temp: &Path, destination: &Path) -> AppResult<()> {
    fs::rename(temp, destination)?;
    Ok(())
}

#[cfg(windows)]
fn replace_file(temp: &Path, destination: &Path) -> AppResult<()> {
    if !destination.exists() {
        fs::rename(temp, destination)?;
        return Ok(());
    }
    let destination_wide: Vec<u16> = destination
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect();
    let temp_wide: Vec<u16> = temp.as_os_str().encode_wide().chain(Some(0)).collect();
    // ReplaceFileW 在目标存在时原子替换，避免 remove + rename 留下无目标文件的崩溃窗口。
    // SAFETY: 两个路径均编码为以 NUL 结尾的 UTF-16，并在调用期间保持存活。
    let replaced = unsafe {
        replace_file_w(
            destination_wide.as_ptr(),
            temp_wide.as_ptr(),
            std::ptr::null(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if replaced == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}
fn write_private_file(path: &Path, bytes: &[u8]) -> AppResult<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes)?;
    #[cfg(unix)]
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    replace_file(&tmp, path)?;
    Ok(())
}

fn encrypted_secret_item(key: &[u8; 32], password: &str) -> AppResult<SecretItem> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let mut nonce_bytes = [0_u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), password.as_bytes())
        .map_err(|_| AppError::new("加密密码失败"))?;
    Ok(SecretItem {
        nonce: BASE64_STANDARD.encode(nonce_bytes),
        ciphertext: BASE64_STANDARD.encode(ciphertext),
    })
}

fn decrypt_password(config_path: &Path, password_ref: &str) -> AppResult<String> {
    let key = load_local_secret_key(config_path)?;
    let secrets = load_secrets(config_path)?;
    let item = secrets.items.get(password_ref).ok_or_else(|| {
        AppError::new(format!(
            "未找到 passwordRef 对应的本地密码: {}",
            password_ref
        ))
    })?;
    let nonce = BASE64_STANDARD
        .decode(&item.nonce)
        .map_err(|error| AppError::new(format!("本地密码 nonce 非法: {}", error)))?;
    if nonce.len() != 12 {
        return Err(AppError::new("本地密码 nonce 长度非法"));
    }
    let ciphertext = BASE64_STANDARD
        .decode(&item.ciphertext)
        .map_err(|error| AppError::new(format!("本地密码密文非法: {}", error)))?;
    let plaintext = ChaCha20Poly1305::new(Key::from_slice(&key))
        .decrypt(Nonce::from_slice(&nonce), ciphertext.as_ref())
        .map_err(|_| AppError::new(format!("解密本地密码失败: {}", password_ref)))?;
    String::from_utf8(plaintext)
        .map_err(|error| AppError::new(format!("本地密码编码非法: {}", error)))
}

// 编辑器生成密码引用时使用同一前缀；由后端下发给页面，避免页面硬编码引用协议。
pub(crate) fn ref_head() -> &'static str {
    PASSWORD_REF_PREFIX
}

// 编辑器提交的凭据更新：连接名 + 明文草稿 + 凭据类型（login / sudo / su）。
pub(crate) struct EditorSecretUpdate {
    pub(crate) name: String,
    pub(crate) value: String,
    pub(crate) kind: String,
}

// 按凭据类型取连接上的引用字段；未知类型直接拒绝。
fn credential_ref<'a>(config: &'a Connection, kind: &str) -> AppResult<Option<&'a str>> {
    Ok(match kind {
        "sudo" => config.sudo_password_ref.as_deref(),
        "su" => config.su_password_ref.as_deref(),
        "login" => config.password_ref.as_deref(),
        other => return Err(AppError::new(format!("不支持的凭据类型: {}", other))),
    })
}

// 缺少引用时说明该类型在执行层的实际行为，避免页面只显示“未配置”。
fn missing_ref_message(kind: &str, name: &str) -> String {
    match kind {
        "sudo" => format!(
            "连接 {} 未单独配置 sudo 密码，执行 --sudo 时复用 SSH 密码",
            name
        ),
        "su" => format!("连接 {} 未配置 su 密码引用", name),
        _ => format!("连接 {} 未配置 passwordRef", name),
    }
}

impl EditorSecretUpdate {
    // 登录密码用于 SSH 认证，提权凭据不参与测试连接。
    fn is_login(&self) -> bool {
        self.kind == "login"
    }

    // 取本次更新要写入的引用字段，缺引用时返回带类型的说明。
    fn password_ref<'a>(&self, config: &'a Connection) -> AppResult<&'a str> {
        credential_ref(config, &self.kind)?
            .ok_or_else(|| AppError::new(missing_ref_message(&self.kind, &self.name)))
    }
}

// 旧调用方与测试按 (连接名, 明文) 构造，默认视为登录密码。
impl From<(String, String)> for EditorSecretUpdate {
    fn from((name, value): (String, String)) -> Self {
        Self {
            name,
            value,
            kind: "login".to_string(),
        }
    }
}

pub(crate) fn read_ref_value(config_path: &Path, name: &str, kind: &str) -> AppResult<String> {
    let configs = load_config(config_path)?;
    let config = configs
        .iter()
        .find(|item| item.name == name)
        .ok_or_else(|| AppError::new(format!("未找到连接配置: {}", name)))?;
    let password_ref = credential_ref(config, kind)?
        .ok_or_else(|| AppError::new(missing_ref_message(kind, name)))?;
    decrypt_password(config_path, password_ref)
}

pub(crate) fn resolve_password_ref_for_connection(
    config_path: &Path,
    configs: &mut [Connection],
    connection_name: &str,
) -> AppResult<()> {
    let config = configs
        .iter_mut()
        .find(|item| item.name == connection_name)
        .ok_or_else(|| AppError::new(format!("未找到连接配置: {}", connection_name)))?;
    if config.password.is_none() {
        if let Some(password_ref) = config.password_ref.as_deref() {
            config.password = Some(decrypt_password(config_path, password_ref)?);
        }
    }
    Ok(())
}

pub(crate) fn resolve_jump_password_refs(
    config_path: &Path,
    configs: &mut [Connection],
    connection_name: &str,
) -> AppResult<()> {
    let jump_name = find_connection(configs, connection_name)?.jump_host.clone();
    if let Some(jump_name) = jump_name {
        resolve_password_ref_for_connection(config_path, configs, &jump_name)?;
    }
    Ok(())
}

pub(crate) fn resolve_privilege_credentials(
    config_path: &Path,
    configs: &mut [Connection],
    connection_name: &str,
    mode: PrivilegeMode,
) -> AppResult<()> {
    let connection = configs
        .iter_mut()
        .find(|item| item.name == connection_name)
        .ok_or_else(|| AppError::new(format!("未找到连接配置: {}", connection_name)))?;
    if !connection.privilege_enabled {
        return Err(AppError::new(format!(
            "连接 {} 未开启 privilegeEnabled，拒绝提权执行",
            connection_name
        )));
    }
    match mode {
        PrivilegeMode::Sudo => {
            if connection.sudo_password.is_none() {
                connection.sudo_password = match connection.sudo_password_ref.as_deref() {
                    Some(password_ref) => Some(decrypt_password(config_path, password_ref)?),
                    None => connection.password.clone(),
                };
            }
            // 无可复用密码时由执行层使用 sudo -n，让远端策略决定是否允许免密提权。
        }
        PrivilegeMode::Su => {
            if connection.su_password.is_none() {
                if let Some(password_ref) = connection.su_password_ref.as_deref() {
                    connection.su_password = Some(decrypt_password(config_path, password_ref)?);
                }
            }
            if connection.su_password.is_none() {
                return Err(AppError::new(format!(
                    "连接 {} 缺少 suPassword 或 suPasswordRef",
                    connection_name
                )));
            }
        }
    }
    Ok(())
}

pub(crate) fn prepare_privilege_config(
    config_path: &Path,
    connection_name: &str,
    mode: PrivilegeMode,
) -> AppResult<()> {
    let fields = credential_fields(mode);
    let default_ref = format!(
        "{}{}{}",
        PASSWORD_REF_PREFIX, connection_name, fields.reference_suffix
    );
    let _ = migrate_plain_credential_for_connection(
        config_path,
        connection_name,
        fields.password,
        fields.password_ref,
        &default_ref,
    )?;
    Ok(())
}

fn password_ref_for(connection_name: &str) -> String {
    format!("{}{}", PASSWORD_REF_PREFIX, connection_name)
}

// 只修改调用方提供的内存对象；锁和文件提交由各自事务边界负责。
fn migrate_credential_in_memory(
    object: &mut serde_json::Map<String, serde_json::Value>,
    password_field: &str,
    password_ref_field: &str,
    default_password_ref: &str,
    key: &[u8; 32],
    secrets: &mut SecretsFile,
) -> AppResult<bool> {
    let Some(password) = object
        .get(password_field)
        .and_then(|item| item.as_str())
        .filter(|item| !item.trim().is_empty())
        .map(ToString::to_string)
    else {
        return Ok(false);
    };
    let password_ref = object
        .get(password_ref_field)
        .and_then(|item| item.as_str())
        .filter(|item| !item.trim().is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| default_password_ref.to_string());
    secrets
        .items
        .insert(password_ref.clone(), encrypted_secret_item(key, &password)?);
    object.insert(
        password_field.to_string(),
        serde_json::Value::String(String::new()),
    );
    object.insert(
        password_ref_field.to_string(),
        serde_json::Value::String(password_ref),
    );
    Ok(true)
}

fn migrate_plain_credential_for_connection(
    config_path: &Path,
    connection_name: &str,
    password_field: &str,
    password_ref_field: &str,
    default_password_ref: &str,
) -> AppResult<bool> {
    let _lock = MigrationLock::acquire(config_path)?;
    let raw = fs::read_to_string(config_path)?;
    let mut values: Vec<serde_json::Value> = serde_json::from_str(&raw)
        .map_err(|error| AppError::new(format!("ssh-config.json 解析失败: {}", error)))?;
    let mut target_index = None;
    for (index, value) in values.iter().enumerate() {
        let object = value.as_object().ok_or_else(|| {
            AppError::new(format!("ssh-config.json 第 {} 项必须是对象", index + 1))
        })?;
        if object.get("name").and_then(|item| item.as_str()) == Some(connection_name) {
            target_index = Some(index);
            break;
        }
    }
    let Some(target_index) = target_index else {
        return Ok(false);
    };
    let has_password = values[target_index]
        .as_object()
        .and_then(|object| object.get(password_field))
        .and_then(|item| item.as_str())
        .is_some_and(|item| !item.trim().is_empty());
    if !has_password {
        return Ok(false);
    }

    let key = load_or_create_secret_key(config_path)?;
    let mut secrets = load_secrets(config_path)?;
    let migrated = migrate_credential_in_memory(
        values[target_index].as_object_mut().expect("已校验为对象"),
        password_field,
        password_ref_field,
        default_password_ref,
        &key,
        &mut secrets,
    )?;
    if migrated {
        save_secrets(config_path, &secrets)?;
        write_config_values(config_path, &values)?;
    }
    Ok(migrated)
}

fn migrate_plain_password_for_connection(
    config_path: &Path,
    connection_name: &str,
) -> AppResult<bool> {
    migrate_plain_credential_for_connection(
        config_path,
        connection_name,
        "password",
        "passwordRef",
        &password_ref_for(connection_name),
    )
}

fn write_config_values(config_path: &Path, values: &[serde_json::Value]) -> AppResult<()> {
    let raw = serde_json::to_vec_pretty(values)?;
    let tmp = config_path.with_extension("tmp");
    fs::write(&tmp, raw)?;
    replace_file(&tmp, config_path)?;
    Ok(())
}

pub(crate) fn prepare_editor_config(config_path: &Path) -> AppResult<()> {
    let _lock = MigrationLock::acquire(config_path)?;
    editor_transaction::recover_locked(config_path, &secrets_path(config_path)?)?;
    let raw = fs::read_to_string(config_path)?;
    let mut values: Vec<serde_json::Value> = serde_json::from_str(&raw)
        .map_err(|error| AppError::new(format!("ssh-config.json 解析失败: {}", error)))?;
    let requires_migration = values.iter().any(|value| {
        value.as_object().is_some_and(|object| {
            ["password", "sudoPassword", "suPassword"]
                .iter()
                .any(|field| {
                    object
                        .get(*field)
                        .and_then(|value| value.as_str())
                        .is_some_and(|value| !value.trim().is_empty())
                })
        })
    });
    if !requires_migration {
        let parsed: Vec<RawConnection> = serde_json::from_value(serde_json::Value::Array(values))?;
        let _ = normalize_connections(parsed)?;
        return Ok(());
    }

    let key = load_or_create_secret_key(config_path)?;
    let mut secrets = load_secrets(config_path)?;
    for (index, value) in values.iter_mut().enumerate() {
        let object = value.as_object_mut().ok_or_else(|| {
            AppError::new(format!("ssh-config.json 第 {} 项必须是对象", index + 1))
        })?;
        let name = object
            .get("name")
            .and_then(|value| value.as_str())
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| AppError::new(format!("ssh-config.json 第 {} 项缺少 name", index + 1)))?
            .to_string();
        migrate_credential_in_memory(
            object,
            "password",
            "passwordRef",
            &password_ref_for(&name),
            &key,
            &mut secrets,
        )?;
        for mode in [PrivilegeMode::Sudo, PrivilegeMode::Su] {
            let fields = credential_fields(mode);
            let default_ref = format!("{}{}{}", PASSWORD_REF_PREFIX, name, fields.reference_suffix);
            migrate_credential_in_memory(
                object,
                fields.password,
                fields.password_ref,
                &default_ref,
                &key,
                &mut secrets,
            )?;
        }
    }
    let parsed: Vec<RawConnection> =
        serde_json::from_value(serde_json::Value::Array(values.clone()))?;
    let _ = normalize_connections(parsed)?;
    editor_transaction::commit(
        config_path,
        &serde_json::to_vec_pretty(&values)?,
        &secrets_path(config_path)?,
        &serde_json::to_vec_pretty(&secrets)?,
    )
}

pub(crate) struct EditorConfigDocument {
    pub(crate) connections: serde_json::Value,
    pub(crate) hash: String,
}

pub(crate) fn read_editor_config(config_path: &Path) -> AppResult<EditorConfigDocument> {
    let _lock = MigrationLock::acquire(config_path)?;
    editor_transaction::recover_locked(config_path, &secrets_path(config_path)?)?;
    let raw = fs::read(config_path)?;
    let parsed: Vec<RawConnection> = serde_json::from_slice(&raw)
        .map_err(|error| AppError::new(format!("ssh-config.json 解析失败: {}", error)))?;
    let _ = normalize_connections(parsed)?;
    let mut connections: serde_json::Value = serde_json::from_slice(&raw)
        .map_err(|error| AppError::new(format!("ssh-config.json 解析失败: {}", error)))?;
    let items = connections
        .as_array_mut()
        .ok_or_else(|| AppError::new("ssh-config.json 根节点必须是数组"))?;
    for item in items {
        let object = item
            .as_object_mut()
            .ok_or_else(|| AppError::new("ssh-config.json 连接项必须是对象"))?;
        object.remove("password");
        object.remove("sudoPassword");
        object.remove("suPassword");
    }
    Ok(EditorConfigDocument {
        connections,
        hash: hash_bytes(&raw),
    })
}

#[derive(Debug)]
pub(crate) enum SaveEditorError {
    Conflict,
    App(AppError),
}

impl std::fmt::Display for SaveEditorError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Conflict => formatter.write_str("配置文件已被其他进程修改，请重新载入后再保存"),
            Self::App(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for SaveEditorError {}

impl From<AppError> for SaveEditorError {
    fn from(error: AppError) -> Self {
        Self::App(error)
    }
}

impl From<std::io::Error> for SaveEditorError {
    fn from(error: std::io::Error) -> Self {
        Self::App(error.into())
    }
}

impl From<serde_json::Error> for SaveEditorError {
    fn from(error: serde_json::Error) -> Self {
        Self::App(error.into())
    }
}

fn validate_editor_connections(
    connections: &serde_json::Value,
) -> AppResult<(Vec<Connection>, HashMap<String, usize>)> {
    let values = connections
        .as_array()
        .ok_or_else(|| AppError::new("配置根节点必须是非空数组"))?;
    for (index, value) in values.iter().enumerate() {
        let object = value
            .as_object()
            .ok_or_else(|| AppError::new(format!("第 {} 个连接必须是对象", index + 1)))?;
        for field in ["password", "sudoPassword", "suPassword"] {
            if object.contains_key(field) {
                return Err(AppError::new(format!(
                    "编辑器配置不得包含明文字段 {}",
                    field
                )));
            }
        }
    }

    let parsed: Vec<RawConnection> = serde_json::from_value(connections.clone())
        .map_err(|error| AppError::new(format!("配置校验失败: {}", error)))?;
    let normalized = normalize_connections(parsed)?;
    let mut reference_counts: HashMap<String, usize> = HashMap::new();
    for connection in &normalized {
        for password_ref in [
            connection.password_ref.as_deref(),
            connection.sudo_password_ref.as_deref(),
            connection.su_password_ref.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            *reference_counts
                .entry(password_ref.to_string())
                .or_default() += 1;
        }
    }
    Ok((normalized, reference_counts))
}

// 测试只在内存中使用草稿；未提供临时密码时复用已保存的密钥库引用。
pub(crate) fn prepare_editor_test_connections(
    config_path: &Path,
    connections: &serde_json::Value,
    connection_name: &str,
    updates: &[EditorSecretUpdate],
) -> AppResult<Vec<Connection>> {
    let (mut configs, _) = validate_editor_connections(connections)?;
    let target = find_connection(&configs, connection_name)?;
    let jump_name = target.jump_host.clone();
    let target_name = target.name.clone();
    let mut updated = HashSet::new();
    for update in updates {
        // 测试连接只认证 SSH，提权凭据不参与建连。
        if !update.is_login() {
            continue;
        }
        let name = update.name.as_str();
        if name != target_name.as_str() && jump_name.as_deref() != Some(name) {
            return Err(AppError::new("临时密码只能用于当前连接或跳板机"));
        }
        if update.value.is_empty() || !updated.insert(name) {
            return Err(AppError::new("临时密码不能为空或重复"));
        }
        let config = configs
            .iter_mut()
            .find(|item| item.name == name)
            .ok_or_else(|| AppError::new(format!("未找到连接配置: {}", name)))?;
        if config.password_ref.is_none() {
            return Err(AppError::new(format!("连接 {} 未配置密码引用", name)));
        }
        config.password = Some(update.value.clone());
    }
    resolve_password_ref_for_connection(config_path, &mut configs, connection_name)?;
    resolve_jump_password_refs(config_path, &mut configs, connection_name)?;
    Ok(configs)
}

fn prepare_password_updates(
    config_path: &Path,
    configs: &[Connection],
    reference_counts: &HashMap<String, usize>,
    updates: &[EditorSecretUpdate],
) -> AppResult<SecretsFile> {
    let mut prepared_updates = Vec::with_capacity(updates.len());
    let mut updated_references = HashSet::new();
    for update in updates {
        let name = update.name.as_str();
        if update.value.is_empty() {
            return Err(AppError::new(format!("连接 {} 的新密码不能为空", name)));
        }
        let config = configs
            .iter()
            .find(|item| item.name == name)
            .ok_or_else(|| AppError::new(format!("未找到连接配置: {}", name)))?;
        let password_ref = update.password_ref(config)?;
        if reference_counts
            .get(password_ref)
            .copied()
            .unwrap_or_default()
            > 1
        {
            return Err(AppError::new(format!(
                "密码引用 {} 被多个字段共享，拒绝通过编辑器替换",
                password_ref
            )));
        }
        if !updated_references.insert(password_ref.to_string()) {
            return Err(AppError::new(format!(
                "密码引用 {} 在同一次保存中重复更新",
                password_ref
            )));
        }
        prepared_updates.push((password_ref.to_string(), update.value.as_str()));
    }

    let mut secrets = load_secrets(config_path)?;
    for password_ref in reference_counts.keys() {
        if !secrets.items.contains_key(password_ref) && !updated_references.contains(password_ref) {
            return Err(AppError::new(format!(
                "密码引用 {} 在 secrets.json 中不存在",
                password_ref
            )));
        }
    }
    if !prepared_updates.is_empty() {
        let key = load_or_create_secret_key(config_path)?;
        for (password_ref, password) in prepared_updates {
            secrets
                .items
                .insert(password_ref, encrypted_secret_item(&key, password)?);
        }
    }
    Ok(secrets)
}

pub(crate) fn save_editor_config(
    config_path: &Path,
    connections: serde_json::Value,
    expected_hash: &str,
    updates: &[EditorSecretUpdate],
) -> Result<String, SaveEditorError> {
    let _lock = MigrationLock::acquire(config_path)?;
    editor_transaction::recover_locked(config_path, &secrets_path(config_path)?)?;
    let current_hash = hash_file(config_path)?;
    if current_hash != expected_hash {
        return Err(SaveEditorError::Conflict);
    }
    let values = connections
        .as_array()
        .ok_or_else(|| AppError::new("配置根节点必须是非空数组"))?;
    let (normalized, reference_counts) = validate_editor_connections(&connections)?;
    let secrets = prepare_password_updates(
        config_path,
        &normalized,
        &reference_counts,
        updates,
    )?;

    if updates.is_empty() {
        write_config_values(config_path, values)?;
    } else {
        let config_bytes = serde_json::to_vec_pretty(values)?;
        let secret_bytes = serde_json::to_vec_pretty(&secrets)?;
        editor_transaction::commit(
            config_path,
            &config_bytes,
            &secrets_path(config_path)?,
            &secret_bytes,
        )?;
    }
    Ok(hash_file(config_path)?)
}

pub(crate) fn prepare_connection_config(
    config_path: &Path,
    connection_name: &str,
) -> AppResult<()> {
    let _ = migrate_plain_password_for_connection(config_path, connection_name)?;
    Ok(())
}

fn hash_file(path: &Path) -> AppResult<String> {
    Ok(hash_bytes(&fs::read(path)?))
}

fn hash_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

// 文件被原子替换时，长度、修改时间都可能不变。Unix 同时核对文件身份和状态变更时间。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileVersion {
    modified: SystemTime,
    len: u64,
    #[cfg(unix)]
    identity: (u64, u64, i64, i64),
    #[cfg(windows)]
    created: SystemTime,
}

impl FileVersion {
    pub(crate) fn read(path: &Path) -> std::io::Result<Self> {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        let metadata = fs::metadata(path)?;
        Ok(Self {
            modified: metadata.modified()?,
            len: metadata.len(),
            #[cfg(unix)]
            identity: (metadata.dev(), metadata.ino(), metadata.ctime(), metadata.ctime_nsec()),
            #[cfg(windows)]
            created: metadata.created()?,
        })
    }

    fn optional(path: &Path) -> AppResult<Option<Self>> {
        match Self::read(path) {
            Ok(version) => Ok(Some(version)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConfigSnapshot {
    versions: [Option<FileVersion>; 3],
    pub(crate) hash: String,
    // 编辑器可只更新密文，配置和引用名都不变。文件不存在也属于独立状态。
    secrets: Option<String>,
    secret_key: Option<String>,
}

impl ConfigSnapshot {
    fn versions(path: &Path) -> AppResult<[Option<FileVersion>; 3]> {
        Ok([
            Some(FileVersion::read(path)?),
            FileVersion::optional(&secrets_path(path)?)?,
            FileVersion::optional(&secret_key_path(path)?)?,
        ])
    }

    pub(crate) fn read(path: &Path) -> AppResult<Self> {
        let versions = Self::versions(path)?;
        let snapshot = Self {
            versions,
            hash: hash_file(path)?,
            secrets: optional_file_hash(&secrets_path(path)?)?,
            secret_key: optional_file_hash(&secret_key_path(path)?)?,
        };
        if versions != Self::versions(path)? {
            return Err(AppError::new("读取期间 SSH 配置或凭据发生变化，请重试"));
        }
        Ok(snapshot)
    }

    pub(crate) fn same_content(&self, other: &Self) -> bool {
        self.hash == other.hash && self.secrets == other.secrets && self.secret_key == other.secret_key
    }

    pub(crate) fn metadata_matches(&self, path: &Path) -> AppResult<bool> {
        if self.versions != Self::versions(path)? {
            return Ok(false);
        }
        // Windows 的标准库元数据缺少 Unix ctime，时间戳被还原时仍需校验内容。
        #[cfg(windows)]
        return Ok(self.same_content(&Self::read(path)?));
        #[cfg(not(windows))]
        Ok(true)
    }
}

fn optional_file_hash(path: &Path) -> AppResult<Option<String>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(hash_bytes(&bytes))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn find_connection<'a>(
    configs: &'a [Connection],
    connection_name: &str,
) -> AppResult<&'a Connection> {
    configs
        .iter()
        .find(|item| item.name == connection_name)
        .ok_or_else(|| AppError::new(format!("未找到连接配置: {}", connection_name)))
}

pub(crate) fn path_absolute(path: &Path) -> AppResult<PathBuf> {
    path_absolute_from(path, &env::current_dir()?)
}

pub(crate) fn path_absolute_from(path: &Path, base_cwd: &Path) -> AppResult<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(base_cwd.join(path))
    }
}

pub(crate) fn canonical_or_absolute(path: PathBuf) -> PathBuf {
    path.canonicalize().unwrap_or(path)
}

pub(crate) fn validate_patterns_only(connection: &Connection, command: &str) -> AppResult<()> {
    check_patterns(&connection.command_whitelist, &connection.command_blacklist, command)
}

pub(crate) fn validate_command(connection: &Connection, command: &str) -> AppResult<()> {
    validate_patterns_only(connection, command)?;
    crate::policy::preview(&connection.blocked_commands, connection.check_scripts, command)?;
    Ok(())
}

pub(crate) fn validate_patterns(whitelist: &[String], blacklist: &[String], command: &str) -> AppResult<()> {
    let allow = ensure_regex_array(Some(whitelist.to_vec()), "commandWhitelist", 0)?;
    let deny = ensure_regex_array(Some(blacklist.to_vec()), "commandBlacklist", 0)?;
    check_patterns(&allow, &deny, command)
}

fn check_patterns(allow: &[PatternRule], deny: &[PatternRule], command: &str) -> AppResult<()> {
    if deny.iter().any(|item| item.regex.is_match(command)) {
        return Err(AppError::new("命令命中黑名单，拒绝执行"));
    }
    if !allow.is_empty() && !allow.iter().any(|item| item.regex.is_match(command)) {
        return Err(AppError::new("命令未命中白名单，拒绝执行"));
    }
    Ok(())
}

// 伪终端开关：命令行显式指定优先，其次连接配置，默认不分配。
pub(crate) fn resolve_pty(connection: &Connection, override_pty: Option<bool>) -> bool {
    override_pty.or(connection.pty).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::write_config;
    use std::time::Duration;

    // 输出上限默认走 64MB；显式配置生效；写 0 没有意义，必须报错而不是静默截断一切输出。
    #[test]
    fn max_output_bytes_defaults_and_rejects_zero() {
        let (_dir, path) =
            write_config(r#"[{"name":"a","host":"127.0.0.1","username":"u","password":"p"}]"#);
        assert_eq!(
            load_config(&path).unwrap()[0].max_output_bytes(),
            crate::exec::DEFAULT_MAX_OUTPUT_BYTES
        );

        let (_dir2, path2) = write_config(
            r#"[{"name":"a","host":"127.0.0.1","username":"u","password":"p","maxOutputBytes":1024}]"#,
        );
        assert_eq!(load_config(&path2).unwrap()[0].max_output_bytes(), 1024);

        let (_dir3, path3) = write_config(
            r#"[{"name":"a","host":"127.0.0.1","username":"u","password":"p","maxOutputBytes":0}]"#,
        );
        assert!(load_config(&path3).is_err());
    }

    #[test]
    fn editor_roundtrip_preserves_classification_and_credentials() {
        let (_dir, path) = write_config(
            r#"[{"name":"server","host":"host","username":"root","password":"secret","group":"华东\n生产","tags":["应用","上海"]}]"#,
        );
        prepare_editor_config(&path).unwrap();
        let mut document = read_editor_config(&path).unwrap();
        assert_eq!(document.connections[0]["group"], "华东\n生产");
        assert_eq!(
            document.connections[0]["tags"],
            serde_json::json!(["应用", "上海"])
        );
        document.connections[0]["host"] = serde_json::json!("new-host");
        save_editor_config(&path, document.connections.clone(), &document.hash, &[]).unwrap();
        document = read_editor_config(&path).unwrap();
        assert_eq!(document.connections[0]["group"], "华东\n生产");
        assert_eq!(
            load_config(&path).unwrap()[0].group.as_deref(),
            Some("华东\n生产")
        );
        document.connections[0]["group"] = serde_json::json!("测试环境");
        document.connections[0]["tags"] = serde_json::json!(["应用", "北京"]);
        save_editor_config(&path, document.connections, &document.hash, &[]).unwrap();
        let configs = load_config_for_connection(&path, "server").unwrap();
        assert_eq!(configs[0].group.as_deref(), Some("测试环境"));
        assert_eq!(configs[0].tags, ["应用", "北京"]);
        assert_eq!(configs[0].password.as_deref(), Some("secret"));
        let mut document = read_editor_config(&path).unwrap();
        document.connections[0]
            .as_object_mut()
            .unwrap()
            .remove("group");
        document.connections[0]
            .as_object_mut()
            .unwrap()
            .remove("tags");
        save_editor_config(&path, document.connections, &document.hash, &[]).unwrap();
        let configs = load_config(&path).unwrap();
        assert_eq!(configs[0].group, None);
        assert!(configs[0].tags.is_empty());
    }

    #[test]
    fn classification_is_optional_and_normalized() {
        let (_dir, path) = write_config(
            r#"[
          {"name":"old","host":"host","username":"root","password":"p"},
          {"name":"new","host":"host","username":"root","password":"p",
           "group":"  生产环境  ","tags":[" 应用 ","应用",""," 上海 ","app","App"]}
        ]"#,
        );
        let configs = load_config(&path).unwrap();
        assert_eq!(configs[0].group, None);
        assert!(configs[0].tags.is_empty());
        assert_eq!(configs[1].group.as_deref(), Some("生产环境"));
        assert_eq!(configs[1].tags, ["应用", "上海", "app", "App"]);
        for metadata in [r#""group":[]"#, r#""tags":"应用""#, r#""tags":[1]"#] {
            let raw = format!(
                r#"[{{"name":"a","host":"host","username":"root","password":"p",{metadata}}}]"#
            );
            let (_dir, path) = write_config(&raw);
            assert!(load_config(&path).is_err());
        }
    }
    #[test]
    fn load_config_validates_duplicate_names() {
        let (_dir, path) = write_config(
            r#"[
              {"name":"a","host":"127.0.0.1","username":"root","password":"p"},
              {"name":"a","host":"127.0.0.2","username":"root","password":"p"}
            ]"#,
        );
        let err = load_config(&path).unwrap_err();
        assert!(err.to_string().contains("重复的连接名"));
    }

    #[test]
    fn built_in_policy_composes_with_existing_patterns() {
        let raw = serde_json::from_str(r#"{
            "name":"a","host":"127.0.0.1","username":"user","privateKey":"unused",
            "blockedCommands":["rm"],"commandWhitelist":["^(grep|bash|echo) "],
            "commandBlacklist":["private"]
        }"#).unwrap();
        let connection = normalize_entry(raw, 0).unwrap();
        assert!(connection.check_scripts);
        assert!(validate_command(&connection, "grep rm log").is_ok());
        assert!(validate_patterns_only(&connection, "bash -c 'rm example'").is_ok());
        assert!(validate_patterns_only(&connection, "echo private").is_err());
        assert!(validate_patterns_only(&connection, "pwd").is_err());
        assert!(validate_command(&connection, "bash -c 'rm example'").is_err());
        assert!(validate_command(&connection, "echo private").is_err());
        assert!(validate_command(&connection, "pwd").is_err());
    }
    #[test]
    fn command_blacklist_blocks_matching_command() {
        let connection = normalize_entry(
            serde_json::from_str(
                r#"{"name":"a","host":"127.0.0.1","username":"root","password":"p","commandBlacklist":["(^|[;&|()\\s])rm(\\s|$)"]}"#,
            )
            .unwrap(),
            0,
        )
        .unwrap();
        assert!(validate_command(&connection, "rm -rf /tmp/a").is_err());
        assert!(validate_command(&connection, "pwd").is_ok());
    }

    #[test]
    fn load_config_rejects_agent_auth() {
        let (_dir, path) = write_config(
            r#"[
              {"name":"a","host":"127.0.0.1","username":"root","agent":"/tmp/agent.sock"}
            ]"#,
        );
        let err = load_config(&path).unwrap_err();
        assert!(err
            .to_string()
            .contains("password、passwordRef 或 privateKey"));
    }

    #[test]
    fn passive_password_migration_hides_plain_password() {
        let (_dir, path) = write_config(
            r#"[{"name":"server","host":"127.0.0.1","username":"root","password":"secret"}]"#,
        );
        assert!(migrate_plain_password_for_connection(&path, "server").unwrap());
        let raw = fs::read_to_string(&path).unwrap();
        assert!(!raw.contains("secret"));
        assert!(raw.contains(r#""password": """#));
        assert!(raw.contains(r#""passwordRef": "agentsshcli:server""#));
        let configs = load_config_for_connection(&path, "server").unwrap();
        let connection = find_connection(&configs, "server").unwrap();
        assert_eq!(connection.password.as_deref(), Some("secret"));
    }

    #[test]
    fn privilege_is_disabled_by_default_and_must_be_enabled() {
        let (_dir, path) = write_config(
            r#"[{"name":"server","host":"127.0.0.1","username":"user","password":"ssh-secret"}]"#,
        );
        let error =
            load_config_for_execute(&path, "server", Some(PrivilegeMode::Sudo)).unwrap_err();
        assert!(error.to_string().contains("未开启 privilegeEnabled"));

        let (_dir, path) = write_config(
            r#"[{"name":"server","host":"127.0.0.1","username":"user","password":"ssh-secret","privilegeEnabled":true}]"#,
        );
        let configs = load_config_for_execute(&path, "server", Some(PrivilegeMode::Sudo)).unwrap();
        let connection = find_connection(&configs, "server").unwrap();
        assert_eq!(connection.sudo_password.as_deref(), Some("ssh-secret"));
    }

    #[test]
    fn sudo_allows_private_key_login_without_a_password() {
        let (_dir, path) = write_config(
            r#"[{"name":"server","host":"127.0.0.1","username":"opc","privateKey":"/tmp/id","privilegeEnabled":true}]"#,
        );
        let configs = load_config_for_execute(&path, "server", Some(PrivilegeMode::Sudo)).unwrap();
        let connection = find_connection(&configs, "server").unwrap();
        assert!(connection.password.is_none());
        assert!(connection.sudo_password.is_none());
        // 免密 sudo 不放宽 su 的独立密码要求。
        assert!(load_config_for_execute(&path, "server", Some(PrivilegeMode::Su)).is_err());
    }

    #[test]
    fn privilege_credentials_migrate_to_isolated_secret_keys() {
        let (_dir, path) = write_config(
            r#"[{"name":"server","host":"127.0.0.1","username":"user","password":"ssh","privilegeEnabled":true,"sudoPassword":"sudo-secret","suPassword":"su-secret"}]"#,
        );
        assert!(migrate_plain_password_for_connection(&path, "server").unwrap());
        prepare_privilege_config(&path, "server", PrivilegeMode::Sudo).unwrap();
        prepare_privilege_config(&path, "server", PrivilegeMode::Su).unwrap();

        let raw = fs::read_to_string(&path).unwrap();
        assert!(!raw.contains("sudo-secret"));
        assert!(!raw.contains("su-secret"));
        assert!(raw.contains(r#""sudoPasswordRef": "agentsshcli:server:sudo""#));
        assert!(raw.contains(r#""suPasswordRef": "agentsshcli:server:su""#));

        let secrets = load_secrets(&path).unwrap();
        assert!(secrets.items.contains_key("agentsshcli:server"));
        assert!(secrets.items.contains_key("agentsshcli:server:sudo"));
        assert!(secrets.items.contains_key("agentsshcli:server:su"));
    }

    #[test]
    fn su_requires_an_explicit_target_password() {
        let (_dir, path) = write_config(
            r#"[{"name":"server","host":"127.0.0.1","username":"user","password":"ssh-secret","privilegeEnabled":true}]"#,
        );
        let error = load_config_for_execute(&path, "server", Some(PrivilegeMode::Su)).unwrap_err();
        assert!(error.to_string().contains("缺少 suPassword"));
    }

    #[test]
    fn load_config_for_connection_ignores_unrelated_missing_password_ref() {
        let (_dir, path) = write_config(
            r#"[
              {"name":"key-server","host":"127.0.0.1","username":"root","privateKey":"/tmp/id_rsa"},
              {"name":"bad-password-server","host":"127.0.0.2","username":"root","password":"","passwordRef":"agentsshcli:missing"}
            ]"#,
        );
        let configs = load_config_for_connection(&path, "key-server").unwrap();
        let connection = find_connection(&configs, "key-server").unwrap();
        assert_eq!(connection.private_key.as_deref(), Some("/tmp/id_rsa"));
    }

    #[test]
    fn load_config_for_connection_resolves_only_target_password_ref() {
        let (_dir, path) = write_config(
            r#"[
              {"name":"target","host":"127.0.0.1","username":"root","password":"secret"},
              {"name":"bad-password-server","host":"127.0.0.2","username":"root","password":"","passwordRef":"agentsshcli:missing"}
            ]"#,
        );
        assert!(migrate_plain_password_for_connection(&path, "target").unwrap());
        let configs = load_config_for_connection(&path, "target").unwrap();
        let connection = find_connection(&configs, "target").unwrap();
        assert_eq!(connection.password.as_deref(), Some("secret"));
    }

    #[test]
    fn passive_password_migration_skips_empty_password() {
        let (_dir, path) = write_config(
            r#"[{"name":"server","host":"127.0.0.1","username":"root","password":"","passwordRef":"agentsshcli:server"}]"#,
        );
        assert!(!migrate_plain_password_for_connection(&path, "server").unwrap());
    }

    #[test]
    fn snapshot_tracks_creation_rotation_and_removal_of_both_credential_files() {
        let (_dir, path) = write_config("[]");
        let original = ConfigSnapshot::read(&path).unwrap();
        for file in [secrets_path(&path).unwrap(), secret_key_path(&path).unwrap()] {
            fs::write(&file, b"first").unwrap();
            let first = ConfigSnapshot::read(&path).unwrap();
            assert!(!original.metadata_matches(&path).unwrap());
            assert!(!original.same_content(&first));
            // 编辑器可原子替换同长度文件，甚至保留原修改时间。
            let replacement = file.with_extension("new");
            fs::write(&replacement, b"other").unwrap();
            let modified = fs::metadata(&file).unwrap().modified().unwrap();
            File::options().write(true).open(&replacement).unwrap().set_modified(modified).unwrap();
            fs::rename(replacement, &file).unwrap();
            let rotated = ConfigSnapshot::read(&path).unwrap();
            assert!(!first.metadata_matches(&path).unwrap());
            assert!(!first.same_content(&rotated));
            assert_eq!(original.hash, rotated.hash);
            fs::remove_file(&file).unwrap();
            assert!(!rotated.metadata_matches(&path).unwrap());
            assert!(original.same_content(&ConfigSnapshot::read(&path).unwrap()));
        }
    }

    #[test]
    fn config_snapshot_detects_metadata_and_hash_changes() {
        let (_dir, path) =
            write_config(r#"[{"name":"a","host":"127.0.0.1","username":"root","password":"p"}]"#);
        let snapshot = ConfigSnapshot::read(&path).unwrap();
        assert!(snapshot.metadata_matches(&path).unwrap());
        std::thread::sleep(Duration::from_millis(5));
        fs::write(
            &path,
            r#"[{"name":"b","host":"127.0.0.1","username":"root","password":"p"}]"#,
        )
        .unwrap();
        let changed = ConfigSnapshot::read(&path).unwrap();
        assert_ne!(snapshot.hash, changed.hash);
    }
    #[test]
    fn prepare_editor_config_migrates_all_credentials_without_plaintext() {
        let (_dir, path) = write_config(
            r#"[{"name":"server","host":"127.0.0.1","username":"root","password":"ssh-secret","privilegeEnabled":true,"sudoPassword":"sudo-secret","suPassword":"su-secret"}]"#,
        );

        prepare_editor_config(&path).unwrap();

        let raw = fs::read_to_string(&path).unwrap();
        assert!(!raw.contains("ssh-secret"));
        assert!(!raw.contains("sudo-secret"));
        assert!(!raw.contains("su-secret"));
        assert_eq!(
            decrypt_password(&path, "agentsshcli:server").unwrap(),
            "ssh-secret"
        );
        assert_eq!(
            decrypt_password(&path, "agentsshcli:server:sudo").unwrap(),
            "sudo-secret"
        );
        assert_eq!(
            decrypt_password(&path, "agentsshcli:server:su").unwrap(),
            "su-secret"
        );
    }

    #[derive(serde::Deserialize)]
    struct EditorContractCase {
        name: String,
        valid: bool,
        connections: serde_json::Value,
    }

    #[test]
    fn editor_contract_cases_match_rust_validation() {
        let cases: Vec<EditorContractCase> =
            serde_json::from_str(include_str!("../web/editor-contract-cases.json")).unwrap();
        for test_case in cases {
            let actual = serde_json::from_value::<Vec<RawConnection>>(test_case.connections)
                .map_err(AppError::from)
                .and_then(normalize_connections)
                .is_ok();
            assert_eq!(actual, test_case.valid, "{}", test_case.name);
        }
    }

    #[test]
    fn save_editor_config_updates_secret_without_exposing_it_in_config() {
        let (_dir, path) = write_config(
            r#"[{"name":"server","host":"127.0.0.1","username":"root","password":"old-secret"}]"#,
        );
        prepare_editor_config(&path).unwrap();
        let document = read_editor_config(&path).unwrap();

        let hash = save_editor_config(
            &path,
            document.connections,
            &document.hash,
            &[("server".to_string(), "new-secret".to_string()).into()],
        )
        .unwrap();

        assert_eq!(hash, hash_file(&path).unwrap());
        assert_eq!(
            read_ref_value(&path, "server", "login").unwrap(),
            "new-secret"
        );
        let raw = fs::read_to_string(&path).unwrap();
        assert!(!raw.contains("old-secret"));
        assert!(!raw.contains("new-secret"));
        assert!(!raw.contains(r#""password""#));
    }

    #[test]
    fn editor_test_uses_draft_without_saving_and_resolves_jump_secret() {
        let (_dir, path) = write_config(
            r#"[{"name":"target","host":"old.example","username":"root","password":"old-password","jumpHost":"jump"},{"name":"jump","host":"127.0.0.1","username":"root","password":"jump-password"}]"#,
        );
        prepare_editor_config(&path).unwrap();
        let mut draft = read_editor_config(&path).unwrap().connections;
        draft[0]["host"] = serde_json::json!("new.example");
        let raw_before = fs::read(&path).unwrap();
        let configs = prepare_editor_test_connections(
            &path,
            &draft,
            "target",
            &[("target".to_string(), "draft-password".to_string()).into()],
        )
        .unwrap();
        assert_eq!(configs[0].host, "new.example");
        assert_eq!(configs[0].password.as_deref(), Some("draft-password"));
        assert_eq!(configs[1].password.as_deref(), Some("jump-password"));
        assert_eq!(fs::read(&path).unwrap(), raw_before);
        assert_eq!(
            decrypt_password(&path, "agentsshcli:target").unwrap(),
            "old-password"
        );
    }

    #[test]
    fn editor_test_rejects_unrelated_duplicate_and_plaintext_passwords() {
        let (_dir, path) = write_config(
            r#"[{"name":"target","host":"127.0.0.1","username":"root","passwordRef":"agentsshcli:target"},{"name":"other","host":"127.0.0.2","username":"root","privateKey":"/tmp/id"}]"#,
        );
        let draft: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        for updates in [
            vec![("other".to_string(), "secret".to_string()).into()],
            vec![("target".to_string(), "a".to_string()).into(), ("target".to_string(), "b".to_string()).into()],
        ] {
            assert!(prepare_editor_test_connections(&path, &draft, "target", &updates).is_err());
        }
        let mut plaintext = draft;
        plaintext[0]["password"] = serde_json::json!("secret");
        assert!(prepare_editor_test_connections(&path, &plaintext, "target", &[]).is_err());
    }

    #[test]
    fn save_editor_config_rejects_dangling_password_reference() {
        let (_dir, path) = write_config(
            r#"[{"name":"server","host":"127.0.0.1","username":"root","passwordRef":"agentsshcli:missing"}]"#,
        );
        let document = read_editor_config(&path).unwrap();
        let error =
            save_editor_config(&path, document.connections, &document.hash, &[]).unwrap_err();
        assert!(error.to_string().contains("在 secrets.json 中不存在"));
    }

    #[test]
    fn save_editor_config_rejects_updates_to_shared_password_reference() {
        let (_dir, path) = write_config(
            r#"[{"name":"a","host":"127.0.0.1","username":"root","password":"secret"}]"#,
        );
        prepare_editor_config(&path).unwrap();
        let document = read_editor_config(&path).unwrap();
        let mut connections = document.connections.as_array().unwrap().clone();
        connections.push(serde_json::json!({
            "name": "b",
            "host": "127.0.0.2",
            "username": "root",
            "passwordRef": "agentsshcli:a"
        }));
        let error = save_editor_config(
            &path,
            serde_json::Value::Array(connections),
            &document.hash,
            &[("a".to_string(), "new-secret".to_string()).into()],
        )
        .unwrap_err();
        assert!(error.to_string().contains("被多个字段共享"));
    }

    #[test]
    fn resolve_pty_prefers_cli_then_config_then_default_false() {
        let (_dir, path) = write_config(
            r#"[
              {"name":"a","host":"127.0.0.1","username":"root","password":"p","pty":true},
              {"name":"b","host":"127.0.0.1","username":"root","password":"p"}
            ]"#,
        );
        let configs = load_config(&path).unwrap();
        assert!(resolve_pty(&configs[0], None));
        assert!(!resolve_pty(&configs[0], Some(false)));
        assert!(!resolve_pty(&configs[1], None));
        assert!(resolve_pty(&configs[1], Some(true)));
    }

    #[test]
    fn editor_privilege_credentials_reveal_and_save_by_kind() {
        let login_ref = format!("{}server", ref_head());
        let config = serde_json::json!([{
            "name": "server",
            "host": "127.0.0.1",
            "username": "root",
            "passwordRef": login_ref,
            "privilegeEnabled": true,
            "sudoUser": "root"
        }]);
        let (_dir, path) = write_config(&serde_json::to_string(&config).unwrap());
        prepare_editor_config(&path).unwrap();
        let hash = save_editor_config(
            &path,
            config.clone(),
            &hash_file(&path).unwrap(),
            &[("server".to_string(), "ssh-pass".to_string()).into()],
        )
        .unwrap();

        // 未单独配置提权凭据时登录密码仍可查看，提权类型给出各自的缺引用说明。
        assert_eq!(read_ref_value(&path, "server", "login").unwrap(), "ssh-pass");
        assert!(read_ref_value(&path, "server", "sudo")
            .unwrap_err()
            .to_string()
            .contains("复用 SSH 密码"));
        assert!(read_ref_value(&path, "server", "su")
            .unwrap_err()
            .to_string()
            .contains("su 密码引用"));
        assert!(read_ref_value(&path, "server", "unknown").is_err());

        // 页面按 kind 提交提权密码：引用由页面生成，密文只写入 secrets.json。
        let mut items = config.as_array().unwrap().clone();
        items[0].as_object_mut().unwrap().insert(
            "sudoPasswordRef".to_string(),
            serde_json::json!(format!("{}server:sudo", ref_head())),
        );
        let mut update: EditorSecretUpdate = ("server".to_string(), "sudo-pass".to_string()).into();
        update.kind = "sudo".to_string();
        let hash = save_editor_config(
            &path,
            serde_json::Value::Array(items),
            &hash,
            &[update],
        )
        .unwrap();
        assert_eq!(read_ref_value(&path, "server", "sudo").unwrap(), "sudo-pass");
        assert_eq!(read_ref_value(&path, "server", "login").unwrap(), "ssh-pass");
        assert_eq!(hash, hash_file(&path).unwrap());
        assert!(!fs::read_to_string(&path).unwrap().contains("sudo-pass"));
    }
}
