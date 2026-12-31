// 只检查策略识别的静态路径。任何检查错误都不能标记为可重试的 not_executed。
use crate::config::Connection;
use crate::policy::ScriptPath;
use crate::ssh::RusshClient;
use crate::transfer::open_sftp_session;
use crate::{AppError, AppResult};
use russh::client;
use russh_sftp::client::SftpSession;
use sha2::{Digest, Sha256};
use std::future::Future;
use std::time::Duration;
use tokio::io::AsyncReadExt;

const HEADER_BYTES: u64 = 64;
const MAX_DEPTH: usize = 8;
const MAX_FILES: usize = 32;
const MAX_FILE_BYTES: usize = 256 * 1024;
const MAX_TOTAL_BYTES: usize = 1024 * 1024;
const CHECK_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) struct ScriptCheck {
    sftp: SftpSession,
    files: Vec<Snapshot>,
}

const WIDTH: usize = 4;

// 只能由本进程对原命令做策略检查后构造。直连在建连前完成，daemon 每次执行重新构造。
pub(crate) struct Prepared<'a> {
    connection: &'a Connection,
    command: &'a str,
    directory: Option<&'a str>,
    roots: Vec<ScriptPath>,
    remaining: Duration,
}

impl<'a> Prepared<'a> {
    pub(crate) fn request(&self) -> (&'a Connection, &'a str, Option<&'a str>) {
        (self.connection, self.command, self.directory)
    }

    pub(crate) async fn inspect(
        self,
        session: &client::Handle<RusshClient>,
    ) -> AppResult<Option<ScriptCheck>> {
        bounded(self.remaining, async {
            if self.roots.is_empty() {
                return Ok(None);
            }
            let sftp = open_sftp_session(session, self.connection)
                .await
                .map_err(|_| AppError::new("无法建立只读 SFTP 检查会话"))?;
            let files = scan(&sftp, self.connection, self.directory, self.roots).await?;
            Ok(Some(ScriptCheck { sftp, files }))
        })
        .await
    }
}

impl ScriptCheck {
    pub(crate) async fn prepare<'a>(
        connection: &'a Connection,
        command: &'a str,
        directory: Option<&'a str>,
    ) -> AppResult<Prepared<'a>> {
        let start = tokio::time::Instant::now();
        let roots = bounded(CHECK_TIMEOUT, async { preview(connection, command) }).await?;
        // 建连受外层超时约束，策略解析和整轮扫描共享原来的检查预算。
        Ok(Prepared {
            connection,
            command,
            directory,
            roots,
            remaining: CHECK_TIMEOUT.saturating_sub(start.elapsed()),
        })
    }

    pub(crate) async fn recheck(&self) -> AppResult<()> {
        bounded(CHECK_TIMEOUT, async {
            for level in self.files.chunk_by(|a, b| a.depth == b.depth) {
                for batch in level.chunks(WIDTH) {
                    batch_read(batch.iter().map(|expected| async {
                        let verify = async {
                            let meta = describe(&self.sftp, &expected.path).await?;
                            if meta.size != expected.identity.size {
                                return Err(AppError::new("检查后脚本已变更"));
                            }
                            let opened =
                                open_script(&self.sftp, &expected.path, meta, expected.elf).await?;
                            if opened.elf() != expected.elf {
                                return Err(AppError::new("检查后脚本已变更"));
                            }
                            opened.read().await
                        };
                        let (current, _) = verify.await.map_err(|e| at(&expected.chain, e))?;
                        if current != expected.identity {
                            return Err(at(&expected.chain, "检查后脚本已变更"));
                        }
                        Ok(())
                    }))
                    .await?;
                }
            }
            Ok(())
        })
        .await
    }
}

// 外层命令超时仍覆盖连接、检查、提权和执行。这里额外限制整轮检查，不能按文件续期。
async fn bounded<T>(timeout: Duration, work: impl Future<Output = AppResult<T>>) -> AppResult<T> {
    let deadline = tokio::time::Instant::now() + timeout;
    match tokio::time::timeout_at(deadline, work).await {
        Ok(result) if tokio::time::Instant::now() < deadline => {
            result.map_err(|error| AppError::new(format!("脚本检查失败，命令未下发：{error}")))
        }
        _ => Err(AppError::timeout("脚本检查超时，命令未下发")),
    }
}

fn preview(connection: &Connection, command: &str) -> AppResult<Vec<ScriptPath>> {
    crate::policy::preview_files(
        &connection.blocked_commands,
        connection.check_scripts,
        command,
    )
}

fn display_path(path: &str) -> String {
    let mut chars = path.chars();
    let mut result: String = chars
        .by_ref()
        .take(128)
        .map(|c| {
            if c.is_control() || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
                '�'
            } else {
                c
            }
        })
        .collect();
    if chars.next().is_some() {
        result.push('…');
    }
    result
}

fn at(chain: &str, reason: impl std::fmt::Display) -> AppError {
    AppError::new(format!("{chain}：{reason}"))
}

struct Snapshot {
    depth: usize,
    path: String,
    chain: String,
    size: usize,
    elf: bool,
    identity: Identity,
}

#[derive(PartialEq)]
struct Identity {
    size: u64,
    canonical: String,
    mtime: Option<u32>,
    digest: [u8; 32],
}

struct Metadata {
    canonical: String,
    size: u64,
    mtime: Option<u32>,
}

async fn describe(sftp: &SftpSession, path: &str) -> AppResult<Metadata> {
    // 服务端错误可能包含未过滤的输入。只返回本地生成的错误和受限路径链。
    let unreadable = |_| AppError::new("无法通过 SFTP 读取脚本");
    let canonical = sftp.canonicalize(path).await.map_err(unreadable)?;
    let meta = sftp.metadata(path).await.map_err(unreadable)?;
    if !meta.file_type().is_file() {
        return Err(AppError::new("脚本必须是普通文件"));
    }
    let size = meta
        .size
        .ok_or_else(|| AppError::new("脚本大小未知或超过读取上限"))?;
    Ok(Metadata {
        canonical,
        size,
        mtime: meta.mtime,
    })
}

struct Opened {
    file: russh_sftp::client::fs::File,
    meta: Metadata,
    bytes: Vec<u8>,
}

async fn open_script(
    sftp: &SftpSession,
    path: &str,
    meta: Metadata,
    executable: bool,
) -> AppResult<Opened> {
    let unreadable = |_| AppError::new("无法通过 SFTP 读取脚本");
    let size = meta.size;
    // open 使用只读标志。再次检查打开的句柄，不能只信任打开前的路径属性。
    let mut file = sftp.open(path).await.map_err(unreadable)?;
    let opened = file.metadata().await.map_err(unreadable)?;
    if !opened.file_type().is_file() || opened.size != Some(size) || opened.mtime != meta.mtime {
        return Err(AppError::new("打开时脚本已变更"));
    }
    // 大文件也只按固定长度分配探测缓冲区，正文沿用同一个只读句柄。
    let mut bytes = Vec::new();
    if executable {
        bytes.resize(size.min(HEADER_BYTES) as usize, 0);
        file.read_exact(&mut bytes)
            .await
            .map_err(|_| AppError::new("读取文件头失败"))?;
    }
    Ok(Opened { file, meta, bytes })
}

impl Opened {
    fn elf(&self) -> bool {
        self.bytes.starts_with(b"\x7fELF")
    }

    async fn read(mut self) -> AppResult<(Identity, Vec<u8>)> {
        let size = self.meta.size;
        if !self.elf() {
            // 多读一个字节检测增长，避免远端虚报大小或读取期间追加内容。
            self.file
                .take(size - self.bytes.len() as u64 + 1)
                .read_to_end(&mut self.bytes)
                .await
                .map_err(|_| AppError::new("读取脚本失败"))?;
            if self.bytes.len() as u64 != size {
                return Err(AppError::new("读取时脚本大小已变更"));
            }
        }
        let identity = Identity {
            size,
            canonical: self.meta.canonical,
            mtime: self.meta.mtime,
            digest: Sha256::digest(&self.bytes).into(),
        };
        Ok((identity, self.bytes))
    }
}

// 同一任务内轮询，出错或外层超时会一起释放未完成的读取，不留下后台扫描任务。
async fn batch_read<T, F: Future<Output = AppResult<T>>>(
    mut jobs: impl Iterator<Item = F>,
) -> AppResult<Vec<T>> {
    let run = |job: Option<F>| async move {
        match job {
            Some(job) => job.await.map(Some),
            None => Ok(None),
        }
    };
    let (a, b, c, d) = tokio::try_join!(
        run(jobs.next()),
        run(jobs.next()),
        run(jobs.next()),
        run(jobs.next())
    )?;
    assert!(jobs.next().is_none());
    Ok([a, b, c, d].into_iter().flatten().collect())
}

// 仅明确识别的非 Shell 解释器可以跳过解析。复杂 env 参数不能猜测实际命令。
fn shell_text(text: &str) -> AppResult<bool> {
    let Some(line) = text.strip_prefix("#!") else {
        return Ok(true);
    };
    let mut words = line
        .split('\n')
        .next()
        .unwrap_or_default()
        .split_ascii_whitespace();
    fn base(path: &str) -> &str {
        path.rsplit('/').next().unwrap_or_default()
    }
    let mut name = base(words.next().unwrap_or_default());
    if name == "env" {
        let mut command = words.next();
        if matches!(command, Some("-S" | "--split-string")) {
            command = words.next();
        }
        // env 的赋值和选项也可能以 /python 等路径结尾，不能当作解释器。
        let command = command.unwrap_or_default();
        if command.starts_with('-') || command.contains('=') {
            return Err(AppError::new("无法识别 env 的解释器参数"));
        }
        name = base(command);
    }
    match name {
        "sh" | "bash" | "dash" | "ash" | "zsh" | "ksh" | "ksh93" | "mksh" | "fish" | "csh"
        | "tcsh" => Ok(true),
        "python" | "node" | "nodejs" | "perl" | "ruby" | "php" | "lua" | "awk" | "gawk"
        | "tclsh" | "deno" | "bun" => Ok(false),
        _ if name.strip_prefix("python").is_some_and(|v| {
            v.split('.')
                .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        }) =>
        {
            Ok(false)
        }
        _ => Err(AppError::new("无法识别可执行文件的解释器")),
    }
}

struct Cached {
    index: usize,
    text: String,
    children: Option<Vec<ScriptPath>>,
}

struct Reference {
    executable: bool,
    path: String,
    chain: String,
    ancestors: Vec<usize>,
}

impl Reference {
    fn new(directory: Option<&str>, script: &ScriptPath, parent: Option<(&Self, usize)>) -> Self {
        let path = script.path.as_str();
        // 子脚本继承工作目录。不同拼写即使指向同一文件，也要分别读取并复核。
        let path = match directory {
            Some(dir) if !path.starts_with('/') => format!("{dir}/{path}"),
            _ => path.to_owned(),
        };
        let label = display_path(&path);
        let (chain, ancestors) = match parent {
            Some((parent, index)) => {
                let mut ancestors = parent.ancestors.clone();
                ancestors.push(index);
                (format!("{} -> {label}", parent.chain), ancestors)
            }
            None => (label, Vec::new()),
        };
        Self {
            executable: script.executable,
            path,
            chain,
            ancestors,
        }
    }
}

async fn scan(
    sftp: &SftpSession,
    connection: &Connection,
    directory: Option<&str>,
    roots: Vec<ScriptPath>,
) -> AppResult<Vec<Snapshot>> {
    if roots.len() > MAX_FILES {
        return Err(at(
            &Reference::new(directory, &roots[MAX_FILES], None).chain,
            "脚本文件数超限",
        ));
    }
    let mut level: Vec<_> = roots
        .iter()
        .map(|p| Reference::new(directory, p, None))
        .collect();
    let mut count = level.len();
    let mut remaining = MAX_TOTAL_BYTES;
    let mut files: Vec<Snapshot> = Vec::new();
    let mut cache = std::collections::HashMap::<String, Cached>::new();
    while !level.is_empty() {
        // 索引按原始访问路径共享，预算和祖先链始终按逻辑引用独立计算。
        let mut pending = Vec::new();
        let mut uses = std::collections::HashMap::new();
        for item in &level {
            if let Some(cached) = cache.get(&item.path) {
                remaining = remaining
                    .checked_sub(files[cached.index].size)
                    .ok_or_else(|| at(&item.chain, "脚本大小未知或超过读取上限"))?;
            } else {
                let count = uses.entry(&item.path).or_insert(0usize);
                if *count == 0 {
                    pending.push(item);
                }
                *count += 1;
            }
        }
        for batch in pending.chunks(WIDTH) {
            let metadata = batch_read(batch.iter().map(|&item| async move {
                describe(sftp, &item.path)
                    .await
                    .map_err(|e| at(&item.chain, e))
            }))
            .await?;
            // 显式脚本在打开前预扣全额。可执行路径先扣头部，识别后再整批预扣正文。
            let mut reserve = |item: &Reference, size: u64, reserved: u64| {
                let error = || at(&item.chain, "脚本大小未知或超过读取上限");
                if size > MAX_FILE_BYTES as u64 {
                    return Err(error());
                }
                remaining = remaining
                    .checked_sub(uses[&item.path] * (size - reserved) as usize)
                    .ok_or_else(error)?;
                Ok(())
            };
            for (item, meta) in batch.iter().zip(&metadata) {
                reserve(
                    item,
                    if item.executable {
                        meta.size.min(HEADER_BYTES)
                    } else {
                        meta.size
                    },
                    0,
                )?;
            }
            let opened = batch_read(batch.iter().zip(metadata).map(|(&item, meta)| async move {
                open_script(sftp, &item.path, meta, item.executable)
                    .await
                    .map_err(|e| at(&item.chain, e))
            }))
            .await?;
            for (item, file) in batch.iter().zip(&opened) {
                if item.executable && !file.elf() {
                    reserve(item, file.meta.size, file.bytes.len() as u64)?;
                }
            }
            let contents = batch_read(batch.iter().zip(opened).map(|(&item, file)| async move {
                file.read().await.map_err(|e| at(&item.chain, e))
            }))
            .await?;
            for (item, (identity, bytes)) in batch.iter().zip(contents) {
                let size = bytes.len();
                let elf = bytes.starts_with(b"\x7fELF");
                let text = if elf {
                    String::new()
                } else {
                    String::from_utf8(bytes)
                        .ok()
                        .filter(|s| {
                            !s.bytes().any(|b| {
                                b.is_ascii_control() && !matches!(b, b'\t' | b'\r' | b'\n')
                            })
                        })
                        .ok_or_else(|| {
                            at(&item.chain, "脚本必须是无 NUL 和异常控制字符的 UTF-8 文本")
                        })?
                };
                cache.insert(
                    item.path.clone(),
                    Cached {
                        index: files.len(),
                        text,
                        children: None,
                    },
                );
                files.push(Snapshot {
                    depth: item.ancestors.len(),
                    path: item.path.clone(),
                    chain: item.chain.clone(),
                    size,
                    elf,
                    identity,
                });
            }
        }
        let mut next = Vec::new();
        for item in &level {
            let cached = cache.get_mut(&item.path).unwrap();
            let index = cached.index;
            // 共享读取结果，但按每次引用的调用方式决定是否解析，避免伪装 shebang 绕过 source。
            if files[index].elf {
                if !item.executable {
                    return Err(at(&item.chain, "不能将 ELF 作为 Shell 脚本读取"));
                }
                continue;
            }
            if item.executable && !shell_text(&cached.text).map_err(|e| at(&item.chain, e))? {
                continue;
            }
            if item
                .ancestors
                .iter()
                .any(|&i| files[i].identity.canonical == files[index].identity.canonical)
            {
                return Err(at(&item.chain, "脚本存在循环引用"));
            }
            if cached.children.is_none() {
                cached.children =
                    Some(preview(connection, &cached.text).map_err(|e| at(&item.chain, e))?);
            }
            for child in cached.children.as_deref().unwrap() {
                let reference = Reference::new(directory, child, Some((item, index)));
                if reference.ancestors.len() >= MAX_DEPTH {
                    return Err(at(&reference.chain, "脚本嵌套深度超限"));
                }
                count += 1;
                if count > MAX_FILES {
                    return Err(at(&reference.chain, "脚本文件数超限"));
                }
                next.push(reference);
            }
        }
        level = next;
    }
    Ok(files)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use russh_sftp::protocol::{
        Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, StatusCode,
    };
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct Activity {
        opens: HashMap<String, usize>,
        bytes_read: HashMap<String, usize>,
        active: usize,
        peak: usize,
        retarget: bool,
        mtime: Option<u32>,
        stall: bool,
    }

    // 内存中的 SFTP 服务只响应只读请求。所有脚本都是字节串，绝不交给 shell。
    #[derive(Default)]
    pub(crate) struct Scripts(pub(crate) HashMap<String, Vec<u8>>, Arc<Mutex<Activity>>);

    impl russh_sftp::server::Handler for Scripts {
        type Error = StatusCode;

        fn unimplemented(&self) -> StatusCode {
            StatusCode::OpUnsupported
        }

        async fn realpath(&mut self, id: u32, path: String) -> Result<Name, StatusCode> {
            let (stall, retarget) = {
                let activity = self.1.lock().unwrap();
                (activity.stall, activity.retarget)
            };
            if stall {
                std::future::pending::<()>().await;
            }
            let canonical = if retarget && path == "/./a" {
                "/b".into()
            } else {
                path.replace("/./", "/")
            };
            Ok(Name {
                id,
                files: vec![File::dummy(canonical)],
            })
        }

        async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, StatusCode> {
            let bytes = self.0.get(&path).ok_or(StatusCode::NoSuchFile)?;
            let mut attrs = FileAttributes::default();
            if path != "directory" {
                attrs.set_dir(false);
                attrs.set_regular(true);
            }
            attrs.mtime = self.1.lock().unwrap().mtime;
            attrs.size = Some(if path == "growing" {
                2
            } else {
                bytes.len() as u64
            });
            Ok(Attrs { id, attrs })
        }

        async fn fstat(&mut self, id: u32, handle: String) -> Result<Attrs, StatusCode> {
            self.stat(id, handle).await
        }

        async fn open(
            &mut self,
            id: u32,
            path: String,
            flags: OpenFlags,
            _: FileAttributes,
        ) -> Result<Handle, StatusCode> {
            assert_eq!(flags.bits(), OpenFlags::READ.bits());
            let mut activity = self.1.lock().unwrap();
            activity.active += 1;
            activity.peak = activity.peak.max(activity.active);
            let opens = activity.opens.entry(path.clone()).or_default();
            *opens += 1;
            if path == "/denied" {
                return Err(StatusCode::PermissionDenied);
            }
            if path == "/elf-changed" && *opens == 2 {
                self.0.get_mut(&path).unwrap()[4] ^= 1;
            }
            if path == "changed" && *opens == 2 {
                self.0.insert(path.clone(), b"exit".to_vec());
            }
            if path == "next-request" && *opens == 3 {
                self.0.insert(path.clone(), b"rm x".to_vec());
            }
            Ok(Handle { id, handle: path })
        }

        async fn read(
            &mut self,
            id: u32,
            handle: String,
            offset: u64,
            len: u32,
        ) -> Result<Data, StatusCode> {
            let bytes = &self.0[&handle];
            if handle == "growing" {
                assert!(offset + len as u64 <= 3);
            }
            let start = offset as usize;
            if start >= bytes.len() {
                self.1.lock().unwrap().active -= 1;
                return Err(StatusCode::Eof);
            }
            let data = bytes[start..bytes.len().min(start + len as usize)].to_vec();
            *self.1.lock().unwrap().bytes_read.entry(handle).or_default() += data.len();
            Ok(Data { id, data })
        }
    }

    fn explicit(path: String) -> ScriptPath {
        ScriptPath {
            path,
            executable: false,
        }
    }

    async fn scan(scripts: Scripts, roots: Vec<String>) -> AppResult<ScriptCheck> {
        let roots = roots.into_iter().map(explicit).collect();
        let (_dir, path) = crate::test_support::write_config(
            r#"[{"name":"test","host":"127.0.0.1","username":"test","password":"test","blockedCommands":["rm"],"checkScripts":true}]"#,
        );
        let configs = crate::config::load_config(&path)?;
        let (client, server) = tokio::io::duplex(65536);
        russh_sftp::server::run(server, scripts).await;
        let sftp = SftpSession::new(client).await.unwrap();
        let files = bounded(CHECK_TIMEOUT, super::scan(&sftp, &configs[0], None, roots)).await?;
        Ok(ScriptCheck { sftp, files })
    }

    #[tokio::test]
    async fn executable_paths_classify_contents_and_fail_closed() {
        for (path, body, reason) in [
            ("/tool", &b"rm x"[..], "rm"),
            ("./tool", b"#!/bin/bash -e\nrm x", "rm"),
            ("bin/tool", b"#!/usr/bin/env -S sh -e\nrm x", "rm"),
            ("/tool", b"#!/usr/bin/env python3\nrm x", ""),
            ("/tool", b"#!/usr/bin/perl\nrm x", ""),
            ("/tool", b"#!/bin/unknown\ntrue", "无法识别"),
            (
                "/tool",
                b"#!/usr/bin/env -S X=/bin/python sh\nrm x",
                "无法识别",
            ),
            ("/tool", b"\xff\x01", "UTF-8"),
            ("/tool", b"true\0", "UTF-8"),
            ("/tool", b"\x01\x02", "UTF-8"),
            ("/denied", b"true", "无法通过 SFTP"),
        ] {
            let mut scripts = Scripts::default();
            scripts.0.insert("root".into(), path.as_bytes().to_vec());
            scripts.0.insert(path.into(), body.to_vec());
            let result = scan(scripts, vec!["root".into()]).await;
            if reason.is_empty() {
                result.unwrap().recheck().await.unwrap();
            } else {
                let error = result.err().unwrap();
                assert!(
                    error.message.contains(path) && error.message.contains(reason),
                    "{error}"
                );
            }
        }
    }

    #[tokio::test]
    async fn executable_text_scans_past_header_and_charges_repeated_bodies() {
        let mut scripts = Scripts::default();
        scripts.0.insert("root".into(), b"./x".to_vec());
        scripts.0.insert(
            "./x".into(),
            format!("#{}\nrm x", "a".repeat(4096)).into_bytes(),
        );
        let error = scan(scripts, vec!["root".into()]).await.err().unwrap();
        assert!(error.message.contains("rm"), "{error}");

        let mut scripts = Scripts::default();
        scripts.0.insert("root".into(), b"./x\n".repeat(4));
        scripts.0.insert("./x".into(), vec![b'#'; MAX_FILE_BYTES]);
        let activity = scripts.1.clone();
        let error = scan(scripts, vec!["root".into()]).await.err().unwrap();
        assert!(error.message.contains("上限"), "{error}");
        assert_eq!(
            activity.lock().unwrap().bytes_read["./x"],
            HEADER_BYTES as usize
        );
    }

    #[tokio::test]
    async fn explicit_shell_references_cannot_reuse_a_shebang_exemption() {
        for command in [
            "./x; source ./x",
            "sh ./x; ./x",
            "./x; bash child",
            "bash child; ./x",
        ] {
            let mut scripts = Scripts::default();
            scripts.0.insert("root".into(), command.as_bytes().to_vec());
            scripts.0.insert("child".into(), b". ./x".to_vec());
            scripts
                .0
                .insert("./x".into(), b"#!/usr/bin/python3\nrm x".to_vec());
            let activity = scripts.1.clone();
            let error = scan(scripts, vec!["root".into()]).await.err().unwrap();
            assert!(error.message.contains("rm"), "{command}: {error}");
            assert_eq!(activity.lock().unwrap().opens["./x"], 1);
        }
    }

    #[tokio::test]
    async fn explicit_shell_never_skips_elf() {
        for command in ["./x; source ./x", "bash ./x; ./x"] {
            let mut scripts = Scripts::default();
            scripts.0.insert("root".into(), command.as_bytes().to_vec());
            scripts.0.insert("./x".into(), b"\x7fELF\0".to_vec());
            let error = scan(scripts, vec!["root".into()]).await.err().unwrap();
            assert!(error.message.contains("ELF"), "{error}");
        }
    }

    #[tokio::test]
    async fn large_elf_reads_only_the_header_and_rechecks_it() {
        for path in ["/elf", "/elf-changed", "/text"] {
            let mut scripts = Scripts::default();
            scripts
                .0
                .insert("root".into(), format!("{path}; {path}").into_bytes());
            let mut body = vec![b'#'; MAX_TOTAL_BYTES + 1];
            if path != "/text" {
                body[..4].copy_from_slice(b"\x7fELF");
            }
            scripts.0.insert(path.into(), body);
            let activity = scripts.1.clone();
            let result = scan(scripts, vec!["root".into()]).await;
            if path == "/text" {
                assert!(result.err().unwrap().message.contains("上限"));
            } else {
                let check = result.unwrap();
                let result = check.recheck().await;
                if path == "/elf-changed" {
                    assert!(result.unwrap_err().message.contains("变更"));
                } else {
                    result.unwrap();
                }
            }
            let observed = activity.lock().unwrap();
            let phases = if path == "/text" { 1 } else { 2 };
            assert_eq!(observed.opens[path], phases);
            assert!(observed.bytes_read[path] <= phases * 256);
        }
    }

    #[tokio::test]
    async fn sftp_opens_once_per_path_per_phase_and_only_parallelizes_siblings() {
        // 从服务端 OPEN 到 EOF 统计重叠读取，避免依赖计时或客户端内部计数。
        for (width, depth, repeats, peak) in
            [(16, 2, 1, 4), (1, 2, 16, 1), (1, 8, 1, 1), (5, 2, 2, 4)]
        {
            let mut scripts = Scripts::default();
            for layer in 0..depth {
                let commands = if layer + 1 == depth {
                    "true".to_string()
                } else {
                    (0..width)
                        .map(|i| format!("bash {}-{i}\n", layer + 1).repeat(repeats))
                        .collect()
                };
                for i in 0..if layer == 0 { 1 } else { width } {
                    scripts
                        .0
                        .insert(format!("{layer}-{i}"), commands.as_bytes().to_vec());
                }
            }
            let expected = scripts.0.len();
            let activity = scripts.1.clone();
            let check = scan(scripts, vec!["0-0".into()]).await.unwrap();
            for phase in 1..=2 {
                if phase == 2 {
                    check.recheck().await.unwrap();
                }
                let mut observed = activity.lock().unwrap();
                assert_eq!(observed.opens.len(), expected);
                assert!(observed.opens.values().all(|&n| n == phase));
                assert_eq!(observed.active, 0);
                assert_eq!(observed.peak, peak);
                observed.peak = 0;
            }
        }
    }

    #[tokio::test]
    async fn cache_hits_replay_subtrees_and_check_each_ancestor_chain() {
        for (copies, allowed) in [(10, true), (11, false)] {
            let mut scripts = Scripts::default();
            scripts.0.insert("a".into(), b"bash b\nbash b".to_vec());
            scripts.0.insert("b".into(), vec![]);
            let result = scan(scripts, vec!["a".into(); copies]).await;
            if allowed {
                result.unwrap().recheck().await.unwrap();
            } else {
                assert!(result.err().unwrap().message.contains("文件数"));
            }
        }
        // 先通过短链访问末端，长链再次命中时仍须展开第九层。
        let mut scripts = Scripts::default();
        for i in 0..=MAX_DEPTH {
            scripts.0.insert(
                i.to_string(),
                if i == MAX_DEPTH {
                    vec![]
                } else {
                    format!("bash {}", i + 1).into_bytes()
                },
            );
        }
        let error = scan(scripts, vec!["7".into(), "0".into()])
            .await
            .err()
            .unwrap();
        assert!(error.message.contains("深度"), "{error}");
        let mut scripts = Scripts::default();
        scripts.0.insert("a".into(), b"bash b".to_vec());
        scripts.0.insert("b".into(), b"bash a".to_vec());
        let error = scan(scripts, vec!["a".into(), "b".into()])
            .await
            .err()
            .unwrap();
        assert!(
            error.message.contains("a -> b -> a：脚本存在循环引用"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn budget_is_reserved_before_body_reads_and_aliases_are_independent() {
        let mut scripts = Scripts::default();
        for name in ["a", "b", "c", "d"] {
            scripts.0.insert(name.into(), vec![b'#'; MAX_FILE_BYTES]);
        }
        let activity = scripts.1.clone();
        let error = scan(
            scripts,
            ["a", "b", "c", "d", "a"].map(String::from).to_vec(),
        )
        .await
        .err()
        .unwrap();
        assert!(error.message.contains("上限"));
        assert!(activity.lock().unwrap().opens.is_empty());
        for (size, count) in [(MAX_FILE_BYTES, 4), (0, MAX_FILES)] {
            let mut scripts = Scripts::default();
            scripts.0.insert("a".into(), vec![b'#'; size]);
            scan(scripts, vec!["a".into(); count])
                .await
                .unwrap()
                .recheck()
                .await
                .unwrap();
        }
        let mut scripts = Scripts::default();
        scripts.0.insert("/a".into(), b"true".to_vec());
        scripts.0.insert("/./a".into(), b"rm x".to_vec());
        let error = scan(scripts, vec!["/a".into(), "/./a".into()])
            .await
            .err()
            .unwrap();
        assert!(error.message.contains("/./a") && error.message.contains("rm"));
    }

    #[tokio::test]
    async fn new_request_on_same_sftp_session_reads_and_parses_again() {
        let mut scripts = Scripts::default();
        scripts.0.insert("next-request".into(), b"true".to_vec());
        let activity = scripts.1.clone();
        let check = scan(scripts, vec!["next-request".into(); 2]).await.unwrap();
        check.recheck().await.unwrap();
        let (_dir, path) = crate::test_support::write_config(
            r#"[{"name":"test","host":"127.0.0.1","username":"test","password":"test","blockedCommands":["rm"],"checkScripts":true}]"#,
        );
        let configs = crate::config::load_config(&path).unwrap();
        let error = super::scan(
            &check.sftp,
            &configs[0],
            None,
            vec![explicit("next-request".into())],
        )
        .await
        .err()
        .unwrap();
        assert!(error.message.contains("rm"), "{error}");
        assert_eq!(activity.lock().unwrap().opens["next-request"], 3);
    }

    #[tokio::test]
    async fn recheck_detects_retarget_and_mtime_and_both_phases_time_out() {
        let mut scripts = Scripts::default();
        for path in ["/a", "/./a"] {
            scripts.0.insert(path.into(), b"true".to_vec());
        }
        let activity = scripts.1.clone();
        let check = scan(scripts, vec!["/a".into(), "/./a".into()])
            .await
            .unwrap();
        activity.lock().unwrap().retarget = true;
        let error = check.recheck().await.unwrap_err();
        assert!(error.message.contains("/./a：检查后脚本已变更"), "{error}");
        activity.lock().unwrap().retarget = false;
        activity.lock().unwrap().mtime = Some(1);
        assert!(check
            .recheck()
            .await
            .unwrap_err()
            .message
            .contains("检查后脚本已变更"));
        let timeout = Duration::from_millis(20);
        activity.lock().unwrap().stall = true;
        let error = bounded(timeout, check.recheck()).await.unwrap_err();
        assert!(error.is_timeout() && !error.is_not_executed());
        let scripts = Scripts::default();
        scripts.1.lock().unwrap().stall = true;
        let error = bounded(timeout, scan(scripts, vec!["a".into()]))
            .await
            .err()
            .unwrap();
        assert!(error.is_timeout() && !error.is_not_executed());
    }

    #[tokio::test]
    async fn shared_subtrees_charge_every_logical_byte_even_across_levels() {
        // a 和 b 都指向 c，c 又指向 d。d 同时也是根，不能因已缓存而免计后续引用。
        for copies in 1..=5 {
            let mut scripts = Scripts::default();
            for (path, body) in [("a", "bash c"), ("b", "bash c"), ("c", "bash d")] {
                scripts.0.insert(path.into(), body.as_bytes().to_vec());
            }
            let logical_bytes = copies * 12 + (copies + 1) * MAX_FILE_BYTES;
            scripts.0.insert("d".into(), vec![b'#'; MAX_FILE_BYTES]);
            let mut roots = vec!["d".into()];
            roots.extend((0..copies).map(|i| ["a", "b"][i % 2].to_string()));
            let activity = scripts.1.clone();
            let result = scan(scripts, roots).await;
            if logical_bytes <= MAX_TOTAL_BYTES {
                result.unwrap().recheck().await.unwrap();
                assert_eq!(activity.lock().unwrap().opens["d"], 2);
            } else {
                assert!(result.err().unwrap().message.contains("上限"));
            }
        }
    }

    #[test]
    fn references_and_limits_are_bounded() {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let mut scripts = Scripts::default();
            for i in 0..MAX_DEPTH {
                scripts
                    .0
                    .insert(format!("./{i}"), format!("./{}", i + 1).into_bytes());
            }
            let error = scan(scripts, vec!["./0".into()]).await.err().unwrap();
            assert!(error.message.contains("深度"), "{error}");
            let mut scripts = Scripts::default();
            scripts.0.insert("/a".into(), b"bash /./a".to_vec());
            scripts.0.insert("/./a".into(), b"bash /./a".to_vec());
            let error = scan(scripts, vec!["/a".into()]).await.err().unwrap();
            assert!(error.message.contains("循环"), "{error}");
            for (count, size, reason) in [
                (MAX_FILES + 1, 0, "文件数"),
                (1, MAX_FILE_BYTES + 1, "上限"),
                (MAX_TOTAL_BYTES / MAX_FILE_BYTES + 1, MAX_FILE_BYTES, "上限"),
            ] {
                let mut scripts = Scripts::default();
                scripts.0.insert("a".into(), vec![b'#'; size]);
                let error = scan(scripts, vec!["a".into(); count]).await.err().unwrap();
                assert!(error.message.contains(reason), "{error}");
                assert!(!error.is_not_executed());
            }
        });
    }

    #[test]
    fn rejects_unreadable_binary_growing_and_changed_scripts() {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            for (path, bytes, reason) in [
                ("growing", vec![b'a'; 128], "大小已变更"),
                ("nul", vec![0], "UTF-8"),
                ("directory", vec![], "普通文件"),
                ("binary", vec![255], "UTF-8"),
                ("missing", vec![], "无法通过 SFTP"),
            ] {
                let mut scripts = Scripts::default();
                scripts
                    .0
                    .insert(if path == "missing" { "other" } else { path }.into(), bytes);
                let error = scan(scripts, vec![path.into()]).await.err().unwrap();
                assert!(error.message.contains(reason), "{error}");
            }
            let mut scripts = Scripts::default();
            scripts.0.insert("a".into(), b"bash b".to_vec());
            scripts.0.insert("b".into(), b"true".to_vec());
            let mut check = scan(scripts, vec!["a".into()]).await.unwrap();
            check.recheck().await.unwrap();
            // 模拟同大小、同 mtime 的另一个版本。
            check.files[1].identity.digest = Sha256::digest(b"exit").into();
            let error = check.recheck().await.unwrap_err();
            assert!(
                error.message.contains("a -> b：检查后脚本已变更"),
                "{error}"
            );
            assert!(!error.is_not_executed());
        });
    }

    #[test]
    fn timeout_and_display_paths_are_safe() {
        let path = display_path(&format!("\n\r\t\x1b{}", "甲".repeat(200)));
        assert!(path.ends_with('…') && path.chars().count() <= 129);
        assert!(!path.chars().any(char::is_control));
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let error = bounded::<()>(Duration::from_millis(5), std::future::pending())
                .await
                .unwrap_err();
            assert!(error.is_timeout() && !error.is_not_executed());
        });
    }
}
