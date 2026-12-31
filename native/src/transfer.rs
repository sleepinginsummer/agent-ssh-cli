// 文件传输：SFTP 上传/下载、断点续传元数据、递归目录传输与进度输出。
//
// 依赖 `ssh` 提供的会话与 `runtime` 的超时封装；CLI 与 daemon 两条路径复用同一实现。

use crate::runtime::{block_with_timeout, run_with_timeout};
use crate::ssh::{connect_russh, RusshClient};
use crate::{AppError, AppResult};
use crate::config::{Connection};

use russh::{client, Disconnect};
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::OpenFlags;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use std::time::SystemTime;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UploadResumeMeta {
    file_size: u64,
    modified_ms: u64,
    chunk_bytes: usize,
    // 已确认落盘的字节数：只有 flush 成功后才推进，续传必须从这里继续。
    // 不能改用远端 .part 的大小——写请求失败时服务端可能已经落盘了一部分，
    // 把这截尾巴当成已完成会让续传产出“大小对、内容坏”的文件。
    // 下载侧复用该结构时不使用此字段（保持 0，序列化时省略，元数据比对不受影响）。
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    confirmed_bytes: u64,
}

fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

const TRANSFER_CHUNK_BYTES: usize = 1024 * 1024;
// 单次 SFTP WRITE 的数据上限。Windows OpenSSH sftp-server 对超过 100KB 的写请求只落盘前
// 102400 字节并返回 SSH_FX_FAILURE（短写），所以按 64KB 切分，留出安全余量。
const SFTP_WRITE_BYTES: usize = 64 * 1024;
const TRANSFER_MAX_RETRIES: usize = 3;
// 目录传输的并发文件数：SFTP 请求可多路复用，同一条 SSH 会话上并行 4 个文件即可
// 掩盖往返延迟，又不会把服务端压垮。
const TRANSFER_CONCURRENCY: usize = 4;

// 同一任务内的并发 join。
// SSH Handle 不是 Sync（内含 UnboundedReceiver），不能把 &Handle 交给 tokio::spawn；
// 这里的所有并发 future 都在当前任务里轮询，因此手写一个最小的 join 即可。
async fn join_all<T, F: std::future::Future<Output = T>>(futures: Vec<F>) -> Vec<T> {
    let mut futures: Vec<std::pin::Pin<Box<F>>> = futures.into_iter().map(Box::pin).collect();
    let mut results: Vec<Option<T>> = (0..futures.len()).map(|_| None).collect();
    let mut remaining = futures.len();
    std::future::poll_fn(|context| {
        for (index, future) in futures.iter_mut().enumerate() {
            if results[index].is_some() {
                continue;
            }
            if let std::task::Poll::Ready(value) = future.as_mut().poll(context) {
                results[index] = Some(value);
                remaining -= 1;
            }
        }
        if remaining == 0 {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    })
    .await;
    results
        .into_iter()
        .map(|value| value.expect("join_all 缺少结果"))
        .collect()
}

// 目录上传任务：先收集清单，再统一并发上传。
struct UploadTask {
    local_path: PathBuf,
    remote_path: String,
}

// 目录下载任务：同样先收集清单再并发下载。
struct DownloadTask {
    remote_path: String,
    local_path: PathBuf,
}
// 续传进度写入服务端 meta 的最小间隔，崩溃后最多回退这么多字节重传。
const UPLOAD_PROGRESS_PERSIST_BYTES: u64 = 8 * 1024 * 1024;

pub(crate) async fn open_sftp_session(
    session: &client::Handle<RusshClient>,
    connection: &Connection,
) -> AppResult<SftpSession> {
    let channel = session.channel_open_session().await.map_err(|error| {
        AppError::new(format!(
            "连接 {} 打开 SFTP 会话失败: {}",
            connection.name, error
        ))
    })?;
    channel
        .request_subsystem(true, "sftp")
        .await
        .map_err(|error| {
            AppError::new(format!(
                "连接 {} 请求 SFTP 子系统失败: {}",
                connection.name, error
            ))
        })?;
    SftpSession::new(channel.into_stream())
        .await
        .map_err(|error| {
            AppError::new(format!(
                "连接 {} 初始化 SFTP 失败: {}",
                connection.name, error
            ))
        })
}

// 取远端路径的父目录；路径不含目录分隔符时返回 None（等价于 SFTP 会话当前工作目录，无需检查）。
fn remote_parent_path(remote_path: &str) -> Option<String> {
    let trimmed = remote_path.trim_end_matches('/');
    let index = trimmed.rfind('/')?;
    if index == 0 {
        return Some("/".to_string());
    }
    Some(trimmed[..index].to_string())
}

// 单文件上传前确认父目录可用：远端目录不存在时会报“创建远端续传元数据失败: No such file”，
// 指向性差且会白白重试 3 次，这里提前失败并给出可操作提示。
async fn ensure_remote_parent_dir(sftp: &SftpSession, remote_path: &str) -> AppResult<()> {
    let Some(parent) = remote_parent_path(remote_path) else {
        return Ok(());
    };
    // metadata 成功不等于父路径就是目录（同名文件会挡住），必须显式判断类型。
    let parent_is_dir = sftp
        .metadata(parent.clone())
        .await
        .map(|meta| meta.is_dir())
        .unwrap_or(false);
    if parent_is_dir {
        return Ok(());
    }
    Err(AppError::new(format!(
        "远端目录不存在或不可访问: {}（单文件上传不会自动创建目录，请先创建该目录，或改用 --recursive 上传整个目录）",
        parent
    )))
}

fn temporary_remote_path(remote_path: &str) -> String {
    format!("{}.part", remote_path)
}

fn temporary_remote_meta_path(remote_path: &str) -> String {
    format!("{}.part.meta", remote_path)
}

fn build_upload_resume_meta(metadata: &std::fs::Metadata) -> UploadResumeMeta {
    let modified_ms = metadata
        .modified()
        .ok()
        .and_then(|modified| modified.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0);
    UploadResumeMeta {
        file_size: metadata.len(),
        modified_ms,
        chunk_bytes: TRANSFER_CHUNK_BYTES,
        confirmed_bytes: 0,
    }
}

pub(crate) async fn upload_file_with_session_async(
    session: &client::Handle<RusshClient>,
    connection: &Connection,
    local_path: &Path,
    remote_path: &str,
) -> AppResult<()> {
    let local_metadata = fs::metadata(local_path)?;
    let resume_meta = build_upload_resume_meta(&local_metadata);
    let file_size = resume_meta.file_size;
    let temp_remote_path = temporary_remote_path(remote_path);
    let temp_remote_meta_path = temporary_remote_meta_path(remote_path);
    let mut last_error: Option<AppError> = None;

    // SFTP 传输不再设置总超时：大文件允许长时间运行，失败时按整次上传重试。
    for attempt in 1..=TRANSFER_MAX_RETRIES {
        let sftp = open_sftp_session(session, connection).await?;
        if attempt == 1 {
            // 父目录缺失属确定性失败（单文件上传不会自动创建目录），
            // 复用本次会话提前失败：既给出可操作报错，也不额外开 SFTP subsystem、不做无谓重试。
            if let Err(error) = ensure_remote_parent_dir(&sftp, remote_path).await {
                let _ = sftp.close().await;
                return Err(error);
            }
        }
        let upload_result = upload_file_once(
            &sftp,
            connection,
            local_path,
            remote_path,
            &temp_remote_path,
            &temp_remote_meta_path,
            &resume_meta,
            file_size,
            attempt,
        )
        .await;
        let _ = sftp.close().await;

        match upload_result {
            Ok(()) => return Ok(()),
            Err(error) if attempt < TRANSFER_MAX_RETRIES => {
                eprintln!(
                    "上传失败，准备重试 {}/{}: {}",
                    attempt + 1,
                    TRANSFER_MAX_RETRIES,
                    error
                );
                last_error = Some(error);
            }
            Err(error) => last_error = Some(error),
        }
    }

    Err(AppError::new(format!(
        "上传失败，已重试 {} 次: {}",
        TRANSFER_MAX_RETRIES,
        last_error
            .map(|error| error.to_string())
            .unwrap_or_else(|| "未知错误".to_string())
    )))
}

async fn upload_file_once(
    sftp: &SftpSession,
    connection: &Connection,
    local_path: &Path,
    remote_path: &str,
    temp_remote_path: &str,
    temp_remote_meta_path: &str,
    resume_meta: &UploadResumeMeta,
    file_size: u64,
    attempt: usize,
) -> AppResult<()> {
    let resume_offset =
        prepare_upload_resume(sftp, temp_remote_path, temp_remote_meta_path, resume_meta).await?;
    let mut local_file = tokio::fs::File::open(local_path).await?;
    if resume_offset > 0 {
        local_file.seek(SeekFrom::Start(resume_offset)).await?;
        eprintln!(
            "发现远端临时文件，断点续传: {}/{} bytes",
            resume_offset, file_size
        );
    }

    // 续传时不能用 APPEND：服务端会忽略偏移量，而 .part 尾部可能已经留有半截数据；
    // 统一按偏移量写，确认进度之后的区域由本次上传重新覆盖。
    let open_flags = if resume_offset > 0 {
        OpenFlags::CREATE | OpenFlags::WRITE
    } else {
        OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE
    };
    let mut remote_file = sftp
        .open_with_flags(temp_remote_path.to_string(), open_flags)
        .await
        .map_err(|error| {
            AppError::new(format!(
                "连接 {} 打开远端临时文件失败: {}",
                connection.name, error
            ))
        })?;
    if resume_offset > 0 {
        remote_file.seek(SeekFrom::Start(resume_offset)).await?;
    }

    let mut buffer = vec![0_u8; TRANSFER_CHUNK_BYTES];
    let mut uploaded = resume_offset;
    // 已写入 meta 的确认进度：续传只会从它之后继续。
    let mut persisted = resume_offset;
    // 起点输出（0% 或续传点）；空文件场景也在这里显示 100%。
    print_upload_progress(uploaded, file_size, attempt)?;
    let mut last_percent = u64::MAX;
    loop {
        let read_bytes = local_file.read(&mut buffer).await?;
        if read_bytes == 0 {
            break;
        }
        // 单次请求过大会触发服务端短写（见 SFTP_WRITE_BYTES），按固定大小切片写入。
        for piece in buffer[..read_bytes].chunks(SFTP_WRITE_BYTES) {
            remote_file.write_all(piece).await?;
        }
        // 切片全部确认后才推进进度：中途失败时服务端可能已落盘一部分，
        // 这段内容必须由下一次续传覆盖，不能算作已完成。
        remote_file.flush().await?;
        uploaded += read_bytes as u64;
        if uploaded - persisted >= UPLOAD_PROGRESS_PERSIST_BYTES {
            persist_upload_progress(sftp, temp_remote_meta_path, resume_meta, uploaded).await?;
            persisted = uploaded;
        }
        // 仅在百分比变化时输出，避免大文件逐 chunk 刷屏。
        let percent = if file_size == 0 {
            100
        } else {
            uploaded.saturating_mul(100) / file_size
        };
        if percent != last_percent {
            last_percent = percent;
            print_upload_progress(uploaded, file_size, attempt)?;
        }
    }

    // 写完后落一次确认进度：后续 shutdown/rename 失败时，下次可以直接复用已写完的数据。
    if uploaded > persisted {
        persist_upload_progress(sftp, temp_remote_meta_path, resume_meta, uploaded).await?;
    }

    remote_file.shutdown().await?;
    verify_remote_temp_size(sftp, temp_remote_path, file_size).await?;
    // 先直接 rename：多数 SFTP 服务端支持原子覆盖，目标文件不会有“先删后建”的缺失窗口。
    // 只有覆盖被拒绝（不支持覆盖的服务端）时才回退到“删除目标再 rename”。
    if sftp
        .rename(temp_remote_path.to_string(), remote_path.to_string())
        .await
        .is_err()
    {
        let _ = sftp.remove_file(remote_path.to_string()).await;
        sftp.rename(temp_remote_path.to_string(), remote_path.to_string())
            .await
            .map_err(|error| {
                AppError::new(format!(
                    "连接 {} 替换远端文件失败: {}",
                    connection.name, error
                ))
            })?;
    }
    let _ = sftp.remove_file(temp_remote_meta_path.to_string()).await;
    eprintln!("上传完成: {} bytes", file_size);
    Ok(())
}

// 续传起点的唯一可信来源是 meta 里记录的 confirmed_bytes：远端 .part 的实际大小可能包含
// 一次失败写入留下的半截数据，直接拿来当起点就会得到大小正确、内容损坏的文件。
async fn prepare_upload_resume(
    sftp: &SftpSession,
    temp_remote_path: &str,
    temp_remote_meta_path: &str,
    resume_meta: &UploadResumeMeta,
) -> AppResult<u64> {
    let previous = match sftp.read(temp_remote_meta_path.to_string()).await {
        Ok(bytes) => serde_json::from_slice::<UploadResumeMeta>(&bytes).ok(),
        Err(_) => None,
    };
    let part_size = sftp
        .metadata(temp_remote_path.to_string())
        .await
        .ok()
        .map(|metadata| metadata.size.unwrap_or(0));

    if let (Some(previous), Some(part_size)) = (previous, part_size) {
        // .part 比本地文件还长说明它不属于当前内容，同样不可续传。
        if upload_resume_meta_matches(&previous, resume_meta) && part_size <= resume_meta.file_size
        {
            // 确认进度不可能超过实际文件长度，也不可能超过本地文件大小。
            return Ok(previous
                .confirmed_bytes
                .min(part_size)
                .min(resume_meta.file_size));
        }
    }

    // 元数据缺失、损坏或本地文件特征变化：旧 .part 不可安全续传，删除后从头开始。
    let _ = sftp.remove_file(temp_remote_path.to_string()).await;
    let _ = sftp.remove_file(temp_remote_meta_path.to_string()).await;
    write_upload_meta(sftp, temp_remote_meta_path, resume_meta).await?;
    Ok(0)
}

// 只比对文件身份字段：confirmed_bytes 会随上传推进，不属于身份的一部分。
fn upload_resume_meta_matches(current: &UploadResumeMeta, expected: &UploadResumeMeta) -> bool {
    current.file_size == expected.file_size
        && current.modified_ms == expected.modified_ms
        && current.chunk_bytes == expected.chunk_bytes
}

async fn write_upload_meta(
    sftp: &SftpSession,
    temp_remote_meta_path: &str,
    meta: &UploadResumeMeta,
) -> AppResult<()> {
    let expected = serde_json::to_vec(meta)?;
    let mut meta_file = sftp
        .open_with_flags(
            temp_remote_meta_path.to_string(),
            OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
        )
        .await
        .map_err(|error| AppError::new(format!("创建远端续传元数据失败: {}", error)))?;
    meta_file
        .write_all(&expected)
        .await
        .map_err(|error| AppError::new(format!("写入远端续传元数据失败: {}", error)))?;
    meta_file
        .shutdown()
        .await
        .map_err(|error| AppError::new(format!("关闭远端续传元数据失败: {}", error)))?;
    Ok(())
}

// 把确认进度写回 meta。中途崩溃只会让进度落后（最多重传 UPLOAD_PROGRESS_PERSIST_BYTES），
// 不会让进度超前于真正落盘的数据，因此续传始终从完整写入的位置继续。
async fn persist_upload_progress(
    sftp: &SftpSession,
    temp_remote_meta_path: &str,
    resume_meta: &UploadResumeMeta,
    confirmed_bytes: u64,
) -> AppResult<()> {
    let mut progress_meta = resume_meta.clone();
    progress_meta.confirmed_bytes = confirmed_bytes;
    write_upload_meta(sftp, temp_remote_meta_path, &progress_meta).await
}

async fn verify_remote_temp_size(
    sftp: &SftpSession,
    temp_remote_path: &str,
    expected_size: u64,
) -> AppResult<()> {
    let metadata = sftp
        .metadata(temp_remote_path.to_string())
        .await
        .map_err(|error| AppError::new(format!("读取远端临时文件大小失败: {}", error)))?;
    let actual_size = metadata.size.unwrap_or(0);
    if actual_size != expected_size {
        return Err(AppError::new(format!(
            "远端临时文件大小不一致: 期望 {} bytes，实际 {} bytes",
            expected_size, actual_size
        )));
    }
    Ok(())
}

fn print_upload_progress(uploaded: u64, total: u64, attempt: usize) -> AppResult<()> {
    if total == 0 {
        eprintln!("上传进度: 100% (0/0 bytes, 第 {} 次)", attempt);
        return Ok(());
    }
    let percent = uploaded.saturating_mul(100) / total;
    eprintln!(
        "上传进度: {}% ({}/{} bytes, 第 {} 次)",
        percent, uploaded, total, attempt
    );
    Ok(())
}

fn print_download_progress(downloaded: u64, total: u64) -> AppResult<()> {
    if total == 0 {
        eprintln!("下载进度: 100% (0/0 bytes)");
        return Ok(());
    }
    let percent = downloaded.saturating_mul(100) / total;
    eprintln!("下载进度: {}% ({}/{} bytes)", percent, downloaded, total);
    Ok(())
}

fn temporary_local_part_path(local_path: &Path) -> PathBuf {
    let mut name = local_path.as_os_str().to_owned();
    name.push(".part");
    PathBuf::from(name)
}

fn temporary_local_meta_path(local_path: &Path) -> PathBuf {
    let mut name = local_path.as_os_str().to_owned();
    name.push(".part.meta");
    PathBuf::from(name)
}

// 本地 .part 续传判定：meta 内容与远端文件特征一致才续传，否则删除 .part 重新下载。
fn resolve_download_resume_offset(
    part_path: &Path,
    meta_path: &Path,
    resume_meta: &UploadResumeMeta,
) -> AppResult<Option<u64>> {
    let expected = serde_json::to_vec(resume_meta)?;
    let current = match fs::read(meta_path) {
        Ok(bytes) => bytes,
        Err(_) => return Ok(None),
    };
    if current != expected {
        let _ = fs::remove_file(part_path);
        let _ = fs::remove_file(meta_path);
        return Ok(None);
    }
    let part_size = match fs::metadata(part_path) {
        Ok(metadata) => metadata.len(),
        Err(_) => return Ok(None),
    };
    if part_size > resume_meta.file_size {
        let _ = fs::remove_file(part_path);
        let _ = fs::remove_file(meta_path);
        return Ok(None);
    }
    Ok(Some(part_size))
}

pub(crate) async fn download_file_with_session_async(
    session: &client::Handle<RusshClient>,
    connection: &Connection,
    remote_path: &str,
    local_path: &Path,
) -> AppResult<()> {
    // 与上传对齐：瞬时失败按整次下载重试，失败重试会从本地 .part 的断点继续。
    let mut last_error: Option<AppError> = None;
    for attempt in 1..=TRANSFER_MAX_RETRIES {
        let sftp = open_sftp_session(session, connection).await?;
        let result = download_file_once(&sftp, connection, remote_path, local_path).await;
        let _ = sftp.close().await;
        match result {
            Ok(()) => return Ok(()),
            Err(error) if attempt < TRANSFER_MAX_RETRIES => {
                eprintln!(
                    "下载失败，准备重试 {}/{}: {}",
                    attempt + 1,
                    TRANSFER_MAX_RETRIES,
                    error
                );
                last_error = Some(error);
            }
            Err(error) => last_error = Some(error),
        }
    }
    Err(AppError::new(format!(
        "下载失败，已重试 {} 次: {}",
        TRANSFER_MAX_RETRIES,
        last_error
            .map(|error| error.to_string())
            .unwrap_or_else(|| "未知错误".to_string())
    )))
}

async fn download_file_once(
    sftp: &SftpSession,
    connection: &Connection,
    remote_path: &str,
    local_path: &Path,
) -> AppResult<()> {
    let remote_metadata = sftp
        .metadata(remote_path.to_string())
        .await
        .map_err(|error| {
            AppError::new(format!(
                "连接 {} 读取远端文件信息失败: {}",
                connection.name, error
            ))
        })?;
    let remote_size = remote_metadata.len();
    let modified_ms = remote_metadata
        .modified()
        .ok()
        .and_then(|modified| modified.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0);
    // 复用 UploadResumeMeta 结构：字段与下载续传元数据一致。
    let resume_meta = UploadResumeMeta {
        file_size: remote_size,
        modified_ms,
        chunk_bytes: TRANSFER_CHUNK_BYTES,
        // 下载侧不用确认进度：本地写失败会直接报错，不存在“半截数据被当成已下载”。
        confirmed_bytes: 0,
    };
    let part_path = temporary_local_part_path(local_path);
    let meta_path = temporary_local_meta_path(local_path);
    let resume_offset =
        resolve_download_resume_offset(&part_path, &meta_path, &resume_meta)?.unwrap_or(0);
    let mut remote_file = sftp.open(remote_path.to_string()).await.map_err(|error| {
        AppError::new(format!(
            "连接 {} 打开远端文件失败: {}",
            connection.name, error
        ))
    })?;
    let mut local_file = tokio::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .open(&part_path)
        .await?;
    if resume_offset > 0 {
        local_file.seek(SeekFrom::Start(resume_offset)).await?;
        remote_file.seek(SeekFrom::Start(resume_offset)).await?;
        eprintln!(
            "发现本地临时文件，断点续传: {}/{} bytes",
            resume_offset, remote_size
        );
    } else {
        local_file.set_len(0).await?;
    }
    // 下载前写入元数据，中断后下次可据此判定续传。
    fs::write(&meta_path, serde_json::to_vec(&resume_meta)?)?;
    let mut buffer = vec![0_u8; TRANSFER_CHUNK_BYTES];
    let mut downloaded = resume_offset;
    print_download_progress(downloaded, remote_size)?;
    let mut last_percent = u64::MAX;
    loop {
        let read_bytes = remote_file.read(&mut buffer).await?;
        if read_bytes == 0 {
            break;
        }
        local_file.write_all(&buffer[..read_bytes]).await?;
        downloaded += read_bytes as u64;
        let percent = if remote_size == 0 {
            100
        } else {
            downloaded.saturating_mul(100) / remote_size
        };
        if percent != last_percent {
            last_percent = percent;
            print_download_progress(downloaded, remote_size)?;
        }
    }
    local_file.shutdown().await?;
    if downloaded != remote_size {
        return Err(AppError::new(format!(
            "下载大小不一致: 期望 {} bytes，实际 {} bytes",
            remote_size, downloaded
        )));
    }
    tokio::fs::rename(&part_path, local_path).await?;
    let _ = fs::remove_file(&meta_path);
    Ok(())
}

async fn upload_file_async(
    configs: &[Connection],
    connection: &Connection,
    local_path: &Path,
    remote_path: &str,
) -> AppResult<()> {
    let session = connect_russh(configs, connection).await?;
    let result =
        upload_file_with_session_async(&session, connection, local_path, remote_path).await;
    let _ = session
        .disconnect(Disconnect::ByApplication, "", "English")
        .await;
    result
}

async fn download_file_async(
    configs: &[Connection],
    connection: &Connection,
    remote_path: &str,
    local_path: &Path,
) -> AppResult<()> {
    let session = connect_russh(configs, connection).await?;
    let result =
        download_file_with_session_async(&session, connection, remote_path, local_path).await;
    let _ = session
        .disconnect(Disconnect::ByApplication, "", "English")
        .await;
    result
}

pub(crate) fn upload_file(
    configs: &[Connection],
    connection: &Connection,
    local_path: &Path,
    remote_path: &str,
    timeout_ms: Option<u64>,
) -> AppResult<()> {
    let runtime = crate::runtime::shared_runtime()?;
    match timeout_ms {
        Some(timeout_ms) => block_with_timeout(
            &runtime,
            timeout_ms,
            upload_file_async(configs, connection, local_path, remote_path),
        ),
        None => runtime.block_on(upload_file_async(
            configs,
            connection,
            local_path,
            remote_path,
        )),
    }
}

pub(crate) fn download_file(
    configs: &[Connection],
    connection: &Connection,
    remote_path: &str,
    local_path: &Path,
    timeout_ms: Option<u64>,
) -> AppResult<()> {
    match timeout_ms {
        Some(timeout_ms) => run_with_timeout(
            timeout_ms,
            download_file_async(configs, connection, remote_path, local_path),
        ),
        None => {
            let runtime = crate::runtime::shared_runtime()?;
            runtime.block_on(download_file_async(
                configs,
                connection,
                remote_path,
                local_path,
            ))
        }
    }
}

// 远端目录逐级创建，已存在的层级忽略错误。
// 远端目录逐级创建：已存在的层级视为成功，其余错误先确认目录确实可用再上报，
// 避免把权限问题吞掉后在写文件阶段才以难懂的形式暴露。
async fn ensure_remote_dir_all(sftp: &SftpSession, remote_dir: &str) -> AppResult<()> {
    let mut current = String::new();
    if remote_dir.starts_with('/') {
        current.push('/');
    }
    for part in remote_dir.split('/').filter(|part| !part.is_empty()) {
        if !current.is_empty() && !current.ends_with('/') {
            current.push('/');
        }
        current.push_str(part);
        if let Err(error) = sftp.create_dir(current.clone()).await {
            // 多数服务端用 already-exists 表示“已存在”，也有服务端返回通用失败；
            // 用 metadata 兜底确认，两种情况都能正确区分“已存在”与“真的失败”。
            let already_dir = sftp
                .metadata(current.clone())
                .await
                .map(|metadata| metadata.is_dir())
                .unwrap_or(false);
            if already_dir {
                continue;
            }
            return Err(AppError::new(format!(
                "创建远端目录 {} 失败: {}",
                current, error
            )));
        }
    }
    Ok(())
}

pub(crate) async fn upload_dir_with_session_async(
    session: &client::Handle<RusshClient>,
    connection: &Connection,
    local_dir: &Path,
    remote_dir: &str,
) -> AppResult<()> {
    // daemon 模式也做目录检查（no-cache 侧在 upload_dir 已检查），保证两模式报错一致。
    if !local_dir.is_dir() {
        return Err(AppError::new(format!(
            "--recursive 上传需要本地目录路径，当前为: {}",
            local_dir.display()
        )));
    }
    // 一个 SFTP 会话完成“建齐目录 + 收集文件清单”：不再按目录层级和文件数反复握手。
    let sftp = open_sftp_session(session, connection).await?;
    let mut tasks = Vec::new();
    if let Err(error) = collect_upload_tasks(&sftp, local_dir, remote_dir, &mut tasks).await {
        let _ = sftp.close().await;
        return Err(error);
    }
    let mut failed: Vec<&UploadTask> = Vec::new();
    for chunk in tasks.chunks(TRANSFER_CONCURRENCY) {
        let futures = chunk
            .iter()
            .map(|task| upload_file_shared(&sftp, connection, &task.local_path, &task.remote_path))
            .collect();
        for (task, result) in chunk.iter().zip(join_all(futures).await) {
            if result.is_err() {
                failed.push(task);
            }
        }
    }
    let _ = sftp.close().await;
    // 共享会话上失败的文件走慢路径：每次尝试重新开会话，保留原有的重试与续传语义。
    // 共享会话整体损坏时，所有文件都会落到这里，逐个人工重建连接即可恢复。
    for task in failed {
        upload_file_with_session_async(session, connection, &task.local_path, &task.remote_path)
            .await?;
    }
    Ok(())
}

// 本地目录遍历：逐层建远端目录并收集待上传文件，符号链接不跟随目录（防循环）。
async fn collect_upload_tasks(
    sftp: &SftpSession,
    local_dir: &Path,
    remote_dir: &str,
    tasks: &mut Vec<UploadTask>,
) -> AppResult<()> {
    ensure_remote_dir_all(sftp, remote_dir).await?;
    for entry in fs::read_dir(local_dir)? {
        let path = entry?.path();
        let name = path
            .file_name()
            .and_then(|item| item.to_str())
            .ok_or_else(|| AppError::new("本地路径包含非 UTF-8 文件名"))?
            .to_string();
        let remote_child = format!("{}/{}", remote_dir.trim_end_matches('/'), name);
        let file_type = fs::symlink_metadata(&path)?.file_type();
        if file_type.is_dir() {
            Box::pin(collect_upload_tasks(sftp, &path, &remote_child, tasks)).await?;
        } else if file_type.is_symlink() {
            // 符号链接不递归跟随（防目录循环）：指向目录的链接跳过，指向文件的链接上传其内容。
            let target_is_dir = fs::metadata(&path)
                .map(|meta| meta.is_dir())
                .unwrap_or(true);
            if target_is_dir {
                continue;
            }
            tasks.push(UploadTask {
                local_path: path,
                remote_path: remote_child,
            });
        } else {
            tasks.push(UploadTask {
                local_path: path,
                remote_path: remote_child,
            });
        }
    }
    Ok(())
}

// 共享会话上的单次上传：失败由调用方回退到带重试的独立会话路径。
async fn upload_file_shared(
    sftp: &SftpSession,
    connection: &Connection,
    local_path: &Path,
    remote_path: &str,
) -> AppResult<()> {
    let local_metadata = fs::metadata(local_path)?;
    let resume_meta = build_upload_resume_meta(&local_metadata);
    let file_size = resume_meta.file_size;
    upload_file_once(
        sftp,
        connection,
        local_path,
        remote_path,
        &temporary_remote_path(remote_path),
        &temporary_remote_meta_path(remote_path),
        &resume_meta,
        file_size,
        1,
    )
    .await
}

pub(crate) async fn download_dir_with_session_async(
    session: &client::Handle<RusshClient>,
    connection: &Connection,
    remote_dir: &str,
    local_dir: &Path,
) -> AppResult<()> {
    fs::create_dir_all(local_dir)?;
    // 一个 SFTP 会话遍历整棵目录树：不再为每个目录层级单独握手。
    let sftp = open_sftp_session(session, connection).await?;
    let mut tasks = Vec::new();
    if let Err(error) =
        collect_download_tasks(&sftp, connection, remote_dir, local_dir, &mut tasks).await
    {
        let _ = sftp.close().await;
        return Err(error);
    }
    let mut failed: Vec<&DownloadTask> = Vec::new();
    for chunk in tasks.chunks(TRANSFER_CONCURRENCY) {
        let futures = chunk
            .iter()
            .map(|task| download_file_once(&sftp, connection, &task.remote_path, &task.local_path))
            .collect();
        for (task, result) in chunk.iter().zip(join_all(futures).await) {
            if result.is_err() {
                failed.push(task);
            }
        }
    }
    let _ = sftp.close().await;
    // 共享会话上失败的先回退到带重试的独立会话路径（失败项很少，串行即可）。
    for task in failed {
        download_file_with_session_async(session, connection, &task.remote_path, &task.local_path)
            .await?;
    }
    Ok(())
}

// 远端目录遍历：校验根路径是目录、按需创建本地目录并收集文件。
async fn collect_download_tasks(
    sftp: &SftpSession,
    connection: &Connection,
    remote_dir: &str,
    local_dir: &Path,
    tasks: &mut Vec<DownloadTask>,
) -> AppResult<()> {
    let remote_meta = sftp
        .metadata(remote_dir.to_string())
        .await
        .map_err(|error| {
            AppError::new(format!(
                "连接 {} 读取远端目录信息失败: {}",
                connection.name, error
            ))
        })?;
    if !remote_meta.is_dir() {
        return Err(AppError::new(format!(
            "--recursive 下载需要远端目录路径: {}",
            remote_dir
        )));
    }
    fs::create_dir_all(local_dir)?;
    let entries = sftp
        .read_dir(remote_dir.to_string())
        .await
        .map_err(|error| {
            AppError::new(format!(
                "连接 {} 读取远端目录失败: {}",
                connection.name, error
            ))
        })?;
    for entry in entries {
        let name = entry.file_name();
        if name == "." || name == ".." {
            continue;
        }
        let remote_child = format!("{}/{}", remote_dir.trim_end_matches('/'), name);
        let local_child = local_dir.join(&name);
        if entry.file_type().is_dir() {
            Box::pin(collect_download_tasks(
                sftp,
                connection,
                &remote_child,
                &local_child,
                tasks,
            ))
            .await?;
        } else if entry.file_type().is_file() {
            tasks.push(DownloadTask {
                remote_path: remote_child,
                local_path: local_child,
            });
        }
    }
    Ok(())
}

async fn upload_dir_async(
    configs: &[Connection],
    connection: &Connection,
    local_dir: &Path,
    remote_dir: &str,
) -> AppResult<()> {
    let session = connect_russh(configs, connection).await?;
    let result = upload_dir_with_session_async(&session, connection, local_dir, remote_dir).await;
    let _ = session
        .disconnect(Disconnect::ByApplication, "", "English")
        .await;
    result
}

async fn download_dir_async(
    configs: &[Connection],
    connection: &Connection,
    remote_dir: &str,
    local_dir: &Path,
) -> AppResult<()> {
    let session = connect_russh(configs, connection).await?;
    let result = download_dir_with_session_async(&session, connection, remote_dir, local_dir).await;
    let _ = session
        .disconnect(Disconnect::ByApplication, "", "English")
        .await;
    result
}

pub(crate) fn upload_dir(
    configs: &[Connection],
    connection: &Connection,
    local_dir: &Path,
    remote_dir: &str,
    timeout_ms: Option<u64>,
) -> AppResult<()> {
    if !local_dir.is_dir() {
        return Err(AppError::new(format!(
            "--recursive 上传需要本地目录路径，当前为: {}",
            local_dir.display()
        )));
    }
    let runtime = crate::runtime::shared_runtime()?;
    match timeout_ms {
        Some(timeout_ms) => block_with_timeout(
            &runtime,
            timeout_ms,
            upload_dir_async(configs, connection, local_dir, remote_dir),
        ),
        None => runtime.block_on(upload_dir_async(
            configs,
            connection,
            local_dir,
            remote_dir,
        )),
    }
}

pub(crate) fn download_dir(
    configs: &[Connection],
    connection: &Connection,
    remote_dir: &str,
    local_dir: &Path,
    timeout_ms: Option<u64>,
) -> AppResult<()> {
    match timeout_ms {
        Some(timeout_ms) => run_with_timeout(
            timeout_ms,
            download_dir_async(configs, connection, remote_dir, local_dir),
        ),
        None => {
            let runtime = crate::runtime::shared_runtime()?;
            runtime.block_on(download_dir_async(
                configs,
                connection,
                remote_dir,
                local_dir,
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration as StdDuration;

    // 目录传输的并发依赖这个 join：顺序必须稳定，且慢任务完成后能唤醒整个 join。
    #[test]
    fn join_all_preserves_order_and_completes() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let futures: Vec<std::pin::Pin<Box<dyn std::future::Future<Output = i32>>>> = vec![
            Box::pin(async {
                tokio::time::sleep(StdDuration::from_millis(20)).await;
                1
            }),
            Box::pin(async { 2 }),
            Box::pin(async {
                tokio::time::sleep(StdDuration::from_millis(5)).await;
                3
            }),
        ];
        let values = runtime.block_on(join_all(futures));
        assert_eq!(values, vec![1, 2, 3]);
        let empty: Vec<u8> = runtime.block_on(join_all(Vec::<std::future::Ready<u8>>::new()));
        assert!(empty.is_empty());
    }

    #[test]
    fn remote_parent_path_handles_absolute_relative_and_root() {
        assert_eq!(remote_parent_path("/tmp/a/b.txt").as_deref(), Some("/tmp/a"));
        assert_eq!(remote_parent_path("a/b.txt").as_deref(), Some("a"));
        assert_eq!(remote_parent_path("/b.txt").as_deref(), Some("/"));
        // 不含目录部分：等价于会话当前目录，不需要父目录检查
        assert_eq!(remote_parent_path("b.txt"), None);
        assert_eq!(remote_parent_path("dir/"), None);
        // 尾部斜杠先被裁掉："/tmp/dir/" 视作目录 "/tmp/dir"，其父目录是 "/tmp"
        assert_eq!(remote_parent_path("/tmp/dir/").as_deref(), Some("/tmp"));
    }

    // 回归：旧版本写的 meta 没有 confirmedBytes，必须解析成“确认进度 0”，
    // 绝不能退回用 .part 大小当起点——那正是静默损坏文件的成因。
    #[test]
    fn upload_resume_meta_parses_legacy_without_progress() {
        let legacy: UploadResumeMeta =
            serde_json::from_slice(br#"{"fileSize":10,"modifiedMs":20,"chunkBytes":1048576}"#)
                .unwrap();
        assert_eq!(legacy.file_size, 10);
        assert_eq!(legacy.confirmed_bytes, 0);
    }

    // 下载侧复用同一个结构：确认进度为 0 时不参与序列化，元数据仍可与旧版本逐字节比对。
    #[test]
    fn upload_resume_meta_omits_zero_progress() {
        let meta = UploadResumeMeta {
            file_size: 10,
            modified_ms: 20,
            chunk_bytes: TRANSFER_CHUNK_BYTES,
            confirmed_bytes: 0,
        };
        assert_eq!(
            serde_json::to_string(&meta).unwrap(),
            format!(
                r#"{{"fileSize":10,"modifiedMs":20,"chunkBytes":{}}}"#,
                TRANSFER_CHUNK_BYTES
            )
        );
    }

    #[test]
    fn resume_identity_ignores_confirmed_progress() {
        let base = UploadResumeMeta {
            file_size: 10,
            modified_ms: 20,
            chunk_bytes: TRANSFER_CHUNK_BYTES,
            confirmed_bytes: 0,
        };
        let progressed = UploadResumeMeta {
            confirmed_bytes: 8,
            ..base.clone()
        };
        assert!(upload_resume_meta_matches(&base, &progressed));
        let changed = UploadResumeMeta {
            file_size: 11,
            ..base.clone()
        };
        assert!(!upload_resume_meta_matches(&base, &changed));
    }
}

#[cfg(test)]
mod regression_invariants {
    use super::*;
    use crate::daemon::DaemonResponse;
    use serde_json::json;

    #[test]
    fn resume_identity_and_legacy_progress_are_independent() {
        // 用旧版落盘字段构造输入，避免新旧两端同时改名仍能通过往返测试。
        for size in [0, 1, 65535, 65536, 65537, 8 << 20, u64::MAX] {
            let legacy = json!({"fileSize": size, "modifiedMs": 42, "chunkBytes": 1048576});
            let base: UploadResumeMeta = serde_json::from_value(legacy.clone()).unwrap();
            assert_eq!(base.confirmed_bytes, 0);
            assert_eq!(serde_json::to_value(&base).unwrap(), legacy);
            for mask in 0..8 {
                for progress in [0, size / 2, size, size.saturating_add(1)] {
                    let mut wire = json!({
                        "fileSize": size ^ (mask & 1),
                        "modifiedMs": if mask & 2 == 0 { 42 } else { 43 },
                        "chunkBytes": if mask & 4 == 0 { 1048576 } else { 65536 },
                    });
                    if progress != 0 {
                        wire["confirmedBytes"] = json!(progress);
                    }
                    let other: UploadResumeMeta = serde_json::from_value(wire.clone()).unwrap();
                    assert_eq!(other.confirmed_bytes, progress);
                    assert_eq!(serde_json::to_value(&other).unwrap(), wire);
                    assert_eq!(upload_resume_meta_matches(&base, &other), mask == 0, "{wire}");
                }
            }
        }
    }

    #[test]
    fn daemon_output_cannot_change_frame_or_stop_signal() {
        for text in ["stop", "", "\r\n", "\0中\n{\"stop\":true}", "尾部  \n"] {
            for exit in [0, 1, u32::MAX] {
                for stop in [false, true] {
                    for truncated in [None, Some(false), Some(true)] {
                        let mut wire = json!({"ok": true, "stdout": text, "stderr": text, "exit_code": exit});
                        if stop {
                            wire["stop"] = json!(true);
                        }
                        if let Some(flag) = truncated {
                            wire["truncated"] = json!(flag);
                        }
                        let response: DaemonResponse = serde_json::from_value(wire.clone()).unwrap();
                        assert_eq!(response.exit_code, Some(exit));
                        assert_eq!(response.truncated, truncated);
                        let bytes = serde_json::to_vec(&response).unwrap();
                        assert!(!bytes.contains(&b'\n'));
                        assert_eq!(serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(), wire);
                    }
                }
            }
        }
    }
}
