// 异步运行时辅助：把 tokio 运行时创建与超时封装集中在一处，供 exec/transfer/daemon 复用。

use crate::{AppError, AppResult};
use std::sync::OnceLock;
use std::time::Duration;

// 进程级共享 runtime：CLI 是短命进程，但一次调用可能先后创建多个 future
// （exec/transfer/daemon 各自封装），复用一份线程池即可，不必反复创建销毁。
// daemon 走自己的 runtime（见 daemon.rs），不经过这里。
static SHARED_RUNTIME: OnceLock<Result<tokio::runtime::Runtime, String>> = OnceLock::new();

pub(crate) fn shared_runtime() -> AppResult<&'static tokio::runtime::Runtime> {
    SHARED_RUNTIME
        .get_or_init(|| tokio::runtime::Runtime::new().map_err(|error| error.to_string()))
        .as_ref()
        .map_err(|error| AppError::new(format!("创建 tokio runtime 失败: {}", error)))
}

pub(crate) fn run_with_timeout<T, F>(timeout_ms: u64, future: F) -> AppResult<T>
where
    F: std::future::Future<Output = AppResult<T>>,
{
    block_with_timeout(shared_runtime()?, timeout_ms, future)
}

pub(crate) fn block_with_timeout<T, F>(
    runtime: &tokio::runtime::Runtime,
    timeout_ms: u64,
    future: F,
) -> AppResult<T>
where
    F: std::future::Future<Output = AppResult<T>>,
{
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_millis(timeout_ms), future)
            .await
            .map_err(|_| AppError::timeout(format!("操作超时: {} ms", timeout_ms)))?
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // 超时必须带标记：daemon 的 exec 重试靠它区分“连接坏了”和“可能已经在远端跑过”。
    #[test]
    fn block_with_timeout_marks_timeout_errors() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let error = block_with_timeout(&runtime, 10, async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            Ok::<(), AppError>(())
        })
        .unwrap_err();
        assert!(error.is_timeout());
        assert_eq!(error.to_string(), "操作超时: 10 ms");
    }

    // 共享 runtime 必须可重复获取，且不会因为第二次调用而重建。
    #[test]
    fn shared_runtime_is_reused() {
        let first = shared_runtime().unwrap();
        let second = shared_runtime().unwrap();
        assert!(std::ptr::eq(first, second));
    }
}
