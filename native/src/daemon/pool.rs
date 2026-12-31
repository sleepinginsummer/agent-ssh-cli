// 每个连接名最多有一个可分配的会话。网络建连和通道操作都在池锁外进行。
use super::*;
use std::sync::OnceLock;

pub(super) const CHANNEL_LIMIT: usize = 4;
use crate::config::FileVersion;
type KeyVersions = [Option<FileVersion>; 2];

// 与 ssh.rs 的 load_secret_key 一样直接使用配置路径，跟随符号链接。
// 热路径只查文件身份与时间，不在全局池锁内读私钥内容。
fn key_version(path: &str) -> AppResult<FileVersion> {
    FileVersion::read(Path::new(path))
        .map_err(|e| AppError::new(format!("读取 SSH 私钥信息失败: {path}，{e}")))
}

impl DaemonInner {
    pub(super) fn load(path: &Path) -> AppResult<Self> {
        let inner = Self {
            config_snapshot: ConfigSnapshot::read(path)?,
            configs: load_config(path)?,
            connections: HashMap::new(),
        };
        inner.verify_snapshot(path)?;
        Ok(inner)
    }

    pub(super) fn verify_snapshot(&self, path: &Path) -> AppResult<()> {
        if !self.config_snapshot.metadata_matches(path)? {
            return Err(AppError::new("读取期间 SSH 配置或凭据发生变化，请重试"));
        }
        Ok(())
    }

    // 仅访问本次实际用到的私钥，其他连接的私钥可能不可读。
    pub(super) fn key_versions(&self, connection: &Connection) -> AppResult<KeyVersions> {
        let jump = connection
            .jump_host
            .as_deref()
            .map(|name| find_connection(&self.configs, name))
            .transpose()?;
        Ok([
            connection
                .private_key
                .as_deref()
                .map(key_version)
                .transpose()?,
            jump.and_then(|j| j.private_key.as_deref())
                .map(key_version)
                .transpose()?,
        ])
    }
}

pub(super) struct PoolEntry {
    pub(super) session: Arc<client::Handle<RusshClient>>,
    pub(super) budget: Arc<ChannelBudget>,
    pub(super) probes: ProbeCache,
    runtime: tokio::runtime::Handle,
}

// 池移除时只放弃自己的引用。最后一个通道退出后才主动断开 russh 会话。
impl Drop for PoolEntry {
    fn drop(&mut self) {
        let session = Arc::clone(&self.session);
        self.runtime.spawn(async move {
            if !session.is_closed() {
                let _ = session
                    .disconnect(Disconnect::ByApplication, "", "English")
                    .await;
            }
        });
    }
}

pub(super) struct Slot {
    keys: KeyVersions,
    status: Status,
}

enum Status {
    Connecting(Arc<OnceLock<AppError>>),
    Ready {
        entry: Arc<PoolEntry>,
        users: usize,
        idle_since: Instant,
        ttl: Duration,
    },
}

impl Slot {
    #[cfg(test)]
    pub(super) fn waiters(&self) -> usize {
        match &self.status {
            Status::Connecting(id) => Arc::strong_count(id) - 2,
            Status::Ready { entry, .. } => Arc::weak_count(entry),
        }
    }
    pub(super) fn expired(&self) -> bool {
        match &self.status {
            Status::Connecting(_) => false,
            Status::Ready {
                entry,
                users,
                idle_since,
                ttl,
            } => {
                entry.budget.is_bad()
                    || entry.session.is_closed()
                    || (*users == 0 && idle_since.elapsed() >= *ttl)
            }
        }
    }
}

pub(super) struct Lease<'a> {
    state: &'a DaemonState,
    pub(super) entry: Arc<PoolEntry>,
    pub(super) connection: Connection,
    ttl: Duration,
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        let mut inner = self.state.lock_inner();
        let name = &self.connection.name;
        if let Some(Slot {
            status:
                Status::Ready {
                    entry,
                    users,
                    idle_since,
                    ttl,
                },
            ..
        }) = inner.connections.get_mut(name)
        {
            // 旧请求迟到的释放不能删除、续期或重新放回同名的新连接。
            if Arc::ptr_eq(entry, &self.entry) {
                *users -= 1;
                if entry.budget.is_bad() || entry.session.is_closed() {
                    inner.connections.remove(name);
                } else if *users == 0 {
                    *idle_since = Instant::now();
                    *ttl = self.ttl;
                }
                self.state.changed.notify_all();
            }
        }
    }
}

// 等待者持有同一份失败结果。即使建连线程提前退出，也不会留下永久的 Connecting。
struct Connecting<'a> {
    state: &'a DaemonState,
    name: &'a str,
    failure: Arc<OnceLock<AppError>>,
}

impl Connecting<'_> {
    fn owns(&self, inner: &DaemonInner) -> bool {
        matches!(inner.connections.get(self.name), Some(Slot { status: Status::Connecting(id), .. }) if Arc::ptr_eq(id, &self.failure))
    }
}

impl Drop for Connecting<'_> {
    fn drop(&mut self) {
        let mut inner = self.state.lock_inner();
        if self.owns(&inner) {
            self.failure.get_or_init(|| AppError::new("SSH 建连已取消"));
            inner.connections.remove(self.name);
        }
        self.state.changed.notify_all();
    }
}

impl DaemonState {
    async fn open_session(
        &self,
        configs: &[Connection],
        connection: &Connection,
        budget: Arc<ChannelBudget>,
    ) -> AppResult<client::Handle<RusshClient>> {
        #[cfg(test)]
        if let Some(path) = &self.test_known_hosts {
            return super::pool_tests::connect_local(connection, path, budget).await;
        }
        connect_russh_with_budget(configs, connection, Some(budget)).await
    }

    pub(super) fn acquire(
        &self,
        path: &Path,
        request: &DaemonRequest,
        ttl_ms: u64,
    ) -> AppResult<Lease<'_>> {
        let name = &request.connection_name;
        let ttl = Duration::from_millis(ttl_ms);
        let timeout = request.timeout.unwrap_or(DAEMON_CONNECT_TIMEOUT_MS);
        let budget = Duration::from_millis(timeout.min(DAEMON_CONNECT_TIMEOUT_MS));
        let started = Instant::now();
        let queue_timeout = || AppError::timeout("等待 SSH 会话通道超时");
        let mut inner = self.lock_inner();
        loop {
            let connection = self.prepare_request(&mut inner, path, request)?;
            let keys = inner.key_versions(&connection)?;
            if inner
                .connections
                .get(name)
                .is_some_and(|slot| slot.keys != keys || slot.expired())
            {
                inner.connections.remove(name);
                self.changed.notify_all();
            }
            if let Some(slot) = inner.connections.get_mut(name) {
                // 记录等待的会话身份。即使新会话也恰好满载，换代时仍需重新校验请求。
                let (failure, waiting_on) = match &mut slot.status {
                    Status::Ready { entry, users, .. } if *users < CHANNEL_LIMIT => {
                        *users += 1;
                        return Ok(Lease {
                            state: self,
                            entry: Arc::clone(entry),
                            connection,
                            ttl,
                        });
                    }
                    Status::Ready { entry, .. } => (None, Some(Arc::downgrade(entry))),
                    Status::Connecting(id) => (Some(Arc::clone(id)), None),
                };
                let remaining = budget
                    .checked_sub(started.elapsed())
                    .ok_or_else(queue_timeout)?;
                // 只在本次建连结束或本连接有空位后重读配置，避免无关请求唤醒全部队列做文件 IO。
                let (guard, _) = self
                    .changed
                    .wait_timeout_while(inner, remaining, |inner| {
                        match (
                            inner.connections.get(name).map(|slot| &slot.status),
                            &failure,
                        ) {
                            (Some(Status::Connecting(id)), Some(expected)) => {
                                Arc::ptr_eq(id, expected)
                            }
                            (Some(Status::Ready { entry, users, .. }), None) => {
                                *users >= CHANNEL_LIMIT
                                    && waiting_on.as_ref().is_some_and(|expected| {
                                        expected.as_ptr() == Arc::as_ptr(entry)
                                    })
                            }
                            _ => false,
                        }
                    })
                    .unwrap_or_else(|p| p.into_inner());
                inner = guard;
                if let Some(error) = failure.as_deref().and_then(OnceLock::get) {
                    return Err(error.clone());
                }
                if started.elapsed() >= budget {
                    return Err(queue_timeout());
                }
                // 唤醒可能源于凭据轮换、连接过期或其他连接释放，重新检查所有条件。
                continue;
            }

            let configs = inner.configs.clone();
            let failure = Arc::new(OnceLock::new());
            inner.connections.insert(
                name.clone(),
                Slot {
                    keys,
                    status: Status::Connecting(Arc::clone(&failure)),
                },
            );
            drop(inner);
            let attempt = Connecting {
                state: self,
                name,
                failure,
            };
            let budget = Arc::new(ChannelBudget::new());
            let result = self.run_with_timeout(
                timeout,
                self.open_session(&configs, &connection, budget.clone()),
            );
            let session = result.inspect_err(|error| {
                let _ = attempt.failure.set(error.clone());
            })?;
            let entry = Arc::new(PoolEntry {
                session: Arc::new(session),
                budget,
                probes: ProbeCache::default(),
                runtime: self.runtime.handle().clone(),
            });
            // 必须先释放此锁再析构 attempt。旧建连即使成功，也不能覆盖新一代连接。
            let mut current = self.lock_inner();
            if !attempt.owns(&current)
                || current.verify_snapshot(path).is_err()
                || current.key_versions(&connection)? != keys
            {
                let error = AppError::new("SSH 建连期间配置或凭据发生变化，请重试");
                let _ = attempt.failure.set(error.clone());
                return Err(error);
            }
            current.connections.insert(
                name.clone(),
                Slot {
                    keys,
                    status: Status::Ready {
                        entry: Arc::clone(&entry),
                        users: 1,
                        idle_since: Instant::now(),
                        ttl,
                    },
                },
            );
            return Ok(Lease {
                state: self,
                entry,
                connection,
                ttl,
            });
        }
    }
}
