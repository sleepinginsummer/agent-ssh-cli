// 只连接回环地址，独立 known_hosts。通过真实 russh 握手和通道统计认证与下发次数。
use super::*;
use russh::server::{self, Auth, Session};
use std::thread;

pub(super) async fn connect_local(
    connection: &Connection,
    path: &Path,
    budget: Arc<ChannelBudget>,
) -> AppResult<client::Handle<RusshClient>> {
    let mut handler = RusshClient::for_test(connection.port, path.to_owned());
    handler.budget = Some(budget);
    let mut handle = client::connect(
        Arc::new(crate::ssh::ssh_client_config()),
        ("127.0.0.1", connection.port),
        handler,
    )
    .await
    .map_err(|e| AppError::new(e.to_string()))?;
    let auth = handle
        .authenticate_password(
            connection.username.clone(),
            connection.password.clone().unwrap(),
        )
        .await
        .map_err(|e| AppError::new(e.to_string()))?;
    if !auth.success() {
        return Err(AppError::new("模拟认证失败"));
    }
    Ok(handle)
}

#[derive(Default)]
struct Stats {
    logins: Mutex<Vec<String>>,
    commands: Mutex<Vec<String>>,
    opens: AtomicUsize,
    reject_open: AtomicBool,
    hold_open: AtomicBool,
    reject_after_probe: AtomicBool,
    live: AtomicUsize,
    peak: AtomicUsize,
    hold_auth: AtomicBool,
    reject_auth: AtomicBool,
    release: AtomicBool,
}

struct Server(
    Arc<Stats>,
    HashMap<russh::ChannelId, russh::Channel<server::Msg>>,
);
impl server::Handler for Server {
    type Error = russh::Error;
    async fn auth_password(&mut self, _: &str, password: &str) -> Result<Auth, Self::Error> {
        self.0.logins.lock().unwrap().push(password.into());
        while self.0.hold_auth.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        Ok(if self.0.reject_auth.load(Ordering::SeqCst) {
            Auth::reject()
        } else {
            Auth::Accept
        })
    }
    async fn channel_open_session(
        &mut self,
        channel: russh::Channel<server::Msg>,
        _: &mut Session,
    ) -> Result<bool, Self::Error> {
        self.0.opens.fetch_add(1, Ordering::SeqCst);
        while self.0.hold_open.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        if self.0.reject_open.swap(false, Ordering::SeqCst) {
            return Ok(false);
        }
        let live = self.0.live.fetch_add(1, Ordering::SeqCst) + 1;
        self.0.peak.fetch_max(live, Ordering::SeqCst);
        self.1.insert(channel.id(), channel);
        Ok(true)
    }
    async fn channel_close(
        &mut self,
        id: russh::ChannelId,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        self.1.remove(&id);
        self.0.live.fetch_sub(1, Ordering::SeqCst);
        Ok(())
    }
    async fn subsystem_request(
        &mut self,
        id: russh::ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        assert_eq!(name, "sftp");
        session.channel_success(id)?;
        let mut scripts = crate::script_check::tests::Scripts::default();
        scripts.0.insert("ok".into(), b"true".to_vec());
        russh_sftp::server::run(self.1.remove(&id).unwrap().into_stream(), scripts).await;
        Ok(())
    }
    async fn exec_request(
        &mut self,
        id: russh::ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let command = String::from_utf8(data.to_owned()).unwrap();
        self.1.remove(&id);
        if command == crate::privilege::SUDO_REQUIRE_TTY_PROBE
            && self.0.reject_after_probe.load(Ordering::SeqCst)
        {
            self.0.reject_open.store(true, Ordering::SeqCst);
        }
        self.0.commands.lock().unwrap().push(command.clone());
        session.channel_success(id)?;
        let handle = session.handle();
        let stats = self.0.clone();
        tokio::spawn(async move {
            if command.starts_with("echo hold") || command.contains("bash ok") {
                while !stats.release.load(Ordering::SeqCst) {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            }
            let _ = handle.data(id, command).await;
            let _ = handle.exit_status_request(id, 0).await;
            let _ = handle.eof(id).await;
            let _ = handle.close(id).await;
        });
        Ok(())
    }
}

struct Fixture {
    state: Arc<DaemonState>,
    stats: Arc<Stats>,
    path: PathBuf,
    _dir: tempfile::TempDir,
}

fn until(mut condition: impl FnMut() -> bool) {
    let start = Instant::now();
    while !condition() {
        assert!(
            start.elapsed() < Duration::from_secs(4),
            "等待模拟服务器超时"
        );
        thread::sleep(Duration::from_millis(2));
    }
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ssh-config.json");
        let hosts = dir.path().join("known_hosts");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let key: russh::keys::PrivateKey =
            russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&[19; 32]).into();
        fs::write(
            &hosts,
            format!(
                "[127.0.0.1]:{port} {}\n",
                key.public_key().to_openssh().unwrap()
            ),
        )
        .unwrap();
        let config = serde_json::json!([{
            "name": "test", "host": "127.0.0.1", "port": port, "username": "tester",
            "password": "first", "blockedCommands": ["rm"], "privilegeEnabled": true, "suPassword": "test-su"
        }]);
        fs::write(&path, config.to_string()).unwrap();
        crate::config::prepare_connection_config(&path, "test").unwrap();
        let mut state = DaemonState::new(&path, &dir.path().join("socket")).unwrap();
        state.test_known_hosts = Some(hosts);
        let stats = Arc::new(Stats::default());
        let server_stats = stats.clone();
        state.runtime.spawn(async move {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            let config = Arc::new(server::Config {
                keys: vec![key],
                auth_rejection_time: Duration::ZERO,
                ..Default::default()
            });
            while let Ok((stream, _)) = listener.accept().await {
                let config = config.clone();
                let handler = Server(server_stats.clone(), HashMap::new());
                tokio::spawn(async move {
                    if let Ok(session) = server::run_stream(config, stream, handler).await {
                        let _ = session.await;
                    }
                });
            }
        });
        Self {
            state: Arc::new(state),
            stats,
            path,
            _dir: dir,
        }
    }
    fn request(&self, command: &str) -> DaemonRequest {
        serde_json::from_value(serde_json::json!({
            "operation": "execute", "configPath": self.path, "cwd": self.path.parent(),
            "connectionName": "test", "command": command, "timeout": 6000, "pty": false
        }))
        .unwrap()
    }
    fn run(&self, command: &str) -> AppResult<DaemonResponse> {
        handle_daemon_request(&self.state, &self.path, &self.request(command))
    }
    fn spawn(&self, command: &str) -> thread::JoinHandle<AppResult<DaemonResponse>> {
        self.spawn_request(self.request(command))
    }
    fn spawn_request(
        &self,
        request: DaemonRequest,
    ) -> thread::JoinHandle<AppResult<DaemonResponse>> {
        let state = self.state.clone();
        let guard = DaemonState::begin_request(&state);
        thread::spawn(move || {
            let _guard = guard;
            handle_daemon_request(&state, &request.config_path, &request)
        })
    }
    fn logins(&self) -> usize {
        self.stats.logins.lock().unwrap().len()
    }
    fn commands(&self) -> usize {
        self.stats.commands.lock().unwrap().len()
    }
}

#[test]
fn cold_burst_shares_auth_and_bounds_parallel_channels() {
    let f = Fixture::new();
    let workers: Vec<_> = (0..pool::CHANNEL_LIMIT)
        .map(|i| f.spawn(&format!("echo hold{i}")))
        .collect();
    until(|| f.commands() == pool::CHANNEL_LIMIT);
    assert_eq!(f.logins(), 1);
    let mut queued = f.request("echo must-not-run");
    queued.timeout = Some(60);
    assert!(handle_daemon_request(&f.state, &f.path, &queued)
        .unwrap_err()
        .is_timeout());
    let next = f.spawn("echo next");
    f.stats.release.store(true, Ordering::SeqCst);
    for (i, worker) in workers.into_iter().enumerate() {
        assert_eq!(
            worker.join().unwrap().unwrap().stdout.unwrap(),
            format!("echo hold{i}")
        );
    }
    assert_eq!(next.join().unwrap().unwrap().stdout.unwrap(), "echo next");
    assert_eq!(f.commands(), pool::CHANNEL_LIMIT + 1);
    assert_eq!(f.logins(), 1);
}

#[test]
fn queued_command_is_checked_again_after_policy_changes() {
    let f = Fixture::new();
    let req = f.request("echo first");
    let mut leases: Vec<_> = (0..pool::CHANNEL_LIMIT)
        .map(|_| f.state.acquire(&f.path, &req, 5000).unwrap())
        .collect();
    let queued = f.spawn("echo revoked");
    until(|| f.state.lock_inner().connections["test"].waiters() == 1);
    let mut config: serde_json::Value =
        serde_json::from_slice(&fs::read(&f.path).unwrap()).unwrap();
    config[0]["commandBlacklist"] = serde_json::json!(["revoked"]);
    fs::write(&f.path, config.to_string()).unwrap();
    drop(leases.pop());
    let error = queued.join().unwrap().unwrap_err();
    assert!(error.message.contains("黑名单"), "{error}");
    assert_eq!(f.commands(), 0);
    assert_eq!(f.logins(), 1);
    assert!(f.state.pool_is_empty());
    assert!(!leases[0].entry.session.is_closed());
}

#[test]
fn policy_error_and_timeout_preserve_peer_and_reuse_without_replay() {
    let f = Fixture::new();
    let peer = f.spawn("echo hold-peer");
    until(|| f.commands() == 1);
    assert!(f.run("bash -c 'rm example'").is_err());
    let mut timeout = f.request("echo hold-timeout");
    timeout.timeout = Some(200);
    let error = handle_daemon_request(&f.state, &f.path, &timeout).unwrap_err();
    assert!(error.message.contains("不再自动重试"), "{error}");
    assert_eq!(f.run("echo after").unwrap().stdout.unwrap(), "echo after");
    f.stats.release.store(true, Ordering::SeqCst);
    assert_eq!(
        peer.join().unwrap().unwrap().stdout.unwrap(),
        "echo hold-peer"
    );
    assert_eq!(f.commands(), 3);
    assert_eq!(f.logins(), 1);
}

#[test]
fn sftp_open_failure_never_replays_transfer_or_interrupts_exec() {
    let f = Fixture::new();
    let peer = f.spawn("echo hold-transfer");
    until(|| f.commands() == 1);
    fs::write(f.path.with_file_name("upload"), b"data").unwrap();
    for op in ["upload", "download"] {
        let mut req = f.request("unused");
        req.operation = op.into();
        req.local_path = Some(op.into());
        req.remote_path = Some("remote".into());
        f.stats.reject_open.store(true, Ordering::SeqCst);
        let err = handle_daemon_request(&f.state, &f.path, &req).unwrap_err();
        assert!(err.message.contains("打开 SFTP 会话失败"), "{err}");
    }
    f.stats.release.store(true, Ordering::SeqCst);
    peer.join().unwrap().unwrap();
    assert_eq!(f.stats.opens.load(Ordering::SeqCst), 3);
    assert_eq!(f.logins(), 1);
}

#[test]
fn only_failed_open_is_retried() {
    let f = Fixture::new();
    f.stats.reject_open.store(true, Ordering::SeqCst);
    assert_eq!(f.run("echo once").unwrap().stdout.unwrap(), "echo once");
    assert_eq!(f.stats.opens.load(Ordering::SeqCst), 2);
    assert_eq!(f.commands(), 1);
    assert_eq!(f.logins(), 2);
}

#[cfg(unix)]
#[test]
fn raw_socket_blocks_rm_before_any_remote_channel() {
    let f = Fixture::new();
    let socket = f._dir.path().join("socket");
    let listener = UnixListener::bind(&socket).unwrap();
    let state = f.state.clone();
    let path = f.path.clone();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        serve_connection(&mut stream, &path, &state);
    });
    let mut stream = connect_socket(&socket, 5000).unwrap();
    let request = serde_json::json!({"operation":"execute", "configPath":f.path, "cwd":f.path.parent(), "connectionName":"test", "command":"rm example", "pty":false});
    writeln!(stream, "{request}").unwrap();
    let response = read_daemon_response(&mut stream).unwrap();
    server.join().unwrap();
    assert!(!response.ok);
    assert!(response.message.unwrap().contains("rm"));
    assert_eq!(f.stats.opens.load(Ordering::SeqCst), 0);
    assert_eq!(f.commands(), 0);
}

#[test]
fn rejected_open_after_sudo_probe_does_not_replay() {
    let f = Fixture::new();
    f.stats.reject_after_probe.store(true, Ordering::SeqCst);
    let mut request = f.request("echo once");
    request.privilege = Some(PrivilegeMode::Sudo);
    assert!(handle_daemon_request(&f.state, &f.path, &request).is_err());
    assert_eq!(f.stats.opens.load(Ordering::SeqCst), 2);
    assert_eq!(f.commands(), 1);
    assert_eq!(f.logins(), 1);
}

#[test]
fn four_privileged_scripts_share_at_most_eight_channels() {
    let f = Fixture::new();
    let workers: Vec<_> = (0..4)
        .map(|i| {
            let mut req = f.request("bash ok");
            req.privilege = Some(if i % 2 == 0 {
                PrivilegeMode::Sudo
            } else {
                PrivilegeMode::Su
            });
            f.spawn_request(req)
        })
        .collect();
    until(|| {
        f.stats
            .commands
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.contains("bash ok"))
            .count()
            == 4
    });
    assert_eq!(f.stats.peak.load(Ordering::SeqCst), 8);
    assert!(f.stats.opens.load(Ordering::SeqCst) > 8);
    f.stats.release.store(true, Ordering::SeqCst);
    for worker in workers {
        worker.join().unwrap().unwrap();
    }
    assert_eq!(f.logins(), 1);
}

#[test]
fn ninth_channel_waits_for_remote_close() {
    let f = Fixture::new();
    let lease = f
        .state
        .acquire(&f.path, &f.request("echo unused"), 5000)
        .unwrap();
    let entry = &lease.entry;
    f.state.runtime.block_on(entry.budget.scope(async {
        let open = || {
            crate::ssh::open_channel(
                &entry.session,
                &lease.connection,
                crate::ssh::ChannelKind::Exec,
            )
        };
        let mut channels = Vec::new();
        for _ in 0..8 {
            channels.push(open().await.unwrap());
        }
        let mut ninth = Box::pin(open());
        assert!(tokio::time::timeout(Duration::from_millis(100), &mut ninth)
            .await
            .is_err());
        assert_eq!(f.stats.opens.load(Ordering::SeqCst), 8);
        // 让服务端结束命令并发回 CLOSE，单纯丢弃客户端对象不算远端关闭。
        channels[0].exec(true, "echo done").await.unwrap();
        channels.push(ninth.await.unwrap());
        assert_eq!(f.stats.opens.load(Ordering::SeqCst), 9);
        for channel in channels {
            channel.close().await.unwrap();
        }
    }));
}

#[test]
fn shorter_transfer_deadline_retires_pending_open_without_replay() {
    let f = Fixture::new();
    f.run("echo warm").unwrap();
    f.stats.hold_open.store(true, Ordering::SeqCst);
    let mut req = f.request("unused");
    req.operation = "download".into();
    req.local_path = Some("download".into());
    req.remote_path = Some("remote".into());
    req.timeout = Some(300);
    assert!(handle_daemon_request(&f.state, &f.path, &req)
        .unwrap_err()
        .is_timeout());
    assert_eq!(f.stats.opens.load(Ordering::SeqCst), 2);
    assert!(f.state.pool_is_empty());
    f.stats.hold_open.store(false, Ordering::SeqCst);
    f.run("echo fresh").unwrap();
    assert_eq!(f.logins(), 2);
}

#[test]
fn stalled_open_retires_session_without_disconnecting_peer() {
    let f = Fixture::new();
    let peer = f.spawn("echo hold-peer");
    until(|| f.commands() == 1);
    f.stats.hold_open.store(true, Ordering::SeqCst);
    let mut req = f.request("echo never");
    req.timeout = Some(15000);
    let error = handle_daemon_request(&f.state, &f.path, &req).unwrap_err();
    assert!(error.message.contains("打开会话超时"), "{error}");
    assert!(f.state.pool_is_empty());
    f.stats.hold_open.store(false, Ordering::SeqCst);
    f.stats.release.store(true, Ordering::SeqCst);
    peer.join().unwrap().unwrap();
    f.run("echo fresh").unwrap();
    assert_eq!(f.logins(), 2);
    assert_eq!(f.commands(), 2);
}

#[test]
fn failed_auth_wakes_every_waiter_and_next_request_can_connect() {
    let f = Fixture::new();
    f.stats.reject_auth.store(true, Ordering::SeqCst);
    f.stats.hold_auth.store(true, Ordering::SeqCst);
    let workers: Vec<_> = (0..6).map(|_| f.spawn("echo unused")).collect();
    until(|| f.logins() == 1 && f.state.lock_inner().connections["test"].waiters() == 5);
    f.stats.hold_auth.store(false, Ordering::SeqCst);
    for worker in workers {
        assert_eq!(worker.join().unwrap().unwrap_err().message, "模拟认证失败");
    }
    assert_eq!(f.logins(), 1);
    assert!(f.state.pool_is_empty());
    f.stats.reject_auth.store(false, Ordering::SeqCst);
    f.run("echo ok").unwrap();
    assert_eq!(f.logins(), 2);
}

#[test]
fn changed_secrets_refresh_login_and_sudo_without_config_change() {
    let f = Fixture::new();
    let peer = f.spawn("echo hold-old");
    until(|| f.commands() == 1);
    let raw = fs::read(&f.path).unwrap();
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("ssh-config.json");
    fs::copy(
        f.path.with_file_name("secret.key"),
        temp.path().join("secret.key"),
    )
    .unwrap();
    fs::write(
        &path,
        r#"[{"name":"test","host":"127.0.0.1","username":"tester","password":"other"}]"#,
    )
    .unwrap();
    crate::config::prepare_connection_config(&path, "test").unwrap();
    fs::copy(
        path.with_file_name("secrets.json"),
        f.path.with_file_name("secrets.json"),
    )
    .unwrap();
    assert_eq!(fs::read(&f.path).unwrap(), raw);
    let mut request = f.request("echo new");
    request.privilege = Some(PrivilegeMode::Sudo);
    let lease = f.state.acquire(&f.path, &request, 6000).unwrap();
    assert_eq!(lease.connection.sudo_password.as_deref(), Some("other"));
    drop(lease);
    f.stats.release.store(true, Ordering::SeqCst);
    peer.join().unwrap().unwrap();
    f.run("echo current").unwrap();
    assert_eq!(*f.stats.logins.lock().unwrap(), ["first", "other"]);
    fs::write(f.path.with_file_name("secret.key"), "invalid").unwrap();
    assert!(f.run("echo denied").is_err());
    assert_eq!(f.commands(), 2);
}

#[test]
fn late_connection_cannot_replace_new_config() {
    let f = Fixture::new();
    f.stats.hold_auth.store(true, Ordering::SeqCst);
    let old = f.spawn("echo stale");
    until(|| f.logins() == 1);
    let raw = fs::read_to_string(&f.path)
        .unwrap()
        .replace("tester", "second");
    fs::write(&f.path, raw).unwrap();
    let new = f.spawn("echo new");
    until(|| f.logins() == 2);
    f.stats.hold_auth.store(false, Ordering::SeqCst);
    assert!(old.join().unwrap().is_err());
    new.join().unwrap().unwrap();
    f.run("echo again").unwrap();
    assert_eq!(f.commands(), 2);
    assert_eq!(f.logins(), 2);
    assert_eq!(f.state.lock_inner().configs[0].username, "second");
}

#[test]
fn cancelled_handshake_releases_waiters_and_next_attempt() {
    let f = Fixture::new();
    f.stats.hold_auth.store(true, Ordering::SeqCst);
    let mut req = f.request("echo cancelled");
    req.timeout = Some(600);
    let state = f.state.clone();
    let leader = thread::spawn(move || handle_daemon_request(&state, &req.config_path, &req));
    until(|| f.logins() == 1);
    let waiter = f.spawn("echo waiter");
    until(|| f.state.lock_inner().connections["test"].waiters() == 1);
    assert!(leader.join().unwrap().unwrap_err().is_timeout());
    assert!(waiter.join().unwrap().unwrap_err().is_timeout());
    assert!(f.state.pool_is_empty());
    assert_eq!(f.commands(), 0);
    f.stats.hold_auth.store(false, Ordering::SeqCst);
    f.run("echo fresh").unwrap();
    assert_eq!(f.logins(), 2);
}

#[test]
fn all_release_orders_keep_the_same_session_and_return_all_permits() {
    let f = Fixture::new();
    let req = f.request("echo unused");
    // 用阶乘进制枚举所有释放顺序。每次释放后马上借用，下一轮必须仍能借满。
    for mut order in 0..(1..=pool::CHANNEL_LIMIT).product::<usize>() {
        let mut leases: Vec<_> = (0..pool::CHANNEL_LIMIT)
            .map(|_| f.state.acquire(&f.path, &req, 5000).unwrap())
            .collect();
        let session = Arc::downgrade(&leases[0].entry);
        while !leases.is_empty() {
            let len = leases.len();
            drop(leases.remove(order % len));
            order /= len;
            let next = f.state.acquire(&f.path, &req, 5000).unwrap();
            assert!(Arc::ptr_eq(&session.upgrade().unwrap(), &next.entry));
        }
    }
    assert_eq!(f.logins(), 1);
}

#[test]
fn private_key_changes_on_target_and_jump_are_scoped_to_the_route() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ssh-config.json");
    let target = dir.path().join("target");
    let jump = dir.path().join("jump");
    fs::write(&target, "a").unwrap();
    fs::write(&jump, "b").unwrap();
    fs::write(&path, serde_json::json!([
        {"name":"target","username":"test","host":"127.0.0.1","privateKey":target,"jumpHost":"jump"},
        {"name":"jump","username":"test","host":"127.0.0.1","privateKey":jump},
        {"name":"unused","username":"test","host":"127.0.0.1","privateKey":dir.path().join("missing")}
    ]).to_string()).unwrap();
    let inner = DaemonInner::load(&path).unwrap();
    let versions = || inner.key_versions(&inner.configs[0]);
    let first = versions().unwrap();
    fs::write(&target, "replacement").unwrap();
    let second = versions().unwrap();
    assert_ne!(first[0], second[0]);
    assert_eq!(first[1], second[1]);
    fs::write(&jump, "replacement").unwrap();
    let third = versions().unwrap();
    assert_eq!(second[0], third[0]);
    assert_ne!(second[1], third[1]);
    fs::remove_file(jump).unwrap();
    assert!(versions().is_err());
}

#[test]
fn ttl_starts_at_final_release_and_stop_drains() {
    let f = Fixture::new();
    let req = f.request("echo unused");
    let a = f.state.acquire(&f.path, &req, 1).unwrap();
    let b = f.state.acquire(&f.path, &req, 1).unwrap();
    drop(a);
    thread::sleep(Duration::from_millis(10));
    f.state.expire_connections();
    assert!(!f.state.pool_is_empty());
    drop(b);
    thread::sleep(Duration::from_millis(10));
    f.state.expire_connections();
    assert!(f.state.pool_is_empty());
    let state = f.state.clone();
    let path = f.path.clone();
    let peer = thread::spawn(move || {
        let _guard = DaemonState::begin_request(&state);
        let request = serde_json::json!({"operation":"execute", "configPath":path, "cwd":path.parent(), "connectionName":"test", "command":"echo hold-stop", "pty":false});
        let line = format!("{request}\n").into_bytes();
        let offset = line.len() as u64;
        let mut stream = std::io::Cursor::new(line);
        serve_connection(&mut stream, &path, &state);
        stream.set_position(offset);
        read_daemon_response(&mut stream)
    });
    until(|| f.commands() == 1);
    assert_eq!(f.state.active_operations.load(Ordering::SeqCst), 1);
    f.state.request_stop();
    let state = f.state.clone();
    let stop = thread::spawn(move || {
        state.wait_for_requests();
        state.close_all_connections();
    });
    assert_eq!(f.state.active_requests(), 1);
    f.stats.release.store(true, Ordering::SeqCst);
    assert_eq!(
        peer.join().unwrap().unwrap().stdout.unwrap(),
        "echo hold-stop"
    );
    stop.join().unwrap();
    assert_eq!(f.state.active_operations.load(Ordering::SeqCst), 0);
    assert!(f.state.pool_is_empty());
}
