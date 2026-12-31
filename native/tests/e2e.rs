//! 真实 CLI → 独立 daemon → 回环 SSH/SFTP。服务端只回显命令，绝不执行输入。
#[path = "e2e/sftp.rs"]
mod sftp;
use russh::{
    server::{self, Auth, Session},
    Channel, ChannelId,
};
use serde_json::json;
use std::{
    collections::HashMap,
    fs,
    process::{Command, Output},
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};

#[derive(Clone, Default)]
struct State {
    files: sftp::Files,
    commands: Arc<Mutex<Vec<String>>>,
}

struct Server(State, HashMap<ChannelId, Channel<server::Msg>>);

impl server::Handler for Server {
    type Error = russh::Error;
    async fn auth_password(&mut self, _: &str, _: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }
    async fn channel_open_session(
        &mut self,
        channel: Channel<server::Msg>,
        _: &mut Session,
    ) -> Result<bool, Self::Error> {
        self.1.insert(channel.id(), channel);
        Ok(true)
    }

    async fn subsystem_request(
        &mut self,
        id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name != "sftp" {
            return session.channel_failure(id);
        }
        session.channel_success(id)?;
        let stream = self.1.remove(&id).unwrap().into_stream();
        russh_sftp::server::run(stream, self.0.files.clone()).await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        id: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let cmd = String::from_utf8_lossy(data).into_owned();
        self.0.commands.lock().unwrap().push(cmd.clone());
        self.1.remove(&id);
        session.channel_success(id)?;
        let handle = session.handle();
        tokio::spawn(async move {
            if cmd == "echo slow" {
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            let _ = handle.data(id, cmd).await;
            let _ = handle.exit_status_request(id, 0).await;
            let _ = handle.eof(id).await;
            let _ = handle.close(id).await;
        });
        Ok(())
    }
}

struct Cli(tempfile::TempDir);
impl Cli {
    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!(concat!("CARGO_BIN_EXE_", env!("CARGO_PKG_NAME"))))
            .env("HOME", self.0.path())
            .env("USERPROFILE", self.0.path())
            .env("TMPDIR", self.0.path())
            .env("AGENT_SSH_CONFIG", self.0.path().join("config.json"))
            .args(args)
            .output()
            .unwrap()
    }
    fn ok(&self, args: &[&str]) -> Output {
        let out = self.run(args);
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }
}

impl Drop for Cli {
    fn drop(&mut self) {
        let _ = self.run(&["stop-daemon"]);
    }
}

fn fixture(runtime: &tokio::runtime::Runtime) -> (Cli, State) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    // Darwin 的 TMPDIR 可能已占用大半 Unix socket 路径预算。
    #[cfg(unix)]
    let home = tempfile::tempdir_in("/tmp").unwrap();
    #[cfg(not(unix))]
    let home = tempfile::tempdir().unwrap();
    let key: russh::keys::PrivateKey =
        russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&[19; 32]).into();
    fs::create_dir(home.path().join(".ssh")).unwrap();
    fs::write(
        home.path().join(".ssh/known_hosts"),
        format!(
            "[127.0.0.1]:{port} {}\n",
            key.public_key().to_openssh().unwrap()
        ),
    )
    .unwrap();
    let config = json!([{"name":"fixture","host":"127.0.0.1","port":port,"username":"fixture",
        "password":"ignored-by-fixture","pty":false,"blockedCommands":["rm"],"checkScripts":true}]);
    fs::write(home.path().join("config.json"), config.to_string()).unwrap();
    let state = State::default();
    let server = state.clone();
    runtime.spawn(async move {
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        let config = Arc::new(server::Config {
            keys: vec![key],
            auth_rejection_time: Duration::ZERO,
            ..Default::default()
        });
        while let Ok((socket, _)) = listener.accept().await {
            let config = config.clone();
            let handler = Server(server.clone(), HashMap::new());
            tokio::spawn(async move {
                if let Ok(session) = server::run_stream(config, socket, handler).await {
                    let _ = session.await;
                }
            });
        }
    });
    (Cli(home), state)
}

#[test]
fn cli_policy_concurrency_and_restart() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (cli, state) = fixture(&rt);
    assert!(String::from_utf8_lossy(&cli.ok(&["list", "--json"]).stdout).contains("fixture"));
    state.files.0.lock().unwrap().extend([
        ("/cleanup".into(), b"#!/bin/sh\nrm example\n".to_vec()),
        ("/safe".into(), b"#!/bin/sh\necho ok\n".to_vec()),
    ]);
    for mode in ["--no-cache", "--no-pty"] {
        for cmd in [
            "taskset 1 rm example",
            "trap 'rm example' EXIT",
            "/cleanup",
            "BASH_ENV=/cleanup bash -c true",
            "/missing",
        ] {
            let out = cli.run(&["exec", mode, "fixture", cmd]);
            assert!(!out.status.success(), "{cmd}");
            let message = String::from_utf8_lossy(&out.stderr);
            let reason = if cmd == "/missing" {
                "无法通过 SFTP"
            } else {
                "黑名单"
            };
            assert!(message.contains(reason), "{cmd}: {message}");
        }
        for cmd in ["git rm example", "docker rm example", "/safe"] {
            assert_eq!(
                String::from_utf8(cli.ok(&["exec", mode, "fixture", cmd]).stdout)
                    .unwrap()
                    .trim_end(),
                cmd
            );
        }
    }
    assert_eq!(
        state.commands.lock().unwrap().len(),
        6,
        "拒绝的命令不能下发"
    );
    thread::scope(|scope| {
        for i in 0..10 {
            let cli = &cli;
            scope.spawn(move || {
                let cmd = format!("echo job{i}");
                let out = cli.ok(&["exec", "--json", "fixture", &cmd]);
                let value: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
                assert_eq!(value["stdout"], cmd);
                assert_eq!(value["exitCode"], 0);
            });
        }
    });
    let slow = cli.run(&["exec", "--timeout", "500", "fixture", "echo slow"]);
    assert!(!slow.status.success());
    assert!(String::from_utf8_lossy(&slow.stderr).contains("超时"));
    assert_eq!(
        cli.ok(&["exec", "fixture", "echo alive"]).stdout,
        b"echo alive\n"
    );
    assert_eq!(
        state
            .commands
            .lock()
            .unwrap()
            .iter()
            .filter(|s| *s == "echo slow")
            .count(),
        1
    );
    for expected in ["已停止", "未运行"] {
        let out = cli.ok(&["stop-daemon"]);
        assert!(String::from_utf8_lossy(&out.stdout).contains(expected));
    }
    assert_eq!(
        cli.ok(&["exec", "fixture", "echo restart"]).stdout,
        b"echo restart\n"
    );
}

#[test]
fn cli_upload_resume_download() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (cli, state) = fixture(&rt);
    let input = cli.0.path().join("input.bin");
    let bytes: Vec<u8> = (0..2 * 1024 * 1024 + 17).map(|i| (i % 251) as u8).collect();
    fs::write(&input, &bytes).unwrap();
    // 制造只确认了前 4096 字节的上次上传，后面的脏数据必须被覆盖。
    let modified = fs::metadata(&input)
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis();
    let meta = json!({"fileSize":bytes.len(),"modifiedMs":modified,"chunkBytes":1048576,"confirmedBytes":4096});
    let mut part = bytes[..8192].to_vec();
    part[4096..].fill(0);
    state.files.0.lock().unwrap().extend([
        ("/resume.part".into(), part),
        ("/resume.part.meta".into(), meta.to_string().into_bytes()),
    ]);
    let out = cli.ok(&[
        "upload",
        "--no-cache",
        "fixture",
        input.to_str().unwrap(),
        "/resume",
    ]);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("断点续传: 4096/"),
        "未命中续传"
    );
    cli.ok(&["upload", "fixture", input.to_str().unwrap(), "/normal"]);
    for (file, mode) in [("/resume", "--no-cache"), ("/normal", "")] {
        let output = cli.0.path().join(&file[1..]);
        let mut args = vec!["download"];
        if !mode.is_empty() {
            args.push(mode);
        }
        args.extend(["fixture", file, output.to_str().unwrap()]);
        cli.ok(&args);
        assert!(fs::read(output).unwrap() == bytes, "{file} 下载内容不一致");
    }
}
