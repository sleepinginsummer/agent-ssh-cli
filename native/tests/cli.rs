use std::process::Command;

#[test]
fn help_version_and_invalid_prefix_never_initialize_config() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    let run = |args: &[&str]| {
        let output = Command::new(env!(concat!("CARGO_BIN_EXE_", env!("CARGO_PKG_NAME"))))
            .env("AGENT_SSH_CONFIG", &config)
            .args(args)
            .output()
            .unwrap();
        assert!(!config.exists(), "{args:?} 不应写入配置");
        output
    };
    for flag in ["--help", "-h", "--version", "-v"] {
        for cmd in [
            "init-config",
            "exec",
            "upload",
            "download",
            "list",
            "trust-host",
        ] {
            for args in [[cmd, flag], [flag, cmd]] {
                let output = run(&args);
                assert!(output.status.success(), "{args:?}");
                let text = String::from_utf8(output.stdout).unwrap();
                if matches!(flag, "-h" | "--help") {
                    assert!(text.contains(cmd), "{args:?}");
                } else {
                    assert_eq!(text.trim(), env!("CARGO_PKG_VERSION"));
                }
            }
        }
    }
    for args in [
        &["--config", "--", "init-config"][..],
        &["init-config", "--", "--help"],
        &["exec", "--config", "--", "--json"],
        &["exec", "--", "--json"],
    ] {
        let output = run(args);
        assert!(!output.status.success(), "{args:?}");
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("exitCode"));
    }
}
