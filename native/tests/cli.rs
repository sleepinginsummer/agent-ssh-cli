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

#[cfg(test)]
mod regression_invariants {
    use super::Command;
    use serde_json::Value;
    use std::path::Path;

    #[test]
    fn aliases_across_subcommands_fail_before_config_in_json_mode() {
        for (cmd, short, long) in [
            ("exec", "-t", "--timeout"),
            ("exec", "-d", "--directory"),
            ("upload", "-l", "--local"),
            ("download", "-r", "--remote"),
            ("download", "-c", "--connection"),
        ] {
            for (first, second) in [(short, long), (long, short)] {
                // 值故意与子命令重名，预扫描必须跳过；尾部字面量不得触发帮助。
                for slot in [0, 2, 3, 5] {
                    let mut args = vec![first, "list", cmd, second, "exec", "--", "--help"];
                    args.insert(slot, "--json");
                    let output = Command::new(env!(concat!("CARGO_BIN_EXE_", env!("CARGO_PKG_NAME"))))
                        .env_clear()
                        .env("AGENT_SSH_CONFIG", std::env::current_exe().unwrap().join("missing"))
                        .args(&args)
                        .output()
                        .unwrap();
                    assert_eq!(output.status.code(), Some(1), "{args:?}");
                    assert!(output.stdout.is_empty());
                    let error: Value = serde_json::from_slice(&output.stderr).unwrap();
                    assert_eq!(error["exitCode"], 1);
                    assert_eq!(error["stdout"], "");
                    assert_eq!(error["stderr"], format!("参数重复声明: {long}"), "{args:?}");
                }
            }
        }
    }

    #[test]
    fn release_entry_and_platform_versions_match_native() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let pkg: Value = serde_json::from_str(include_str!("../../package.json")).unwrap();
        let lock: Value = serde_json::from_str(include_str!("../../package-lock.json")).unwrap();
        let entry = pkg["bin"]["agentsshcli"].as_str().unwrap();
        assert!(root.join(entry).is_file(), "{entry}");
        assert_eq!(pkg["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(lock["version"], pkg["version"]);
        for key in ["bin", "version", "optionalDependencies"] {
            assert_eq!(lock["packages"][""][key], pkg[key], "{key}");
        }
        for platform in ["darwin-arm64", "darwin-x64", "linux-arm64", "linux-x64", "win32-x64"] {
            let name = format!("@agent-ssh-cli/{platform}");
            assert_eq!(pkg["optionalDependencies"][&name], pkg["version"], "{name}");
        }
    }
}
