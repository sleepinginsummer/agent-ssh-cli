// 本地预检只接收命令和规则，不读取连接、凭据或脚本内容。
use super::{ApiAction, ApiFailure};
use crate::{config, policy};
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RuleTest {
    command: String,
    #[serde(default)]
    blocked_commands: Vec<String>,
    #[serde(default = "default_check_scripts")]
    check_scripts: bool,
    #[serde(default)]
    command_whitelist: Vec<String>,
    #[serde(default)]
    command_blacklist: Vec<String>,
}

// 与配置加载保持一致，缺省的拦截列表仍为空。
fn default_check_scripts() -> bool {
    true
}

pub(super) fn test_rules(body: &[u8]) -> Result<ApiAction, ApiFailure> {
    let request: RuleTest = serde_json::from_slice(body).map_err(ApiFailure::bad_request)?;
    if request.command.trim().is_empty() {
        return Err(ApiFailure::bad_request("请输入测试命令"));
    }
    policy::validate_rules(&request.blocked_commands).map_err(ApiFailure::bad_request)?;
    let result = config::validate_patterns(
        &request.command_whitelist,
        &request.command_blacklist,
        &request.command,
    )
    .and_then(|()| {
        policy::preview(
            &request.blocked_commands,
            request.check_scripts,
            &request.command,
        )
    });
    Ok(ApiAction::Json(match result {
        Ok(paths) => json!({"ok": true, "pendingScripts": paths}),
        Err(error) => json!({"ok": false, "error": error.to_string()}),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn check(input: Value) -> Value {
        let ApiAction::Json(value) = test_rules(&serde_json::to_vec(&input).unwrap()).unwrap()
        else {
            panic!("规则测试不应停止编辑器");
        };
        value
    }

    #[test]
    fn legacy_rules_and_explicit_blocks_are_both_enforced() {
        let command = "rm sample";
        assert_eq!(
            check(json!({"command":command})),
            json!({"ok":true,"pendingScripts":[]})
        );
        for input in [
            json!({"command":command,"commandWhitelist":["^pwd$"]}),
            json!({"command":command,"commandBlacklist":["^rm "]}),
            json!({"command":command,"blockedCommands":["rm"],"commandWhitelist":["^rm "]}),
            json!({"command":command,"commandBlacklist":["["]}),
        ] {
            let result = check(input);
            assert_eq!(result["ok"], false);
            assert!(!result["error"].as_str().unwrap().is_empty());
        }
    }

    #[test]
    fn script_paths_are_pending_only_when_enabled() {
        for enabled in [false, true] {
            let result = check(
                json!({"command":"bash /tmp/sample.sh","blockedCommands":["rm"],"checkScripts":enabled}),
            );
            assert_eq!(result["ok"], true);
            let expected = if enabled {
                json!(["/tmp/sample.sh"])
            } else {
                json!([])
            };
            assert_eq!(result["pendingScripts"], expected);
        }
    }

    #[test]
    fn invalid_or_unrelated_inputs_are_rejected() {
        for input in [
            json!({"command":"  "}),
            json!({"command":"pwd","blockedCommands":["unknown"]}),
            json!({"command":"pwd","checkScripts":"true"}),
            json!({"command":"pwd","connections":[]}),
        ] {
            assert_eq!(
                test_rules(&serde_json::to_vec(&input).unwrap())
                    .unwrap_err()
                    .status,
                400
            );
        }
    }
}
