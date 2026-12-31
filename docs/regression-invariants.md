# SSH 历史修复与回归约束

## 核对口径

本地仓库非浅克隆。`git log --all --date-order --oneline` 从 `06e7f24` 到 `2476904`，`git rev-list --count --all` 和 `git rev-list --count HEAD` 均为 123。按提交和改动路径查阅，结合 `git show <提交> -- <路径>`、`RELEASE_NOTES.md` 和现有测试核对，包含标题只有版本号的修复。仅覆盖本地引用可达历史，不代表远端未取回的分支。以下按问题合并，箭头表示后续调整。旧 JS 在 `0931eff` 切换为 Rust，`af3e944`、`dba70f4` 拆分 CLI 和配置后以当前入口为准。

“已有”给出当前测试名或可搜索前缀，“新增”均在 `regression_invariants`。有脚本、历史记录和建议复核都不表示本次跑过。测试针对当前工作树，尤其 `bin/launch`、连接池及策略存在并行改动，不将其归给旧提交。

## 参数、输出和提权

| 提交 | 必须保持 | 证据与缺口 |
| --- | --- | --- |
| `747644a` → `5d9635f` → `cb44f9b` → `6ee4c38`、`73dc011` | timeout 的值不占连接名、命令或目录。具名项可跨子命令、位置参数移动，值跟随选项。重复别名、缺值、冲突应失败。`--` 后保留原文。旧版“位置参数后拒绝 flag”已被替代。 | 已有 `exec_options_around_command_and_positionals`、`named_values_and_separator_are_opaque`、`reject_ambiguous_or_invalid_arguments`、`help_version_and_invalid_prefix_never_initialize_config`。新增 `aliases_across_subcommands_fail_before_config_in_json_mode` 走真实二进制，5 对别名 × 两种顺序 × 4 个 JSON 位置，值与子命令同名，检查规范参数名、退出码及两条输出流。未遍历所有合法命令。 |
| `cb44f9b`、`1b1b084`、`6ee4c38` | 下载位置顺序为远端、本地，上传相反。长短选项始终绑定同名路径，混用时按剩余字段补齐。 | 已有 `parse_download_positional_order_remote_then_local`、`parse_transfer_named_args_keep_semantics_for_both_modes`、`transfer_options_preserve_paths_and_direction`。解析通过不能证明 SFTP 打开了正确的文件。 |
| `455d46b`、`df40d52`、`5d9635f` | 命令文件和内联命令互斥，按文本读取多行，不能把其内容再当 CLI 参数。传输超时缺省无限制，显式值须为正。 | 已有 `resolve_exec_reads_multiline_command_file`、`parse_exec_rejects_mixed_command_sources`、`parse_transfer_*timeout*`。LF 是使用建议，未证明任意字节或 CRLF 在目标 shell 上等价。 |
| `5d9635f`、`ded5f12` | 非零退出有真实状态，缺退出状态报错，后台输出不能无限拖延；JSON 保留尾部空白、区分 stderr、标明截断。目录名按 shell 单参数引用。 | 已有 `directory_is_shell_quoted_not_json_quoted`、`output_is_capped_and_flagged`、`max_output_bytes_defaults_and_rejects_zero`；新增下表响应测试。仍需通道模拟无退出状态、延迟 EOF、输出跨多字节字符截断。 |
| `91a682f`、`10da983`、`3ad5253`、`ded5f12` | 提权须开启，su 凭据独立，免密 sudo 非交互。完整命令作为单词传给 shell，先关闭 stdin，不能靠 script 包装伪造成功。 | 已有 `privilege_is_disabled_by_default_and_must_be_enabled`、`su_requires_an_explicit_target_password`、`registered_server_key_allows_authentication_and_passwordless_sudo`。新增 `privilege_modes_preserve_one_closed_stdin_command` 用 9³ 种片段组合检查 5 条包装路径，独立解读引用，不执行命令。仅覆盖当前引用语法。 |
| `f37d02c`、`0b318f9`、`ded5f12` | 旧 su 仅明确要求终端才回退，使用稳定 locale，分包提示收齐才送密码，重复提示失败。0.8.1 构建中断，随 0.8.2 发布。 | 已有 `only_explicit_su_terminal_error_requests_retry`、`password_prompt_can_span_packets_and_streams`、`ssh_channels_support_legacy_su_and_stop_repeated_password_prompts`。真机 PAM、locale 和探测缓存失效仍待验证。 |

## 传输和 daemon

| 提交 | 必须保持 | 证据与缺口 |
| --- | --- | --- |
| `b5141d1`、`3ad2bdf`、`7a4c973` | 单文件先检查父目录，缺目录给出可操作提示，不盲目重试。首次 `.part.meta` 以 CREATE、TRUNCATE、WRITE 打开。 | 已有 `remote_parent_path_handles_absolute_relative_and_root` 只测路径。需可控 SFTP 记录打开标志、缺目录时的请求顺序和尝试次数。 |
| `0a24a93` 取代 `b5141d1` 的长度续传 | 写请求按 64 KiB 切片，flush 成功才推进 `confirmedBytes`，不得 APPEND。身份为大小、修改时间、块大小；旧记录进度为零。身份相同且分片不超长时从确认量与实长的较小值重写，其他情况重置。 | 已有 `upload_resume_meta_*`、`resume_identity_ignores_confirmed_progress`；新增 `resume_identity_and_legacy_progress_are_independent` 穷举 8 种身份变更、7 个大小和 4 种进度输入，检查旧字段、零省略和非零保留。只证明序列化和身份判断。`prepare_upload_resume` 依赖 SFTP；需模拟短写、flush 失败、确认量超过分片及尾部损坏，再逐字节比较。相同大小与时间不保证同内容。 |
| `5d9635f`、`ded5f12` | 下载仅元数据字节相同且分片不超长才复用；递归创建失败须确认已是目录。替换先 rename，失败才尝试移除后重命名；并发收集保持结果顺序。 | 已有 `join_all_preserves_order_and_completes`。未直接测 `resolve_download_resume_offset` 的清理分支，本次不造盘上残片。需隔离文件系统验证变更、超长及缺失记录；SFTP 拒绝覆盖时的回退仍有目标缺失窗口，不能承诺原子替换。 |
| `930154e`、`5d9635f`、`e8a8235`、`ded5f12` | 响应头为 8 字节十六进制正文长度，正文 JSON 的 `exit_code` 区别于 CLI `exitCode`。只有独立 stop 字段能请求退出，旧响应可无 stop 和 truncated。 | 已有 `daemon_response_frame_round_trips_large_stdout`、`daemon_response_round_trips_exec_fields`、`stop_flag_is_explicit_and_independent_of_stdout`。新增 `daemon_output_cannot_change_frame_or_stop_signal` 组合 5 种输出、3 种状态、2 种停止值、3 种截断状态核对 JSON。私有读写函数未从新增模块调用，缺短头、短体、非法长度和请求 8 MiB 边界。 |
| `33f244e`、`d26f2ee`、`59a9349`、`e8a8235` | 启动失败保留日志线索，冷启动持锁复查，退出只移除自己的 socket，未运行时停止有明确反馈。慢请求、空请求、客户端断开不能拖死 daemon。 | 已有 `daemon_start_lock_serializes_concurrent_starters`、`unlink_owned_socket_keeps_foreign_socket_file`、`stop_daemon_reports_not_running_without_socket`、`pending_client_wakes_listener_before_cleanup`。日志不可写、跨进程抢占、Windows 管道、在途退出时序仍需独立验证。 |
| `e3343b4` → `5d9635f` → `e8a8235`、`ded5f12` | 失效会话要释放。已可能下发的执行或传输不能因空响应、超时、断连由 daemon 重放；探活、停止和确定未下发的建连失败另论。文件层续传另计。 | 已有 `only_idempotent_operations_are_retried_after_empty_response`、`block_with_timeout_marks_timeout_errors`、`shared_runtime_is_reused`。`1b126b5` 的 `scripts/test-daemon-e2e.sh` 可核实超时副作用计数、并发、TTL、续传及存活，需真机且影响 daemon，本次未运行。当前工作树另有 `daemon/pool_tests.rs` 的 `policy_error_and_timeout_preserve_peer_and_reuse_without_replay` 和 `only_failed_open_is_retried`，本次未执行。未证明任意故障下恰好执行一次。 |

## 配置、认证和编辑器

| 提交 | 必须保持 | 证据与缺口 |
| --- | --- | --- |
| `bec0a9f`、`6236425` → `2582c83`、`0931eff`、`9deed50`、`5dc4b69` | 配置正则按规则匹配；代理支持无 scheme，目标跳板优先，跳板自身代理生效。早期 JS 的 daemon token 检查已撤销，不作为现行保证。 | 已有 `command_blacklist_blocks_matching_command`、`socks_proxy_supports_host_port_without_scheme`、`connection_transport_matches_shared_editor_contract`。未验证代理认证、DNS 或跨用户 IPC 隔离。 |
| `4fa26a9`、`af03422`、`3d24e11`、`f1acbc1` | 更换 SSH 栈后保留 OpenSSH 私钥执行兼容性，依赖更新不能回退至历史已修问题版本。 | 查 `native/Cargo.lock` 的 russh 依赖变更及 `ssh.rs` 登录路径。现有本地通道测试不等于不同私钥格式、旧服务器互通或依赖安全证明。 |
| `2cd90fc`、`2abb209`、`6c5c95c`、`9deed50`、`67b2662` | 只解析目标和所需跳板的引用，空密码不迁移，登录、sudo、su 分离。迁移写入需串行化。 | 已有 `passive_password_migration_*`、`load_config_for_connection_*`、`editor_test_uses_draft_without_saving_and_resolves_jump_secret`、`editor_privilege_credentials_reveal_and_save_by_kind`。`config.rs` 非 Unix 锁函数直接返回成功，不能推断 Windows 跨进程互斥。 |
| `c433d3f`、`ded5f12` | 不再依赖废弃的 allowedLocalPaths，旧编辑器配置可清理该字段；无法确定主目录时报错。 | `scripts/check-editor-contract.js` 检查旧字段，已有 `config_snapshot_detects_metadata_and_hash_changes` 只测快照。缺无 HOME 和 USERPROFILE 的入口测试。 |
| `5dc4b69`、`15b69e4` | 编辑器限制本地请求来源、令牌和长度，版本冲突拒绝保存；双文件按阶段恢复，Windows 替换已有目标，刷盘句柄须能写。 | 已有 `route_boundary_enforces_host_origin_token_and_status_codes`、`config_save_handler_maps_hash_conflict_to_409`、`recovery_uses_explicit_phase`、`replace_file_overwrites_existing_destination`。CI 测替换不覆盖所有备份、清单和恢复句柄，仍需 Windows 事务故障注入。 |
| `d2c7d1d`、`16156cc`、`af0ac1f`、`3ad5253` | 草稿测试保留名称空格，不写配置；认证前检查主机身份，显式登记须匹配，不覆盖冲突；过期页面授权不能写回。 | 已有 `connection_test_preserves_whitespace_in_connection_name`、`registration_is_idempotent_and_rejects_changed_key`、`trust_host_checks_fingerprint_before_recording_without_authenticating` 和编辑器契约脚本。用户确认流程及跨跳板交互仍需人工核对。 |
| `49290b2`、`c7fbd13`、`67b2662`、`ec5fd0d` | 草稿显隐只改本地，已保存凭据短时只读，切回输入不把展示值当草稿；页面图标可加载。 | 保存、揭示按类型有后端测试。浏览器需核对输入、显示、继续输入、清空、超时收回及图标请求。 |
| `2449f2a` | 组和标签精确取交集，标签去重，未编辑的换行分组、标签不丢失。 | 已有 `classification_is_optional_and_normalized`、`editor_roundtrip_preserves_classification_and_credentials`、`list_accepts_filter_values_before_global_and_boolean_flags` 及契约脚本。缺真实控件跨浏览器往返。 |

## 安装和发布入口

| 提交 | 必须保持 | 证据与缺口 |
| --- | --- | --- |
| `1761f26`、`305a183`、`3fa60fe`、`4ef41b4`、`25e0e1e`、`4093146`、`4f20f4b`、`20ba8e8` | 入口须兼容声明的 Node 最低版本。Windows 使用命名管道，脚本用文件 URL 正确解析盘符和空格；构建能找到 Cargo，避免重复构建。 | 对照 `build-native-packages.yml` 和 `scripts/build-native-*.js`。中间的 cargo.cmd 尝试不是约束。仍需带空格路径的 Windows 构建和启动。 |
| `78e80d5`、`6020a06`、`c211cc6`、`8aa7efb`、`c956040`、`a65ccb2` | 五个平台含 Linux ARM64，主包、平台引用、锁文件、Cargo 版本一致，tag 不符必须拦截。 | 新增 `release_entry_and_platform_versions_match_native` 查 npm bin 文件、锁根和五个版本；CI `version-check` 查 tag。未证明入口被 tarball 收录或安装后实际可运行。 |
| `b89eb29`、`44e4941`、`e4842c8`、`e695f6d`、`9b61265`、`e3343b4`、`7f8c42d` | 发布工具、仓库元数据和授权匹配，重复发布仅同版本已存在可放行，主包准备不依赖可选包已可下载。 | 查 `publish.yml` 安装和发布分支；本地清单无法验证 registry、凭据、来源声明或失败重跑。 |
| `9eee18a`、`7fe539a`、`8af609a`、`dfcdd1e` | Release 能读取仓库和正确版本说明，现以 `RELEASE_NOTES.md` 对应章节为准。 | 对照 `create-release` 和同版本标题。缺缺章、重复章节及更新既有 Release 的模拟。 |
| `f8d7bb4`、`9d60fb6`、`077ff64`、`0b318f9`、`ded5f12` | Windows cfg 可见性和导入完整；本地与 CI 都检查平台分支；两种 macOS 架构使用可用镜像。 | `scripts/check-cfg-ports.js`、五平台构建矩阵。静态守卫不能代替平台编译，镜像仍可能退役。 |
| `fe4a9fa`、`1b20971`、`f34d3f6`、`e146722`、`4beed26`、`ded5f12` | 先全部构建，再发布平台和主包；artifact 往返后恢复非 Windows 执行位。六个 tarball 可下载且权限通过才创建 Release。手动自检不发布，各次使用独立临时目录。 | `25ddcfb` 对应权限事故；核对 `publish.yml` 依赖和 `scripts/verify-published-packages.sh`。未访问 npm、运行自检、验证执行位或远程权限；构建门禁不能保证发布阶段可回滚。 |

`f8b59b0` 只发主包的版本调整随后由 `0ee1c02` 对齐平台版本，`8c5fdcf` 和 `ee1095c` 分别承载诊断与父目录修复的发版。`dcc8bec` 的 tag 说明方式已由 `dfcdd1e` 替换。

纯说明、徽章、许可证、版本同步及无独立行为变化的提交不逐个列为修复。例如 `a2c3bd0` 被 `46d782a` 撤回，`84c36cc` 是截图脱敏。早期示例脚本 `48d194e` 后由 `d1334fc` 移除，不计作现存自动测试。

## 其余提交索引

以下提交已纳入 123 项核对，未单独计作运行时修复。可把文中七位提交号去重，与 `git log --all --format=%h` 比对。

- 发布操作和示例说明有 `9321d09`、`87b2b2f`、`4fb7b05`、`b0b02f7`、`7202a91`、`9229074`。旧示例的参数位置以 `6ee4c38` 为准。
- 安装、Skill 和确认说明有 `094a2c3`、`b1a23cc`、`cb0de90`、`168a702`、`36bdc68`、`caa72f8`、`bfd93a3`。`fe14815` 还将配置加入忽略清单，该措施不处理已跟踪文件。
- 文档、截图和徽章有 `a104d80`、`4487abc`、`94e57d4`、`ca8fa29`、`d0c7469`、`c19b624`、`bdbd38e`、`91de7a8`、`4f8de3e`、`72de6b2`、`6498510`。许可证和忽略项维护有 `e342685`、`d0ed3ac`、`7fbe3fa`。

## 本地复核

仓库根目录运行 `cargo test --manifest-path native/Cargo.toml --locked --offline regression_invariants`。新增模块仅在 `native/src/transfer.rs`、`native/src/privilege.rs` 和 `native/tests/cli.rs` 文件末尾。CLI 子进程清空环境并指向不可用的合成配置路径。没有调用远端、用户配置、安装或发布流程。

本次追加筛选 `-- regression_invariants daemon_response_ stop_flag_is_explicit only_idempotent_operations privilege::tests:: transfer::tests::`，17 项单元和 2 项入口测试通过，其中新增 5 项。未跑完整套件。
