# Release Notes

## v0.11.1

- 更新 SSH Skill，区分 npm 包名和终端命令。已指定连接和只读命令时直接执行，说明默认缓存、直连和 Shell 引号的用法。
- npm 主包现在包含 `SKILL.md`，安装后可直接从包根目录读取使用说明。

## v0.11.0

- 新增高危命令复选框、Shell 语法分析、远端脚本检查和本地规则测试。旧正则仍生效，迁移前可预览差异。脚本检查范围和限制见 README。
- 后台服务复用已认证的 SSH 会话，允许独立通道并发请求。改进凭据刷新、超时处理与连续停机，避免重放已发出的命令。新旧服务使用不同的通信地址，旧服务可等待空闲退出。
- 优化本机启动和同一请求内的脚本检查。统一配置编辑器的导航、保存、撤销和 JSON 操作，修复其他未完成草稿阻塞当前连接源码编辑的问题。
- 本地验证覆盖 159 项单元测试、3 项 CLI 集成测试、2 项隔离端到端测试和编辑器契约检查。
## v0.10.0

解除 CLI 的参数顺序限制，支持选项与位置参数混排：

- 具名选项可放在子命令、连接名和位置参数之前、之间或之后，例如 `--json exec server "pwd" --timeout 5000`、`exec --timeout 5000 server "pwd" --json`。位置参数按原顺序补齐未指定的字段。
- 具名参数与位置参数可混用；`--` 之后的参数只按字面位置参数读取，远程命令或路径中的 `--json` 不会被识别为 CLI 选项。
- 继续拒绝未知、重复、冲突和缺值时选项；参数与值的配对关系保持不变，`--help`、版本等只读选项不会触发业务执行。
- Skill 和 README 更新参数位置、组合示例和规则说明；命令执行、安全校验、连接缓存与文件传输行为不变。
- 验证：106 项单元测试与 1 项集成测试通过，Debug/Release 构建成功；空配置验证混排、`--` 字面参数及异常输入。本次未连接真实服务器。此前独立提交中完成的 pi 适配检查不替代真机端到端验证。

**升级提示**：连接缓存保持原行为，升级后如正在使用旧版 daemon，可先停止再使用新版本。

## v0.9.1

修复 Windows 下配置编辑器保存密码引用时报 `拒绝访问。(os error 5)`：

- 根因是编辑器双文件事务用只读句柄 `File::open(...).sync_all()` 刷盘，Windows `FlushFileBuffers` 要求句柄具备写权限，因此返回 os error 5；私钥方式不走该事务所以能保存。
- 备份、恢复和事务清单三处刷盘改为读写方式打开后再同步；密码引用保存恢复正常。
- 验证：`npm test` 102 项通过；在 Windows 10 主机上实测修复前 `File::open + sync_all` 稳定复现 os error 5，修复后的完整事务路径（manifest、备份、替换 secrets/config、回滚恢复、清理）通过；Windows 11 真机未跑完整 CLI，遵循同一系统 API 约束。

## v0.9.0

按只读审计结论修复 10 处缺陷、7 处性能问题，并加固 CI 发布流程。

**正确性**
- `exec --directory` 不再拿 JSON 转义当 shell 转义：带 `$` 或反引号的目录以前会被 shell 展开、静默 cd 到错误位置，现在统一按单引号转义。
- 上传替换远端文件改为「先 rename，失败再删除+重命名」，目标文件不再有“先删后改名”的短暂缺失窗口。
- `su` 首次尝试就固定 `LC_ALL=C`，非英文 locale 下 `must be a tty` 的判定不再受界面语言影响。
- `exec --json` 的 stdout/stderr 保留远端原始字节（不再吞掉尾部空白与换行），文本模式仍在展示层 trim。
- 递归上传/下载的目录创建先区分「已存在」与真正失败（metadata 兜底确认），权限问题不再被静默吞掉。
- 无法确定主机目录（HOME/USERPROFILE 均缺失）时直接报错，不再静默回退到当前目录当配置根。

**daemon 稳定性**
- 非幂等操作（execute/upload/download）不再在 daemon 退出或会话中断后自动重发：超时、断连都会返回明确错误，避免同一条命令执行两遍。只有 ping/stop，以及「命令还没下发到远端」的连接错误才会重连重试。
- 新增 `maxOutputBytes`（默认 64MB）：单次命令输出超限即截断，避免一条大输出命令把长命 daemon 撑爆；`--json` 增加 `truncated` 字段，文本模式给出提示。
- 配置文件读取/解析/解密移到 daemon 锁外，并发请求不再争锁。
- 请求行改为按块读取（原为逐字节），并限制单行 8MB。
- CLI 复用进程级 tokio runtime，不再每条命令新建。

**传输性能**
- 递归上传/下载改为「一个 SFTP 会话完成建目录与清单收集 + 4 路有界并发」：握手次数从「目录层级 + 文件数」降到 1 次（失败文件另计）；失败文件回退到独立会话重试，续传语义不变。
- 提权探测结果按池化连接缓存，每条 sudo/su 命令少一次往返。
- 下载补齐与上传对齐的 3 次重试。

**配置与界面**
- 移除已不生效的 `allowedLocalPaths`（表单、配置字段、示例、文档）；编辑器加载旧配置时自动剥离该键，不会因“不支持字段”卡住保存。
- 编辑器新增「输出上限」字段（`maxOutputBytes`）。

**CI**
- 发布自检脚本改用 `mktemp`，避免固定 `/tmp` 路径的符号链接与并发覆盖风险。
- `build-native-packages.yml` 的 macOS 镜像与 Node/npm 版本对齐真实发布流程。
- workflow 权限下沉：构建与自检只读，仅发布 job 拥有 `id-token`，create-release 拥有 `contents: write`。

**验证**
- `npm test` 102 项通过（新增 6 项：目录转义、输出截断、并发 join、`maxOutputBytes` 校验、runtime 复用、重试白名单；编辑器契约脚本新增废弃字段剥离用例）。
- 真机端到端回归（Ubuntu 主机）：exec 双模式、上传/下载/递归上传/大文件/断点续传、daemon 并发与生命周期、连接池复用与 TTL，26 项通过 0 失败。
- 故障注入：`kill -9` daemon 与 SOCKS5 代理掐断 SSH 会话两种场景下，远端副作用都只发生一次；下载/上传失败路径确认重试 3 次后报错；递归下载逐文件哈希一致；配置热重载与输出截断端到端验证通过。
- 未覆盖：Windows 分支与三平台构建只能由 CI 验证；非英文 locale 下的 su 提示、真机 sudo/su 提权未测。

**升级提示**：daemon 健康检查只做 ping、不校验版本，升级后执行 `agent-ssh-cli stop-daemon` 再使用，确保换用新二进制。

## v0.8.3

修复大文件上传静默损坏（同一文件大小一致、内容被破坏）：

- 根因一：Windows OpenSSH `sftp-server` 对超过 100KB 的单次 SFTP WRITE 只落盘前 102400 字节就返回 `SSH_FX_FAILURE`（短写）。上传按 64KB 切片写入，实际请求不再触发该行为。
- 根因二：失败重试时把远端 `.part` 的文件大小当作"已正确写入的字节数"，而失败请求可能已落盘一部分，续传直接在空洞之后继续，最终产出大小正确、内容损坏的文件。
- 续传起点改为 meta 中记录的 `confirmedBytes`（只有 flush 成功后才推进），不再信任 `.part` 大小；续传不再用 APPEND，改为按偏移量写并覆盖确认点之后的区域，历史空洞必然被重写；进度每 8MB 落盘，进程被杀最多回退 8MB 重传。
- 旧格式续传元数据（无 `confirmedBytes`）按"确认进度 0"处理，安全地从头重传；下载侧复用同一结构，元数据序列化结果不变，断点下载不受影响。
- 验证（真实 syynas 主机，Windows OpenSSH）：报障的 513,831 字节文件、262143 / 300000 / 31,457,280 字节文件上传后远端 SHA256 与本地一致且无重试；30MB 上传打断后把未确认尾部篡改为 `0xFF`，续传结果哈希正确；递归上传 600KB/300KB/2MB 目录树逐文件哈希一致；下载断点续传正确；`npm test` 92 项通过（新增 3 项续传元数据回归用例）。
- 注意：daemon 健康检查只做 ping、不校验版本，升级后需执行 `agentsshcli stop-daemon`（或重启）以换用新二进制。

## v0.8.2

修复旧版 su 提权，并恢复五平台发布构建：

- 包含 v0.8.1 的全部提权修复：旧版 coreutils su 自动使用 SSH 终端，等待密码提示后发送凭据；终端认证重复索要密码时及时返回失败。
- GitHub 已退役 macOS 14 runner，macOS 构建改用 `macos-15`（arm64）和 `macos-15-intel`（x64）；保留五平台全部构建通过后才发布及发布后包自检。
- 验证：`npm test` 89 项通过；release 构建与版本一致性检查通过；修复后的提权在真实 CentOS 6 服务器返回 `root`、UID `0`。

## v0.8.1

此版本因 macOS 14 runner 退役导致构建中止，未发布 npm 包；修复随 v0.8.2 发布。

修复旧版 su 的终端兼容与终端认证等待问题：

- 不支持 `-P/--pty` 的 su 报 `standard in must be a tty` 时，自动改用 SSH 伪终端，并等待英文密码提示后发送凭据，兼容旧版 coreutils su。
- 保留现有 util-linux su 的管道认证路径；仅在明确的终端错误时重试，密码错误和普通命令失败保持原样返回。
- 终端认证发送一次密码后再次索要密码时，关闭本次通道并返回认证失败，避免一直等到总超时。
- 补充本机 SSH 通道回归测试，覆盖旧版 su 终端要求、分包密码提示，以及 su/sudo 认证成功和重复提示失败。
- 验证：`npm test` 89 项通过；`npm run build:native` release 构建通过；真实 CentOS 6 服务器的 `--su` 和 `--pty --su` 均返回 `root`、UID `0`。

## v0.8.0

配置编辑器支持在「权限边界」页管理 sudo / su 密码：

- 权限边界页新增 sudo 密码、su 密码两个输入框：首次输入按连接名自动生成独立引用（`<prefix><name>:sudo` / `:su`），保存后只把密文写入 `secrets.json`，配置文件里只保留引用；清空草稿会回收自动生成的引用，已有自定义引用不会被覆盖。
- 两个密码框都带查看按钮，点击后由本机后端解密、只读展示，15 秒后自动清除，行为与登录密码一致；草稿态在本机直接切换明文/掩码。
- 未单独配置 sudo 密码时字段提示「执行 --sudo 时复用 SSH 密码」，不会展示登录密码；su 仍是独立密码，未配置时提示先保存。
- 编辑器 API 调整：`/api/secrets/reveal` 支持 `login` / `sudo` / `su` 三种 `kind`，缺引用时返回该类型在执行层的实际行为；保存与测试请求的 `passwordUpdates` 增加 `kind`（缺省 `login`）并统一为 `name` / `value` 字段；`/api/config` 新增 `secretRefPrefix`，页面不再硬编码引用前缀。
- 验证：`npm test` 全绿（新增按类型保存与查看提权凭据的用例）；`edit-config` 真实页面验证字段渲染、引用自动生成、密文落库、查看按钮解密与 15 秒后清除，浏览器无 JS 报错。

## v0.7.1

修复配置编辑器新建连接时密码无法查看明文：

- 新建连接输入的密码属于本地草稿，眼睛按钮此前在草稿态被禁用，点击后仍显示为全掩码；现在草稿态直接在本机切换明文/掩码，不再请求服务端解密。
- 明文显示状态下继续输入保留显隐选择，清空密码后自动收回明文并恢复掩码；已保存密码仍走服务端解密并保持只读短时展示。
- 眼睛按钮的提示文案随状态变化（显示密码 / 隐藏密码 / 查看已保存密码），无密码引用且无输入时保持禁用。
- 验证：编辑器页面在浏览器内实测新建连接输入、显示、继续输入、隐藏、清空五种状态；`npm test` 85 项通过。

## v0.7.0

新增连接分组与标签，支持 CLI 筛选和编辑器分类展示：

- 连接配置新增可选单层 `group` 与多值 `tags`，兼容旧配置，标签去除首尾空白、空项及重复值。
- `list` 输出包含分组和标签，新增 `--group`、`--tag` 精确筛选；同时传入时取交集，并支持与 `--config`、`--json` 混排。
- 编辑器支持「全部 / 按分组 / 按标签」、分类折叠、分类搜索，以及分组选择和标签增删；同一连接的多个标签入口共享编辑状态。
- 修复含换行标签在修改其他字段时被拆分，以及未编辑的含换行分组被单行输入框覆盖的问题。
- 每轮列表渲染和同步状态更新按连接复用脏状态比较，减少多标签入口的重复计算。
- 同步中英文 README、示例配置和 Agent SKILL。

验证：

- `npm test` 通过：平台分支检查、前端配置/标签往返/分组回写回归及 85 项 Rust 测试。
- 真实浏览器验证含换行分组在修改主机和标签操作后保持不变，显式编辑和清空分组正常；保存往返测试通过。
- `npm run build:native`、版本一致性检查、CLI 分组/标签/交集筛选冒烟及 `git diff --check` 通过。

## v0.6.5

修复编辑器首次主机信任入口与免密码 sudo：

- 测试连接遇到未知主机公钥时显示地址和 SHA256 指纹，用户确认后重新核对、登记并重试；取消不登记，已有不同公钥不提供覆盖授权。
- 跳板机与目标机逐次确认；授权请求只携带被信任连接及其跳板机的密码草稿，目标连接重试保留完整原始快照。
- 提取独立的信任与重试流程，统一校验异步结果对应的连接和编辑版本，避免过期结果更新页面状态。
- 无可用 sudo 密码时使用非交互 `sudo -n`，支持远端 `NOPASSWD` 或有效认证缓存；需要密码时返回远端错误。有密码流程、`privilegeEnabled` 与 su 独立密码要求保留。
- README、英文 README 与项目 SKILL 同步使用说明。

验证：

- `npm test` 通过：平台分支检查、编辑器契约与授权流程检查、82 项 Rust 测试。
- 本地 SSH 通道测试覆盖免密码执行和需要密码时的非零退出码；前端回归覆盖跳板机授权时两种密码草稿组合、取消与快照失效。
- `npm run build:native` release 构建通过，原生程序 `--version` 输出 `0.6.5`。
- `git diff --check` 通过；未连接真实服务器或登记真实主机公钥。

## v0.6.4

调整首次 SSH 主机公钥信任的用户确认规则：

- 项目 SKILL 改为说明目标、SHA256 指纹与首次信任风险后，由用户明确确认即可登记；独立核实指纹仍推荐，但不再是前置条件。
- 用户针对当前目标明确表示“信任”“直接 trust”等同意时视为已授权，不反复确认或以缺少独立核实为由拒绝。
- README 与 CLI 帮助同步说明；指纹匹配、已有公钥冲突拒绝和不自动覆盖的校验保持不变。

验证：

- `npm test` 通过：平台分支检查、编辑器契约检查与 78 项 Rust 测试。
- `npm run build:native` release 构建通过，原生程序 `--version` 输出 `0.6.4`。
- `git diff --check` 通过；未连接真实服务器，也未修改本机 `known_hosts`。

## v0.6.3

新增显式主机公钥登记命令，并把登记策略独立到 `host_key.rs`：

- `agentsshcli trust-host --fingerprint 'SHA256:<已核实指纹>' '<连接名>'` 沿配置中的直连、SOCKS5 或跳板机路径读取目标机公钥；仅在指纹与独立核实值一致且无冲突记录时追加到 `~/.ssh/known_hosts`，不认证目标机或执行命令。
- 指纹不符或已有不同公钥时拒绝写入；重复登记相同公钥不会追加新行。README 和项目 SKILL 同步使用方式及独立核实要求。
- 主机密钥探测、`known_hosts` 登记与对应测试从 SSH 传输模块移入独立模块；现有建连与认证路径保持不变。

验证：

- `npm test` 通过：平台分支检查、编辑器契约检查与 78 项 Rust 测试（含本地握手、错误指纹及重复/冲突记录）。
- `npm run build:native` release 构建通过，原生程序 `--version` 输出 `0.6.3`；未连接真实服务器，也未修改本机 `known_hosts`。
- `cargo clippy --all-targets -- -D warnings` 未通过：现有 `config`、`daemon`、`editor`、`transfer` 模块存在既有 lint 告警，未在本次变更中调整。

## v0.6.2

改进本机连接编辑器的密码输入体验：

- 将仅用于承载配置输入的 `<form>` 改为普通容器，用户名不再声明为网页登录账号，减少浏览器密码管理器的误判；第三方扩展仍可能自行弹窗。
- 移除多余的“替换密码”按钮，直接在密码框输入即可创建新密码草稿；查看已保存密码后聚焦输入框会先清除临时明文，只有实际输入才产生草稿。

验证：

- `npm test` 通过：平台分支、编辑器前端契约与 75 项 Rust 测试。
- `npm run build:native` release 构建通过，原生程序 `--version` 输出 `0.6.2`。
- 本地预览页验证直接输入生成草稿、查看状态聚焦清除明文且不新增草稿；未连接真实服务器。

## v0.6.1

改进可视化连接编辑器并修复 SSH 测试与服务器身份校验：

- 连接列表在新增、删除、搜索和 JSON 调整顺序时保留滚动位置与焦点；未保存连接显示标记，支持撤销本次改动。
- 新增“测试连接”：使用页面草稿（含临时密码和跳板机配置）进行一次 SSH 建连与认证，不保存配置、不执行远端命令；单次最长 15 秒，并发测试受限，其他编辑器请求保持响应。
- 修复连接名含首尾空格时测试连接查找失败的问题。
- 所有新建 SSH 会话（含测试、命令、传输及跳板机）在认证前核对 `~/.ssh/known_hosts` 中的服务器公钥；未知或变化的公钥直接拒绝，不自动登记。首次连接需先独立核实并登记服务器公钥。

验证：

- `npm test` 通过：平台分支与编辑器契约检查、75 项 Rust 测试（含本地 SSH 成功认证及公钥匹配/变更/未知主机测试）。
- `npm run build:native` release 构建通过，原生程序 `--version` 输出 `0.6.1`。
- 未连接真实远端服务器执行认证测试。

## v0.6.0

新增仅监听本机回环地址的可视化 SSH 配置编辑器，并强化连接线路、凭据保存和跨平台事务安全：

- 新增 `agentsshcli edit-config [--config <path>]` 与 `stop-editor`：浏览器页面支持连接增删复制、表单/JSON 双向编辑、全局/当前连接范围、搜索、跳板机选择、默认黑名单和实时连接线路。
- 编辑器服务只监听 `127.0.0.1`，token 由子进程生成并通过 URL fragment 传递；Host、Origin、token、请求大小、重复头、Transfer-Encoding 和 Content-Length 均在本机 HTTP 层校验。
- 连续 10 分钟没有经过认证的有效 API 或真实页面输入时自动退出；启动锁、状态文件所有权、空闲计时、监听循环和清理统一收敛到 `editor/process.rs`。
- 配置保存采用 hash 并发检查；密码查看由本机后端解密并在页面 15 秒后清除，新密码通过双文件事务加密写入 `secrets.json`，配置正文只保留引用。
- 事务使用随机 ID 和显式阶段恢复；Windows 改用系统 `ReplaceFileW` 原子替换，修复普通配置保存无法覆盖目标文件及 manifest 删除窗口可能破坏恢复的问题。
- JSON 源码切换、连接结构操作和表单编辑使用统一提交边界；重载响应提交前校验 `editVersion`，避免慢请求覆盖请求期间的新输入。
- SSH 传输决策抽为共享纯逻辑：目标 `jumpHost` 优先于目标 SOCKS5，跳板机自身 SOCKS5 生效但不递归其 `jumpHost`；Rust 和页面共同消费线路 fixture。
- 编辑器隐藏连接级 PTY 控件，但保留旧配置中的 `pty`；`exec --pty` / `--no-pty` 行为不变。
- README、项目 SKILL 与本机 Skill 同步编辑器命令、安全边界、空闲退出和密码管理流程。

验证：

- `npm test` 通过：平台分支检查、前端/Rust 共享契约和 69 项 Rust 测试全部通过。
- `win32-x64` 构建阶段额外执行现有目标文件原子替换测试，失败时不会进入 npm 发布阶段。
- `cargo clippy --all-targets -- -D warnings` 通过。
- `npm run build:native` release 构建通过，`agentsshcli-native --version` 输出 `0.6.0`。
- 真实浏览器验证桌面/移动端布局、JSON 范围与源码边界、重载竞争保护、线路动画、活动上报和关闭服务。

## v0.5.7

单文件上传前校验远端父目录，把指向性差的底层报错换成可操作提示：

- 修复前：远端目录不存在时上传报 `创建远端续传元数据失败: No such file: No such file`，且会白跑 3 次重试，看不出真正原因。
- 修复后：上传前校验父目录，直接返回 `远端目录不存在或不可访问: <dir>（单文件上传不会自动创建目录，请先创建该目录，或改用 --recursive 上传整个目录）`，且不再重试。
- 父路径存在但是同名文件的情况同样被拦下（用 `metadata().is_dir()` 判定，而非只看 metadata 是否成功）。
- 校验复用重试循环首次打开的那个 SFTP 会话，不额外开 subsystem；递归上传逐文件时开销可控（每文件仅多一次 stat）。
- 远端路径不含目录部分（如 `a.txt`，等价于会话当前工作目录）时跳过校验；`--recursive` 目录上传行为不变（仍会自动创建远端目录）。
- 文档同步：README「常用参数」与 SKILL 的 upload 段补充该行为说明。

验证：

- `npm test` 通过：平台分支检查 + 42 项测试（新增 `remote_parent_path` 用例，覆盖绝对/相对/根/无目录/尾斜杠）。
- `cargo clippy` 0 error，警告 6 项（均为既有风格项）。
- 真机（web正式1）：父目录不存在、父路径是文件、目录存在、递归多文件上传、相对路径、daemon 缓存模式 6 个场景结果均符合预期，远端文件清单核对一致。
## v0.5.6

修复 v0.5.5 平台子包丢失可执行位导致 macOS/Linux 无法运行的问题：

- 根因：新的两阶段发布流程里，`actions/upload-artifact` / `download-artifact` 不保留文件权限，平台包二进制从 artifact 取回后变成 `0644`，`npm publish` 如实打包，安装后运行报 `EACCES`（对比 v0.5.4 的 tarball 为 `0755`）。
- 修复：`publish-platform` 在发布前恢复可执行位（非 win32 平台 `chmod +x bin/agentsshcli-native`），并本地复现验证打包后 tarball 权限为 `-rwxr-xr-x`。
- v0.5.5 的内容（模块化拆分与平台分支守卫）继续保留在 v0.5.6 中，命令行为与 v0.5.4 一致。

验证：

- `npm test` 通过：平台分支检查 + 41 项测试。
- `npm run build:native` 通过，`--version` 输出 0.5.6。
- 本地模拟 artifact 往返（0644）+ chmod 后 `npm pack`，tarball 内权限为 `-rwxr-xr-x`。
- 发布后核对 5 个平台包的 tarball 权限，并安装全局 CLI 复验 `--version` 与真机冒烟。

## v0.5.5

> ⚠ 该版本的平台子包缺少可执行位（两阶段发布流水线的 artifact 往返丢失文件权限），macOS/Linux 安装后运行会报 EACCES，请直接使用 v0.5.6。

原生程序按职责完成模块化拆分，并补上平台分支守卫；命令行为与 v0.5.4 一致。

- `native/src/main.rs` 由 2232 行收敛到 74 行：新增 `config.rs`（连接配置读写校验、secret 密钥库、凭据迁移、配置快照、命令黑白名单）与 `cli.rs`（参数结构体、help、解析与子命令调度），入口只保留模块声明、错误类型、输出模式与 `main()`。
- 模块依赖单向化且无环：`cli → config / daemon / exec / transfer`；daemon 不再认识 CLI 解析层类型，改由 `DaemonExecRequest` / `DaemonTransferRequest` / `DaemonClientConfig` 接收请求，CLI 负责映射。
- 可见性收窄：`config.rs` 只放行跨模块真实入口（`Connection` 及其必需字段、`ConfigSnapshot` 与加载/凭据/路径/策略 API），`normalize_entry`、secret DTO、加解密与迁移等内部实现恢复私有；`cli.rs` 仅 `run` 对外；删除 4 处 `allow(unused_imports)`。
- 测试按职责归位：配置/凭据用例移入 `config.rs`，参数解析与 command-file 用例移入 `cli.rs`，daemon/privilege 用例保持原位，共 41 项。
- `normalize_entry` 由 141 行拆为 29 行，配合 `normalize_endpoint` / `normalize_auth` / `validate_optional_refs` / `normalize_privilege`，校验顺序与错误文案不变。
- 新增 `scripts/check-cfg-ports.js` 并接入 `npm test`：静态拦截只在 win32 暴露的三类问题（cfg 变体可见性不一致、跨模块引用私有项、`#[cfg]` 孤儿属性贴在平台无关 std import 上）。

验证：

- `npm test` 通过：平台分支检查 + 41 项测试。
- `cargo clippy` 0 error，警告 6 项（均为既有风格项）。
- 真机冒烟：`list`、直连 exec、`--pty`、`--sudo`、`--su`（CentOS 7 管道路径）、`--su`（util-linux 2.32 `-P` 路径）、跳板机、upload、`download` 命名参数、daemon exec/download、`stop-daemon` 全部通过。
- CI 演练（`workflow_dispatch`，run 34479799594）：5 个平台构建全绿（含 win32-x64），发布阶段按 guard 跳过、未写入 registry。
## v0.5.4

修复 `download` 命名参数倒置，把原生程序按职责拆分为模块，并修复拆分引入的 Windows 构建失败：

> v0.5.3 的 tag 曾推送，但 win32-x64 构建失败导致主包与 Release 未发布，故本次以 v0.5.4 重新发布；npm 上可能残留 v0.5.3 的 4 个平台包（无主包引用，不影响安装）。

- 修复 `download --remote <path> --local <path>` 把两个路径互换的问题：`parse_transfer_args` 在 download 分支先按 upload 语义取值再按变量名解释，导致远端 stat 打到本地路径上，命名参数形式必然报「读取远端文件信息失败: No such file」。
- 重构为 `TransferMode` 枚举：`--local`/`--remote` 始终解析到同名字段，两个子命令的差异只体现在位置参数顺序（upload 为 local → remote，download 为 remote → local），并补充命名参数语义的回归测试。
- `native/src/main.rs` 由 4539 行拆分到 2232 行：新增 `daemon.rs`（协议/进程生命周期/连接池/请求分发）、`transfer.rs`（SFTP 传输）、`ssh.rs`（建连与认证）、`exec.rs`（命令执行与提权编排）、`runtime.rs`（runtime/超时封装）；`privilege.rs` 保持纯逻辑不变。
- `handle_daemon_stream` 由约 200 行拆为 33 行路由，配合 `prepare_daemon_request`、`acquire_pool_entry`、`dispatch_daemon_operation`、`handle_daemon_upload`、`handle_daemon_download`，行为保持不变。
- 模块依赖单向化：`exec`/`transfer` 直接依赖 `ssh`、`runtime` 与根级共享类型，不再经由入口模块的私有导入别名。
- 修复拆分引入的 Windows 构建失败：`daemon.rs` 的 windows 版 `run_daemon` 忘记提升为 `pub(crate)`，且 windows 分支使用的 `home_dir` 未导入；该问题只在 `cfg(windows)` 下暴露，Linux/macOS 冒烟无法发现，现由 CI 的 win32-x64 构建验证。

验证：

- `npm test` 通过，共 41 项测试（新增 download 命名参数回归用例）。
- `cargo clippy` 0 error；警告 8 → 6，均为既有风格项。
- 真机冒烟：`list`、直连 exec、`--pty`、`--sudo`、`--su`（CentOS 7 管道路径）、`--su`（util-linux 2.32 `-P` 路径）、跳板机、daemon execute/upload/download（含目录递归）、非缓存 exec/upload/download，全部返回预期结果且内容比对一致。
- `download` 命名与位置参数两种形式、daemon 与非缓存两条路径均通过。
## v0.5.2

修复 CentOS 7 等旧 su 环境下 `--su` 无法提权（或静默假成功）的问题：

- 移除 `script` 回退通道：`script` 在 stdin 非 tty 时创建的 pty termios 未初始化（实测 `-icanon min=0 time=0`），而 PAM 读取密码前执行 `tcsetattr(TCSAFLUSH)` 会丢弃提示符之前到达的密码，su 只能拿到空密码。
- 移除 `script` 回退通道：`script` 把 stdin EOF 视为会话结束，收到 EOF 后立刻关闭伪终端并以子进程退出码 0 退出，正在认证的 su 被终止，表现为只有 `Password:` 的静默成功（exitCode 0）。
- 无 `-P/--pty` 能力的 su 改为 `su -c '<command>' <user>`，密码直接走 SSH channel stdin，与 `sudo -S`、`su -P` 路径一致。
- 删除随之失效的 `SU_READY_MARKER`、`SCRIPT_FALLBACK_PROBE`、`su_script_command` 与 `CommandInput.close_stdin` 分支。

验证：

- `npm test` 通过，共 40 项测试。
- `npm run build:native` 通过。
- CentOS 7.6（util-linux 2.23.2，无 `-P`）`web正式1`、`web正式2` 的 `--su` 直连与 daemon 模式均返回 `root` / UID 0。
- `tangshan`（util-linux 2.32.1，`-P` 路径）回归通过，`--su` 返回 `root` / UID 0。

## v0.5.1

修复 russh 安全依赖并强化 agent Skill 的 sudo/su 使用规则：

- 将 `russh` 从 0.60.2 升级到修复版本 0.60.3，并同步将 `russh-cryptovec` 从 0.59.0 升级到 0.60.3。
- 修复 CVE-2026-46673 / GHSA-g9f8-wqj9-fjw5 / RUSTSEC-2026-0153 涉及的未检查容量增长、长度运算和不安全内存处理风险。
- 明确通过非 root 连接提权时必须使用 CLI 顶层 `--sudo` / `--su` 参数，且参数必须位于连接名之前。
- 明确禁止把 `sudo`、`sudo -S`、`sudo -n`、`su` 或 `su -c` 拼入远端命令，避免绕过 CLI 的提权密码通道。
- 补充正确与错误命令示例，并明确不能根据普通 `su -c` 超时判断 CLI 不支持密码输入。
- 明确 `--su --json` 的 `stderr` 可能包含无敏感信息的 `Password:` 提示，应结合 `exitCode` 与身份输出判断结果。
- 修正凭据说明：密码可加密保存到本机 `secrets.json`，不会输出明文，仅通过 SSH channel stdin 发送。

验证：

- `npm test` 通过，共 40 项测试。
- `npm run build:native` 通过。
- 依赖树确认 `russh` 与 `russh-cryptovec` 均为 0.60.3。
- `tangshan` 远端 `--su` 直连与 daemon 模式验证通过，均成功切换为 root（UID 0）。

## v0.5.0

新增安全的 sudo/su 提权执行通道：

- `exec` 新增互斥参数 `--sudo` / `--su`，支持缓存 daemon 与 `--no-cache` 直连模式。
- 连接配置新增 `privilegeEnabled` 安全开关，默认关闭；关闭时在凭据迁移和 SSH 连接前拒绝提权执行。
- 新增 sudo/su 独立用户与凭据字段，明文首次使用时迁移到 `secrets.json`；SSH、sudo、su 使用隔离的密文 key。
- sudo 独立密码缺失时可复用 SSH 密码；su 始终要求目标用户的独立密码。
- 密码仅通过 SSH channel stdin 发送，不进入本地/远端 argv，不写远端临时文件。
- 完整原始命令在提权后的 shell 中执行，支持管道、重定向和 `&&`，并统一进行 shell 参数转义与 Unix 用户名校验。
- 支持 sudo requiretty 常见错误探测、`su -P/--pty` 能力探测，以及具备 `-c/-e` 能力时的 `script` 安全 fallback。
- 提权逻辑拆分到 `native/src/privilege.rs`，channel 输出收集及 daemon execute 处理独立封装。
- `build-native-packages.yml` 改为仅手动触发，tag 发布只运行 `publish.yml`，避免重复五平台构建。
- README、SKILL.md 和示例配置同步更新。

验证：

- `npm test` 通过，共 40 项测试。
- `npm run build:native` 通过。
- 默认关闭及 `--json` 错误路径冒烟通过，拒绝执行时配置文件保持不变。
- sudo/su 远端实机兼容性仍需在具体目标环境验证。

## v0.4.1

修复 0.4.0 的两个参数解析回归：

- 修复 `download` 位置参数顺序颠倒：`download <connectionName> <remotePath> <localPath>` 中 remotePath/localPath 被解析反了（单文件下载报「远端文件不存在」）。
- 修复全局参数前缀扫描：`--no-cache`/`--cache-ttl`/`--config` 之前夹着 `--json`/`--timeout` 等子命令参数时会报误导性的「connectionName 位置参数非法」。现在连接名之前的全局参数与子命令参数可任意顺序混排；连接名之后的 flag 一律明确报「不支持的参数」，不再静默吞掉。

验证：

- `npm test` 通过，共 32 项测试。
- `npm run build:native` 通过。
- 真实服务器往返：单文件/目录上传下载 md5 一致、下载断点续传完成。

## v0.4.0

本次发布聚焦传输可靠性、结构化输出与目录传输：

- 传输超时可配：`upload`/`download` 支持 `--timeout <ms>`，默认不限制总超时（大文件长时间运行不再被 30s 误杀）；SSH 空闲超时放宽到 5 分钟。
- stdout 可靠性：远端会话异常终止（如 `pkill -f` 命中执行 shell 自身）时明确报 `[remote] 会话异常终止（无退出状态）`，不再静默返回成功；后台进程持有 stdout 时收尾等待 2 秒，不再挂到总超时。
- `--json` 结构化输出：`exec`/`upload`/`download` 支持 `--json`，`exitCode` 为远端命令**真实退出码**，`stdout`/`stderr` 如实返回；错误与参数解析阶段的错误同样 JSON 化，进程退出码保持 `1`。
- daemon 模式下远端命令非零退出不再重连重试（原来会重复执行两次）；仅会话异常时重连重试。
- `--command-file` 语义明确：读取本地文件内容作为命令执行（非先上传再执行），内容逐字节透传。
- 下载断点续传：本地 `.part` + `.part.meta` 元数据，中断后自动续传，远端文件特征变化自动重下；新增下载进度输出。
- 目录传输：`upload`/`download` 支持 `--recursive`，保持相对路径，文件粒度复用续传；符号链接不跟随（指向目录的链接跳过防循环，指向文件的链接上传其内容）。
- `list` 输出新增 `jumpHost` 字段（仅配置了跳板的连接）。
- 上传进度防刷屏：仅百分比变化时输出。
- 参数解析修复：`--json`/`--recursive` 等布尔参数只解析连接名之前的 token，命令内容中的同名 token 不再被误吞（命令请用引号包裹）；位置参数后的未知 flag 明确报错而非静默吞掉。
- 文档同步：SKILL.md/README 补齐 jumpHost/socksProxy、init-config/stop-daemon、`--json`/`--timeout`/`--recursive` 等说明与 exec 注意事项。

验证：

- `npm test` 通过，共 29 项测试。
- `npm run build:native` 通过。

## v0.3.9

- 修复多个 CLI 进程并发冷启动 SSH 缓存 daemon 时争抢同一 Unix socket 的竞态。
- daemon 启动使用跨进程文件锁串行化，持锁后重新探活，仅由启动方清理失效 socket。
- daemon 子进程不再无条件删除 socket，避免破坏其它并发进程已经建立的监听。
- 新增 daemon 并发启动锁回归测试。

验证：

- `cargo test --manifest-path native/Cargo.toml --locked` 通过，共 18 项测试。

## v0.3.7

本次发布聚焦上传稳定性：

- 新增 SFTP 上传断点续传：上传中断后保留远端 `<remotePath>.part`，下次同一文件同一路径自动从已有大小继续。
- 新增续传元数据文件 `<remotePath>.part.meta`：记录本地文件大小、修改时间和分块大小，避免本地文件变化后错误拼接旧分片。
- 新增临时文件安全落盘：先写 `.part`，完成后校验远端临时文件大小，再 rename 为正式目标文件。
- 新增分块顺序上传和进度输出：默认 1MB 分块，上传过程输出进度。
- 新增上传失败重试：失败后最多重试 3 次，优先复用可续传的 `.part`。
- 去掉 upload 的固定 30 秒总超时，避免大文件和慢网络下被误杀。
- 新增 `stop-daemon`：用于停止当前配置文件对应的 SSH daemon 连接池；它不是单任务取消命令，会影响同一 daemon 内其它任务。
- 修复 0.3.6 中首次创建 `.part.meta` 失败的问题：改为显式使用 `CREATE | TRUNCATE | WRITE` 创建续传元数据文件。

验证：

- `npm test` 通过。
- `npm run build:native` 通过。
- 已使用 36M 镜像包真实上传到 `rn-usa-dc3`，验证 `.part.meta` 创建和完整上传成功。
