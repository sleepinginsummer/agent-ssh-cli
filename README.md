<div align="center">

# agent-ssh-cli

给 AI 用的本地 SSH 运维工具：自带可视化配置网页、Rust 原生极速执行、SSH 长连接复用、断点续传和严格的命令黑白名单。

可视化配置 UI · Rust 毫秒级响应 · SSH 长连接复用 · 断点续传 · 参数顺序不限 · 命令黑白名单 · Agent Skill

<p>
  <a href="https://github.com/sleepinginsummer/agent-ssh-cli"><img src="https://img.shields.io/badge/CLI-agentsshcli-2ea44f" alt="CLI agentsshcli"></a>
  <a href="https://github.com/sleepinginsummer/agent-ssh-cli/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-MITNC--1.0-red.svg" alt="License MITNC-1.0"></a>
  <a href="https://nodejs.org/"><img src="https://img.shields.io/badge/Node.js-%3E%3D18-339933?logo=node.js&logoColor=white" alt="Node.js >=18"></a>
  <a href="https://www.npmjs.com/"><img src="https://img.shields.io/badge/npm-%3E%3D8-CB3837?logo=npm&logoColor=white" alt="npm >=8"></a>
  <a href="https://github.com/sleepinginsummer/agent-ssh-cli"><img src="https://img.shields.io/badge/sys-win%2Fmac%2Flinux-0078D6" alt="sys win/mac/linux"></a>
  <a href="https://github.com/sleepinginsummer/agent-ssh-cli/releases"><img src="https://img.shields.io/badge/release-v0.10.0-blue" alt="release v0.10.0"></a>
  <a href="https://github.com/sleepinginsummer/agent-ssh-cli/pulls"><img src="https://img.shields.io/badge/PRs-welcome-brightgreen" alt="PRs welcome"></a>
</p>

[核心优势](#核心优势) · [AI 一键安装](#ai-一键安装) · [手动安装](#手动安装) · [配置](#配置) · [可视化配置](#可视化配置编辑器) · [卸载和清理](#卸载和清理) · [许可证](#许可证)

中文 | [English](README_EN.md)

</div>

## 简介

平时让 AI 帮你连服务器看日志、发代码、配 Nginx，最怕三件事：**手改 JSON 配置容易写错、每次命令重新 SSH 握手太慢、AI 把参数顺序写反导致反复报错。**

`agent-ssh-cli` 参考 [classfang/ssh-mcp-server](https://github.com/classfang/ssh-mcp-server) 的设计思路，用 Rust 改写成了独立的本地 CLI，专门给 AI Agent 安全、快速地操作远端服务器。

## 核心优势

| 优势维度 | 实际体验与优化效果 |
| --- | --- |
| **可视化配置编辑器 UI** | 运行 `agentsshcli edit-config` 直接打开本地浏览器页面，表单化管理服务器、分组、标签、跳板机、密钥和命令黑白名单，支持一键测连接、查看指纹确认和 JSON 实时同步，告别手改 JSON。 |
| **响应速度优化** | 全量采用 **Rust 原生二进制**，配合后台 daemon **常驻复用 SSH 长连接**。连续排查问题时，第二条命令起免去重复 TCP + SSH 握手，响应速度大幅提升。 |
| **AI 工具调用成功率** | 底层解析器已**解除具名参数顺序限制**（`--json`、`--timeout`、`--no-cache` 放子命令前或后都行），配合精简 Skill，双模型（DeepSeek + Qwen4）首答参数正确率从 **60.0%** 提升到 **95.0%**（DeepSeek 达 **100%**）。 |
| **文件传输稳定** | 上传和下载均支持 `.part` 临时文件与**断点续传**，大文件或目录递归传输不怕网络抖动。 |
| **安全边界清晰** | 强制核对 `known_hosts` 主机指纹，支持命令白名单/黑名单、`sudo`/`su` 非交互提权，密码自动加密存入独立 `secrets.json`。 |

#### 它能帮你做什么：
- 自动化运维：查日志、看进程、重启服务、部署代码和 Docker。
- 配置环境：改 Nginx、签证书、批量传文件或拉取线上日志。
- 安全交权给 AI：按服务器粒度配好命令黑白名单，只放行你放心的操作。

## 上传稳定性

上传会先写入远端 `<remotePath>.part` 临时文件，并写入 `<remotePath>.part.meta` 续传元数据；完成后校验大小，再 rename 为正式目标文件。上传中断后，下次上传同一个本地文件到同一个远端路径会从已有 `.part` 大小继续。

`--no-cache` 上传可用 `Ctrl+C` 停止当前进程；daemon 模式可用 `agentsshcli stop-daemon` 停止连接池进程，但它会影响同一 daemon 内其它任务，不是精确取消单个上传。

## AI 一键安装

```
安装请阅读 https://github.com/sleepinginsummer/agent-ssh-cli/blob/main/AI_INSTALL.md，按说明安装 CLI 并添加 `SKILL.md`。
```

## 手动安装
### 环境要求

- Node.js `>= 18`
- npm `>= 8`
- 系统支持 Windows / macOS / Linux
- 本机网络可访问目标 SSH 服务器
- 如使用私钥认证，私钥文件需对当前用户可读
- 预编译平台包支持 macOS arm64/x64、Linux x64/arm64、Windows x64

### 常用参数

选项可放在子命令和位置参数前后，如 `--json exec server "echo --no-cache" --timeout 5000`。值紧跟选项，位置参数保持原顺序。整条命令和含空格的路径各用引号包裹，`--` 后只读位置参数。

- `exec --timeout <ms>`: 单次命令超时，默认 `30000`
- `upload` / `download --timeout <ms>`: 传输总超时，默认不限制（大文件允许长时间运行）
- `upload` / `download --recursive`: 递归传输目录，保持相对路径；符号链接不跟随，指向目录的链接跳过、指向文件的链接上传其内容
- `upload` 单文件上传不创建远端目录：目标目录不存在（或同名路径是文件）时报「远端目录不存在或不可访问」，请先创建目录，或改用 `--recursive` 上传整个目录
- 下载支持断点续传：中断后本地保留 `.part` 文件，下次自动从断点继续
- `exec` / `upload` / `download --json`: 输出结构化 JSON（`exitCode`/`stdout`/`stderr`），`exitCode` 为远端命令真实退出码，便于脚本和 AI 解析
- `agentsshcli init-config`: 生成默认配置文件到 `~/.agent-ssh-cli/config.json`
- `agentsshcli edit-config [--config <path>]`: 启动仅监听 `127.0.0.1` 的可视化配置编辑器并打开浏览器
- `agentsshcli stop-editor [--config <path>]`: 停止当前配置对应的编辑器服务
- `agentsshcli stop-daemon`: 停止当前配置对应的 SSH 缓存进程
- 远端会话异常终止时提示 `[remote] 会话异常终止（无退出状态）`，不会静默返回成功

### 安装步骤

1. 全局安装：

```bash
npm install -g agent-ssh-cli
agentsshcli --help
```

2. 导入 SKILL.md:

打开 [SKILL.md](SKILL.md)，将其添加到 agent 中。


## 配置

初始化配置（格式参数和ssh-mcp-server一致）：

```bash
mkdir -p ~/.agent-ssh-cli
```

编辑 `~/.agent-ssh-cli/config.json`，填写真实连接信息。默认配置文件也可以通过环境变量覆盖：

可以通过以下环境变量修改配置地点
```bash
AGENT_SSH_CONFIG=/path/to/config.json
```

`agentsshcli list` 的 JSON 输出包含 `group` 和 `tags`，未设置时分别为 `null` 和 `[]`。使用 `agentsshcli list --group 生产环境` 或 `agentsshcli list --tag 应用` 精确筛选；同时传入两者时取交集，匹配区分大小写，无匹配时输出 `[]`。

配置编辑器左侧可切换「全部 / 按分组 / 按标签」，分类可折叠，搜索支持名称、主机、用户名、分组和标签。在连接表单中选择或输入分组，输入标签后按 Enter 或点击「添加」，点击标签上的 × 移除；多标签连接会显示在各个标签分类下，编辑的是同一条连接。

配置文件是数组，每一项是一台服务器：

- `name`: 连接名，必须唯一
- `group`: 可选的单层分组名，每个连接最多一个；省略或空白时显示为「未分组」
- `tags`: 可选的标签字符串数组，例如 `["应用", "上海"]`；去除首尾空格、空项和重复项，保留大小写
- `host`: SSH 主机地址
- `username`: SSH 用户名
- `password` / `passwordRef` / `privateKey`: 认证方式，密码、密码引用、私钥三类认证只能保留一种
- `port`: SSH 端口，默认 `22`
- `passphrase`: 私钥口令，仅配合 `privateKey` 使用
- `socksProxy`: SOCKS5 代理地址，例如 `socks5://127.0.0.1:1080`；也可省略协议写成 `127.0.0.1:1080`
- `jumpHost`: 跳板机连接名，填写配置文件中另一台机器的 `name`
- `pty`: 是否分配伪终端，默认 `false`，也可通过 `exec --pty` 临时开启
- `privilegeEnabled`: 是否允许该连接使用 `exec --sudo/--su`，默认 `false`
- `sudoUser`: sudo 目标用户，默认 `root`；`sudoPassword`/`sudoPasswordRef` 保存当前 SSH 用户的 sudo 密码，未配置时可复用 SSH 密码
- `suUser`: su 目标用户，默认 `root`；`suPassword`/`suPasswordRef` 必须独立配置目标用户密码
- `maxOutputBytes`: 单次 `exec` 保留的输出上限（字节），默认 64MB；超限部分截断并在 `--json` 里标记 `"truncated": true`
- `commandWhitelist`: 命令白名单正则数组
- `commandBlacklist`: 命令黑名单正则数组

`commandWhitelist` 和 `commandBlacklist` 使用 JavaScript `RegExp` 语法，不是 POSIX 正则；空白字符请写成 `\\s`，不要写 `[:space:]`。

完整示例见 [example.config.json](example.config.json)。`~/.agent-ssh-cli/config.json` 保存真实连接信息。

SSH 建连（含编辑器测试、跳板机、执行命令和文件传输）会按配置中的 `host` 与 `port` 核对本机 `~/.ssh/known_hosts`。未知或变化的服务器公钥会在发送 SSH 凭据前被拒绝，程序不会自动登记。首次连接时，向用户说明目标、收到的 SHA256 指纹和首次信任的风险；用户明确确认后即可运行 `agentsshcli trust-host --fingerprint 'SHA256:<用户确认的指纹>' '<连接名>'`，不强制要求独立核实；可用 `--config <path>` 指定配置。推荐通过服务器控制台或可信运维记录核实指纹；首次连接或网络探测返回的指纹可供用户确认，但本身不能证明服务器身份。命令通过同一连接路径读取目标机公钥，比对一致且无冲突记录才追加到 `known_hosts`（非 22 端口使用 `[host]:port`），不会认证目标机或执行命令。跳板机必须先经用户确认并登记才能连接目标机；已有不同公钥时不会覆盖，须先调查原因。

推荐使用可视化配置编辑器管理连接和替换密码：运行 `agentsshcli edit-config`，在浏览器中修改后保存。新密码会加密写入配置目录下的 `secrets.json`，`config.json` 只保留 `passwordRef`。页面查看已保存密码时，明文由本机后端解密，只在页面短暂显示并于 15 秒后清除。测试连接遇到未知服务器公钥时，页面会弹出服务器地址与 SHA256 指纹；点击“信任并重试”后，后端重新比对指纹、登记到本机 `known_hosts` 并重新测试。取消不会登记，已有不同公钥不会提供覆盖授权；跳板机和目标机分别确认。

为兼容旧配置，CLI 仍支持明文凭据的被动迁移：首次写入 `password` 后，执行 `exec`、`upload` 或 `download` 连接该服务器时，会生成本地 `secret.key`，把密码加密保存到 `secrets.json`，并将配置中的明文字段替换为 `passwordRef`。sudo/su 明文凭据采用相同规则，但只在首次使用对应 flag 时迁移，密文 key 分别为 `agentsshcli:<name>:sudo` 和 `agentsshcli:<name>:su`。提权必须显式设置 `privilegeEnabled: true`。

### 可视化配置编辑器

`edit-config` 在本机回环地址启动一个配置编辑页面，用于管理连接、分组标签、链路与认证、命令规则，并实时预览对应的 `config.json`：

![可视化配置编辑器](docs/images/config-editor.png)

启动默认配置对应的编辑器：

```bash
agentsshcli edit-config
```

指定配置文件：

```bash
agentsshcli edit-config --config /path/to/config.json
```

停止对应配置文件的编辑器服务：

```bash
agentsshcli stop-editor --config /path/to/config.json
```

编辑器行为：

- HTTP 服务只监听 `127.0.0.1`，启动后自动打开浏览器；访问 URL 的 fragment 中包含临时 token，不要复制到日志、工单或发给其他人。
- 同一配置文件只启动一个编辑器服务；再次运行 `edit-config` 会打开现有页面。
- 连续 10 分钟没有经过认证的有效 API 或真实页面输入时，服务自动退出并清理状态文件；旧 URL 随即失效。
- 后端负责最终配置校验和并发 hash 检查；配置被其他进程修改时保存返回冲突，需要重新载入后再编辑。
- JSON 面板支持“全局 / 当前连接”以及“预览 / 源码”；源码应用前仍会经过与表单一致的配置校验。
- “测试连接”使用当前连接及其跳板机的页面草稿（含未保存的临时密码），验证 SSH 建连和认证后立即断开；不会保存配置或执行远端命令。单次最长等待 15 秒，同一时刻只运行一个测试。
- 替换密码时只持久化加密后的 secret 和 `passwordRef`；复制连接不会复制密码引用或解密值。
- 权限边界页可输入并查看 sudo / su 密码：首次输入按连接名生成独立引用，保存后同样只加密写入 `secrets.json`；未单独配置 sudo 密码时该字段提示执行 `--sudo` 时复用 SSH 密码，不展示登录密码。
- 编辑器不提供连接级 PTY 开关，但会保留旧配置中的 `pty`；临时控制继续使用 `exec --pty` / `--no-pty`。
- `stop-editor` 只停止本地配置编辑器，不会停止 SSH daemon、连接缓存或远端会话。

参考配置

```json
[
  {
    "name": "密码服务器",
    "host": "192.0.2.10",
    "port": 22,
    "username": "root",
    "password": "",
    "passwordRef": "agentsshcli:密码服务器",
    "jumpHost": "jump-server",
    "commandBlacklist": [
      "(^|[;&|()\\s])rm(\\s|$)",
      "(^|[;&|()\\s])shutdown(\\s|$)",
      "(^|[;&|()\\s])reboot(\\s|$)"
    ]
  },
  {
    "name": "jump-server",
    "host": "198.51.100.20",
    "port": 22,
    "username": "ubuntu",
    "privateKey": "/path/to/jump_key",
    "passphrase": "******",
    "socksProxy": "socks5://127.0.0.1:1080"
  },
  {
    "name": "密钥服务器",
    "host": "198.51.100.10",
    "port": 22,
    "username": "deploy",
    "privateKey": "/path/to/id_rsa",
    "passphrase": "******",
    "pty": false,
    "maxOutputBytes": 67108864,
    "commandWhitelist": [
      "^pwd$",
      "^ls(\\s|$)",
      "^cat\\s+/var/log/app\\.log$"
    ],
    "commandBlacklist": [
      "(^|[;&|()\\s])rm(\\s|$)",
      "(^|[;&|()\\s])shutdown(\\s|$)",
      "(^|[;&|()\\s])reboot(\\s|$)"
    ]
  }
]
```

提权连接示例（需要使用时将开关设为 `true`）：

```json
{
  "name": "业务服务器",
  "host": "192.0.2.20",
  "username": "operator",
  "privateKey": "/path/to/id_rsa",
  "privilegeEnabled": true,
  "sudoUser": "root",
  "sudoPassword": "当前 SSH 用户的 sudo 密码",
  "suUser": "oracle",
  "suPassword": "oracle 用户密码"
}
```

```bash
agentsshcli exec --sudo 业务服务器 "systemctl status app"
agentsshcli exec --su 业务服务器 "id && pwd"
```

`--sudo` 和 `--su` 互斥。两种模式都只支持非交互命令，密码发送后会关闭远端 stdin；目标命令不能继续读取 stdin。sudo 会优先使用独立 sudo 凭据，缺失时复用 SSH 密码；没有可用密码时使用 `sudo -n`，支持远端 `NOPASSWD` 或有效的 sudo 认证缓存。远端仍要求密码时会立即返回错误，不等待输入。私钥登录且远端要求密码时，需配置独立 sudo 凭据。

su 不支持 `-P/--pty` 且报 `standard in must be a tty` 时，CLI 会自动分配 SSH 伪终端，等待密码提示后发送凭据，兼容旧版 coreutils su。终端认证再次索要密码时会返回认证失败，避免一直等到总超时。sudoers 未授权的命令仍会被远端拒绝。

测试命令

```bash
agentsshcli list
agentsshcli exec --no-cache 密码服务器 "pwd"
agentsshcli exec --pty 密码服务器 "tty"
agentsshcli exec 密码服务器 --command-file ./script.sh --timeout 60000
```
完成安装!

## 卸载和清理

更新到最新版：

```bash
npm install -g agent-ssh-cli@latest
```

卸载:

```bash
npm uninstall -g agent-ssh-cli
npm cache clean --force
#删除配置文件
rm -rf ~/.agent-ssh-cli
```

## 许可证

[MITNC-1.0](LICENSE)

## 友情链接

- [LINUX DO - 新的理想型社区](https://linux.do/)
