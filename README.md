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
  <a href="https://github.com/sleepinginsummer/agent-ssh-cli/releases"><img src="https://img.shields.io/badge/release-v0.11.1-blue" alt="release v0.11.1"></a>
  <a href="https://github.com/sleepinginsummer/agent-ssh-cli/pulls"><img src="https://img.shields.io/badge/PRs-welcome-brightgreen" alt="PRs welcome"></a>
</p>

[核心优势](#核心优势) · [AI 一键安装](#ai-一键安装) · [手动安装](#手动安装) · [配置与可视化 UI](#配置) · [卸载和清理](#卸载和清理) · [许可证](#许可证)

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

### 安装步骤

1. 全局安装：

```bash
npm install -g agent-ssh-cli
agentsshcli --help
```

2. 导入 SKILL.md:

打开 [SKILL.md](SKILL.md)，将其添加到 agent 中。


## 配置

不需要自己从零手搓 JSON，推荐使用下面两种最省心的方式：

### 方式一：打开可视化 UI 网页配置（推荐）

运行一条命令，自动在本地浏览器打开可视化配置页面（仅监听 `127.0.0.1`，10 分钟无操作自动退出）：

```bash
agentsshcli edit-config
```

![可视化配置编辑器](docs/images/config-editor.png)

在网页里直接填服务器、分组标签、跳板机、SOCKS5 代理、命令黑白名单和 sudo/su 提权开关，还能**一键测试连接**、弹窗确认 `known_hosts` 指纹，保存时密码会自动加密存进 `secrets.json`。

### 方式二：直接让 AI 辅助配置

安装好 Skill 后，你可以直接对 AI 说：

```text
帮我用 agentsshcli 配置一台新服务器（或者帮我打开 agentsshcli edit-config 网页，我自己在页面里填密码）。
```

> 涉及登录密码或私钥口令时，建议让 AI 打开 `edit-config` 网页由你亲自填写，不要把明文密码直接发在聊天记录里。

### 手动编辑（可选）

默认配置文件路径为 `~/.agent-ssh-cli/config.json`（也可用 `AGENT_SSH_CONFIG` 环境变量或 `--config <path>` 指定），可先运行 `agentsshcli init-config` 生成模板，完整字段参考 [example.config.json](example.config.json)。

最小示例：

```json
[
  {
    "name": "prod-app",
    "group": "生产环境",
    "tags": ["应用"],
    "host": "192.0.2.10",
    "port": 22,
    "username": "deploy",
    "privateKey": "/path/to/id_rsa",
    "blockedCommands": ["rm", "shutdown", "reboot"],
    "checkScripts": true
  }
]
```

在编辑器里勾选高危命令并保存。新连接默认勾选 `rm`、`shutdown`、`reboot`，还可选 `poweroff`、`halt`、`mkfs`、`dd`、`shred`、`truncate`、`unlink`、`find -delete`。旧连接不会自动改写。迁移按钮会预览将替换的旧默认正则，保留其余自定义规则。旧正则仍匹配整条输入，可能继续拦截 `grep rm`。白名单不能覆盖拒绝规则。请先升级所有使用同一配置的 CLI，旧版本不识别新字段。

启用内置规则后，按 Bash 语法检查命令位置，包括管道、命令替换、常见包装程序和静态内联 Shell。动态命令名和解析失败会被拒绝。编辑器测试只检查输入文本，不连接服务器。默认开启的 `checkScripts` 还会在实际执行时通过 SFTP 只读检查可识别的 Shell 脚本及其引用，执行前复核内容。建议使用明确的绝对路径。相对路径按远端工作目录解析。单文件最多 256 KiB、累计 1 MiB、32 次引用、8 层。不可读、文件变更或超限时拒绝。关闭此项仍检查命令本身和内联 Shell。上传下载规则不变。

带 `/` 的命令即使没有扩展名，也会读取文件头。Shell 脚本继续检查，ELF 程序跳过正文，读不到就拒绝。仅写 `cleanup-job` 不会搜索远端 `PATH`，请改用 `/opt/bin/cleanup-job`。检查不分析 Python、Perl、awk 等语言内部的调用，也无法检查另一个 SSH 目标上的文件。

静态检查无法保证远端 PATH、别名、动态生成的代码、非 Shell 解释器和二进制内部行为，也无法完全消除复核后的文件替换风险。仅勾选 `rm` 不会禁止 `git rm`、`docker rm` 等其他程序的操作。请用远端账号权限保护重要文件。

**常用命令速查：**

```bash
agentsshcli list                              # 查看全部连接（支持 --group / --tag 筛选）
agentsshcli exec prod-app "pwd"               # 执行命令（支持 --sudo / --su / --pty / --json）
agentsshcli upload prod-app ./dist /srv/app   # 上传（支持 --recursive 和断点续传）
agentsshcli download prod-app /var/log/a.log ./a.log
agentsshcli stop-editor                       # 关闭本地配置编辑器
agentsshcli stop-daemon                       # 停止后台 SSH 连接缓存
```

**安全说明：**
- 首次连陌生服务器会核对 `~/.ssh/known_hosts`，不自动信任；可在编辑页点「信任并重试」，或确认指纹后执行 `agentsshcli trust-host --fingerprint 'SHA256:...' '<连接名>'`。
- 密码不会以明文留在配置文件里，保存或首次连接时自动加密迁移到 `secrets.json`。

## 开发时运行 E2E

在源码仓库根目录运行 `npm run test:e2e`，或执行包含它的 `npm test`。Cargo 会用当前源码构建 CLI。本地测试使用临时配置、独立 daemon、回环 SSH 和内存 SFTP，不读取日常连接配置。覆盖直连与缓存、命令及脚本拦截、并发输出、超时不重发、连续停机与重启、断点续传和下载内容核对。

需要实机只读验证时，运行 `npm run test:e2e:live -- "<连接名>"`。测试构建 release，只在选定目标执行固定的 `printf`，核对直连、缓存及四路并发输出。测试使用连接配置的临时副本和已有的主机信任记录。

**仅限允许写入和清理的测试机**。完整传输脚本 `npm run test:e2e:transfer -- --connection "<连接名>"` 会创建并清理远端临时文件，停止对应配置的 daemon。追加 `--with-idle` 可测 195 秒空闲退出。旧的 `test:e2e -- --connection` 仍走这个写入流程。只设置 `E2E_CONNECTION` 时请用 `test:e2e:transfer`。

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
