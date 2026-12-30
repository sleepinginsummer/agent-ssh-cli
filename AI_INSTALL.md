# AI 安装说明

使用本工具时，先按下面步骤安装 CLI、配置服务器和导入 skill。CLI 通过 npm 安装，底层 SSH 执行由预编译 Rust 原生执行器完成。

npm 安装会按当前系统自动拉取对应平台的 optional 预编译包；支持 macOS arm64/x64、Linux x64/arm64、Windows x64。

## 1. 安装 CLI

```bash
npm install -g agent-ssh-cli
agentsshcli --version
agentsshcli --help
```

如果命令失败，先检查：

```bash
node --version
npm --version
```

需要 Node.js `>= 18` 和 npm `>= 8`。从源码本地调试时额外执行：

```bash
npm run build:native
npm test
```

## 2. 配置服务器连接

**方式一（推荐）：打开可视化 UI 网页配置**

运行下面命令自动在本地浏览器打开配置页（仅监听 `127.0.0.1`，支持一键测试连接、弹窗确认 `known_hosts` 指纹、密码自动加密写入 `secrets.json`）：

```bash
agentsshcli edit-config
```

> 涉及登录密码或私钥口令时，优先打开 `edit-config` 网页由用户亲自填写，不要让用户把明文密码发在聊天记录里。

**方式二：命令行初始化模板 / 手动编辑（备选）**

```bash
agentsshcli init-config
```

默认配置文件位于 `~/.agent-ssh-cli/config.json`，完整字段参考 `https://github.com/sleepinginsummer/agent-ssh-cli/blob/main/example.config.json`。配置文件保存真实服务器连接信息，不要公开。

## 3. 安装 skill

将本仓库根目录的 `https://github.com/sleepinginsummer/agent-ssh-cli/blob/main/SKILL.md` 安装到 agent 的 skills 主目录 `~/.agents/skills/agent-ssh-cli/SKILL.md`，并按需为已使用的 Agent（如 `~/.codex/skills`、`~/.claude/skills`、`~/.cursor/skills`、`~/.gemini/skills`、`~/.config/agents/skills`）创建指向主目录的软链接：

```bash
mkdir -p ~/.agents/skills/agent-ssh-cli
cp SKILL.md ~/.agents/skills/agent-ssh-cli/SKILL.md
```

## 4. 更新

```bash
npm install -g agent-ssh-cli@latest
agentsshcli --version
```

升级后同步更新本地 `SKILL.md`。

## 5. 验证

```bash
agentsshcli --version
agentsshcli list
```

拿到连接名后，即可执行 `exec`、`upload` 或 `download`。默认启用 Rust daemon 连接缓存；如需单次直连，可添加 `--no-cache`。
