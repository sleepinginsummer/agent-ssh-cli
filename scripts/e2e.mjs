import assert from "node:assert/strict";
import { execFile, execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { promisify } from "node:util";

const exec = promisify(execFile);
const [mode, ...args] = process.argv.slice(2);
const manifest = ["--locked", "--manifest-path", "native/Cargo.toml"];

// 真实主机只运行固定 printf。隔离配置，防止 CLI 的明文迁移和停机影响日常连接。
function prepareConfig(dir, name) {
  const source = process.env.AGENT_SSH_CONFIG || join(homedir(), ".agent-ssh-cli", "config.json");
  const all = JSON.parse(readFileSync(source, "utf8"));
  const selected = all.filter(item => item.name === name);
  assert.equal(selected.length, 1, "需要唯一的 SSH 连接名");
  const jump = selected[0].jumpHost;
  if (jump) selected.push(...all.filter(item => item.name === jump));
  const save = (file, data) => writeFileSync(join(dir, file), data, { mode: 0o600 });
  const refs = selected.map(item => item.passwordRef).filter(Boolean);
  if (refs.length) {
    const { version, items } = JSON.parse(readFileSync(join(dirname(source), "secrets.json"), "utf8"));
    save("secrets.json", JSON.stringify({ version, items: Object.fromEntries(refs.map(ref => [ref, items[ref]])) }));
    save("secret.key", readFileSync(join(dirname(source), "secret.key")));
  }
  save("config.json", JSON.stringify(selected));
}

async function live(name) {
  const build = execFileSync("cargo", ["build", ...manifest, "--release", "--message-format=json-render-diagnostics"],
    { encoding: "utf8", maxBuffer: 32 * 1024 * 1024, stdio: ["ignore", "pipe", "inherit"] });
  const bin = build.trim().split("\n").map(line => JSON.parse(line))
    .find(item => item.target?.kind?.includes("bin") && item.executable)?.executable;
  assert.ok(bin, "Cargo 未返回 CLI 路径");
  const dir = mkdtempSync(join(process.platform === "win32" ? tmpdir() : "/tmp", "assh-"));
  const env = { ...process.env, TMPDIR: dir, AGENT_SSH_CONFIG: join(dir, "config.json") };
  async function call(...argv) {
    try {
      return (await exec(bin, argv, { env, timeout: 45000 })).stdout;
    } catch (err) {
      throw new Error(`SSH ${argv[0]} 失败，退出状态 ${err.signal ?? err.code}`);
    }
  }
  async function check(id, direct = false) {
    const marker = "e2e" + id;
    const raw = await call("exec", "--json", "--no-pty", ...(direct ? ["--no-cache"] : []), name, "printf " + marker);
    const result = JSON.parse(raw);
    assert.ok(result.exitCode === 0 && result.stdout === marker && !result.truncated, "输出与标记不符");
  }
  try {
    prepareConfig(dir, name);
    try {
      await check(0, true);
      await check(1);
      const results = await Promise.allSettled([2, 3, 4, 5].map(id => check(id)));
      const failed = results.find(item => item.status === "rejected");
      if (failed) throw failed.reason;
      console.log("通过：直连、缓存和四路并发的输出、退出码与截断标记");
    } finally {
      await call("stop-daemon");
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

try {
  if (mode === "local" && !args.length) {
    execFileSync("cargo", ["test", ...manifest, "--test", "e2e"], { stdio: "inherit" });
  } else if (mode === "live" && args.length === 1 && args[0].trim() && !args[0].startsWith("-")) {
    await live(args[0]);
  } else if (mode === "local" && args.includes("--connection")) {
    // 保留旧的显式真机调用。无参数时即使设置了 E2E_CONNECTION 也只运行隔离测试。
    execFileSync("bash", ["scripts/test-daemon-e2e.sh", ...args], { stdio: "inherit" });
  } else {
    throw new Error("用法：npm run test:e2e 或 npm run test:e2e:live -- <连接名>");
  }
} catch (error) {
  console.error(error instanceof SyntaxError ? "配置或响应不是有效 JSON" : error.message);
  process.exitCode = 1;
}
