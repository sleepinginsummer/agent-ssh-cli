// 仅优化已安装的包。先复制并验证，再原子替换独立入口，保留原始 JS 包装。
import { chmodSync, copyFileSync, existsSync, renameSync, unlinkSync, constants } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";

const require = createRequire(import.meta.url);
const root = dirname(dirname(fileURLToPath(import.meta.url)));

function optimize() {
  if (process.platform === "win32" || !root.split(sep).includes("node_modules") ||
      existsSync(join(root, ".git"))) return;
  const pkg = require("../package.json");
  const platform = `@${pkg.name}/${process.platform}-${process.arch}`;
  if (pkg.optionalDependencies[platform] !== pkg.version) return;
  const manifest = require.resolve(`${platform}/package.json`);
  const installed = require(manifest);
  if (installed.name !== platform || installed.version !== pkg.version) return;
  const name = Object.keys(pkg.bin)[0] + "-native";
  const source = join(dirname(manifest), "bin", name);
  const entry = join(root, "bin", "launch");
  const tmp = entry + "." + process.pid;
  copyFileSync(source, tmp, constants.COPYFILE_EXCL);
  try {
    chmodSync(tmp, 0o755);
    const result = spawnSync(tmp, ["--version"], { encoding: "utf8", timeout: 5000 });
    if (result.status !== 0 || result.stdout.trim().split(/\s+/).at(-1) !== pkg.version) {
      throw new Error("原生程序版本检查失败");
    }
    renameSync(tmp, entry);
  } catch (error) {
    unlinkSync(tmp);
    throw error;
  }
}

try {
  optimize();
} catch (error) {
  console.warn("未启用原生启动优化，保留 Node 入口", error.code || error.message);
}
