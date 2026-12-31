#!/usr/bin/env bash
# 端到端回归（真机）：daemon 稳定性/并发 + 传输正确性。
#
# 覆盖范围：
#   1. 正常功能：exec / --no-cache / list / 上传 / 下载 / 递归上传 / 大文件 / 断点续传
#   2. daemon 稳定性（v0.8.3 之后的修复）：
#      - 并发请求不会拉起重复 daemon，短命令不会被长命令挡住
#      - 客户端中途断开（kill -9）不会带走 daemon
#      - 只连不发的连接不会冻结 daemon
#      - exec 输出恰好是 "stop" 不会让 daemon 退出
#      - stop-daemon 幂等；旧 daemon 退出不会删掉新 daemon 的 socket
#      - exec 超时不重跑（远端副作用只发生一次）
#   3. 资源：连接池复用（TCP 连接数不增长）、缓存 TTL 过期后主动断开
#   4. 可选：空闲 180s 自动退出（E2E_WITH_IDLE=1，约 3.5 分钟）
#
# 用法：
#   scripts/test-daemon-e2e.sh --connection <name> [--config <path>]
#                              [--big-mb 32] [--download-mb 8] [--with-idle]
#   E2E_CONNECTION=<name> npm run test:e2e:transfer
#
# 环境变量：
#   E2E_CONNECTION   目标连接名（必填，也可用 --connection）
#   E2E_CONFIG       配置文件路径（默认 ~/.agent-ssh-cli/config.json）
#   E2E_BIG_MB       大文件上传用例大小（默认 32，设 0 跳过）
#   E2E_DL_MB        大文件下载用例大小（默认 8，设 0 跳过）
#                    有些服务器下行只有 ~250KB/s，下载用例单独用小文件，避免拖慢整套
#   E2E_WITH_IDLE=1  追加“空闲 180s 自动退出”用例
#   AGENTSSHCLI_BIN  CLI 入口（默认仓库内 bin/*.js）
#
# 约定：只在远端 $RDIR（脚本自建的临时目录）里写数据，结束时删除；不会改动配置或现有文件。

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CONFIG="${E2E_CONFIG:-$HOME/.agent-ssh-cli/config.json}"
CONNECTION="${E2E_CONNECTION:-}"
BIG_MB="${E2E_BIG_MB:-32}"
DL_MB="${E2E_DL_MB:-8}"
WITH_IDLE=0
case "${E2E_WITH_IDLE:-0}" in 1|true|yes) WITH_IDLE=1 ;; esac

while [ $# -gt 0 ]; do
  case "$1" in
    --connection) CONNECTION="${2:-}"; shift 2 ;;
    --config) CONFIG="${2:-}"; shift 2 ;;
    --big-mb) BIG_MB="${2:-32}"; shift 2 ;;
    --download-mb) DL_MB="${2:-8}"; shift 2 ;;
    --with-idle) WITH_IDLE=1; shift ;;
    -h|--help) sed -n '2,32p' "$0"; exit 0 ;;
    *) echo "未知参数: $1" >&2; exit 2 ;;
  esac
done

CLI_BIN="${AGENTSSHCLI_BIN:-$REPO_ROOT/bin/$(ls "$REPO_ROOT/bin" | grep -m1 '\.js$')}"
if [ ! -f "$CLI_BIN" ]; then
  echo "找不到 CLI 入口: $CLI_BIN" >&2
  exit 2
fi
CLI_BIN="$(cd "$(dirname "$CLI_BIN")" && pwd)/$(basename "$CLI_BIN")"

if [ -z "$CONNECTION" ]; then
  echo "缺少测试连接名：加 --connection <name> 或设置 E2E_CONNECTION" >&2
  echo "可选连接：" >&2
  "$CLI_BIN" list 2>/dev/null | tr ',' '\n' | tr -d '"{}[] ' | grep -E '^name:' | cut -d: -f2 | sed 's/^/  /' >&2
  echo "提示：也可用 E2E_CONFIG 指定别的配置文件" >&2
  exit 2
fi

PASS=0
FAIL=0
SKIP=0

red() { printf '\033[31m%s\033[0m' "$1"; }
green() { printf '\033[32m%s\033[0m' "$1"; }
yellow() { printf '\033[33m%s\033[0m' "$1"; }

pass() { PASS=$((PASS + 1)); printf '  %s %s\n' "$(green PASS)" "$1"; }
fail() { FAIL=$((FAIL + 1)); printf '  %s %s\n' "$(red FAIL)" "$1"; }
skip() { SKIP=$((SKIP + 1)); printf '  %s %s\n' "$(yellow SKIP)" "$1"; }
step() { printf '\n== %s\n' "$1"; }

# 记录失败时看到的关键输出，便于事后排查。
detail() { [ -n "${1:-}" ] && printf '       %s\n' "$(printf '%s' "$1" | tr '\n' ' ' | cut -c1-300)"; }

now_ms() {
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import time;print(int(time.time()*1000))'
  elif command -v perl >/dev/null 2>&1; then
    perl -MTime::HiRes=time -e 'printf "%d", time*1000'
  else
    date +%s000
  fi
}

# --config 是子命令级参数（放在子命令之后），全局位置只认 --help/--version。
cli() {
  sub="$1"
  shift
  "$CLI_BIN" "$sub" --config "$CONFIG" "$@"
}

# 远端执行（daemon 模式），只取 stdout。
rsh() { cli exec "$CONNECTION" "$1" 2>/dev/null; }

# 远端执行（直连模式），用于清理这类不希望受 daemon 状态影响的动作。
rsh_direct() { cli exec --no-cache "$CONNECTION" "$1" 2>/dev/null; }

daemon_pids() {
  ps -eo pid=,args= 2>/dev/null \
    | grep -F -- "__daemon" \
    | grep -F -- "--config $CONFIG" \
    | grep -v "grep -F" \
    | awk '{print $1}'
}

daemon_count() { daemon_pids | wc -l | tr -d ' '; }

daemon_socket() {
  ps -eo args= 2>/dev/null \
    | grep -F -- "__daemon" \
    | grep -F -- "--config $CONFIG" \
    | grep -v "grep -F" \
    | head -1 \
    | sed -n 's/.*--socket \([^ ]*\).*/\1/p'
}

local_hash() {
  if command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | awk '{print $1}'
  else sha256sum "$1" | awk '{print $1}'; fi
}

REMOTE_HASHER=""
remote_hash() {
  case "$REMOTE_HASHER" in
    sha256sum) rsh "sha256sum '$1'" | awk '{print $1}' ;;
    shasum) rsh "shasum -a 256 '$1'" | awk '{print $1}' ;;
    *) echo "NO_HASHER" ;;
  esac
}

has_lsof() { command -v lsof >/dev/null 2>&1; }
has_python3() { command -v python3 >/dev/null 2>&1; }

RDIR=""
LTMP=""
DAEMON_AT_START=""

cleanup() {
  # 远端临时目录：先 rm，被命令黑名单拒绝时退回 find/rmdir。
  if [ -n "$RDIR" ]; then
    rsh_direct "rm -rf '$RDIR'" >/dev/null 2>&1 || true
    if [ -n "$(rsh_direct "test -e '$RDIR' && echo still-there" 2>/dev/null)" ]; then
      rsh_direct "find '$RDIR' -type f -delete" >/dev/null 2>&1 || true
      rsh_direct "find '$RDIR' -depth -type d -exec rmdir {} +" >/dev/null 2>&1 || true
    fi
  fi
  [ -n "$LTMP" ] && rm -rf "$LTMP"
  # 只停本脚本用到的那个配置对应的 daemon；原本就有的话也一并停掉，保持“干净退出”。
  if [ "${DAEMON_AT_START:-0}" != "" ]; then
    cli stop-daemon >/dev/null 2>&1 || true
  fi
  rm -f "$LTMP"/*.pid 2>/dev/null || true
}
trap cleanup EXIT INT TERM

echo "端到端回归：connection=$CONNECTION config=$CONFIG"
echo "CLI: $CLI_BIN"

# ---------------------------------------------------------------- 0. 前置检查
step "0. 前置检查"
if [ ! -f "$CONFIG" ]; then
  fail "配置文件不存在: $CONFIG"
  exit 1
fi
out=$(rsh_direct 'echo e2e-ready')
if [ "$out" = "e2e-ready" ]; then
  pass "SSH 连通（--no-cache）"
else
  fail "SSH 不通或 --no-cache exec 异常"
  detail "$out"
  exit 1
fi

REMOTE_HASHER=$(rsh 'if command -v sha256sum >/dev/null 2>&1; then echo sha256sum; elif command -v shasum >/dev/null 2>&1; then echo shasum; else echo none; fi' | tr -d '\r' | tail -1)
if [ "$REMOTE_HASHER" = "none" ] || [ -z "$REMOTE_HASHER" ]; then
  fail "远端没有 sha256sum/shasum，无法做哈希校验"
  exit 1
fi
pass "远端哈希工具: $REMOTE_HASHER"

RDIR=$(rsh_direct "d='/tmp/agent-e2e-'\$\$'-'\$(date +%s); mkdir -p \"\$d\" && echo \"\$d\"" | tr -d '\r' | tail -1)
case "$RDIR" in
  /tmp/agent-e2e-*)
    pass "创建远端临时目录: $RDIR" ;;
  *)
    fail "创建远端临时目录失败"
    detail "$RDIR"
    exit 1 ;;
esac

LTMP=$(mktemp -d "${TMPDIR:-/tmp}/agent-e2e.XXXXXX") || { fail "创建本地临时目录失败"; exit 1; }
# 基线归一化：先停掉本配置残留的 daemon，让计数从 0 开始，后面用增量断言才可靠。
cli stop-daemon >/dev/null 2>&1 || true
sleep 0.5
DAEMON_AT_START=$(daemon_count)
echo "  daemon 基线数量: $DAEMON_AT_START"

# ---------------------------------------------------------------- 1. 正常功能
step "1. 正常功能"

out=$(cli exec "$CONNECTION" 'echo hello-e2e' 2>/dev/null)
if [ "$out" = "hello-e2e" ]; then pass "exec（daemon 模式）"; else fail "exec（daemon 模式）"; detail "$out"; fi

out=$(cli exec --no-cache "$CONNECTION" 'echo hello-direct' 2>/dev/null)
if [ "$out" = "hello-direct" ]; then pass "exec（--no-cache）"; else fail "exec（--no-cache）"; detail "$out"; fi

out=$(cli list --json 2>/dev/null | grep -F "\"name\": \"$CONNECTION\"" | head -1)
if [ -n "$out" ]; then pass "list 能列出目标连接"; else fail "list 未列出目标连接"; fi

# 1.1 单文件上传 + 哈希
head -c 204800 /dev/urandom > "$LTMP/small.bin"
cli upload "$CONNECTION" "$LTMP/small.bin" "$RDIR/small.bin" >/dev/null 2>&1
if [ "$(remote_hash "$RDIR/small.bin")" = "$(local_hash "$LTMP/small.bin")" ]; then
  pass "上传单文件（200KB）哈希一致"
else
  fail "上传单文件（200KB）哈希不一致"
fi

# 1.2 单文件下载 + 哈希
cli download "$CONNECTION" "$RDIR/small.bin" "$LTMP/small-back.bin" >/dev/null 2>&1
if [ -f "$LTMP/small-back.bin" ] && [ "$(local_hash "$LTMP/small-back.bin")" = "$(local_hash "$LTMP/small.bin")" ]; then
  pass "下载单文件哈希一致"
else
  fail "下载单文件哈希不一致"
fi

# 1.3 递归上传
mkdir -p "$LTMP/tree/sub"
head -c 1048576 /dev/urandom > "$LTMP/tree/mid.bin"
printf 'recursive-ok\n' > "$LTMP/tree/sub/small.txt"
cli upload --recursive "$CONNECTION" "$LTMP/tree" "$RDIR/tree" >/dev/null 2>&1
rec_ok=1
for rel in mid.bin sub/small.txt; do
  [ "$(remote_hash "$RDIR/tree/$rel")" = "$(local_hash "$LTMP/tree/$rel")" ] || rec_ok=0
done
if [ "$rec_ok" = "1" ]; then pass "递归上传逐文件哈希一致"; else fail "递归上传哈希不一致"; fi

# 1.4 大文件上传/下载
if [ "$BIG_MB" -gt 0 ] 2>/dev/null; then
  head -c $((BIG_MB * 1024 * 1024)) /dev/urandom > "$LTMP/big.bin"
  t0=$(now_ms)
  cli upload "$CONNECTION" "$LTMP/big.bin" "$RDIR/big.bin" >/dev/null 2>&1
  t1=$(now_ms)
  if [ "$(remote_hash "$RDIR/big.bin")" = "$(local_hash "$LTMP/big.bin")" ]; then
    pass "上传大文件 ${BIG_MB}MB 哈希一致（$(((t1 - t0) / 1000))s）"
  else
    fail "上传大文件 ${BIG_MB}MB 哈希不一致"
  fi

  # 下载单独用 DL_MB 大小的文件：部分服务器下行只有 ~250KB/s，
  # 拿 BIG_MB 一起下会把整套用例拖到几分钟；正确性用较小文件同样能验。
  if [ "$DL_MB" -gt 0 ] 2>/dev/null; then
    head -c $((DL_MB * 1024 * 1024)) /dev/urandom > "$LTMP/dl.bin"
    cli upload "$CONNECTION" "$LTMP/dl.bin" "$RDIR/dl.bin" >/dev/null 2>&1
    t0=$(now_ms)
    cli download "$CONNECTION" "$RDIR/dl.bin" "$LTMP/dl-back.bin" >/dev/null 2>&1
    t1=$(now_ms)
    if [ "$(local_hash "$LTMP/dl-back.bin" 2>/dev/null)" = "$(local_hash "$LTMP/dl.bin")" ]; then
      pass "下载 ${DL_MB}MB 哈希一致（$(((t1 - t0) / 1000))s）"
    else
      fail "下载 ${DL_MB}MB 哈希不一致"
    fi
  else
    skip "下载用例（E2E_DL_MB=0）"
  fi

  # 1.5 断点续传：造一个“上次被打断”的现场，验证续传只认 confirmedBytes、
  # 并且会覆盖未确认区里的脏数据（v0.8.3 修的“大小对、内容坏”就是这个场景）。
  #   1) 用 --timeout 打断一次上传，拿到真实的 .part 与 meta（fileSize/modifiedMs/chunkBytes 都是真的）
  #   2) 把 meta 的 confirmedBytes 设成 C（没有这个字段就取 .part 的一半）
  #   3) 把 [C, partSize) 这段未确认区改成 0x00（模拟失败写入留下的半截数据）
  #   4) 再传一次：必须从 C 继续、把脏数据覆盖掉、最终哈希与本地一致
  cli upload --timeout 1200 "$CONNECTION" "$LTMP/big.bin" "$RDIR/resume.bin" >/dev/null 2>&1
  meta_text=$(rsh "test -f '$RDIR/resume.bin.part.meta' && cat '$RDIR/resume.bin.part.meta'" | tr -d '\r\n')
  part_size=$(rsh "test -f '$RDIR/resume.bin.part' && wc -c < '$RDIR/resume.bin.part'" | tr -d ' \r\n')
  if [ -z "$meta_text" ] || [ -z "$part_size" ] || { [ "$part_size" -lt 8192 ] 2>/dev/null; }; then
    skip "断点续传（打断后没有留下可用的 .part，链路太快或太慢）"
    [ -n "$meta_text" ] && detail "meta=$meta_text part=$part_size"
  elif ! has_python3; then
    skip "断点续传（需要本机 python3 改 meta）"
  else
    # 选一个“只确认了一半”的位置：优先用 meta 里真实记录的值，保证未确认区非空。
    confirmed=$(printf '%s' "$meta_text" | sed -n 's/.*"confirmedBytes":\([0-9]*\).*/\1/p')
    half=$(( (part_size / 8192) * 4096 ))
    if [ -z "$confirmed" ] || [ "$confirmed" -ge "$part_size" ] 2>/dev/null; then
      confirmed=$half
    fi
    [ "$confirmed" -lt 4096 ] && confirmed=4096
    new_meta=$(printf '%s' "$meta_text" | python3 -c 'import json,sys;d=json.load(sys.stdin);d["confirmedBytes"]=int(sys.argv[1]);print(json.dumps(d,separators=(",",":")))' "$confirmed")
    meta_b64=$(printf '%s' "$new_meta" | base64 | tr -d '\n')
    rsh "printf '%s' '$meta_b64' | base64 -d > '$RDIR/resume.bin.part.meta' 2>/dev/null || printf '%s' '$meta_b64' | base64 --decode > '$RDIR/resume.bin.part.meta'" >/dev/null 2>&1
    dirty_blocks=$(( (part_size - confirmed) / 4096 ))
    rsh "dd if=/dev/zero of='$RDIR/resume.bin.part' bs=4096 count=$dirty_blocks seek=$((confirmed / 4096)) conv=notrunc" >/dev/null 2>&1
    # 用 --no-cache 续传：进度/续传提示打在客户端 stderr 上（daemon 模式会进日志文件），
    # 这样才能断言“确实从 confirmedBytes 继续”。
    resume_out=$(cli upload --no-cache "$CONNECTION" "$LTMP/big.bin" "$RDIR/resume.bin" 2>&1)
    if [ "$(remote_hash "$RDIR/resume.bin")" != "$(local_hash "$LTMP/big.bin")" ]; then
      fail "断点续传后哈希不一致（未确认区的脏数据没被覆盖）"
      detail "$resume_out"
    elif printf '%s' "$resume_out" | grep -q "断点续传: $confirmed/"; then
      pass "断点续传从 confirmedBytes=$confirmed 继续，未确认区脏数据被覆盖，哈希一致"
    else
      fail "续传没有从 confirmedBytes=$confirmed 继续（可能退回按 .part 大小续传）"
      detail "$resume_out"
    fi
  fi
else
  skip "大文件/续传用例（E2E_BIG_MB=0）"
fi

# ---------------------------------------------------------------- 2. daemon 稳定性
step "2. daemon 稳定性"

cli exec "$CONNECTION" 'echo warm' >/dev/null 2>&1
base=$(daemon_count)
if [ "$base" -ge 1 ]; then pass "daemon 已启动（当前 $base 个）"; else fail "daemon 未启动"; fi

# 2.1 exec 输出恰好是 "stop" 不能触发退出
out=$(cli exec "$CONNECTION" 'echo stop' 2>/dev/null)
sleep 0.5
if [ "$out" = "stop" ] && [ "$(daemon_count)" = "$base" ]; then
  pass "stdout 为 stop 的 exec 不会让 daemon 退出"
else
  fail "stdout 为 stop 的 exec 让 daemon 退出了（输出=${out}，daemon=$(daemon_count)）"
fi

# 2.2 长命令进行中，短命令不被阻塞，也不会多起一个 daemon
( cli exec "$CONNECTION" 'sleep 6' >/dev/null 2>&1 & )
sleep 1
t0=$(now_ms)
short_out=$(cli exec "$CONNECTION" 'echo concurrent' 2>/dev/null)
t1=$(now_ms)
elapsed=$((t1 - t0))
if [ "$short_out" = "concurrent" ] && [ "$elapsed" -lt 2500 ] && [ "$(daemon_count)" = "$base" ]; then
  pass "长命令执行中，并发短命令 ${elapsed}ms 返回且没有新起 daemon"
else
  fail "并发被阻塞或多起了 daemon（输出=$short_out, 耗时=${elapsed}ms, daemon=$(daemon_count)）"
fi
sleep 6

# 2.3 10 条并行 exec（显式等待每个后台进程，避免靠 pgrep 猜）
t0=$(now_ms)
job_pids=""
i=1
while [ "$i" -le 10 ]; do
  cli exec "$CONNECTION" "echo job$i" > "$LTMP/job$i.out" 2>&1 &
  job_pids="$job_pids $!"
  i=$((i + 1))
done
for p in $job_pids; do wait "$p"; done
t1=$(now_ms)
jobs_ok=$(cat "$LTMP"/job*.out 2>/dev/null | grep -c '^job')
if [ "$jobs_ok" = "10" ] && [ "$(daemon_count)" = "$base" ]; then
  pass "10 条并行 exec 全部成功（$(((t1 - t0) / 1000))s），daemon 数量不变"
else
  fail "并行 exec 异常（成功 $jobs_ok/10，daemon=$(daemon_count)）"
fi

# 2.4 客户端中途被 kill -9，daemon 必须活着
# 直接起 CLI 进程（不经过 cli 函数），这样 $! 就是真正持连接的那个 node 进程。
"$CLI_BIN" exec --config "$CONFIG" "$CONNECTION" 'sleep 5' >/dev/null 2>&1 &
kpid=$!
sleep 1.5
kill -9 "$kpid" 2>/dev/null
sleep 5
if [ "$(daemon_count)" = "$base" ]; then
  pass "客户端中途被 kill，daemon 存活"
else
  fail "客户端被 kill 后 daemon 消失了（$(daemon_count)/$base）"
fi

# 2.5 只连不发的连接不能冻结 daemon
if has_python3; then
  sock=$(daemon_socket)
  if [ -n "$sock" ]; then
    python3 - "$sock" 8 >/dev/null 2>&1 <<'PY' &
import socket,sys,time
s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); time.sleep(float(sys.argv[2]))
PY
    silent_pid=$!
    sleep 1
    t0=$(now_ms)
    silent_out=$(cli exec "$CONNECTION" 'echo after-silent' 2>/dev/null)
    t1=$(now_ms)
    elapsed=$((t1 - t0))
    if [ "$silent_out" = "after-silent" ] && [ "$elapsed" -lt 2500 ] && [ "$(daemon_count)" = "$base" ]; then
      pass "空闲连接占位时 exec 仍正常（${elapsed}ms）"
    else
      fail "空闲连接冻结了 daemon（输出=$silent_out, 耗时=${elapsed}ms, daemon=$(daemon_count)）"
    fi
    kill -9 "$silent_pid" 2>/dev/null
  else
    skip "空闲连接用例（拿不到 daemon socket 路径）"
  fi
else
  skip "空闲连接用例（本机没有 python3）"
fi

# 2.6 exec 超时不能重跑：远端副作用只出现一次
side="$RDIR/side-effect.txt"
cli exec --timeout 1500 "$CONNECTION" "sleep 2.5; printf 'hit\n' >> '$side'" >/dev/null 2>&1
timeout_rc=$?
sleep 2
lines=$(rsh "test -f '$side' && wc -l < '$side' || echo 0" | tr -d ' \r\n')
if [ "$timeout_rc" = "0" ]; then
  skip "超时不重跑用例（命令在 1.5s 内跑完了，没触发超时）"
elif [ "$lines" = "1" ]; then
  pass "exec 超时只执行一次（远端副作用 1 行），没有重连重跑"
else
  fail "exec 超时被执行了 $lines 次（应为 1 次）"
fi

# 2.7 stop-daemon 幂等：正常停止 → 再停一次提示未运行
stop_out=$(cli stop-daemon 2>&1)
stop_rc=$?
sleep 1
if [ "$stop_rc" = "0" ] && printf '%s' "$stop_out" | grep -q "已停止" && [ "$(daemon_count)" = "$DAEMON_AT_START" ]; then
  pass "stop-daemon 正常停止进程"
else
  fail "stop-daemon 停止异常（rc=$stop_rc, 输出=$stop_out, daemon=$(daemon_count)）"
fi
if [ -n "$(daemon_socket)" ]; then
  fail "停止后 socket 文件仍有残留（对应 daemon 已不在）"
else
  pass "停止后没有 socket 残留"
fi
stop_out2=$(cli stop-daemon 2>&1)
stop_rc2=$?
if [ "$stop_rc2" = "0" ] && printf '%s' "$stop_out2" | grep -q "未运行"; then
  pass "再次 stop-daemon 提示未运行且退出码 0"
else
  fail "无 daemon 时 stop-daemon 行为异常（rc=$stop_rc2, 输出=${stop_out2}）"
fi

# 2.8 旧 daemon 退出不能删掉新 daemon 的 socket
if has_python3; then
  cli exec "$CONNECTION" 'echo a-daemon' >/dev/null 2>&1
  sock_a=$(daemon_socket)
  if [ -z "$sock_a" ]; then
    skip "socket 归属用例（拿不到 socket 路径）"
  else
    signal_file="$LTMP/send-stop"
    rm -f "$signal_file"
    python3 - "$sock_a" "$signal_file" >/dev/null 2>&1 <<'PY' &
import os,socket,sys,time
s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.settimeout(15)
while not os.path.exists(sys.argv[2]): time.sleep(0.1)
s.sendall(b'{"operation":"stop"}\n')
try: s.recv(64)
except Exception: pass
PY
    holder=$!
    sleep 1
    # 模拟并发启动：路径被删掉后由新 daemon 重新绑定。
    rm -f "$sock_a"
    cli exec "$CONNECTION" 'echo b-daemon' >/dev/null 2>&1
    after_spawn=$(daemon_count)
    touch "$signal_file"
    sleep 2
    socket_still=$(test -e "$sock_a" && echo yes || echo no)
    cli exec "$CONNECTION" 'echo still-reachable' >/dev/null 2>&1
    final_count=$(daemon_count)
    if [ "$after_spawn" = "$((DAEMON_AT_START + 2))" ] && [ "$socket_still" = "yes" ] && [ "$final_count" = "$((DAEMON_AT_START + 1))" ]; then
      pass "旧 daemon 退出不会删掉新 daemon 的 socket（后续请求没有再拉新进程）"
    else
      fail "socket 归属异常（拉起后=$after_spawn, socket存在=$socket_still, 收尾=${final_count}）"
    fi
    kill -9 "$holder" 2>/dev/null
    cli stop-daemon >/dev/null 2>&1
    sleep 0.5
  fi
else
  skip "socket 归属用例（本机没有 python3）"
fi

# ---------------------------------------------------------------- 3. 资源
step "3. 资源"

cli exec "$CONNECTION" 'echo warm2' >/dev/null 2>&1
base=$(daemon_count)
t0=$(now_ms)
i=1
while [ "$i" -le 30 ]; do
  cli exec "$CONNECTION" "echo seq$i" >/dev/null 2>&1
  i=$((i + 1))
done
t1=$(now_ms)
if [ "$(daemon_count)" = "$base" ]; then
  pass "30 次串行 exec 后 daemon 数量不变（平均 $(((t1 - t0) / 30))ms/次）"
else
  fail "30 次串行 exec 后 daemon 数量变化（$(daemon_count)/$base）"
fi

if has_lsof; then
  dpid=$(daemon_pids | head -1)
  tcp=$(lsof -p "$dpid" 2>/dev/null | grep -c TCP)
  if [ "$tcp" -ge 1 ] && [ "$tcp" -le 2 ]; then
    pass "连接池复用：daemon 只保持 $tcp 条 TCP 连接"
  else
    fail "连接池复用异常：daemon 有 $tcp 条 TCP 连接"
  fi

  cli exec --cache-ttl 1000 "$CONNECTION" 'echo ttl' >/dev/null 2>&1
  sleep 5
  tcp_after=$(lsof -p "$dpid" 2>/dev/null | grep -c TCP)
  if [ "$tcp_after" = "0" ]; then
    pass "缓存 TTL 过期后主动断开连接"
  else
    fail "缓存 TTL 过期后仍保留 $tcp_after 条连接"
  fi
else
  skip "连接池/ TTL 用例（本机没有 lsof）"
fi

# ---------------------------------------------------------------- 4. 空闲退出（可选）
if [ "$WITH_IDLE" = "1" ]; then
  step "4. 空闲退出（180s）"
  cli exec "$CONNECTION" 'echo idle' >/dev/null 2>&1
  idle_start=$(daemon_count)
  sleep 195
  if [ "$(daemon_count)" = "$DAEMON_AT_START" ] && [ -z "$(daemon_socket)" ]; then
    pass "空闲 195s 后 daemon 自动退出并清理 socket"
  else
    fail "空闲退出异常（启动时 $idle_start，195s 后 $(daemon_count)）"
  fi
else
  skip "空闲退出用例（E2E_WITH_IDLE=1 才跑，约 3.5 分钟）"
fi

# ---------------------------------------------------------------- 汇总
printf '\n== 汇总\n'
printf '  通过 %s / 失败 %s / 跳过 %s\n' "$(green "$PASS")" "$(red "$FAIL")" "$(yellow "$SKIP")"
if [ "$FAIL" -gt 0 ]; then
  exit 1
fi
exit 0
