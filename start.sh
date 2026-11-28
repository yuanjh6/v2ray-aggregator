#!/bin/bash
# 手动启动本地订阅服务（脱离 DSH 会话，nohup 常驻）
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
PORT="${PORT:-8765}"
PIDFILE="$DIR/logs/server.pid"
LOG="$DIR/logs/server.log"
mkdir -p "$DIR/logs"

if curl -sf --noproxy '*' --max-time 2 "http://127.0.0.1:$PORT/health" >/dev/null 2>&1; then
  echo "服务已在运行: http://127.0.0.1:$PORT/subscription"
  exit 0
fi

cd "$DIR"
nohup python3 main.py serve --port "$PORT" > "$LOG" 2>&1 &
echo $! > "$PIDFILE"

for i in $(seq 1 20); do
  if curl -sf --noproxy '*' --max-time 1 "http://127.0.0.1:$PORT/health" >/dev/null 2>&1; then
    echo "已启动 PID=$(cat "$PIDFILE")  地址=http://127.0.0.1:$PORT/subscription"
    echo "日志: $LOG"
    exit 0
  fi
  sleep 0.5
done
echo "启动失败，请查看 $LOG" >&2
exit 1
