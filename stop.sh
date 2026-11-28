#!/bin/bash
# 停止本地订阅服务
DIR="$(cd "$(dirname "$0")" && pwd)"
PORT="${PORT:-8765}"
PIDFILE="$DIR/logs/server.pid"

if [ -f "$PIDFILE" ]; then
  pid="$(cat "$PIDFILE")"
  if kill -0 "$pid" 2>/dev/null; then
    kill "$pid" && echo "已停止 PID=$pid"
  fi
  rm -f "$PIDFILE"
fi

# 兜底：按命令行特征清理（pid 文件丢失时）
pkill -f "main.py serve --port $PORT" 2>/dev/null || true
sleep 0.5
if curl -sf --noproxy '*' --max-time 2 "http://127.0.0.1:$PORT/health" >/dev/null 2>&1; then
  echo "警告：端口 $PORT 仍有服务响应" >&2
else
  echo "已停止"
fi
