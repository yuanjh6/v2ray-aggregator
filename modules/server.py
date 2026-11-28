"""本地 HTTP 订阅服务（仅订阅输出与健康检查，无 Web 管理界面）。"""
import base64
import json
import sqlite3
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import db

ROOT = Path(__file__).resolve().parent.parent
MERGED = ROOT / "output" / "merged.txt"
MERGED_FILTERED = ROOT / "output" / "merged_filtered.txt"
MIN_FILTERED_NODES = 100  # 过滤订阅过少时回退到未过滤版本，避免订阅突然变空


class Handler(BaseHTTPRequestHandler):
    server_version = "V2RayAggregator/0.1"

    def _send(self, code, body, ctype="text/plain; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _subscription(self, path):
        target = MERGED
        if path == "/subscription/filtered":
            target = MERGED_FILTERED
        elif path == "/subscription" and MERGED_FILTERED.exists():
            try:
                decoded = base64.b64decode(MERGED_FILTERED.read_bytes()).decode("utf-8")
                if sum(1 for ln in decoded.splitlines() if ln.strip()) >= MIN_FILTERED_NODES:
                    target = MERGED_FILTERED
            except Exception:
                pass
        if not target.exists():
            return None
        return target.read_bytes()

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        if path == "/health":
            self._send(200, "ok\n")
        elif path in ("/subscription", "/subscription/raw", "/subscription/filtered"):
            body = self._subscription(path)
            if body is None:
                self._send(503, "subscription not generated yet\n")
                return
            self._send(200, body)
        elif path == "/stats":
            with sqlite3.connect(str(db.DEFAULT_DB)) as conn:
                conn.row_factory = sqlite3.Row
                data = {"by_protocol": db.stats(conn)}
                data["total"] = conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0]
                data["last_seen"] = conn.execute("SELECT MAX(last_seen) FROM nodes").fetchone()[0]
                try:
                    row = conn.execute("""SELECT SUM(available=1) a, SUM(available=0) d,
                                          SUM(available IS NULL) p FROM node_status""").fetchone()
                    data["detection"] = {"alive": row["a"] or 0, "dead": row["d"] or 0,
                                         "pending": row["p"] or 0}
                except sqlite3.OperationalError:
                    pass
            self._send(200, json.dumps(data, ensure_ascii=False, indent=2) + "\n",
                       "application/json; charset=utf-8")
        else:
            self._send(404, "not found\n")

    def log_message(self, fmt, *args):
        # 保留访问日志，但不污染控制台过多
        pass


def run_server(port=8765, host="127.0.0.1"):
    httpd = ThreadingHTTPServer((host, port), Handler)
    print(f"serving http://{host}:{port}/subscription", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
