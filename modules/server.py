"""本地 HTTP 订阅服务（仅订阅输出与健康检查，无 Web 管理界面）。"""
import base64
import hashlib
import json
import sqlite3
import urllib.parse
from contextlib import closing
from email.utils import formatdate
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import db

ROOT = Path(__file__).resolve().parent.parent
MERGED = ROOT / "output" / "merged.txt"
MERGED_FILTERED = ROOT / "output" / "merged_filtered.txt"
MIN_GOOD_NODES = 100   # /subscription 过滤条目少于此数时回退全量


def _read_subscription(path):
    """返回 (body, mtime)；文件缺失/为空返回 (None, 0)。"""
    if not path.exists() or path.stat().st_size == 0:
        return None, 0
    data = path.read_bytes()
    if not data.strip():
        return None, 0
    return data, path.stat().st_mtime


def _count_subscription(body):
    """统计订阅里的节点条数（支持 Base64 与明文）。"""
    try:
        text = body.decode("utf-8", "replace")
        raw = text
        if "://" not in text:
            compact = "".join(text.split())
            if compact:
                raw = base64.b64decode(compact + "=" * (-len(compact) % 4)).decode("utf-8", "replace")
        return sum(1 for ln in raw.splitlines() if ln.strip() and not ln.strip().startswith("#"))
    except Exception:
        return 0


def _choose_subscription(path):
    """按端点选择订阅内容，返回 (body, mtime) 或 (None, 0)。

    - /subscription/raw        始终全量
    - /subscription/filtered   始终过滤订阅（缺失/为空 → 503）
    - /subscription            过滤订阅；文件缺失/为空或条目 <100 时回退全量
    """
    full, full_mtime = _read_subscription(MERGED)
    if path == "/subscription/raw":
        return full, full_mtime
    filtered, filtered_mtime = _read_subscription(MERGED_FILTERED)
    if path == "/subscription/filtered":
        return filtered, filtered_mtime
    if filtered is not None and _count_subscription(filtered) >= MIN_GOOD_NODES:
        return filtered, filtered_mtime
    return full, full_mtime


class Handler(BaseHTTPRequestHandler):
    server_version = "V2RayAggregator/0.2"

    def _send(self, code, body, ctype="text/plain; charset=utf-8", extra=None,
              cache_control="no-store"):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache_control)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_subscription(self, path):
        body, mtime = _choose_subscription(path)
        if body is None:
            self._send(503, "subscription not generated yet\n")
            return
        etag = '"%s"' % hashlib.sha256(body).hexdigest()
        last_modified = formatdate(mtime, usegmt=True) if mtime else ""
        # 条件请求：内容未变时返回 304，客户端（v2rayN 等）可用 ETag/Last-Modified 省流量
        inm = self.headers.get("If-None-Match") or ""
        ims = self.headers.get("If-Modified-Since") or ""
        not_modified = False
        if inm:
            not_modified = etag in [v.strip() for v in inm.split(",")] or inm.strip() == "*"
        elif ims and mtime:
            try:
                from email.utils import parsedate_to_datetime
                ims_ts = parsedate_to_datetime(ims).timestamp()
                not_modified = int(mtime) <= int(ims_ts)
            except Exception:
                not_modified = False
        headers = {"ETag": etag}
        if last_modified:
            headers["Last-Modified"] = last_modified
        if not_modified:
            self.send_response(304)
            self.send_header("Content-Length", "0")
            self.send_header("Cache-Control", "no-cache")
            for k, v in headers.items():
                self.send_header(k, v)
            self.end_headers()
            return
        self._send(200, body, extra=headers, cache_control="no-cache")

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        if path == "/health":
            self._send(200, "ok\n")
        elif path in ("/subscription", "/subscription/raw", "/subscription/filtered"):
            self._send_subscription(path)
        elif path == "/stats":
            with closing(db.connect()) as conn:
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
