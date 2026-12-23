import base64
import http.client
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

from modules import server


def _serve(merged, filtered):
    server.MERGED = merged
    server.MERGED_FILTERED = filtered
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    return httpd


def _get(httpd, path, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=5)
    conn.request("GET", path, headers=headers or {})
    resp = conn.getresponse()
    body = resp.read()
    out = resp.status, dict(resp.getheaders()), body
    conn.close()
    return out


def _b64(lines):
    return base64.b64encode(("\n".join(lines) + "\n").encode())


def _uris(n, prefix="vless://u@e.com:"):
    return [f"{prefix}{1000 + i}#n{i}" for i in range(n)]


def test_subscription_fallbacks(tmp_path):
    merged = tmp_path / "merged.txt"
    filtered = tmp_path / "merged_filtered.txt"
    merged.write_bytes(_b64(_uris(150, "vless://m@e.com:")))
    filtered.write_bytes(_b64(_uris(99)))
    httpd = _serve(merged, filtered)
    try:
        code, headers, body = _get(httpd, "/subscription")
        assert code == 200 and "m@e.com" in base64.b64decode(body).decode()
        # 明确请求过滤订阅不执行 <100 回退
        code, _, body = _get(httpd, "/subscription/filtered")
        assert code == 200 and "m@e.com" not in base64.b64decode(body).decode()
        code, _, body = _get(httpd, "/subscription/raw")
        assert code == 200 and "m@e.com" in base64.b64decode(body).decode()

        # 过滤订阅达到 100 条后 /subscription 使用过滤订阅
        filtered.write_bytes(_b64(_uris(100)))
        code, _, body = _get(httpd, "/subscription")
        assert "m@e.com" not in base64.b64decode(body).decode()

        # 过滤缺失/为空回退全量；明确 filtered 返回 503
        filtered.write_bytes(b"")
        code, _, body = _get(httpd, "/subscription")
        assert code == 200 and "m@e.com" in base64.b64decode(body).decode()
        code, _, _ = _get(httpd, "/subscription/filtered")
        assert code == 503

        # 全量也缺失 → 503
        merged.write_bytes(b"")
        code, _, _ = _get(httpd, "/subscription")
        assert code == 503
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_subscription_conditionals(tmp_path):
    merged = tmp_path / "merged.txt"
    filtered = tmp_path / "merged_filtered.txt"
    merged.write_bytes(_b64(_uris(120)))
    filtered.write_bytes(b"")
    httpd = _serve(merged, filtered)
    try:
        code, headers, body = _get(httpd, "/subscription")
        assert code == 200 and headers["ETag"] and headers["Last-Modified"]
        etag = headers["ETag"]
        code, headers2, body2 = _get(httpd, "/subscription", {"If-None-Match": etag})
        assert code == 304 and body2 == b"" and headers2["ETag"] == etag
        code, _, _ = _get(httpd, "/subscription", {"If-Modified-Since": headers["Last-Modified"]})
        assert code == 304
        # ETag 不匹配时正常返回
        code, _, _ = _get(httpd, "/subscription", {"If-None-Match": '"other"'})
        assert code == 200
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_count_subscription_handles_plain_and_bad_base64():
    assert server._count_subscription(b"vless://a\nvless://b\n") == 2
    assert server._count_subscription(_b64(_uris(5))) == 5
    assert server._count_subscription(b"not base64!!!") == 0
