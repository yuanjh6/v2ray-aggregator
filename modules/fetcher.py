"""订阅抓取与内容解码。

- 默认忽略环境变量代理（直连 ghproxy.net），可通过 use_env_proxy 打开；
- 自动识别「整段 Base64 订阅」与「明文 URI 列表」；
- 单个源失败不影响其他源。
"""
import base64
import concurrent.futures
import re
import urllib.request
from dataclasses import dataclass, field

UA = "Mozilla/5.0 (X11; Linux x86_64) v2ray-aggregator/0.1"


@dataclass
class FetchResult:
    name: str
    url: str
    ok: bool = False
    http_code: int = 0
    size: int = 0
    lines: list = field(default_factory=list)
    error: str = ""


def make_opener(use_env_proxy=False):
    if use_env_proxy:
        return urllib.request.build_opener()
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def decode_body(raw):
    """返回文本行列表。整段 Base64 会先解码。"""
    try:
        text = raw.decode("utf-8", "replace")
    except Exception:
        return []
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if any("://" in ln for ln in lines):
        return lines

    compact = re.sub(r"\s+", "", text)
    if compact and re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact):
        try:
            pad = "=" * (-len(compact) % 4)
            decoded = base64.b64decode(compact + pad, validate=False).decode("utf-8", "replace")
            out = [ln.strip() for ln in decoded.splitlines() if ln.strip()]
            if any("://" in ln for ln in out):
                return out
        except Exception:
            pass
    return lines


def fetch_one(src, settings, opener):
    name, url = src["name"], src["url"]
    timeout = int(src.get("timeout", settings.get("fetch_timeout_seconds", 35)))
    req = urllib.request.Request(url, headers={
        "User-Agent": UA,
        "Accept-Encoding": "identity",
        "Accept": "text/plain,*/*",
    })
    res = FetchResult(name=name, url=url)
    try:
        with opener.open(req, timeout=timeout) as resp:
            res.http_code = getattr(resp, "status", 0) or 0
            raw = resp.read()
        res.size = len(raw)
        res.lines = decode_body(raw)
        res.ok = bool(res.lines)
    except Exception as exc:
        res.error = f"{type(exc).__name__}: {exc}"
    return res


def fetch_all(sources, settings):
    enabled = [s for s in sources if s.get("enabled", True)]
    opener = make_opener(bool(settings.get("use_env_proxy", False)))
    workers = max(1, min(16, int(settings.get("concurrency", 8))))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(fetch_one, s, settings, opener) for s in enabled]
        results = [f.result() for f in futures]
    return results
