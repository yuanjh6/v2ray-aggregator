"""订阅抓取与内容解码。

- 默认忽略环境变量代理（直连 ghproxy.net），可通过 use_env_proxy 打开；
- 自动识别「整段 Base64 订阅」与「明文 URI 列表」；
- 单个源失败不影响其他源；
- 主地址失败自动尝试镜像/直连地址（ghproxy.net/https://... → https://...）；
- 失败重试（指数退避），响应体有大小上限；
- 持久化 ETag / Last-Modified 与上次正文，服务器返回 304 时复用缓存正文。
"""
import base64
import concurrent.futures
import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

UA = "Mozilla/5.0 (X11; Linux x86_64) v2ray-aggregator/0.1"

ROOT = Path(__file__).resolve().parent.parent
CACHE_DIR = ROOT / "data" / "fetch_cache"
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
RETRIES = 2
RETRY_BACKOFF = 1.0

PROXY_PREFIXES = ("https://ghproxy.net/", "https://ghfast.top/", "https://gh-proxy.com/")


@dataclass
class FetchResult:
    name: str
    url: str
    ok: bool = False
    http_code: int = 0
    size: int = 0
    lines: list = field(default_factory=list)
    error: str = ""
    attempts: int = 0
    cached: bool = False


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


def _uri_count(lines):
    return sum(1 for ln in lines if "://" in ln and not ln.startswith("#"))


def _derive_direct(url):
    """从常见 GitHub 代理前缀还原直连地址。"""
    for prefix in PROXY_PREFIXES:
        if url.startswith(prefix):
            rest = url[len(prefix):]
            if rest.startswith(("https://", "http://")):
                return rest
    return None


def candidate_urls(src, settings):
    """返回按优先级排列的候选地址：主地址 → 显式 fallbacks/mirrors → 直连。"""
    urls = []
    explicit = [src.get("url")] + list(src.get("fallbacks") or []) + list(src.get("mirrors") or [])
    for u in explicit:
        if isinstance(u, str) and u.strip() and u.strip() not in urls:
            urls.append(u.strip())
    if src.get("direct_fallback", settings.get("direct_fallback", True)):
        for u in list(urls):
            direct = _derive_direct(u)
            if direct and direct not in urls:
                urls.append(direct)
    return urls


def _cache_path(url, cache_dir):
    key = hashlib.sha256(url.encode("utf-8")).hexdigest()[:32]
    return Path(cache_dir) / f"{key}.json"


def _load_cache(url, cache_dir):
    try:
        with _cache_path(url, cache_dir).open(encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict) or data.get("url") != url:
            return None
        body = data.get("body")
        if not isinstance(body, str):
            return None
        return data
    except (OSError, ValueError):
        return None


def _save_cache(url, cache_dir, body_text, etag, last_modified):
    path = _cache_path(url, cache_dir)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + f".tmp{os.getpid()}")
        with tmp.open("w", encoding="utf-8") as f:
            json.dump({"url": url, "etag": etag or "", "last_modified": last_modified or "",
                       "body": body_text}, f)
        os.replace(tmp, path)
    except OSError:
        pass


def _read_capped(resp, max_bytes):
    """读取响应体，超过 max_bytes 立即报错（不信任 Content-Length）。"""
    chunks, total = [], 0
    while total <= max_bytes:
        chunk = resp.read(min(65536, max_bytes + 1 - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    if total > max_bytes:
        raise ValueError(f"response too large (> {max_bytes} bytes)")
    return b"".join(chunks)


def _record_failure(res, msg, attempts=None):
    """保留首次/最后一次真实错误，附加在已有错误之后。"""
    if msg and msg not in res.error:
        res.error = f"{res.error}; {msg}" if res.error else msg
    if attempts is not None:
        res.attempts = attempts


def fetch_one(src, settings, opener):
    """抓取单个源：主地址/镜像/直连 + 重试 + 条件请求 + 大小上限。

    返回的 FetchResult.url 是最终成功的实际地址；全部候选都失败时保留主地址
    并把每个候选的错误汇总到 error。
    """
    name, primary = src["name"], src["url"]
    timeout = int(src.get("timeout", settings.get("fetch_timeout_seconds", 35)))
    retries = max(0, int(src.get("retries", settings.get("retries", RETRIES))))
    backoff = float(src.get("retry_backoff", settings.get("retry_backoff", RETRY_BACKOFF)))
    max_bytes = int(src.get("max_response_bytes",
                            settings.get("max_response_bytes", MAX_RESPONSE_BYTES)))
    min_uris = max(0, int(src.get("min_uri", settings.get("min_uri_per_source", 1))))
    # 测试可替换为临时目录；每次调用时解析默认值
    cache_dir = settings.get("fetch_cache_dir") or CACHE_DIR
    if not settings.get("fetch_cache", True):
        cache_dir = None

    res = FetchResult(name=name, url=primary)
    urls = candidate_urls(src, settings)
    total_attempts = 0
    for idx, url in enumerate(urls):
        for attempt in range(retries + 1):
            total_attempts += 1
            cached = _load_cache(url, cache_dir) if cache_dir else None
            headers = {
                "User-Agent": UA,
                "Accept-Encoding": "identity",
                "Accept": "text/plain,*/*",
            }
            if cached:
                if cached.get("etag"):
                    headers["If-None-Match"] = cached["etag"]
                if cached.get("last_modified"):
                    headers["If-Modified-Since"] = cached["last_modified"]
            req = urllib.request.Request(url, headers=headers)
            try:
                with opener.open(req, timeout=timeout) as resp:
                    http_code = getattr(resp, "status", 0) or 0
                    raw = _read_capped(resp, max_bytes)
                    etag = resp.headers.get("ETag", "") if resp.headers else ""
                    last_modified = resp.headers.get("Last-Modified", "") if resp.headers else ""
                size = len(raw)
                lines = decode_body(raw)
                if _uri_count(lines) < min_uris:
                    raise ValueError(f"usable uri lines < {min_uris}")
                if cache_dir:
                    try:
                        body_text = raw.decode("utf-8")
                    except UnicodeDecodeError:
                        body_text = raw.decode("utf-8", "replace")
                    _save_cache(url, cache_dir, body_text, etag, last_modified)
                res.url, res.http_code, res.size, res.lines, res.ok = url, http_code, size, lines, True
                res.error = ""
                res.attempts = total_attempts
                return res
            except urllib.error.HTTPError as exc:
                code = exc.code
                try:
                    if code == 304 and cached and cached.get("body", "").strip():
                        raw = cached["body"].encode("utf-8")
                        lines = decode_body(raw)
                        if _uri_count(lines) >= min_uris:
                            res.url, res.http_code, res.size = url, 304, len(raw)
                            res.lines, res.ok, res.cached = lines, True, True
                            res.error = ""
                            res.attempts = total_attempts
                            return res
                        msg = "HTTP 304 but cached body unusable"
                        # 缓存正文已不可用，重试同一地址不会改善，直接换候选
                        _record_failure(res, f"{url}: {msg}", total_attempts)
                        break
                    else:
                        msg = f"HTTP {code}"
                    if code not in (408, 429) and 400 <= code < 500:
                        _record_failure(res, f"{url}: {msg}", total_attempts)
                        break
                    _record_failure(res, f"{url}: {msg}", total_attempts)
                finally:
                    try:
                        exc.close()
                    except Exception:
                        pass
            except Exception as exc:
                _record_failure(res, f"{url}: {type(exc).__name__}: {exc}", total_attempts)
            if attempt < retries and backoff > 0:
                time.sleep(backoff * (2 ** attempt))
        # 候选地址全部重试失败，继续下一个候选
    return res


def fetch_all(sources, settings):
    enabled = [s for s in sources if s.get("enabled", True)]
    opener = make_opener(bool(settings.get("use_env_proxy", False)))
    workers = max(1, min(16, int(settings.get("concurrency", 8))))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(fetch_one, s, settings, opener) for s in enabled]
        results = [f.result() for f in futures]
    return results
