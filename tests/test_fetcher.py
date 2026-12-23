import io
import json
import urllib.error

from modules import fetcher


class FakeResponse:
    def __init__(self, body=b"", status=200, headers=None):
        self._body = body
        self._pos = 0
        self.status = status
        self.headers = headers or {}

    def read(self, n=-1):
        if n < 0:
            chunk = self._body[self._pos:]
        else:
            chunk = self._body[self._pos:self._pos + n]
        self._pos += len(chunk)
        return chunk

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class FakeOpener:
    def __init__(self, responses):
        self.responses = list(responses)
        self.requests = []

    def open(self, req, timeout=None):
        self.requests.append(req)
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def _http_error(url, code):
    return urllib.error.HTTPError(url, code, "err", {}, io.BytesIO(b""))


def test_candidate_urls_include_mirror_and_direct():
    src = {"url": "https://ghproxy.net/https://raw.githubusercontent.com/a/b/main/x.txt"}
    urls = fetcher.candidate_urls(src, {})
    assert urls[0].startswith("https://ghproxy.net/")
    assert urls[-1] == "https://raw.githubusercontent.com/a/b/main/x.txt"

    src2 = {"url": "https://a.example/x", "fallbacks": ["https://b.example/x"]}
    assert fetcher.candidate_urls(src2, {}) == ["https://a.example/x", "https://b.example/x"]

    src3 = {"url": "https://ghproxy.net/https://raw.githubusercontent.com/a/b/main/x.txt"}
    assert fetcher.candidate_urls(src3, {"direct_fallback": False}) == [src3["url"]]


def test_fetch_one_retries_then_falls_back_direct(tmp_path):
    src = {"name": "s", "url": "https://ghproxy.net/https://raw.githubusercontent.com/a/b/main/x.txt"}
    settings = {"retries": 1, "retry_backoff": 0, "fetch_cache_dir": tmp_path,
                "min_uri_per_source": 1}
    opener = FakeOpener([
        FakeResponse(b"bad"),
        _http_error(src["url"], 502),
        FakeResponse(b"vless://u@e.com:443#ok\n"),
    ])
    res = fetcher.fetch_one(src, settings, opener)
    assert res.ok and res.cached is False
    assert res.url == "https://raw.githubusercontent.com/a/b/main/x.txt"
    assert res.attempts == 3
    assert res.lines == ["vless://u@e.com:443#ok"]


def test_fetch_one_304_reuses_cache(tmp_path):
    src = {"name": "s", "url": "https://a.example/x"}
    settings = {"retries": 0, "retry_backoff": 0, "fetch_cache_dir": tmp_path}
    opener = FakeOpener([
        FakeResponse(b"vless://u@e.com:443#a\n", headers={"ETag": '"v1"', "Last-Modified": "Mon, 01 Jan 2026 00:00:00 GMT"}),
        _http_error(src["url"], 304),
    ])
    first = fetcher.fetch_one(src, settings, opener)
    assert first.ok
    second = fetcher.fetch_one(src, settings, opener)
    assert second.ok and second.cached and second.http_code == 304
    assert second.lines == first.lines
    req = opener.requests[1]
    assert req.get_header("If-none-match") == '"v1"'
    assert req.get_header("If-modified-since")


def test_fetch_one_enforces_size_cap_and_min_uris(tmp_path):
    src = {"name": "s", "url": "https://a.example/x"}
    settings = {"retries": 0, "retry_backoff": 0, "fetch_cache_dir": tmp_path,
                "max_response_bytes": 50}
    res = fetcher.fetch_one(src, settings, FakeOpener([FakeResponse(b"x" * 100)]))
    assert not res.ok and "too large" in res.error
    settings["max_response_bytes"] = 1048576
    res = fetcher.fetch_one(src, settings, FakeOpener([FakeResponse(b"not a uri\n")]))
    assert not res.ok and "usable uri" in res.error
    settings["min_uri_per_source"] = 2
    res = fetcher.fetch_one(src, settings, FakeOpener([FakeResponse(b"vless://u@e.com:443#a\n")]))
    assert not res.ok


def test_fetch_one_404_does_not_retry_same_url(tmp_path):
    url = "https://a.example/x"
    src = {"name": "s", "url": url}
    settings = {"retries": 3, "retry_backoff": 0, "fetch_cache_dir": tmp_path}
    opener = FakeOpener([_http_error(url, 404)])
    res = fetcher.fetch_one(src, settings, opener)
    assert not res.ok and res.attempts == 1
    assert len(opener.requests) == 1


def test_fetch_one_accepts_empty_when_min_uris_zero(tmp_path):
    src = {"name": "s", "url": "https://a.example/x"}
    settings = {"retries": 0, "retry_backoff": 0, "fetch_cache_dir": tmp_path,
                "min_uri_per_source": 0}
    res = fetcher.fetch_one(src, settings, FakeOpener([FakeResponse(b"")]))
    assert res.ok and res.lines == []
