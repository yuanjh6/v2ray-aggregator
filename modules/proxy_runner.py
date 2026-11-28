"""把单条节点 URI 变成临时本地 SOCKS 代理，用于真实连通性与出口 IP 检测。

支持 Xray 核心的 ss / vmess / vless / trojan；hysteria/anytls 等暂不检测（保留不排除）。
"""
import base64
import json
import os
import re
import socket
import subprocess
import tempfile
import time
import urllib.parse

XRAY = "/home/john/opt/v2rayN-linux-64/bin/xray/xray"
UNSUPPORTED = {"hysteria", "hysteria2", "hy2", "anytls", "tuic", "snell", "ssr"}


def _b64(s):
    s = s.strip()
    pad = "=" * (-len(s) % 4)
    try:
        return base64.b64decode(s + pad, validate=False).decode("utf-8", "replace")
    except Exception:
        return ""


def _split_auth(netloc):
    userinfo, rest = ("", netloc) if "@" not in netloc else netloc.rsplit("@", 1)
    if rest.startswith("["):
        end = rest.find("]")
        host = rest[1:end] if end > 0 else rest
        tail = rest[end + 1:] if end > 0 else ""
        port = tail[1:] if tail.startswith(":") else ""
    else:
        host, _, port = rest.partition(":")
    return urllib.parse.unquote(userinfo), host.lower(), port


def _stream(network, tls, sni, host, path, params=None):
    """构造 xray streamSettings，尽量保留原参数。"""
    params = params or {}
    net = (network or "raw").lower()
    stream = {"network": "raw" if net in ("", "raw", "tcp") else net}
    if net == "ws":
        stream["wsSettings"] = {"path": path or "/", "headers": {"Host": host or ""}}
    elif net == "grpc":
        stream["grpcSettings"] = {"serviceName": path or host or ""}
    elif net in ("h2", "http"):
        stream["httpSettings"] = {
            "path": path or "/",
            "host": [h.strip() for h in (host or "").split(",") if h.strip()],
        }
    elif net == "tcp" and str(params.get("type", "")).lower() == "http":
        stream["tcpSettings"] = {"header": {"type": "http"}}

    sec = (tls or params.get("security") or "none").lower()
    if sec == "tls":
        stream["security"] = "tls"
        # Xray >= 26 已移除 allowInsecure，空 fingerprint 也会被拒绝
        tls_settings = {"serverName": sni or host or ""}
        if params.get("fp"):
            tls_settings["fingerprint"] = params["fp"]
        if params.get("alpn"):
            tls_settings["alpn"] = [x.strip() for x in params["alpn"].split(",")]
        stream["tlsSettings"] = tls_settings
    elif sec == "reality":
        stream["security"] = "reality"
        stream["realitySettings"] = {
            "serverName": sni or host or "",
            "fingerprint": params.get("fp", "chrome"),
            "publicKey": params.get("pbk", ""),
            "shortId": params.get("sid", ""),
            "spiderX": params.get("spx", ""),
        }
    else:
        stream["security"] = "none"
    return stream


def build_outbound(uri):
    """返回 (xray_outbound, error)。不支持的协议返回 (None, reason)。"""
    line = uri.strip()
    if "://" not in line:
        return None, "no scheme"
    scheme = line.split("://", 1)[0].lower()
    if scheme in UNSUPPORTED:
        return None, "unsupported:" + scheme

    try:
        if scheme == "vmess":
            obj = json.loads(_b64(line[len("vmess://"):]))
            port = int(obj["port"])
            net, host, path = obj.get("net", "tcp"), obj.get("host", ""), obj.get("path", "")
            outbound = {
                "protocol": "vmess",
                "settings": {"vnext": [{
                    "address": obj["add"], "port": port,
                    "users": [{
                        "id": obj["id"],
                        "aid": int(obj.get("aid", 0) or 0),
                        "security": obj.get("scy") or "auto",
                    }],
                }]},
                "streamSettings": _stream(net, obj.get("tls", ""), obj.get("sni", ""), host, path, obj),
            }
            return outbound, None

        if scheme == "ss":
            payload = line[len("ss://"):].split("#", 1)[0]
            if "@" in payload:
                userinfo, rest = payload.rsplit("@", 1)
                method_pass = _b64(userinfo)
            else:
                decoded = _b64(payload)
                if "@" not in decoded:
                    return None, "bad ss"
                method_pass, rest = decoded.rsplit("@", 1)
            host, port = _split_auth(rest)[1:]
            if ":" not in method_pass:
                return None, "bad ss cred"
            method, password = method_pass.split(":", 1)
            return {
                "protocol": "shadowsocks",
                "settings": {"servers": [{
                    "address": host, "port": int(port),
                    "method": method, "password": password,
                }]},
            }, None

        sp = urllib.parse.urlsplit(line)
        userinfo, host, port = _split_auth(sp.netloc)
        q = dict(urllib.parse.parse_qsl(sp.query, keep_blank_values=True))
        if not host or not port:
            return None, "bad authority"

        if scheme == "vless":
            user = {"id": userinfo, "encryption": q.get("encryption", "none")}
            if q.get("flow"):
                user["flow"] = q["flow"]
            return {
                "protocol": "vless",
                "settings": {"vnext": [{"address": host, "port": int(port), "users": [user]}]},
                "streamSettings": _stream(q.get("network", "raw"), q.get("security", "none"),
                                          q.get("sni", ""), q.get("host", ""), q.get("path", ""), q),
            }, None

        if scheme == "trojan":
            return {
                "protocol": "trojan",
                "settings": {"servers": [{
                    "address": host, "port": int(port), "password": userinfo,
                }]},
                "streamSettings": _stream(q.get("network", "raw"), q.get("security", "tls"),
                                          q.get("sni", ""), q.get("host", ""), q.get("path", ""), q),
            }, None

        return None, "unsupported:" + scheme
    except Exception as exc:
        return None, f"{type(exc).__name__}: {exc}"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TempProxy:
    def __init__(self, outbound):
        self.port = free_port()
        self.proc = None
        self.cfg_path = None
        self.outbound = outbound

    def __enter__(self):
        cfg = {
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "tag": "socks-in", "port": self.port, "listen": "127.0.0.1",
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": False},
            }],
            "outbounds": [self.outbound, {"protocol": "freedom", "tag": "direct"}],
        }
        fd, self.cfg_path = tempfile.mkstemp(prefix="v2agg-", suffix=".json")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False)
        self.proc = subprocess.Popen(
            [XRAY, "run", "-c", self.cfg_path],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        deadline = time.time() + 3
        while time.time() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.3):
                    return self
            except OSError:
                if self.proc.poll() is not None:
                    break
                time.sleep(0.05)
        raise RuntimeError("xray socks 未就绪")

    def __exit__(self, *exc):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        if self.cfg_path and os.path.exists(self.cfg_path):
            os.unlink(self.cfg_path)


def curl_through(port, url, timeout=8):
    """经临时 SOCKS 代理请求，返回 (ok, text, seconds)。"""
    cmd = [
        "curl", "-sS", "-x", f"socks5h://127.0.0.1:{port}",
        "--max-time", str(timeout), "-w", "\n%{http_code}", url,
    ]
    t0 = time.time()
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout + 2)
        body, _, code = p.stdout.decode("utf-8", "replace").rpartition("\n")
        ok = p.returncode == 0 and code.strip().startswith("2")
        return ok, body.strip(), round(time.time() - t0, 3)
    except Exception:
        return False, "", round(time.time() - t0, 3)


def rename_uri(uri, new_name):
    """改写节点名称（vmess 需重编码 base64 JSON）。"""
    quoted = urllib.parse.quote(new_name)
    if uri.startswith("vmess://"):
        try:
            obj = json.loads(_b64(uri[len("vmess://"):]))
            obj["ps"] = new_name
            raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
            return "vmess://" + base64.b64encode(raw.encode()).decode()
        except Exception:
            pass
    head = uri.split("#", 1)[0]
    return head + "#" + quoted
