"""sing-box 检测引擎：节点 URI → sing-box outbound → 临时本地 SOCKS 代理。

为什么用 sing-box 而不是 Xray：
  - v2rayN 的所有协议实际都跑 sing-box 核心（bin/sing_box/sing-box 1.13.x），
    用同一核心检测，「检测可用」才等于「客户端里真的可用」；
  - 支持 hysteria2 / anytls / tuic 等协议；insecure TLS 语义可用
    （v2rayN 随附的 Xray 26.5.9 已移除 allowInsecure，无法检测自签证书节点）。

错误分级（决定节点的去留，不能混）：
  ConfigError   sing-box 无法加载配置（转换器盲区/不支持的加密/畸形链接）
                → 节点保留原状、不判死，note=badcfg:...
  运行期失败    代理起来了但对端连不通/无外网
                → 节点判死，note=tcp_failed / tunnel_failed
"""
import base64
import json
import os
import socket
import subprocess
import tempfile
import time
import urllib.parse
from pathlib import Path

SBOX = os.environ.get("V2AGG_SINGBOX",
                      "/home/john/opt/v2rayN-linux-64/bin/sing_box/sing-box")
WORKDIR = Path(__file__).resolve().parent.parent / "data" / "singbox-run"

# 无法转成 sing-box outbound 的 scheme：保留原名、不判死，定期补测（引擎升级后自动跟上）
UNSUPPORTED_SCHEMES = {"ssr", "snell", "socks", "socks5", "http", "https", "wireguard"}
# 基于 UDP 的协议：TCP connect 预筛必然失败，必须跳过直接深检
UDP_SCHEMES = {"hysteria", "hysteria2", "hy2", "tuic"}
KNOWN_UTLS_FP = {"chrome", "firefox", "edge", "safari", "ios", "android",
                 "360", "qq", "random", "h2", "http2"}


class ConfigError(Exception):
    """sing-box 无法加载配置 → 节点保留原状，不判死。"""


def _b64(s):
    s = s.strip()
    if not s:
        return ""
    pad = "=" * (-len(s) % 4)
    for dec in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            return dec(s + pad).decode("utf-8", "replace")
        except Exception:
            pass
    return ""


def _truthy(v):
    return str(v).strip().lower() in ("1", "true", "yes")


def _tls(enabled, sni, insecure, alpn, fp, reality=None):
    """构造 sing-box tls 对象。enabled=False 返回 None。"""
    if not enabled:
        return None
    t = {"enabled": True}
    if sni:
        t["server_name"] = sni
    if insecure:
        t["insecure"] = True
    if alpn:
        if isinstance(alpn, str):
            alpn = [x.strip() for x in alpn.split(",") if x.strip()]
        if alpn:
            t["alpn"] = alpn
    if reality:
        ufp = fp if fp in KNOWN_UTLS_FP else "chrome"   # reality 必须带 uTLS
        t["utls"] = {"enabled": True, "fingerprint": ufp}
        t["reality"] = {"enabled": True, "public_key": reality[0], "short_id": reality[1] or ""}
    elif fp in KNOWN_UTLS_FP:
        t["utls"] = {"enabled": True, "fingerprint": fp}
    return t


def _transport(net, header_type, host, path, service):
    """返回 transport dict / None（裸 TCP）/ 'unsupported:...' 原因串。"""
    net = (net or "tcp").strip().lower()
    if net in ("", "tcp", "raw", "none"):
        if (header_type or "none").strip().lower() in ("", "none"):
            return None
        return "unsupported:tcp-obfs"          # tcp + http 伪装头
    if isinstance(host, list):
        host = ",".join(host)
    host = host or ""
    if net == "ws":
        tr = {"type": "ws", "path": path or "/"}
        if host:
            tr["headers"] = {"Host": host}
        return tr
    if net == "grpc":
        return {"type": "grpc", "service_name": service or path or host or ""}
    if net in ("h2", "http"):
        tr = {"type": "http", "path": path or "/"}
        if host:
            tr["host"] = [h.strip() for h in host.split(",") if h.strip()]
        return tr
    if net == "httpupgrade":
        tr = {"type": "httpupgrade", "path": path or "/"}
        if host:
            tr["host"] = host
        return tr
    if net == "quic":
        return {"type": "quic"}
    return "unsupported:transport-" + net


def to_outbound(uri):
    """URI → (sing-box outbound dict, None) 或 (None, 原因串)。

    原因串用于归类「不可检测」——节点保留原状进入订阅，不算失败。
    """
    line = uri.strip()
    if "://" not in line:
        return None, "malformed"
    scheme = line.split("://", 1)[0].lower()
    if scheme in UNSUPPORTED_SCHEMES:
        return None, "unsupported:" + scheme
    try:
        if scheme == "vmess":
            return _vmess(line)
        if scheme == "ss":
            return _ss(line)

        sp = urllib.parse.urlsplit(line)
        userinfo, _, hp = sp.netloc.rpartition("@")
        host, _, port = hp.rpartition(":")
        if not host or not port:
            return None, "malformed"
        q = dict(urllib.parse.parse_qsl(sp.query, keep_blank_values=True))
        sni = q.get("sni") or q.get("peer") or ""
        insecure = (_truthy(q.get("allowInsecure")) or _truthy(q.get("insecure"))
                    or _truthy(q.get("allow_insecure")))
        net = q.get("type") or q.get("network") or "tcp"
        sec = (q.get("security") or "").lower()

        if scheme == "vless":
            return _vless(host, port, userinfo, q, net, sec, sni, insecure)
        if scheme == "trojan":
            return _trojan(host, port, userinfo, q, net, sni, insecure)
        if scheme == "anytls":
            tr = _transport(net, q.get("headerType", ""), q.get("host", ""),
                            q.get("path", ""), q.get("serviceName", ""))
            if isinstance(tr, str):
                return None, tr
            ob = {"type": "anytls", "server": host.strip("[]"), "server_port": int(port),
                  "password": urllib.parse.unquote(userinfo)}
            t = _tls(True, sni or host, insecure, q.get("alpn"), q.get("fp"))
            if t:
                ob["tls"] = t
            if tr:
                ob["transport"] = tr
            return ob, None
        if scheme in ("hysteria2", "hy2"):
            ob = {"type": "hysteria2", "server": host.strip("[]"), "server_port": int(port),
                  "password": urllib.parse.unquote(userinfo)}
            if q.get("obfs") and q.get("obfs-password"):
                ob["obfs"] = {"type": "salamander", "password": q["obfs-password"]}
            t = _tls(True, sni or host, insecure, q.get("alpn") or "h3", None)
            if t:
                ob["tls"] = t
            return ob, None
        if scheme == "tuic":
            cred = urllib.parse.unquote(userinfo)
            if ":" not in cred:
                return None, "unsupported:tuic-v4"
            uuid_, _, pwd = cred.partition(":")
            ob = {"type": "tuic", "server": host.strip("[]"), "server_port": int(port),
                  "uuid": uuid_, "password": pwd,
                  "congestion_control": q.get("congestion_control", "bbr")}
            t = _tls(True, sni or host, insecure, q.get("alpn") or "h3", None)
            if t:
                ob["tls"] = t
            return ob, None
        if scheme == "hysteria":
            return _hysteria1(host, port, userinfo, q, sni, insecure)
        return None, "unsupported:" + scheme
    except Exception as exc:
        return None, f"convert_err:{type(exc).__name__}"


def _vmess(line):
    obj = json.loads(_b64(line[len("vmess://"):]))
    tls_on = str(obj.get("tls", "")).strip().lower() in ("tls", "true", "1")
    tr = _transport(obj.get("net", "tcp"), obj.get("type", ""), obj.get("host", ""),
                    obj.get("path", ""), obj.get("serviceName", ""))
    if isinstance(tr, str):
        return None, tr
    try:
        aid = int(obj.get("aid", 0) or 0)
    except (TypeError, ValueError):
        aid = 0
    ob = {"type": "vmess", "server": str(obj["add"]), "server_port": int(obj["port"]),
          "uuid": str(obj["id"]), "alter_id": aid,
          "security": str(obj.get("scy") or "auto")}
    sni = obj.get("sni") or (obj.get("host", "") if tls_on else "")
    t = _tls(tls_on, sni, _truthy(obj.get("allowInsecure")), obj.get("alpn"), obj.get("fp"))
    if t:
        ob["tls"] = t
    if tr:
        ob["transport"] = tr
    return ob, None


def _ss(line):
    payload = line[len("ss://"):].split("#", 1)[0]
    if "plugin=" in payload:
        return None, "unsupported:ss-plugin"
    if "@" in payload:
        userinfo, rest = payload.rsplit("@", 1)
        method_pass = _b64(urllib.parse.unquote(userinfo))
        if ":" not in method_pass:
            method_pass = urllib.parse.unquote(userinfo)   # SIP002 明文
    else:
        dec = _b64(payload)
        if "@" not in dec:
            return None, "malformed"
        method_pass, rest = dec.rsplit("@", 1)
    if ":" not in method_pass:
        return None, "malformed"
    method, password = method_pass.split(":", 1)
    host, _, port = rest.strip("/").rpartition(":")
    if not host or not port.isdigit():
        return None, "malformed"
    return {"type": "shadowsocks", "server": host.strip("[]"), "server_port": int(port),
            "method": method, "password": password}, None


def _vless(host, port, userinfo, q, net, sec, sni, insecure):
    tr = _transport(net, q.get("headerType", ""), q.get("host", ""),
                    q.get("path", ""), q.get("serviceName", ""))
    if isinstance(tr, str):
        return None, tr
    ob = {"type": "vless", "server": host.strip("[]"), "server_port": int(port),
          "uuid": urllib.parse.unquote(userinfo)}
    if q.get("flow"):
        ob["flow"] = q["flow"]
    reality = (q.get("pbk", ""), q.get("sid", "")) if sec == "reality" else None
    if sec == "reality" and not reality[0]:
        return None, "reality:no-pbk"
    t = _tls(sec in ("tls", "reality"), sni or q.get("host", "") or host,
             insecure, q.get("alpn"), q.get("fp"), reality)
    if t:
        ob["tls"] = t
    if tr:
        ob["transport"] = tr
    return ob, None


def _trojan(host, port, userinfo, q, net, sni, insecure):
    tr = _transport(net, q.get("headerType", ""), q.get("host", ""),
                    q.get("path", ""), q.get("serviceName", ""))
    if isinstance(tr, str):
        return None, tr
    ob = {"type": "trojan", "server": host.strip("[]"), "server_port": int(port),
          "password": urllib.parse.unquote(userinfo)}
    t = _tls(True, sni or q.get("host", "") or host, insecure, q.get("alpn"), q.get("fp"))
    if t:
        ob["tls"] = t
    if tr:
        ob["transport"] = tr
    return ob, None


def _hysteria1(host, port, userinfo, q, sni, insecure):
    ob = {"type": "hysteria", "server": host.strip("[]"), "server_port": int(port)}
    auth = q.get("auth") or urllib.parse.unquote(userinfo)
    if auth:
        ob["auth_str"] = auth
    try:
        ob["up_mbps"] = int(q.get("upmbps", 50))
        ob["down_mbps"] = int(q.get("downmbps", 100))
    except ValueError:
        pass
    if q.get("obfs"):
        ob["obfs"] = q["obfs"]
    t = _tls(True, sni or host, insecure, q.get("alpn") or "h3", None)
    if t:
        ob["tls"] = t
    return ob, None


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _log_tail(path, lines=2):
    try:
        ls = [l.strip() for l in Path(path).read_text(errors="replace").splitlines() if l.strip()]
        fatal = [l for l in ls if "FATAL" in l or "ERROR" in l] or ls
        return " | ".join(fatal[-lines:])[:160]
    except Exception:
        return ""


class TempProxy:
    """启动一个 sing-box 实例，把单个 outbound 暴露为本地 SOCKS5 端口。"""

    def __init__(self, outbound):
        self.outbound = outbound
        self.port = None
        self.proc = None
        self._cfg = None
        self._log = None

    def __enter__(self):
        WORKDIR.mkdir(parents=True, exist_ok=True)
        self.port = free_port()
        outbound = dict(self.outbound)
        outbound.setdefault("tag", "proxy")     # route.final 引用这个 tag
        cfg = {
            "log": {"level": "info", "timestamp": False},
            "inbounds": [{"type": "socks", "tag": "in",
                          "listen": "127.0.0.1", "listen_port": self.port}],
            "outbounds": [outbound, {"type": "direct", "tag": "direct"}],
            "dns": {"servers": [{"type": "local", "tag": "local"}]},
            "route": {"final": "proxy", "default_domain_resolver": "local"},
        }
        fd, cfg_path = tempfile.mkstemp(prefix="agg-", suffix=".json", dir=str(WORKDIR))
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False)
        self._cfg = cfg_path
        log_path = cfg_path[:-5] + ".log"
        self._log = open(log_path, "w", encoding="utf-8")
        self.proc = subprocess.Popen(
            [SBOX, "run", "-D", str(WORKDIR), "-c", cfg_path, "--disable-color"],
            stdout=self._log, stderr=subprocess.STDOUT,
        )
        try:
            deadline = time.time() + 4
            while time.time() < deadline:
                if self.proc.poll() is not None:
                    raise ConfigError(_log_tail(log_path))
                try:
                    with socket.create_connection(("127.0.0.1", self.port), timeout=0.3):
                        return self
                except OSError:
                    time.sleep(0.05)
            raise RuntimeError("sing-box socks 未就绪")
        except Exception:
            self._cleanup()
            raise

    def __exit__(self, *exc):
        self._cleanup()

    def _cleanup(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        if self._log:
            try:
                self._log.close()
            except OSError:
                pass
        if self._cfg:
            for p in (self._cfg, self._cfg[:-5] + ".log"):
                try:
                    os.unlink(p)
                except OSError:
                    pass


def curl_through(port, url, timeout=8):
    """经临时 SOCKS 代理请求，返回 (ok, body, elapsed_seconds)。"""
    cmd = ["curl", "-sS", "-x", f"socks5h://127.0.0.1:{port}",
           "--max-time", str(timeout), "-w", "\n%{http_code}", url]
    t0 = time.time()
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout + 3)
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
