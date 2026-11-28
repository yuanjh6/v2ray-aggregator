"""订阅内容解析与节点指纹生成。

设计原则：
  1. 输出订阅保留**原始 URI**（不重写参数，避免丢失 Reality/WS/gRPC 等字段）；
  2. 指纹只用「真正影响连接」的标准化字段，不能只用 IP+端口；
  3. 无法识别的行跳过并计数，不丢弃已识别节点。
"""
import base64
import hashlib
import json
import urllib.parse

SUPPORTED = {
    "vmess", "vless", "trojan", "ss", "ssr",
    "hysteria", "hysteria2", "hy2", "tuic", "anytls", "snell",
}


def _b64text(s):
    s = s.strip()
    if not s:
        return ""
    pad = "=" * (-len(s) % 4)
    try:
        return base64.b64decode(s + pad, validate=False).decode("utf-8", "replace")
    except Exception:
        return ""


def _split_auth(netloc):
    """从 authority 中拆出 (userinfo, host, port)，兼容 IPv6。"""
    userinfo, rest = ("", netloc) if "@" not in netloc else netloc.rsplit("@", 1)
    if rest.startswith("["):
        end = rest.find("]")
        host = rest[1:end] if end > 0 else rest
        tail = rest[end + 1:] if end > 0 else ""
        port = tail[1:] if tail.startswith(":") else ""
    else:
        if ":" in rest:
            host, port = rest.rsplit(":", 1)
        else:
            host, port = rest, ""
    return urllib.parse.unquote(userinfo), host.strip("[]").lower(), port


def _port(value):
    try:
        n = int(value)
        return n if 0 < n < 65536 else None
    except (TypeError, ValueError):
        return None


def _identity(protocol, server, port, credential=None, **extra):
    ident = {"protocol": protocol, "server": server, "port": port, "credential": credential or ""}
    for k in sorted(extra):
        v = extra[k]
        if v is None:
            v = ""
        ident[k] = str(v).strip()
    raw = json.dumps(ident, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest(), ident


def parse_uri(uri, source):
    """解析单条 URI，返回 node dict；无法解析返回 None。"""
    line = uri.strip()
    if "://" not in line:
        return None
    scheme = line.split("://", 1)[0].lower()
    if scheme not in SUPPORTED:
        return None

    name = ""
    try:
        if scheme == "vmess":
            obj = json.loads(_b64text(line[len("vmess://"):]))
            if not isinstance(obj, dict) or not obj.get("add"):
                return None
            name = str(obj.get("ps") or "")
            fp, ident = _identity(
                "vmess", str(obj.get("add", "")).lower(), _port(obj.get("port")),
                str(obj.get("id", "")),
                aid=obj.get("aid", 0), security=obj.get("scy", "auto"),
                network=obj.get("net", "tcp"), host=obj.get("host", ""),
                path=obj.get("path", ""), tls=obj.get("tls", ""),
                sni=obj.get("sni", ""), type=obj.get("type", ""),
                fp=obj.get("fp", ""),
            )

        elif scheme == "ss":
            payload = line[len("ss://"):]
            if "#" in payload:
                payload, frag = payload.split("#", 1)
                name = urllib.parse.unquote(frag)
            if "@" in payload:
                userinfo, rest = payload.rsplit("@", 1)
                method_pass = _b64text(userinfo)
            else:
                decoded = _b64text(payload)
                if "@" not in decoded:
                    return None
                userinfo, rest = decoded.rsplit("@", 1)
                method_pass = userinfo
            host, port = _split_auth(rest)[1:]
            if ":" in method_pass:
                method, password = method_pass.split(":", 1)
            else:
                method, password = method_pass, ""
            fp, ident = _identity("ss", host, _port(port), password, method=method)

        elif scheme == "ssr":
            payload = _b64text(line[len("ssr://"):])
            if "/?" in payload:
                main, param = payload.split("/?", 1)
            else:
                main, param = payload, ""
            parts = main.split(":")
            if len(parts) < 6:
                return None
            host, port, protocol, method, obfs, pwd_b64 = parts[:6]
            password = _b64text(pwd_b64)
            for kv in param.split("&"):
                if kv.startswith("remarks="):
                    name = _b64text(kv[len("remarks="):])
            fp, ident = _identity("ssr", host.lower(), _port(port), password,
                                  protocol=protocol, method=method, obfs=obfs)

        else:  # vless / trojan / hysteria / hy2 / tuic / anytls / snell
            sp = urllib.parse.urlsplit(line)
            userinfo, host, port = _split_auth(sp.netloc)
            q = dict(urllib.parse.parse_qsl(sp.query, keep_blank_values=True))
            name = urllib.parse.unquote(sp.fragment)
            cred = urllib.parse.unquote(userinfo)
            fp, ident = _identity(
                scheme, host, _port(port), cred,
                flow=q.get("flow", ""), security=q.get("security", ""),
                sni=q.get("sni", ""), network=q.get("network", ""),
                host=q.get("host", ""), path=q.get("path", ""),
                serviceName=q.get("serviceName", ""), type=q.get("type", ""),
                alpn=q.get("alpn", ""),
            )

        if not ident["server"] or ident["port"] is None:
            return None
        return {
            "fingerprint": fp,
            "protocol": ident["protocol"],
            "server": ident["server"],
            "port": ident["port"],
            "uri": line,
            "name": name or ident["server"],
            "fields": ident,
            "source": source,
        }
    except Exception:
        return None


def parse_many(lines, source):
    nodes, skipped = [], 0
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        n = parse_uri(line, source)
        if n:
            nodes.append(n)
        else:
            skipped += 1
    return nodes, skipped
