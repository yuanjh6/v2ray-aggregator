"""订阅内容解析与节点指纹生成。

设计原则：
  1. 输出订阅保留**原始 URI**（不重写参数，避免丢失 Reality/WS/gRPC 等字段）；
  2. 指纹只用「真正影响连接」的标准化字段，不能只用 IP+端口；
     同义参数先归一化（tcp/raw、security 空值与 none、aid 类型、tls 布尔等），
     否则同一节点会因写法差异被拆成多个指纹；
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
    for dec in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            return dec(s + pad).decode("utf-8", "replace")
        except Exception:
            pass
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


def _norm_transport(v):
    """tcp / raw / 空 都是同一件事。"""
    t = str(v or "").strip().lower()
    return "tcp" if t in ("", "raw", "tcp", "none") else t


def _norm_bool(v):
    """true / 1 / yes 与 false / 0 / 空 归一，避免同义写法拆成多个指纹。"""
    s = str(v or "").strip().lower()
    return "1" if s in ("1", "true", "yes", "on") else "0"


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
            try:
                aid = int(obj.get("aid", 0) or 0)      # aid 有 int/str 两种写法
            except (TypeError, ValueError):
                aid = 0
            tls = str(obj.get("tls", "") or "").strip().lower()
            tls = "tls" if tls in ("tls", "true", "1") else ""
            vmess_extra = {}
            if str(obj.get("alpn", "") or "").strip().lower():
                vmess_extra["alpn"] = str(obj.get("alpn") or "").strip().lower()
            # fp 是客户端 uTLS 伪装参数，不影响指向哪个节点；与 VLESS/Trojan 一致不进指纹
            if any(_norm_bool(obj.get(k)) == "1"
                   for k in ("allowInsecure", "skip-cert-verify")):
                vmess_extra["allow_insecure"] = "1"
            fp, ident = _identity(
                "vmess", str(obj.get("add", "")).lower(), _port(obj.get("port")),
                str(obj.get("id", "")),
                aid=aid, security=str(obj.get("scy") or "auto").lower(),
                transport=_norm_transport(obj.get("net", "tcp")), host=obj.get("host", ""),
                path=obj.get("path", ""), tls=tls,
                sni=obj.get("sni", ""), header_type=obj.get("type", ""),
                **vmess_extra,
            )

        elif scheme == "ss":
            payload = line[len("ss://"):]
            if "#" in payload:
                payload, frag = payload.split("#", 1)
                name = urllib.parse.unquote(frag)
            if "plugin=" in payload:
                return None        # v2ray-plugin / simple-obfs 暂不支持，避免按裸 ss 误测
            if "@" in payload:
                userinfo, rest = payload.rsplit("@", 1)
                method_pass = _b64text(userinfo)
                if ":" not in method_pass:
                    method_pass = urllib.parse.unquote(userinfo)   # SIP002 明文 method:password
            else:
                decoded = _b64text(payload)
                if "@" not in decoded:
                    return None
                userinfo, rest = decoded.rsplit("@", 1)
                method_pass = userinfo
            host, port = _split_auth(rest)[1:]
            if ":" not in method_pass:
                return None
            method, password = method_pass.split(":", 1)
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
            host, port, proto, method, obfs, pwd_b64 = parts[:6]
            password = _b64text(pwd_b64)
            for kv in param.split("&"):
                if kv.startswith("remarks="):
                    name = _b64text(kv[len("remarks="):])
            # 注意：不能用 protocol= 关键字（与 _identity 第一个位置参数同名，会 TypeError）
            fp, ident = _identity("ssr", host.lower(), _port(port), password,
                                  ssr_proto=proto, method=method, obfs=obfs)

        else:  # vless / trojan / hysteria / hy2 / tuic / anytls / snell
            sp = urllib.parse.urlsplit(line)
            userinfo, host, port = _split_auth(sp.netloc)
            q = dict(urllib.parse.parse_qsl(sp.query, keep_blank_values=True))
            name = urllib.parse.unquote(sp.fragment)
            cred = urllib.parse.unquote(userinfo)
            # 标准分享链接的传输层在 type=，少数旧链接用 network=
            transport = _norm_transport(q.get("type") or q.get("network") or "tcp")
            security = (q.get("security") or "").lower()
            if scheme == "trojan" and security in ("", "tls"):
                security = "tls"                      # trojan 恒为 TLS
            if scheme == "vless" and security == "":
                security = "none"
            # pbk/sid 决定 reality 服务器密钥，同端点不同 pbk = 不同节点，必须进指纹；
            # fp（uTLS 浏览器伪装）是纯客户端参数，不影响指向哪个节点，不进指纹
            extra = {"pbk": q.get("pbk", ""), "sid": q.get("sid", "")} if security == "reality" else {}
            tls_extra = {}
            if scheme == "vless":
                # VLESS 标准的 encryption=none 与缺省等价，统一成 none 避免重复指纹
                tls_extra["encryption"] = ((q.get("encryption") or "").strip().lower() or "none")
            # allowInsecure 改变 TLS 校验行为，false/缺省等价，true 必须区分
            if any(_norm_bool(q.get(k)) == "1"
                   for k in ("allowInsecure", "insecure", "allow_insecure")):
                tls_extra["allow_insecure"] = "1"
            fp, ident = _identity(
                scheme, host, _port(port), cred,
                transport=transport, security=security,
                sni=q.get("sni", ""), host=q.get("host", ""),
                path=q.get("path", ""), serviceName=q.get("serviceName", ""),
                flow=q.get("flow", ""), alpn=(q.get("alpn") or "").strip().lower(),
                header_type=q.get("headerType", ""), **extra, **tls_extra,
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
