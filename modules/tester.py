"""检测 v2：sing-box 真连 → 出口 IP 双确认 → geo 交叉验证（本地直查 + 隧道内 CF）→ 三层 TTL 增量。

增量语义（config/sources.json 的 settings.detect 可配）：
  活节点        alive_ttl       30 分钟   复测可用性
  TCP 失败      tcp_fail_ttl    24 小时   端口都不通的死节点不反复重试
  深检失败      deep_fail_ttl   4 小时    代理能启动但无外网/握手失败（可能是临时波动）
  不可转换      unsupported_ttl 24 小时   协议/参数暂不支持，引擎升级后自动补测
  出口国家      geo_ttl         7 天      exit_geo 按 exit_ip 键控，跨节点共享
TCP 失败按 tcp_fail_ttl 复测；深检失败始终按 deep_fail_ttl 复测（fail_limit 不再把隧道
失败升级成 24 小时，避免临时故障被长缓存）。成功即清零 fail_count。

出口 IP 判定：隧道内先查 Cloudflare trace（ip+loc），再用 ipify 复核 IP；
两者一致才锁定出口 IP。国家投票 = CF loc（隧道内看到）+ 本地直查的
ipwho.is / ip-api.com / ip.ip.sb（对同一出口 IP），≥2 票一致记 high。
"""
import concurrent.futures
import json
import socket
import sqlite3
import threading
import time
import urllib.request
from contextlib import closing

from . import db, singbox_runner as runner

DETECT_DEFAULTS = {
    "alive_ttl": 1800,        # 30 分钟
    "tcp_fail_ttl": 86400,    # 24 小时
    "deep_fail_ttl": 14400,   # 4 小时
    "unsupported_ttl": 86400, # 24 小时
    "geo_ttl": 604800,        # 7 天
    "fail_limit": 3,
}

CF_TRACE = "https://www.cloudflare.com/cdn-cgi/trace"
IPIFY = "https://api64.ipify.org"
UA = "Mozilla/5.0 (X11; Linux x86_64) v2ray-aggregator/0.2"


# ---------------------------------------------------------------- 出口 IP 探测

def _parse_cf(body):
    d = {}
    for ln in body.splitlines():
        if "=" in ln:
            k, _, v = ln.partition("=")
            d[k.strip()] = v.strip()
    return d


def probe_exit(port, timeout=7):
    """隧道内确认真实出口 IP。返回 dict(kind, [exit_ip, cf_loc], latency_ms)。

    kind: ok / ip_conflict（双源 IP 不一致，重试后仍不一致）/ all_failed
    """
    t0 = time.time()
    ok1, body1, el1 = runner.curl_through(port, CF_TRACE, timeout)
    cf = _parse_cf(body1) if ok1 and body1 else {}
    ok2, body2, el2 = runner.curl_through(port, IPIFY, timeout)
    ipify = body2.strip() if ok2 else ""
    # 延迟 = 成功请求中最小的单次端到端耗时（此前把两次请求耗时相加，数值虚高一倍）
    ok_els = [el for ok, el in ((ok1, el1), (ok2, el2)) if ok]
    latency = int(min(ok_els) * 1000) if ok_els else int((time.time() - t0) * 1000)

    if not cf.get("ip") and not ipify:
        return {"kind": "all_failed", "latency_ms": latency}

    if cf.get("ip") and ipify and cf["ip"] != ipify:
        # 出口不一致：可能命中了负载均衡出口，重试一次
        time.sleep(0.5)
        ok1b, body1b, _ = runner.curl_through(port, CF_TRACE, timeout)
        ok2b, body2b, _ = runner.curl_through(port, IPIFY, timeout)
        cfb = _parse_cf(body1b) if ok1b and body1b else {}
        ipifyb = body2b.strip() if ok2b else ""
        if cfb.get("ip") and ipifyb and cfb["ip"] != ipifyb:
            return {"kind": "ip_conflict", "latency_ms": latency,
                    "cf_loc": (cfb or cf).get("loc", "")}
        if cfb.get("ip"):
            cf = cfb
        if ipifyb:
            ipify = ipifyb

    exit_ip = cf.get("ip") or ipify
    if not exit_ip:
        return {"kind": "all_failed", "latency_ms": latency}
    return {"kind": "ok", "exit_ip": exit_ip, "cf_loc": cf.get("loc", ""),
            "latency_ms": latency}


# ---------------------------------------------------------------- geo（按 exit_ip 共享）

_geo_lock = threading.Lock()
_geo_mem = {}          # exit_ip -> dict(votes, city, ts), 进程内去重（内存 TTL 取短值）
_last_ipapi_ts = 0.0
GEO_MEM_TTL = 600
_geo_cfg = {"geo_ttl": DETECT_DEFAULTS["geo_ttl"]}


def _direct_get(url, timeout=6):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
    with opener.open(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", "replace")


def _local_geo_votes(ip):
    """本地直查出口 IP 的国家（不经代理，避开隧道内限速）。返回 (votes, city)。"""
    global _last_ipapi_ts
    # ip-api.com 免费档限 45 次/分钟，串行节流
    with _geo_lock:
        wait = 1.5 - (time.time() - _last_ipapi_ts)
        if wait > 0:
            time.sleep(wait)
        _last_ipapi_ts = time.time()
    jobs = [
        ("ipwho", f"https://ipwho.is/{ip}", lambda d: (d.get("country_code"), d.get("city") or "")),
        ("ip_api", f"http://ip-api.com/json/{ip}?fields=status,countryCode",
         lambda d: (d.get("countryCode") if d.get("status") == "success" else None, "")),
        ("ip_sb", f"https://api.ip.sb/geoip/{ip}", lambda d: (d.get("country_code"), d.get("city") or "")),
    ]
    votes, city = [], ""
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        futs = {pool.submit(_direct_get, url, 6): (name, pick) for name, url, pick in jobs}
        for fut, (name, pick) in futs.items():
            try:
                d = json.loads(fut.result() or "")
                cc, c = pick(d)
                if cc:
                    votes.append((name, str(cc).upper()))
                if c and not city:
                    city = str(c)
            except Exception:
                pass
    return votes, city


def _votes_from_db(raw):
    try:
        data = json.loads(raw or "[]")
        if isinstance(data, list):
            return [(str(k), str(v)) for k, v in data if v]
    except (TypeError, ValueError):
        pass
    return []


def _geo_from_votes(exit_ip, votes, city):
    ccs = [c for _, c in votes if c]
    if not ccs:
        country, conf = "", "low"
    else:
        country = max(set(ccs), key=ccs.count)
        agree = ccs.count(country)
        if agree >= 2:
            conf = "high"
        elif len(set(ccs)) > 1:
            conf = "disputed"
        else:
            conf = "low"
    return {"exit_ip": exit_ip, "country": country, "city": city,
            "confidence": conf, "votes": votes}


def _geo_db_hit(exit_ip, now=None):
    """DB 里的 geo 结果若在 geo_ttl 内则复用（跨进程/跨天有效）。"""
    now = time.time() if now is None else now
    ttl = int(_geo_cfg.get("geo_ttl", DETECT_DEFAULTS["geo_ttl"]))
    try:
        with closing(db.connect()) as conn:
            row = conn.execute(
                "SELECT country, city, confidence, raw_responses, checked_ts "
                "FROM exit_geo WHERE exit_ip=?", (exit_ip,)).fetchone()
    except sqlite3.Error:
        return None
    if not row:
        return None
    ts = row["checked_ts"] or 0
    if ttl > 0 and now - ts > ttl:
        return None
    votes = _votes_from_db(row["raw_responses"])
    return _geo_from_votes(exit_ip, votes, row["city"] or "")


def _collect_geo(exit_ip, cf_loc):
    """返回 dict(exit_ip, country, city, confidence, votes)。

    三级复用：进程内 10 分钟去重 → DB exit_geo（geo_ttl，默认 7 天，跨天共享）→
    实际查询本地三库 + CF loc 投票，命中后写回内存与 DB（由 save_results 落库）。
    """
    now = time.time()
    with _geo_lock:
        hit = _geo_mem.get(exit_ip)
    if hit and now - hit["ts"] < GEO_MEM_TTL:
        return {**_geo_from_votes(exit_ip, hit["votes"], hit["city"]), "cached": True}
    db_hit = _geo_db_hit(exit_ip, now)
    if db_hit:
        with _geo_lock:
            _geo_mem[exit_ip] = {"votes": db_hit["votes"], "city": db_hit["city"], "ts": now}
        return {**db_hit, "cached": True}
    lv, city = _local_geo_votes(exit_ip)
    votes = ([("cloudflare", cf_loc)] if cf_loc else []) + lv
    with _geo_lock:
        _geo_mem[exit_ip] = {"votes": votes, "city": city, "ts": now}
    return {**_geo_from_votes(exit_ip, votes, city), "cached": False}


# ---------------------------------------------------------------- 检测主流程

def _tcp_ok(host, port, timeout=1.5):
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except (OSError, ValueError):
        return False


def load_cache():
    with closing(db.connect()) as conn:
        cache = {}
        for r in conn.execute(
                "SELECT fingerprint, available, latency_ms, fail_count, last_check_ts, exit_ip, note FROM node_status"):
            cache[r["fingerprint"]] = {
                "available": r["available"], "latency": r["latency_ms"],
                "fail": r["fail_count"], "ts": r["last_check_ts"] or 0,
                "exit_ip": r["exit_ip"] or "", "note": r["note"] or "",
            }
        return cache


def _ttl_for(c, cfg):
    """按结果类型决定复测周期：只有 TCP 不通走 tcp_fail_ttl，隧道失败始终走 deep_fail_ttl。"""
    avail = c.get("available")
    if avail == 1:
        return cfg["alive_ttl"]
    if avail == 0:
        if (c.get("note") or "").startswith("tcp_failed"):
            return cfg["tcp_fail_ttl"]
        return cfg["deep_fail_ttl"]
    note = c.get("note") or ""
    # 环境异常（sing-box 启动失败/worker 崩溃）按深检失败节奏复测，避免 24h 长缓存
    if note.startswith(("start_err", "worker", "start_err:", "worker:")):
        return cfg["deep_fail_ttl"]
    return cfg["unsupported_ttl"]


def _pending(nodes, cache, now, cfg, full, resume):
    if full:
        return list(nodes)
    out = []
    for n in nodes:
        c = cache.get(n["fingerprint"])
        if resume:
            keep = (c is None or not c.get("ts"))
        elif c is None or not c.get("ts"):
            keep = True
        else:
            keep = now - c["ts"] >= _ttl_for(c, cfg)
        if keep:
            out.append(n)
    return out


def detect_one(node, cache, now, cfg):
    fp = node["fingerprint"]
    c = cache.get(fp) or {}
    result = {"fp": fp, "available": None, "latency": None,
              "fail": c.get("fail", 0), "ts": now,
              "exit_ip": c.get("exit_ip", ""), "observed_cc": "",
              "note": "", "geo": None}

    outbound, err = runner.to_outbound(node["uri"])
    if outbound is None:
        # 不可检测：available 置空（不判死，池清理不会删），note 记录原因
        result["note"] = err or "unsupported"
        return result

    try:
        with runner.TempProxy(outbound) as px:
            probe = probe_exit(px.port)
    except runner.ConfigError as exc:
        result["note"] = "badcfg:" + str(exc)[:100].replace("\n", " ")
        return result
    except Exception as exc:
        result["fail"] = c.get("fail", 0) + 1
        result["note"] = f"start_err:{type(exc).__name__}"
        return result

    if probe["kind"] == "all_failed":
        # 代理起来了但隧道内两个探测请求都失败（对端拨号失败/超时/握手失败）→ 判死
        result["available"] = 0
        result["fail"] = c.get("fail", 0) + 1
        result["note"] = "tunnel_failed"
        return result

    result["available"] = 1
    result["fail"] = 0
    result["latency"] = probe["latency_ms"]
    if probe["kind"] == "ip_conflict":
        # 活着，但出口 IP 存疑（疑似按连接轮换出口）→ 不做 geo；
        # 记录 CF 观测到的国家用于命名（标 ? 保留不确定性）
        cf_loc = (probe.get("cf_loc") or "").strip().upper()
        result["observed_cc"] = cf_loc if len(cf_loc) == 2 and cf_loc.isalpha() else ""
        result["note"] = "ip_conflict"
        # 清空可能残留的旧 exit_ip，避免 filtered JOIN 到已失效的 exit_geo
        result["exit_ip"] = ""
        return result
    result["exit_ip"] = probe["exit_ip"]
    result["geo"] = _collect_geo(probe["exit_ip"], probe.get("cf_loc", ""))
    return result


def save_results(results, now):
    if not results:
        return
    with closing(db.connect()) as conn:
        conn.executemany(
            """INSERT INTO node_status
               (fingerprint, available, latency_ms, fail_count, last_check_ts, last_ok_ts,
                exit_ip, note, ok_count, observed_cc)
               VALUES (?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(fingerprint) DO UPDATE SET
                 available=excluded.available, latency_ms=excluded.latency_ms,
                 fail_count=excluded.fail_count, last_check_ts=excluded.last_check_ts,
                 last_ok_ts=CASE WHEN excluded.available=1 THEN excluded.last_check_ts
                                 ELSE node_status.last_ok_ts END,
                 exit_ip=excluded.exit_ip, note=excluded.note,
                 ok_count=CASE WHEN excluded.available=1 THEN node_status.ok_count + 1 ELSE 0 END,
                 observed_cc=excluded.observed_cc""",
            [(r["fp"], r.get("available"), r.get("latency"), r.get("fail", 0), r["ts"],
              r["ts"] if r.get("available") == 1 else None,
              r.get("exit_ip") or "", r.get("note", ""),
              1 if r.get("available") == 1 else 0,
              r.get("observed_cc") or "") for r in results],
        )
        # 仅回写本次真实查询出的 geo；DB/内存命中不刷新 checked_ts（否则 TTL 被无限延长），
        # 零投票的结果也不落库，留待下次重查。
        geo_rows = [
            (g["exit_ip"], g.get("country", ""), g.get("city", ""),
             g.get("confidence", ""), json.dumps(g.get("votes", []), ensure_ascii=False), now)
            for g in (r.get("geo") for r in results)
            if g and g.get("exit_ip") and not g.get("cached") and g.get("votes")
        ]
        if geo_rows:
            conn.executemany(
                """INSERT INTO exit_geo (exit_ip, country, city, confidence, raw_responses, checked_ts)
                   VALUES (?,?,?,?,?,?)
                   ON CONFLICT(exit_ip) DO UPDATE SET
                     country=excluded.country, city=excluded.city,
                     confidence=excluded.confidence, raw_responses=excluded.raw_responses,
                     checked_ts=excluded.checked_ts""",
                geo_rows,
            )
        conn.commit()


def _clean_workdir():
    """清掉 1 小时前的残留临时配置/日志（进程崩溃遗留）。"""
    try:
        cutoff = time.time() - 3600
        for p in runner.WORKDIR.glob("agg-*"):
            if p.stat().st_mtime < cutoff:
                p.unlink()
    except OSError:
        pass


def run_detect(limit=None, workers=32, full=False, resume=False, log=print,
               tcp_workers=128, tcp_timeout=1.5, cfg=None):
    cfg = {**DETECT_DEFAULTS, **(cfg or {})}
    _geo_cfg["geo_ttl"] = cfg["geo_ttl"]
    _clean_workdir()
    with closing(db.connect()) as conn:
        nodes = [dict(r) for r in conn.execute(
            "SELECT fingerprint, protocol, server, port, uri, name FROM nodes ORDER BY fingerprint")]
    if limit:
        nodes = nodes[:limit]
    cache = load_cache()
    now = int(time.time())
    pending = _pending(nodes, cache, now, cfg, full, resume)

    # 阶段 A：TCP 快筛（UDP 协议跳过——QUIC 服务器 TCP connect 必然失败）
    tcp_nodes = [n for n in pending if n["protocol"] not in runner.UDP_SCHEMES]
    udp_nodes = [n for n in pending if n["protocol"] in runner.UDP_SCHEMES]
    tcp_fail, tcp_pass = [], list(udp_nodes)

    def _tcp(n):
        return n, _tcp_ok(n["server"], n["port"], tcp_timeout)

    if tcp_nodes:
        t0 = time.time()
        with concurrent.futures.ThreadPoolExecutor(max_workers=tcp_workers) as pool:
            for n, ok in pool.map(_tcp, tcp_nodes):
                (tcp_fail if not ok else tcp_pass).append(n)
        log(f"TCP 预筛完成 {round(time.time()-t0,1)}s：通过 {len(tcp_pass)-len(udp_nodes)}，"
            f"失败 {len(tcp_fail)}；UDP 协议直通 {len(udp_nodes)}")

    # TCP 失败立即落库（断点安全）
    for i in range(0, len(tcp_fail), 100):
        chunk = []
        for n in tcp_fail[i:i + 100]:
            c = cache.get(n["fingerprint"]) or {}
            chunk.append({"fp": n["fingerprint"], "available": 0, "latency": None,
                          "fail": c.get("fail", 0) + 1, "ts": now,
                          "exit_ip": c.get("exit_ip", ""), "note": "tcp_failed"})
        save_results(chunk, now)

    # 阶段 B：sing-box 真连 + 出口 IP / geo
    done = 0
    if tcp_pass:
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {pool.submit(detect_one, n, cache, now, cfg): n for n in tcp_pass}
            batch = []
            for fut in concurrent.futures.as_completed(futures):
                n = futures[fut]
                try:
                    r = fut.result()
                except Exception as exc:
                    r = {"fp": n["fingerprint"], "available": None, "fail": 0, "ts": now,
                         "note": f"worker:{type(exc).__name__}"}
                batch.append(r)
                done += 1
                if len(batch) >= 25:
                    save_results(batch, now)
                    batch = []
                if done and done % 200 == 0:
                    log(f"深检进度 {done}/{len(tcp_pass)}")
            if batch:
                save_results(batch, now)

    log(f"检测完成：TCP失败 {len(tcp_fail)}，深检 {done}，缓存有效跳过 {len(pending) - len(tcp_pass) - len(tcp_fail)}")
    return done
