"""阶段 2：三级检测 + 出口 IP 交叉验证 + SQLite 增量缓存 + 国家重命名。"""
import concurrent.futures
import json
import socket
import sqlite3
import time
from datetime import datetime
from pathlib import Path

from . import db, proxy_runner

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_STATUS_TTL = 600      # 可用性 10 分钟
DEFAULT_GEO_TTL = 86400       # 地理位置 24 小时
FAIL_LIMIT = 3                # 连续失败 3 次排除

GEO_SERVICES = [
    ("cloudflare", "https://www.cloudflare.com/cdn-cgi/trace"),
    ("ip_sb", "https://api.ip.sb/geoip"),
    ("ipwho", "https://ipwho.is/"),
]


def _parse_geo(name, text):
    try:
        if name == "cloudflare":
            d = dict(
                line.split("=", 1) for line in text.splitlines() if "=" in line
            )
            return {"ip": d.get("ip", ""), "country": d.get("loc", ""), "city": d.get("colo", "")}
        obj = json.loads(text)
        if name == "ip_sb":
            return {"ip": obj.get("ip", ""), "country": obj.get("country_code", ""),
                    "city": obj.get("city", "")}
        if name == "ipwho":
            return {"ip": obj.get("ip", ""), "country": obj.get("country_code", ""),
                    "city": obj.get("city", "")}
    except Exception:
        pass
    return None


def geo_check(port, timeout=7):
    """三个服务交叉验证：先核对出口 IP 一致，再核对国家。"""
    results, latencies = [], []

    def _query(name, url):
        ok, body, elapsed = proxy_runner.curl_through(port, url, timeout)
        if not ok:
            return None
        parsed = _parse_geo(name, body)
        if parsed and parsed["ip"]:
            return (parsed, elapsed)
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        futures = [pool.submit(_query, name, url) for name, url in GEO_SERVICES]
        for fut in futures:
            got = fut.result()
            if got:
                parsed, elapsed = got
                results.append(parsed)
                latencies.append(elapsed)

    if not results:
        return {"ok": False, "confidence": "none", "conflict": "all_failed"}

    def decide(items, retry=False):
        ips = [r["ip"] for r in items]
        majority_ip = max(set(ips), key=ips.count)
        if retry and len(set(ips)) > 1 and ips.count(majority_ip) < len(items) - 1:
            return None  # 出口 IP 分歧严重
        if len(set(ips)) > 1 and not retry:
            return "retry"
        agree = [r for r in items if r["ip"] == majority_ip]
        countries = [r["country"] for r in agree if r["country"]]
        country = max(set(countries), key=countries.count) if countries else ""
        same_country = bool(countries) and len(set(countries)) == 1
        if len(agree) >= 2 and same_country:
            conf = "high"
        elif len(agree) >= 2:
            conf = "disputed"
        else:
            conf = "low"
        return {
            "ok": True, "exit_ip": majority_ip, "country": country,
            "city": next((r["city"] for r in agree if r["city"]), ""),
            "confidence": conf, "conflict": "" if same_country else "country_mismatch",
            "raw": items, "sources_ok": len(items),
            "latency_ms": min(latencies) if latencies else None,
        }

    first = decide(results)
    if first == "retry":
        time.sleep(0.5)
        again = []
        for name, url in GEO_SERVICES:
            ok, body, _ = proxy_runner.curl_through(port, url, timeout)
            if ok:
                parsed = _parse_geo(name, body)
                if parsed and parsed["ip"]:
                    again.append(parsed)
        if not again:
            return {"ok": False, "confidence": "none", "conflict": "retry_failed"}
        second = decide(again, retry=True)
        if second is None or second == "retry":
            return {"ok": False, "confidence": "none", "conflict": "ip_conflict", "raw": again}
        return second
    return first


def tcp_ok(host, port, timeout=2.5):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def load_cache():
    with sqlite3.connect(str(db.DEFAULT_DB)) as conn:
        conn.row_factory = sqlite3.Row
        cache = {}
        for r in conn.execute("SELECT fingerprint,available,latency_ms,fail_count,last_check_ts FROM node_status"):
            cache[r["fingerprint"]] = {
                "available": r["available"], "latency": r["latency_ms"],
                "fail": r["fail_count"], "status_ts": r["last_check_ts"] or 0,
                "geo_ts": 0, "exit_ip": "", "country": "", "confidence": "",
            }
        for r in conn.execute("SELECT fingerprint,exit_ip,country,confidence,checked_ts FROM node_geo"):
            if r["fingerprint"] in cache:
                cache[r["fingerprint"]].update({
                    "exit_ip": r["exit_ip"] or "", "country": r["country"] or "",
                    "confidence": r["confidence"] or "", "geo_ts": r["checked_ts"] or 0,
                })
        return cache


def detect_one(node, cache, now, status_ttl, geo_ttl, tcp_prechecked=False):
    fp = node["fingerprint"]
    c = cache.get(fp, {"available": None, "latency": None, "fail": 0,
                       "status_ts": 0, "geo_ts": 0, "exit_ip": "", "country": "", "confidence": ""})
    status_fresh = now - c["status_ts"] < status_ttl
    geo_fresh = now - c["geo_ts"] < geo_ttl

    if status_fresh and geo_fresh:
        return {"fp": fp, "skipped": True, **c}

    result = {"fp": fp, "skipped": False, "available": 0, "latency": None,
              "fail": c["fail"], "status_ts": now, "geo_ts": 0,
              "exit_ip": c["exit_ip"], "country": c["country"],
              "confidence": c["confidence"], "note": ""}

    if not status_fresh and not tcp_prechecked:
        if not tcp_ok(node["server"], node["port"]):
            result["fail"] = c["fail"] + 1
            result["note"] = "tcp_failed"
            return result

    outbound, err = proxy_runner.build_outbound(node["uri"])
    if outbound is None:
        result["available"] = c["available"] if status_fresh else None
        result["note"] = err or "unsupported"
        return result

    try:
        with proxy_runner.TempProxy(outbound) as proxy:
            geo = geo_check(proxy.port)
    except Exception as exc:
        result["fail"] = c["fail"] + 1
        result["note"] = f"proxy_err:{type(exc).__name__}"
        return result

    if geo.get("ok"):
        result["available"] = 1
        result["fail"] = 0
        result["exit_ip"] = geo.get("exit_ip", "")
        result["country"] = geo.get("country", "")
        result["confidence"] = geo.get("confidence", "")
        result["latency"] = geo.get("latency_ms")
        result["geo_ts"] = now
        result["note"] = geo.get("conflict", "")
        result["raw_geo"] = geo.get("raw", [])
    else:
        result["fail"] = c["fail"] + 1
        result["note"] = "geo:" + geo.get("conflict", "failed")
    return result


def save_results(results, now):
    with sqlite3.connect(str(db.DEFAULT_DB), timeout=15) as conn:
        conn.executemany(
            """INSERT INTO node_status
               (fingerprint,available,latency_ms,fail_count,last_check_ts,last_ok_ts,note)
               VALUES (?,?,?,?,?,?,?)
               ON CONFLICT(fingerprint) DO UPDATE SET
                 available=excluded.available, latency_ms=excluded.latency_ms,
                 fail_count=excluded.fail_count, last_check_ts=excluded.last_check_ts,
                 last_ok_ts=CASE WHEN excluded.available=1 THEN excluded.last_check_ts
                                 ELSE node_status.last_ok_ts END,
                 note=excluded.note""",
            [(r["fp"], r.get("available"), r.get("latency"), r["fail"], r["status_ts"],
              r["status_ts"] if r.get("available") == 1 else None, r.get("note", "")) for r in results],
        )
        geo_rows = [(
            r["fp"], r.get("exit_ip"), r.get("country"), None, r.get("confidence"),
            json.dumps(r.get("raw_geo", []), ensure_ascii=False), r["geo_ts"], None,
        ) for r in results if r.get("geo_ts")]
        if geo_rows:
            conn.executemany(
                """INSERT INTO node_geo
                   (fingerprint,exit_ip,country,city,confidence,raw_responses,checked_ts,original_label)
                   VALUES (?,?,?,?,?,?,?,?)
                   ON CONFLICT(fingerprint) DO UPDATE SET
                     exit_ip=excluded.exit_ip, country=excluded.country,
                     city=excluded.city, confidence=excluded.confidence,
                     raw_responses=excluded.raw_responses, checked_ts=excluded.checked_ts""",
                geo_rows,
            )
        conn.commit()


def run_detect(limit=None, workers=8, force=False, status_ttl=DEFAULT_STATUS_TTL,
               geo_ttl=DEFAULT_GEO_TTL, log=print, resume=False,
               tcp_workers=64, tcp_timeout=1.5):
    with sqlite3.connect(str(db.DEFAULT_DB)) as conn:
        conn.row_factory = sqlite3.Row
        nodes = [dict(r) for r in conn.execute(
            "SELECT fingerprint,protocol,server,port,uri,name FROM nodes ORDER BY fingerprint"
        )]
    if limit:
        nodes = nodes[:limit]
    cache = load_cache()
    now = int(time.time())
    if force:
        for c in cache.values():
            c["status_ts"] = 0
            c["geo_ts"] = 0

    if resume:
        # 断点续跑：凡是有过检测记录的节点一律跳过，不因 TTL 过期而重测
        pending = [n for n in nodes if not cache.get(n["fingerprint"], {}).get("status_ts")]
    else:
        pending = [n for n in nodes if not (
            now - cache.get(n["fingerprint"], {}).get("status_ts", 0) < status_ttl and
            now - cache.get(n["fingerprint"], {}).get("geo_ts", 0) < geo_ttl
        )]
    log(f"待检测 {len(pending)} / 总 {len(nodes)}；TCP预筛并发 {tcp_workers} / 深度检测并发 {workers}")

    # ---------- 阶段 A：高并发 TCP 快筛（便宜操作用大并发） ----------
    def _tcp(n):
        return n, tcp_ok(n["server"], n["port"], tcp_timeout)

    t0 = time.time()
    with concurrent.futures.ThreadPoolExecutor(max_workers=tcp_workers) as pool:
        checked = list(pool.map(_tcp, pending))
    # 不支持的协议不做 TCP 淘汰（保留原名进入输出），其余必须 TCP 通过
    tcp_fail = [n for n, ok in checked if not ok and n["protocol"] not in proxy_runner.UNSUPPORTED]
    tcp_pass = [n for n, ok in checked if ok or n["protocol"] in proxy_runner.UNSUPPORTED]
    log(f"TCP 预筛完成 {round(time.time()-t0,1)}s：通过 {len(tcp_pass)}，失败 {len(tcp_fail)}")

    # 立即落库 TCP 失败结果，避免断点丢失
    for i in range(0, len(tcp_fail), 100):
        chunk = []
        for n in tcp_fail[i:i + 100]:
            c = cache.get(n["fingerprint"], {})
            chunk.append({
                "fp": n["fingerprint"], "skipped": False, "available": 0, "latency": None,
                "fail": c.get("fail", 0) + 1, "status_ts": now, "geo_ts": 0,
                "exit_ip": c.get("exit_ip", ""), "country": c.get("country", ""),
                "confidence": c.get("confidence", ""), "note": "tcp_failed",
            })
        save_results(chunk, now)

    # ---------- 阶段 B：只对通过预筛的节点做昂贵检测 ----------
    done, skipped = 0, 0
    if tcp_pass:
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {
                pool.submit(detect_one, n, cache, now, status_ttl, geo_ttl, True): n
                for n in tcp_pass
            }
            batch = []
            for fut in concurrent.futures.as_completed(futures):
                try:
                    r = fut.result()
                except Exception as exc:
                    n = futures[fut]
                    r = {"fp": n["fingerprint"], "skipped": False, "available": 0,
                         "fail": 1, "status_ts": now, "geo_ts": 0,
                         "note": f"worker:{type(exc).__name__}"}
                if r.get("skipped"):
                    skipped += 1
                else:
                    batch.append(r)
                    done += 1
                if len(batch) >= 25:
                    save_results(batch, now)
                    batch = []
                if done % 100 == 0 and done:
                    log(f"深度检测进度 {done}/{len(tcp_pass)}")
            if batch:
                save_results(batch, now)

    log(f"检测完成：TCP失败 {len(tcp_fail)}，深度检测 {done}，跳过(缓存有效) {skipped}")
    return done, skipped
