"""按真实出口国家重命名并输出过滤后的订阅。"""
import base64
import sqlite3
from pathlib import Path

from . import db, exporter, proxy_runner

ROOT = Path(__file__).resolve().parent.parent
FAIL_LIMIT = 3


def build_filtered(conn):
    """返回 (uri列表, 统计dict)。"""
    conn.row_factory = sqlite3.Row
    rows = list(conn.execute("""
        SELECT n.fingerprint, n.uri, n.name, n.protocol,
               s.available, s.fail_count, s.latency_ms, s.note,
               g.country, g.exit_ip, g.confidence, g.checked_ts
        FROM nodes n
        LEFT JOIN node_status s ON s.fingerprint = n.fingerprint
        LEFT JOIN node_geo g ON g.fingerprint = n.fingerprint
    """))

    keep, stats = [], {
        "total": len(rows), "kept": 0, "excluded_failed": 0,
        "unsupported_kept": 0, "untested_kept": 0,
    }
    for r in rows:
        avail = r["available"]
        fail = r["fail_count"] or 0
        note = r["note"] or ""
        unsupported = (avail is None and (
            "unsupported" in note or r["protocol"] in proxy_runner.UNSUPPORTED
        ))
        if unsupported:
            keep.append((r, None))       # 未纳入检测的协议：保留原名
            stats["unsupported_kept"] += 1
            continue
        if avail is None:
            keep.append((r, None))       # 尚未检测：先保留，避免订阅突然变空
            stats["untested_kept"] += 1
            continue
        if avail == 0 or fail >= FAIL_LIMIT:
            stats["excluded_failed"] += 1
            continue
        # 只有高置信度（≥2 服务出口 IP 一致且国家一致）才覆盖原标签
        country = (r["country"] or "").strip().upper()
        if (r["confidence"] or "") != "high":
            country = None
        keep.append((r, country or None))

    # 按国家分组、延迟升序后统一编号
    keep.sort(key=lambda x: (x[1] or "ZZ", x[0]["latency_ms"] if x[0]["latency_ms"] is not None else 1e9))
    counters, uris, countries = {}, [], {}
    for r, country in keep:
        if country:
            counters[country] = counters.get(country, 0) + 1
            name = f"{country}-{counters[country]:02d}"
            countries[country] = countries.get(country, 0) + 1
        else:
            name = r["name"]
        uris.append(proxy_runner.rename_uri(r["uri"], name))

    stats["kept"] = len(uris)
    stats["countries"] = dict(sorted(countries.items(), key=lambda kv: -kv[1]))
    return uris, stats


def export_filtered(out_dir=None):
    out_dir = Path(out_dir) if out_dir else (ROOT / "output")
    out_dir.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(str(db.DEFAULT_DB)) as conn:
        conn.row_factory = sqlite3.Row
        uris, stats = build_filtered(conn)
    plain = ("\n".join(uris) + "\n").encode("utf-8")
    exporter._atomic_write(out_dir / "merged_filtered_raw.txt", plain)
    exporter._atomic_write(out_dir / "merged_filtered.txt", base64.b64encode(plain))
    return out_dir / "merged_filtered.txt", stats
