"""按真实出口国家重命名并输出过滤后的订阅。"""
import base64
import sqlite3
from pathlib import Path

from . import db, exporter, singbox_runner

ROOT = Path(__file__).resolve().parent.parent
FAIL_LIMIT = 3
KEEP_NOTE_PREFIX = ("unsupported", "badcfg")   # 无法转换/配置校验失败：保留原名，不判死


def build_filtered(conn):
    """返回 (uri列表, 统计dict)。

    规则：
      无检测记录                    → 保留原名（订阅不突然变空）
      note=unsupported/badcfg       → 保留原名（协议暂不可检测）
      available=0 或连续失败≥3      → 排除
      available=1 且 geo=high       → 按真实国家重命名 XX-01
      available=1 但 geo 不达标     → 保留原名（不拿低置信度覆盖原标签）
    """
    conn.row_factory = sqlite3.Row
    rows = list(conn.execute("""
        SELECT n.fingerprint, n.uri, n.name, n.protocol,
               s.available, s.fail_count, s.latency_ms, s.note, s.exit_ip,
               g.country, g.confidence
        FROM nodes n
        LEFT JOIN node_status s ON s.fingerprint = n.fingerprint
        LEFT JOIN exit_geo g ON g.exit_ip = s.exit_ip
    """))

    keep, stats = [], {
        "total": len(rows), "kept": 0, "excluded_failed": 0,
        "unsupported_kept": 0, "untested_kept": 0, "alive_original_name": 0,
    }
    for r in rows:
        note = r["note"] or ""
        avail = r["available"]
        if avail is None:
            keep.append((r, None))
            if note.startswith(KEEP_NOTE_PREFIX):
                stats["unsupported_kept"] += 1
            else:
                stats["untested_kept"] += 1
            continue
        if avail == 0 or (r["fail_count"] or 0) >= FAIL_LIMIT:
            stats["excluded_failed"] += 1
            continue
        country = (r["country"] or "").strip().upper()
        if (r["confidence"] or "") != "high":
            country = None
        if not country:
            stats["alive_original_name"] += 1
        keep.append((r, country or None))

    # 已命名（有国家）的在前，按国家分组、延迟升序；未命中的排在后面
    keep.sort(key=lambda x: (x[1] or "ZZ",
                             x[0]["latency_ms"] if x[0]["latency_ms"] is not None else 1e12))
    counters, uris, countries = {}, [], {}
    for r, country in keep:
        if country:
            counters[country] = counters.get(country, 0) + 1
            name = f"{country}-{counters[country]:02d}"
            countries[country] = countries.get(country, 0) + 1
        else:
            name = r["name"]
        uris.append(singbox_runner.rename_uri(r["uri"], name))

    stats["kept"] = len(uris)
    stats["countries"] = dict(sorted(countries.items(), key=lambda kv: -kv[1]))
    return uris, stats


def export_filtered(out_dir=None):
    out_dir = Path(out_dir) if out_dir else (ROOT / "output")
    out_dir.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(str(db.DEFAULT_DB)) as conn:
        uris, stats = build_filtered(conn)
    plain = ("\n".join(uris) + "\n").encode("utf-8")
    exporter._atomic_write(out_dir / "merged_filtered_raw.txt", plain)
    exporter._atomic_write(out_dir / "merged_filtered.txt", base64.b64encode(plain))
    return out_dir / "merged_filtered.txt", stats
