#!/usr/bin/env python3
"""V2Ray-Subscription-Manager (阶段 1：聚合 + 去重 + 统一订阅)

用法：
  python3 main.py init
  python3 main.py update
  python3 main.py serve [--port 8765]
  python3 main.py stats
"""
import argparse
import json
import sqlite3
import sys
import time
from contextlib import closing
from datetime import datetime
from pathlib import Path

from modules import db, dedup, exporter, fetcher, filtered, parser, server, tester

ROOT = Path(__file__).resolve().parent
CONFIG = ROOT / "config" / "sources.json"
LOG = ROOT / "logs" / "update.log"


def log(line):
    LOG.parent.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with LOG.open("a", encoding="utf-8") as f:
        f.write(f"[{stamp}] {line}\n")
    print(line, flush=True)


def load_config():
    with CONFIG.open(encoding="utf-8") as f:
        return json.load(f)


def cmd_init(args):
    db.init_db()
    log(f"数据库已初始化: {db.DEFAULT_DB}")


def cmd_update(args):
    cfg = load_config()
    db.init_db()
    settings = cfg.get("settings", {})
    results = fetcher.fetch_all(cfg["sources"], settings)

    nodes, skipped = [], 0
    for res in results:
        if not res.ok:
            log(f"FAIL  {res.name}: {res.error or 'no usable lines'} (http={res.http_code}, size={res.size})")
            continue
        got, sk = parser.parse_many(res.lines, res.name)
        nodes.extend(got)
        skipped += sk
        log(f"OK    {res.name}: lines={len(res.lines)} parsed={len(got)} skipped={sk} bytes={res.size}")

    unique = dedup.deduplicate(nodes)
    now = int(time.time())
    with closing(db.connect()) as conn:
        old = conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0]
        db.upsert_nodes(conn, unique, now)

    merged, plain = exporter.export(unique)
    contrib = dedup.source_contribution(unique)
    log(f"合计: 原始 {len(nodes)} 个节点 -> 去重后 {len(unique)} 个；DB 原 {old} -> 新 {len(unique)}")
    log("每源唯一贡献: " + ", ".join(f"{k}={v}" for k, v in contrib.items()))
    log(f"输出: {merged} ({merged.stat().st_size} bytes) / {plain}")
    if skipped:
        log(f"跳过无法识别的行: {skipped}")


def cmd_detect(args):
    tester.run_detect(
        limit=args.limit, workers=args.workers, force=args.force, log=log,
        status_ttl=args.status_ttl, geo_ttl=args.geo_ttl, resume=args.resume,
        tcp_workers=args.tcp_workers, tcp_timeout=args.tcp_timeout,
    )
    path, stats = filtered.export_filtered()
    log(f"过滤订阅: {path} ({path.stat().st_size} bytes)")
    log("过滤统计: " + json.dumps(stats, ensure_ascii=False))


def cmd_export_filtered(args):
    path, stats = filtered.export_filtered()
    log(f"过滤订阅: {path} ({path.stat().st_size} bytes)")
    log("过滤统计: " + json.dumps(stats, ensure_ascii=False))


def cmd_serve(args):
    server.run_server(port=args.port)


def cmd_stats(args):
    with sqlite3.connect(str(db.DEFAULT_DB)) as conn:
        conn.row_factory = sqlite3.Row
        log("协议分布: " + json.dumps(db.stats(conn), ensure_ascii=False))
        log("节点总数: " + str(conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0]))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init")
    sub.add_parser("update")
    p = sub.add_parser("detect")
    p.add_argument("--limit", type=int, default=None, help="只检测前 N 个节点（试跑用）")
    p.add_argument("--workers", type=int, default=8)
    p.add_argument("--force", action="store_true", help="忽略缓存，强制重测")
    p.add_argument("--status-ttl", type=int, default=tester.DEFAULT_STATUS_TTL)
    p.add_argument("--geo-ttl", type=int, default=tester.DEFAULT_GEO_TTL)
    p.add_argument("--resume", action="store_true", help="断点续跑：跳过所有已检测节点")
    p.add_argument("--tcp-workers", type=int, default=64, help="TCP 预筛并发数")
    p.add_argument("--tcp-timeout", type=float, default=1.5, help="TCP 预筛超时秒数")
    sub.add_parser("export-filtered")
    p = sub.add_parser("serve")
    p.add_argument("--port", type=int, default=8765)
    sub.add_parser("stats")
    args = ap.parse_args()
    handlers = {
        "init": cmd_init, "update": cmd_update, "detect": cmd_detect,
        "export-filtered": cmd_export_filtered, "serve": cmd_serve, "stats": cmd_stats,
    }
    handlers[args.cmd](args)


if __name__ == "__main__":
    main()
