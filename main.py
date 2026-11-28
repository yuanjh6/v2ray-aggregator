#!/usr/bin/env python3
"""V2Ray-Subscription-Manager

用法：
  python3 main.py init            # 初始化/迁移数据库
  python3 main.py update          # 拉取全部源 → 解析 → 去重 → 写库 → 输出订阅
  python3 main.py detect          # 增量检测（sing-box 真连 + 出口 IP 识别）→ 过滤订阅
  python3 main.py export-filtered # 仅重新生成过滤订阅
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
        # GC：本轮所有源都没再出现、且非活节点的指纹清理
        #（解析/引擎升级导致指纹变化时，旧指纹自动淘汰；活节点永不清理）
        conn.execute("CREATE TEMP TABLE IF NOT EXISTS cur_fps(fingerprint TEXT PRIMARY KEY)")
        conn.execute("DELETE FROM cur_fps")
        conn.executemany("INSERT OR IGNORE INTO cur_fps VALUES (?)",
                         [(n["fingerprint"],) for n in unique])
        cur = conn.execute(
            "DELETE FROM nodes WHERE fingerprint NOT IN (SELECT fingerprint FROM cur_fps) "
            "AND fingerprint NOT IN (SELECT fingerprint FROM node_status WHERE available=1)")
        conn.commit()
        gc = cur.rowcount

    merged, plain = exporter.export(unique)
    contrib = dedup.source_contribution(unique)
    log(f"合计: 原始 {len(nodes)} 个节点 -> 去重后 {len(unique)} 个；DB 原 {old} -> 新 {len(unique)}（GC 清理 {gc}）")
    log("每源唯一贡献: " + ", ".join(f"{k}={v}" for k, v in contrib.items()))
    log(f"输出: {merged} ({merged.stat().st_size} bytes) / {plain}")
    if skipped:
        log(f"跳过无法识别的行: {skipped}")


def cmd_detect(args):
    db.init_db()
    cfg = load_config()
    detect_cfg = cfg.get("settings", {}).get("detect", {})
    tester.run_detect(limit=args.limit, workers=args.workers, full=args.full,
                      resume=args.resume, log=log,
                      tcp_workers=args.tcp_workers, tcp_timeout=args.tcp_timeout,
                      cfg=detect_cfg)
    path, stats = filtered.export_filtered()
    log(f"过滤订阅: {path} ({path.stat().st_size} bytes)")
    log("过滤统计: " + json.dumps(stats, ensure_ascii=False))


def cmd_export_filtered(args):
    db.init_db()
    path, stats = filtered.export_filtered()
    log(f"过滤订阅: {path} ({path.stat().st_size} bytes)")
    log("过滤统计: " + json.dumps(stats, ensure_ascii=False))


def cmd_serve(args):
    server.run_server(port=args.port)


def cmd_stats(args):
    with closing(db.connect()) as conn:
        log("协议分布: " + json.dumps(db.stats(conn), ensure_ascii=False))
        log("节点总数: " + str(conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0]))
        try:
            row = conn.execute("""SELECT
                SUM(available=1) alive, SUM(available=0) dead,
                SUM(available IS NULL) pending FROM node_status""").fetchone()
            log(f"检测状态: 活 {row['alive']} / 死 {row['dead']} / 待检 {row['pending']}")
        except sqlite3.OperationalError:
            log("检测状态: 暂无检测记录")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init")
    sub.add_parser("update")
    p = sub.add_parser("detect")
    p.add_argument("--limit", type=int, default=None, help="只检测前 N 个待检节点（试跑用）")
    p.add_argument("--workers", type=int, default=32, help="深检（sing-box）并发数")
    p.add_argument("--tcp-workers", type=int, default=128, help="TCP 预筛并发数")
    p.add_argument("--tcp-timeout", type=float, default=1.5, help="TCP 预筛超时秒数")
    p.add_argument("--full", action="store_true", help="忽略全部缓存 TTL，全量重测")
    p.add_argument("--resume", action="store_true", help="断点续跑：凡有检测记录的一律跳过")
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
