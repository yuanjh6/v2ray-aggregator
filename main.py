#!/usr/bin/env python3
"""V2Ray-Subscription-Manager

用法：
  python3 main.py init            # 初始化/迁移数据库
  python3 main.py update          # 拉取全部源 → 解析 → 去重 → 写库 → 输出全量订阅
  python3 main.py detect          # 增量检测（sing-box 真连 + 出口 IP 识别）→ 清洗大池子 → 过滤订阅
  python3 main.py daily           # 每日任务：update → detect → 连续不可用清理 → 过滤订阅
  python3 main.py export-filtered # 仅重新生成过滤订阅
  python3 main.py serve [--port 8765]
  python3 main.py stats
"""
import argparse
import fcntl
import json
import sqlite3
import time
from contextlib import closing, contextmanager
from datetime import datetime
from pathlib import Path

from modules import db, dedup, exporter, fetcher, filtered, parser, server, tester

ROOT = Path(__file__).resolve().parent
CONFIG = ROOT / "config" / "sources.json"
LOG = ROOT / "logs" / "update.log"
LOCK = ROOT / "logs" / "run.lock"


class LockBusy(Exception):
    """已有 update/detect/daily 任务持有运行锁。"""


@contextmanager
def run_lock():
    """跨进程互斥，避免定时任务与手动 update/detect 同时改库/写订阅。"""
    LOCK.parent.mkdir(parents=True, exist_ok=True)
    with LOCK.open("a+") as fh:
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise LockBusy() from exc
        try:
            yield
        finally:
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass


def log(line):
    LOG.parent.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with LOG.open("a", encoding="utf-8") as f:
        f.write(f"[{stamp}] {line}\n")
    print(line, flush=True)


def load_config():
    with CONFIG.open(encoding="utf-8") as f:
        return json.load(f)


def _filter_options(settings):
    hours = float(settings.get("filter_grace_hours", 24))
    limit = int(settings.get("filter_grace_fail_limit", filtered.GRACE_FAIL_LIMIT))
    return {"grace_seconds": int(hours * 3600), "grace_fail_limit": limit}


def _export_pool():
    """全量订阅 = 数据库大池子（含死节点/不可检测节点），直到池清理才移除。"""
    with closing(db.connect()) as conn:
        pool = [dict(r) for r in conn.execute(
            "SELECT fingerprint, uri FROM nodes ORDER BY first_seen, fingerprint")]
    merged, plain = exporter.export(pool)
    log(f"全量订阅: {merged} ({merged.stat().st_size} bytes) / {plain}；池内 {len(pool)} 个")
    return merged, plain, len(pool)


def _do_update(cfg):
    """抓取→解析→去重→指纹迁移→写库→导出全量订阅。

    返回去重后的本轮节点列表；本轮没有任何可用节点时返回 None，且不改库/不覆盖
    已有订阅输出（防止上游整体故障把大池子和订阅清空）。
    """
    settings = cfg.get("settings", {})
    results = fetcher.fetch_all(cfg["sources"], settings)

    nodes, skipped, ok_sources = [], 0, 0
    for res in results:
        if not res.ok:
            log(f"FAIL  {res.name}: {res.error or 'no usable lines'} "
                f"(http={res.http_code}, size={res.size})")
            continue
        ok_sources += 1
        got, sk = parser.parse_many(res.lines, res.name)
        nodes.extend(got)
        skipped += sk
        log(f"OK    {res.name}: lines={len(res.lines)} parsed={len(got)} skipped={sk} bytes={res.size}")

    unique = dedup.deduplicate(nodes)
    if not unique:
        log(f"没有可用节点（成功源 {ok_sources}/{len(results)}）；"
            "跳过指纹迁移、写库、池清理和订阅覆盖")
        return None

    now = int(time.time())
    with closing(db.connect()) as conn:
        old = conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0]
        rk = db.rekey_fingerprints(conn, parser.parse_uri)
        if rk["renamed"] or rk["merged"]:
            log(f"指纹迁移: 重命名 {rk['renamed']}，合并 {rk['merged']}，未变 {rk['unchanged']}")
        db.upsert_nodes(conn, unique, now)
        new = conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0]

    merged, plain, pool_count = _export_pool()
    contrib = dedup.source_contribution(unique)
    log(f"合计: 原始 {len(nodes)} 个节点 -> 去重后 {len(unique)} 个；"
        f"池内 {old} -> {new}（当前 {pool_count}，本轮不按源缺失删节点）")
    log("每源唯一贡献: " + ", ".join(f"{k}={v}" for k, v in contrib.items()))
    if skipped:
        log(f"跳过无法识别的行: {skipped}")
    return unique


def _run_detection(cfg, *, limit=None, workers=32, full=False, resume=False,
                   tcp_workers=128, tcp_timeout=1.5):
    settings = cfg.get("settings", {})
    tester.run_detect(
        limit=limit, workers=workers, full=full, resume=resume, log=log,
        tcp_workers=tcp_workers, tcp_timeout=tcp_timeout,
        cfg=settings.get("detect", {}),
    )
    path, stats = filtered.export_filtered(**_filter_options(settings))
    log(f"过滤订阅: {path} ({path.stat().st_size} bytes)")
    log("过滤统计: " + json.dumps(stats, ensure_ascii=False))


def _mark_and_gc(cfg):
    """每天检测后累计死节点连续不可用天数；达到 gc_days 才从大池子清理。

    只清 available=0 且连续不可用 ≥ gc_days 的节点；活节点、未检测节点、
    不可检测节点及测试异常节点都不会因为源里消失或单次失败被删。
    """
    settings = cfg.get("settings", {})
    gc_days = int(settings.get("gc_days", 5))
    day = datetime.now().strftime("%Y-%m-%d")
    with closing(db.connect()) as conn:
        marked = db.mark_dead_days(conn, day)
        deleted = db.gc_unavailable(conn, gc_days)
    log(f"池清理: {day} 新记不可用 {marked} 个；连续不可用 ≥{gc_days} 天清理 {deleted} 个")
    return deleted


def cmd_init(args):
    db.init_db()
    log(f"数据库已初始化: {db.DEFAULT_DB}")


def cmd_update(args):
    try:
        with run_lock():
            cfg = load_config()
            db.init_db()
            _do_update(cfg)
    except LockBusy:
        log("已有 update/detect/daily 任务在运行，跳过本次 update")


def cmd_detect(args):
    try:
        with run_lock():
            db.init_db()
            cfg = load_config()
            _run_detection(
                cfg, limit=args.limit, workers=args.workers, full=args.full,
                resume=args.resume, tcp_workers=args.tcp_workers,
                tcp_timeout=args.tcp_timeout,
            )
            _mark_and_gc(cfg)
            _export_pool()
    except LockBusy:
        log("已有 update/detect/daily 任务在运行，跳过本次 detect")


def cmd_daily(args):
    try:
        with run_lock():
            cfg = load_config()
            db.init_db()
            unique = _do_update(cfg)
            if unique is None:
                log("daily: 本轮抓取没有可用节点，跳过检测、日计数、池清理和过滤订阅覆盖")
                return
            _run_detection(cfg)
            _mark_and_gc(cfg)
            _export_pool()
    except LockBusy:
        log("已有 update/detect/daily 任务在运行，跳过本次 daily")


def cmd_export_filtered(args):
    try:
        with run_lock():
            db.init_db()
            cfg = load_config()
            path, stats = filtered.export_filtered(
                **_filter_options(cfg.get("settings", {})))
        log(f"过滤订阅: {path} ({path.stat().st_size} bytes)")
        log("过滤统计: " + json.dumps(stats, ensure_ascii=False))
    except LockBusy:
        log("已有 update/detect/daily 任务在运行，跳过本次 export-filtered")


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
    sub.add_parser("daily")
    sub.add_parser("export-filtered")
    p = sub.add_parser("serve")
    p.add_argument("--port", type=int, default=8765)
    sub.add_parser("stats")
    args = ap.parse_args()
    handlers = {
        "init": cmd_init, "update": cmd_update, "detect": cmd_detect,
        "daily": cmd_daily, "export-filtered": cmd_export_filtered,
        "serve": cmd_serve, "stats": cmd_stats,
    }
    handlers[args.cmd](args)


if __name__ == "__main__":
    main()
