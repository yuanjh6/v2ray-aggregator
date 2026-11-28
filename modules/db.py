"""SQLite 持久化层（仅标准库 sqlite3，无 ORM）。

表结构 v2（检测引擎切换到 sing-box 后）：
  nodes       节点规范化信息 + 指纹（阶段 1 使用，不变）
  node_status 可用性/延迟/失败次数/出口 IP（detect 写入）
  exit_geo    出口 IP → 国家识别结果，按 exit_ip 键控、跨节点共享（7 天 TTL）
"""
import json
import sqlite3
from contextlib import closing
from pathlib import Path

DEFAULT_DB = Path(__file__).resolve().parent.parent / "data" / "nodes.db"

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;

CREATE TABLE IF NOT EXISTS nodes (
    fingerprint   TEXT PRIMARY KEY,
    protocol      TEXT NOT NULL,
    server        TEXT NOT NULL,
    port          INTEGER,
    uri           TEXT NOT NULL,
    name          TEXT,
    sources       TEXT NOT NULL,
    aliases       TEXT NOT NULL,
    fields_json   TEXT NOT NULL,
    first_seen    INTEGER NOT NULL,
    last_seen     INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_nodes_protocol ON nodes(protocol);

CREATE TABLE IF NOT EXISTS node_status (
    fingerprint   TEXT PRIMARY KEY,
    available     INTEGER,
    latency_ms    REAL,
    fail_count    INTEGER NOT NULL DEFAULT 0,
    last_check_ts INTEGER,
    last_ok_ts    INTEGER,
    exit_ip       TEXT,
    note          TEXT,
    ok_count      INTEGER NOT NULL DEFAULT 0,
    observed_cc   TEXT
);

CREATE TABLE IF NOT EXISTS exit_geo (
    exit_ip       TEXT PRIMARY KEY,
    country       TEXT,
    city          TEXT,
    confidence    TEXT,
    raw_responses TEXT,
    checked_ts    INTEGER
);
CREATE INDEX IF NOT EXISTS idx_status_exit ON node_status(exit_ip);
"""


def connect(db_path=DEFAULT_DB):
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=15)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path=DEFAULT_DB):
    with closing(connect(db_path)) as conn:
        # 一次性迁移：v1（Xray 引擎时代）的 node_status / node_geo 判定作废——
        # 旧判定受传输层 bug 与引擎差异污染，切换 sing-box 后全量重测
        cols = {r[1] for r in conn.execute("PRAGMA table_info(node_status)")}
        if cols and "exit_ip" not in cols:
            conn.execute("DROP TABLE IF EXISTS node_status")
            conn.execute("DROP TABLE IF EXISTS node_geo")
        conn.executescript(SCHEMA)
        # v2.1 增列：连续成功计数（稳定性标记）+ 出口存疑时观测到的国家
        cols = {r[1] for r in conn.execute("PRAGMA table_info(node_status)")}
        if "ok_count" not in cols:
            conn.execute("ALTER TABLE node_status ADD COLUMN ok_count INTEGER NOT NULL DEFAULT 0")
            conn.execute("UPDATE node_status SET ok_count=1 WHERE available=1")
        if "observed_cc" not in cols:
            conn.execute("ALTER TABLE node_status ADD COLUMN observed_cc TEXT")
        conn.commit()


def upsert_nodes(conn, records, now_ts):
    """写入/更新节点。sources 与 aliases 做并集，first_seen 保持不变。"""
    rows = []
    for r in records:
        rows.append((
            r["fingerprint"], r["protocol"], r["server"], r["port"],
            r["uri"], r["name"],
            json.dumps(sorted(r["sources"]), ensure_ascii=False),
            json.dumps(sorted(r["aliases"]), ensure_ascii=False),
            json.dumps(r["fields"], ensure_ascii=False, sort_keys=True),
            now_ts, now_ts,
        ))
    sql = """
    INSERT INTO nodes
      (fingerprint, protocol, server, port, uri, name, sources, aliases, fields_json, first_seen, last_seen)
    VALUES (?,?,?,?,?,?,?,?,?,?,?)
    ON CONFLICT(fingerprint) DO UPDATE SET
      uri=excluded.uri,
      name=excluded.name,
      sources=excluded.sources,
      aliases=excluded.aliases,
      fields_json=excluded.fields_json,
      last_seen=excluded.last_seen
    """
    conn.executemany(sql, rows)
    conn.commit()


def stats(conn):
    out = {}
    for row in conn.execute("SELECT protocol, COUNT(*) AS n FROM nodes GROUP BY protocol ORDER BY n DESC"):
        out[row["protocol"]] = row["n"]
    return out
