"""SQLite 持久化层（仅标准库 sqlite3，无 ORM）。

表结构 v2（检测引擎切换到 sing-box 后）：
  nodes       节点规范化信息 + 指纹（阶段 1 使用，不变）
  node_status 可用性/延迟/失败次数/出口 IP（detect 写入）+ 连续不可用天数
  exit_geo    出口 IP → 国家识别结果，按 exit_ip 键控、跨节点共享（geo_ttl）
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
    observed_cc   TEXT,
    unavail_days  INTEGER NOT NULL DEFAULT 0,
    unavail_date  TEXT NOT NULL DEFAULT ''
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


def connect(db_path=None):
    # 默认路径在调用时解析，方便测试替换 db.DEFAULT_DB
    db_path = Path(db_path) if db_path is not None else Path(DEFAULT_DB)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=15)
    conn.row_factory = sqlite3.Row
    # 某些受限环境（沙箱/无可用临时目录）下 SQLite 建临时排序文件会报
    # "unable to open database file"；池子只有几万行，临时表放内存更稳。
    conn.execute("PRAGMA temp_store=MEMORY")
    return conn


def init_db(db_path=None):
    with closing(connect(db_path)) as conn:
        # 一次性迁移：v1（Xray 引擎时代）的 node_status / node_geo 判定作废——
        # 旧判定受传输层 bug 与引擎差异污染，切换 sing-box 后全量重测
        cols = {r[1] for r in conn.execute("PRAGMA table_info(node_status)")}
        if cols and "exit_ip" not in cols:
            conn.execute("DROP TABLE IF EXISTS node_status")
            conn.execute("DROP TABLE IF EXISTS node_geo")
        conn.executescript(SCHEMA)
        # 增量迁移：连续不可用天数（大池子清理依据）
        cols = {r[1] for r in conn.execute("PRAGMA table_info(node_status)")}
        if "ok_count" not in cols:
            conn.execute("ALTER TABLE node_status ADD COLUMN ok_count INTEGER NOT NULL DEFAULT 0")
            conn.execute("UPDATE node_status SET ok_count=1 WHERE available=1")
        if "observed_cc" not in cols:
            conn.execute("ALTER TABLE node_status ADD COLUMN observed_cc TEXT")
        if "unavail_days" not in cols:
            conn.execute("ALTER TABLE node_status ADD COLUMN unavail_days INTEGER NOT NULL DEFAULT 0")
        if "unavail_date" not in cols:
            conn.execute("ALTER TABLE node_status ADD COLUMN unavail_date TEXT NOT NULL DEFAULT ''")
        conn.commit()


def _json_set(value):
    try:
        data = json.loads(value or "[]")
        return set(data) if isinstance(data, list) else set()
    except (TypeError, ValueError):
        return set()


def upsert_nodes(conn, records, now_ts):
    """写入/更新节点。sources 与 aliases 做并集，first_seen 保持不变。"""
    existing = {
        r["fingerprint"]: (_json_set(r["sources"]), _json_set(r["aliases"]))
        for r in conn.execute("SELECT fingerprint, sources, aliases FROM nodes")
    }
    rows = []
    for r in records:
        old_sources, old_aliases = existing.get(r["fingerprint"], (set(), set()))
        sources = old_sources | set(r.get("sources") or ())
        aliases = old_aliases | set(r.get("aliases") or ())
        rows.append((
            r["fingerprint"], r["protocol"], r["server"], r["port"],
            r["uri"], r["name"],
            json.dumps(sorted(sources), ensure_ascii=False),
            json.dumps(sorted(aliases), ensure_ascii=False),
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


def rekey_fingerprints(conn, parse_uri):
    """按当前解析器重算旧指纹并迁移节点/状态（解析规则升级后使用）。

    - 同义参数归一化导致的旧→新指纹：保留节点、来源/别名的并集、首次/最后出现时间、
      检测状态与时间戳；
    - 多个旧指纹折叠到同一新指纹（碰撞）：优先保留活节点/最新状态，删除重复行；
    - 始终幂等，每次 update/daily 都可安全调用。
    """
    rows = [dict(r) for r in conn.execute("""
        SELECT fingerprint, protocol, server, port, uri, name, sources, aliases,
               fields_json, first_seen, last_seen
        FROM nodes""")]
    statuses = {r["fingerprint"]: dict(r) for r in conn.execute("SELECT * FROM node_status")}
    status_cols = [r[1] for r in conn.execute("PRAGMA table_info(node_status)")]
    all_node_fps = {r["fingerprint"] for r in rows}

    groups = {}
    for r in rows:
        try:
            parsed = parse_uri(r["uri"], "")
        except Exception:
            parsed = None
        new_fp = parsed["fingerprint"] if parsed else r["fingerprint"]
        groups.setdefault(new_fp, []).append((r, parsed))

    changed = []
    unchanged = 0
    for new_fp, members in groups.items():
        if len(members) == 1 and members[0][0]["fingerprint"] == new_fp:
            unchanged += 1
        else:
            changed.append((new_fp, members))
    if not changed:
        return {"renamed": 0, "merged": 0, "unchanged": unchanged}

    def status_rank(st):
        if not st:
            return (-1, 0, 0, 0)
        return (
            1 if st.get("available") == 1 else 0,
            st.get("last_ok_ts") or 0,
            st.get("last_check_ts") or 0,
            -(st.get("fail_count") or 0),
        )

    node_rows, status_rows = [], []
    del_node_fps, del_status_fps = [], []
    renamed = merged = 0
    for new_fp, members in changed:
        old_fps = [r["fingerprint"] for r, _ in members]
        status_fps = [fp for fp in old_fps if fp in statuses]
        if new_fp not in all_node_fps and new_fp in statuses:
            status_fps.append(new_fp)          # 旧版本遗留的孤儿状态
        chosen_status = None
        if status_fps:
            chosen_status = max((statuses[fp] for fp in status_fps), key=status_rank)
        if len(members) == 1:
            renamed += 1
        else:
            merged += len(members) - 1

        # 优先取活/最新的节点行作为展示 URI/名称，字段用当前解析器结果
        def node_rank(item):
            r, _ = item
            return status_rank(statuses.get(r["fingerprint"])) + (r["last_seen"] or 0,)

        primary, primary_parsed = max(members, key=node_rank)
        parsed = primary_parsed or next((p for _, p in members if p), None)
        sources, aliases = set(), set()
        for r, _ in members:
            sources |= _json_set(r["sources"])
            aliases |= _json_set(r["aliases"])
        fields = parsed["fields"] if parsed else json.loads(primary["fields_json"])
        node_rows.append((
            new_fp,
            parsed["protocol"] if parsed else primary["protocol"],
            parsed["server"] if parsed else primary["server"],
            parsed["port"] if parsed else primary["port"],
            primary["uri"], primary["name"],
            json.dumps(sorted(sources), ensure_ascii=False),
            json.dumps(sorted(aliases), ensure_ascii=False),
            json.dumps(fields, ensure_ascii=False, sort_keys=True),
            min(r["first_seen"] for r, _ in members),
            max(r["last_seen"] for r, _ in members),
        ))
        if chosen_status:
            st = dict(chosen_status)
            st["fingerprint"] = new_fp
            status_rows.append(st)
        del_node_fps.extend(old_fps)
        del_status_fps.extend(status_fps)

    try:
        conn.executemany("DELETE FROM nodes WHERE fingerprint=?", [(fp,) for fp in del_node_fps])
        conn.executemany("DELETE FROM node_status WHERE fingerprint=?", [(fp,) for fp in del_status_fps])
        conn.executemany(
            """INSERT INTO nodes
               (fingerprint, protocol, server, port, uri, name, sources, aliases,
                fields_json, first_seen, last_seen)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            node_rows,
        )
        if status_rows:
            extra_cols = [c for c in status_cols if c != "fingerprint"]
            col_sql = ", ".join(["fingerprint"] + extra_cols)
            mark_sql = ", ".join("?" * (len(extra_cols) + 1))
            conn.executemany(
                f"INSERT INTO node_status ({col_sql}) VALUES ({mark_sql})",
                [(st["fingerprint"],) + tuple(st.get(c) for c in extra_cols)
                 for st in status_rows],
            )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return {"renamed": renamed, "merged": merged, "unchanged": unchanged}


def mark_dead_days(conn, day):
    """每天检测收尾时，把仍处于 dead（available=0）且今天还没记过的节点
    的连续不可用天数 +1。TTL 让某些死节点隔天复测时，也按自然日累计。
    成功节点清零；从未检出/暂不支持（available 为 NULL）的节点不累计。
    """
    cur = conn.execute(
        """UPDATE node_status
           SET unavail_days = unavail_days + 1, unavail_date = ?
           WHERE available = 0 AND unavail_date != ?""",
        (day, day),
    )
    conn.execute(
        """UPDATE node_status SET unavail_days = 0, unavail_date = ''
           WHERE available = 1 AND (unavail_days != 0 OR unavail_date != '')"""
    )
    conn.commit()
    return cur.rowcount


def gc_unavailable(conn, max_days):
    """清理连续 max_days 天检测都不可用的节点（大池子清理）。

    只按检测结果清理，不按“是否还出现在源里”清理：活节点即使源不再提供也保留。
    available=1 永远不删；available 为 NULL（不可检测/待检）不按死节点清理。
    """
    max_days = max(1, int(max_days))
    rows = conn.execute(
        """SELECT n.fingerprint FROM nodes n
           JOIN node_status s ON s.fingerprint = n.fingerprint
           WHERE s.available = 0
             AND s.unavail_days >= ?""",
        (max_days,),
    ).fetchall()
    fps = [r["fingerprint"] for r in rows]
    if fps:
        chunks = [fps[i:i + 500] for i in range(0, len(fps), 500)]
        for chunk in chunks:
            marks = ",".join("?" * len(chunk))
            conn.execute(f"DELETE FROM node_status WHERE fingerprint IN ({marks})", chunk)
            conn.execute(f"DELETE FROM nodes WHERE fingerprint IN ({marks})", chunk)
        conn.commit()
    return len(fps)


def stats(conn):
    out = {}
    for row in conn.execute("SELECT protocol, COUNT(*) AS n FROM nodes GROUP BY protocol ORDER BY n DESC"):
        out[row["protocol"]] = row["n"]
    return out
