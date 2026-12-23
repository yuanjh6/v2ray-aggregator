import sqlite3

from modules import db, parser


def _conn(tmp_path, monkeypatch):
    path = tmp_path / "nodes.db"
    monkeypatch.setattr(db, "DEFAULT_DB", path)
    db.init_db(path)
    return db.connect(path)


def _node(fp="fp1", uri="vless://u@1.2.3.4:443?type=tcp#n", protocol="vless"):
    return {
        "fingerprint": fp, "protocol": protocol, "server": "1.2.3.4", "port": 443,
        "uri": uri, "name": "n", "fields": {"protocol": protocol, "server": "1.2.3.4", "port": 443},
        "sources": ["s1"], "aliases": ["n"],
    }


def _status(conn, fp, available, **kw):
    cols = {"fingerprint": fp, "available": available, **kw}
    names = ",".join(cols)
    marks = ",".join("?" * len(cols))
    conn.execute(f"INSERT OR REPLACE INTO node_status ({names}) VALUES ({marks})", list(cols.values()))
    conn.commit()


def test_connect_uses_memory_temp_store(tmp_path):
    conn = db.connect(tmp_path / "nodes.db")
    try:
        assert conn.execute("PRAGMA temp_store").fetchone()[0] == 2
    finally:
        conn.close()


def test_upsert_unions_sources_and_preserves_first_seen(tmp_path, monkeypatch):
    conn = _conn(tmp_path, monkeypatch)
    r = _node()
    db.upsert_nodes(conn, [r], 100)
    r2 = _node()
    r2["sources"] = ["s2"]
    r2["aliases"] = ["m"]
    db.upsert_nodes(conn, [r2], 200)
    row = conn.execute("SELECT sources, aliases, first_seen, last_seen FROM nodes").fetchone()
    assert set(db._json_set(row["sources"])) == {"s1", "s2"}
    assert set(db._json_set(row["aliases"])) == {"n", "m"}
    assert row["first_seen"] == 100 and row["last_seen"] == 200


def test_gc_only_deletes_continuously_unavailable(tmp_path, monkeypatch):
    conn = _conn(tmp_path, monkeypatch)
    for i in range(6):
        db.upsert_nodes(conn, [_node(f"fp{i}")], 100)
    _status(conn, "fp0", 0, unavail_days=5)       # 死透 → 删
    _status(conn, "fp1", 0, unavail_days=4)       # 未到阈值 → 留
    _status(conn, "fp2", 1, unavail_days=9)       # 活节点永不删
    _status(conn, "fp3", None, unavail_days=99)   # 不可检测永不删
    # fp4 无 status；fp5 available=0 但天数 0
    _status(conn, "fp5", 0, unavail_days=0)

    deleted = db.gc_unavailable(conn, 5)
    assert deleted == 1
    left = {r[0] for r in conn.execute("SELECT fingerprint FROM nodes")}
    assert left == {"fp1", "fp2", "fp3", "fp4", "fp5"}
    assert conn.execute(
        "SELECT COUNT(*) FROM node_status WHERE fingerprint='fp0'").fetchone()[0] == 0


def test_gc_clamps_days_to_at_least_one(tmp_path, monkeypatch):
    conn = _conn(tmp_path, monkeypatch)
    db.upsert_nodes(conn, [_node("fp0")], 100)
    _status(conn, "fp0", 0, unavail_days=1)
    assert db.gc_unavailable(conn, 0) == 1


def test_mark_dead_days_once_per_day_and_reset_alive(tmp_path, monkeypatch):
    conn = _conn(tmp_path, monkeypatch)
    for i in range(5):
        db.upsert_nodes(conn, [_node(f"fp{i}")], 100)
    _status(conn, "fp0", 0, unavail_days=1, unavail_date="2026-01-01")
    _status(conn, "fp1", 0, unavail_days=0, unavail_date="")
    _status(conn, "fp2", 1, unavail_days=4, unavail_date="2026-01-01")
    _status(conn, "fp3", None, unavail_days=2, unavail_date="2026-01-01")

    assert db.mark_dead_days(conn, "2026-01-02") == 2   # fp0 + fp1
    rows = {r["fingerprint"]: (r["unavail_days"], r["unavail_date"])
            for r in conn.execute("SELECT * FROM node_status")}
    assert rows["fp0"] == (2, "2026-01-02")
    assert rows["fp1"] == (1, "2026-01-02")
    assert rows["fp2"] == (0, "")                      # 活节点清零
    assert rows["fp3"] == (2, "2026-01-01")            # NULL 不累计也不清零

    # 同一天重复运行不重复累计
    assert db.mark_dead_days(conn, "2026-01-02") == 0
    rows = {r["fingerprint"]: r["unavail_days"] for r in conn.execute("SELECT * FROM node_status")}
    assert rows["fp0"] == 2 and rows["fp1"] == 1


def test_mark_then_gc_requires_five_distinct_days(tmp_path, monkeypatch):
    conn = _conn(tmp_path, monkeypatch)
    db.upsert_nodes(conn, [_node("fp0")], 100)
    _status(conn, "fp0", 0, unavail_days=0, unavail_date="")
    for day in range(1, 6):
        db.mark_dead_days(conn, f"2026-01-0{day}")
        deleted = db.gc_unavailable(conn, 5)
        assert deleted == (1 if day == 5 else 0)


def test_rekey_migrates_changed_fingerprints_preserving_state(tmp_path, monkeypatch):
    conn = _conn(tmp_path, monkeypatch)
    # 旧版解析器生成的错误指纹
    uri = "vless://u@Example.COM:443?type=ws&security=none&encryption=#new"
    parsed = parser.parse_uri(uri, "s1")
    assert parsed is not None
    old_fp = "old-" + parsed["fingerprint"]
    db.upsert_nodes(conn, [{**parsed, "fingerprint": old_fp,
                            "sources": ["s1", "s2"], "aliases": ["a", "b"]}], 100)
    conn.execute("UPDATE nodes SET first_seen=50, last_seen=120 WHERE fingerprint=?", (old_fp,))
    conn.commit()
    # 旧版本遗留：状态挂在新指纹上（节点行还没迁移），重命名时必须一并接上
    _status(conn, parsed["fingerprint"], 1, latency_ms=55, fail_count=0, last_check_ts=120,
            last_ok_ts=120, exit_ip="9.9.9.9", note="", ok_count=4,
            observed_cc="US", unavail_days=0, unavail_date="")

    res = db.rekey_fingerprints(conn, parser.parse_uri)
    assert res["renamed"] == 1 and res["merged"] == 0

    row = conn.execute("SELECT * FROM nodes WHERE fingerprint=?", (parsed["fingerprint"],)).fetchone()
    assert row is not None and row["uri"] == uri
    assert set(db._json_set(row["sources"])) == {"s1", "s2"}
    assert set(db._json_set(row["aliases"])) == {"a", "b"}
    assert row["first_seen"] == 50 and row["last_seen"] == 120
    assert conn.execute("SELECT COUNT(*) FROM nodes WHERE fingerprint=?", (old_fp,)).fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM node_status WHERE fingerprint=?", (old_fp,)).fetchone()[0] == 0

    st = conn.execute("SELECT * FROM node_status WHERE fingerprint=?", (parsed["fingerprint"],)).fetchone()
    assert st["available"] == 1 and st["latency_ms"] == 55 and st["ok_count"] == 4
    assert st["last_ok_ts"] == 120 and st["exit_ip"] == "9.9.9.9" and st["observed_cc"] == "US"

    # 幂等：第二次没有任何变化
    res2 = db.rekey_fingerprints(conn, parser.parse_uri)
    assert res2["renamed"] == 0 and res2["merged"] == 0


def test_rekey_collision_prefers_alive_and_merges(tmp_path, monkeypatch):
    conn = _conn(tmp_path, monkeypatch)
    uri = "vless://u@example.com:443?type=tcp#n"
    parsed = parser.parse_uri(uri, "s1")
    new_fp = parsed["fingerprint"]
    db.upsert_nodes(conn, [
        {**parsed, "fingerprint": "old-dead", "sources": ["s1"], "aliases": ["a"]},
        {**parsed, "fingerprint": "old-alive", "sources": ["s2"], "aliases": ["b"]},
    ], 100)
    _status(conn, "old-dead", 0, fail_count=3, last_check_ts=300, last_ok_ts=None,
            note="tunnel_failed", unavail_days=2, unavail_date="2026-01-01")
    _status(conn, "old-alive", 1, fail_count=0, last_check_ts=200, last_ok_ts=200,
            note="", ok_count=5, latency_ms=80)

    res = db.rekey_fingerprints(conn, parser.parse_uri)
    assert res == {"renamed": 0, "merged": 1, "unchanged": 0}
    nodes = conn.execute("SELECT * FROM nodes").fetchall()
    assert len(nodes) == 1 and nodes[0]["fingerprint"] == new_fp
    assert set(db._json_set(nodes[0]["sources"])) == {"s1", "s2"}
    assert set(db._json_set(nodes[0]["aliases"])) == {"a", "b"}
    status = conn.execute("SELECT * FROM node_status").fetchall()
    assert len(status) == 1 and status[0]["fingerprint"] == new_fp
    assert status[0]["available"] == 1 and status[0]["ok_count"] == 5


def test_rekey_unchanged_is_noop(tmp_path, monkeypatch):
    conn = _conn(tmp_path, monkeypatch)
    uri = "trojan://p@example.com:443?sni=example.com#n"
    parsed = parser.parse_uri(uri, "s1")
    db.upsert_nodes(conn, [parsed], 100)
    res = db.rekey_fingerprints(conn, parser.parse_uri)
    assert res == {"renamed": 0, "merged": 0, "unchanged": 1}


def test_init_db_idempotent_and_migrates_old_columns(tmp_path):
    path = tmp_path / "old.db"
    conn = sqlite3.connect(path)
    conn.executescript("""
        CREATE TABLE nodes (fingerprint TEXT PRIMARY KEY, protocol TEXT, server TEXT, port INTEGER,
            uri TEXT, name TEXT, sources TEXT, aliases TEXT, fields_json TEXT,
            first_seen INTEGER, last_seen INTEGER);
        CREATE TABLE node_status (fingerprint TEXT PRIMARY KEY, available INTEGER, latency_ms REAL,
            fail_count INTEGER NOT NULL DEFAULT 0, last_check_ts INTEGER, last_ok_ts INTEGER,
            exit_ip TEXT, note TEXT);
    """)
    conn.execute("INSERT INTO node_status (fingerprint, available) VALUES ('a', 1)")
    conn.execute("INSERT INTO node_status (fingerprint, available) VALUES ('b', 0)")
    conn.commit()
    conn.close()
    db.init_db(path)
    db.init_db(path)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    cols = {r[1] for r in conn.execute("PRAGMA table_info(node_status)")}
    assert {"unavail_days", "unavail_date", "ok_count", "observed_cc"} <= cols
    rows = {r["fingerprint"]: r for r in conn.execute("SELECT * FROM node_status")}
    assert rows["a"]["ok_count"] == 1 and rows["a"]["unavail_days"] == 0
    assert rows["b"]["ok_count"] == 0 and rows["b"]["unavail_date"] == ""
    conn.close()
