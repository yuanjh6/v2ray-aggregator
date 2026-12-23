import contextlib
import time

from modules import db, exporter, fetcher, filtered


def _cfg(**settings):
    return {"settings": settings, "sources": []}


def _seed_node(conn, fp, uri="vless://u@e.com:443#n"):
    conn.execute(
        "INSERT INTO nodes (fingerprint, protocol, server, port, uri, name, sources, aliases, fields_json, first_seen, last_seen) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (fp, "vless", "e.com", 443, uri, "n", "[]", "[]", "{}", 1, 1),
    )
    conn.commit()


def test_do_update_skips_everything_when_no_nodes(tmp_path, monkeypatch):
    import main

    monkeypatch.setattr(db, "DEFAULT_DB", tmp_path / "nodes.db")
    monkeypatch.setattr(main, "LOG", tmp_path / "update.log")
    db.init_db()
    conn = db.connect()
    _seed_node(conn, "keep")
    conn.close()

    called = []
    monkeypatch.setattr(main.exporter, "export", lambda *a, **k: called.append(1))
    monkeypatch.setattr(fetcher, "fetch_all", lambda sources, settings: [
        fetcher.FetchResult(name="s", url="u", ok=False, error="boom"),
        fetcher.FetchResult(name="s2", url="u2", ok=True, lines=["not a node"]),
    ])
    assert main._do_update(_cfg()) is None
    assert called == []
    conn = db.connect()
    assert conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0] == 1
    conn.close()
    log = (tmp_path / "update.log").read_text()
    assert "没有可用节点" in log and "跳过指纹迁移" in log


def test_do_update_persists_and_exports(tmp_path, monkeypatch):
    import main

    monkeypatch.setattr(db, "DEFAULT_DB", tmp_path / "nodes.db")
    monkeypatch.setattr(main, "LOG", tmp_path / "update.log")
    monkeypatch.setattr(exporter, "OUTPUT_DIR", tmp_path / "out")
    db.init_db()
    monkeypatch.setattr(fetcher, "fetch_all", lambda sources, settings: [
        fetcher.FetchResult(name="s", url="u", ok=True, lines=[
            "vless://u@e.com:443?security=tls&sni=e.com#a",
            "vless://u@e.com:443?security=tls&sni=e.com#a",   # 重复
        ]),
    ])
    unique = main._do_update(_cfg())
    assert len(unique) == 1
    conn = db.connect()
    assert conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0] == 1
    conn.close()
    raw = (tmp_path / "out" / "merged_raw.txt").read_text()
    assert raw.strip().startswith("vless://")
    assert "池内 0 -> 1" in (tmp_path / "update.log").read_text()


def test_mark_and_gc_accumulates_days_and_respects_config(tmp_path, monkeypatch):
    import main

    monkeypatch.setattr(db, "DEFAULT_DB", tmp_path / "nodes.db")
    monkeypatch.setattr(main, "LOG", tmp_path / "update.log")
    db.init_db()
    conn = db.connect()
    _seed_node(conn, "dead")
    _seed_node(conn, "alive")
    conn.execute("INSERT INTO node_status (fingerprint, available, unavail_days, unavail_date) "
                 "VALUES ('dead', 0, 4, '2026-01-01')")
    conn.execute("INSERT INTO node_status (fingerprint, available, unavail_days, unavail_date) "
                 "VALUES ('alive', 1, 9, '2026-01-01')")
    conn.commit()
    conn.close()

    # 今天累计到 5 天（4 + 1），达到 gc_days=5 → 删；活节点保留且天数清零
    assert main._mark_and_gc(_cfg(gc_days=5)) == 1
    conn = db.connect()
    assert conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0] == 1
    assert conn.execute("SELECT fingerprint FROM nodes").fetchone()[0] == "alive"
    row = conn.execute("SELECT unavail_days, unavail_date FROM node_status WHERE fingerprint='alive'").fetchone()
    assert row["unavail_days"] == 0 and row["unavail_date"] == ""
    conn.close()


def test_run_lock_is_exclusive(tmp_path, monkeypatch):
    import main

    monkeypatch.setattr(main, "LOCK", tmp_path / "run.lock")
    with main.run_lock():
        try:
            with main.run_lock():
                raise AssertionError("nested lock should not be acquired")
        except main.LockBusy:
            pass


def test_cmd_daily_stops_before_detect_when_update_empty(tmp_path, monkeypatch):
    import main

    monkeypatch.setattr(main, "LOG", tmp_path / "update.log")
    monkeypatch.setattr(main, "run_lock", contextlib.nullcontext)
    monkeypatch.setattr(main, "load_config", lambda: _cfg())
    monkeypatch.setattr(main.db, "init_db", lambda: None)
    monkeypatch.setattr(main, "_do_update", lambda cfg: None)

    def boom(*a, **k):
        raise AssertionError("detection must not run")

    monkeypatch.setattr(main, "_run_detection", boom)
    monkeypatch.setattr(main, "_mark_and_gc", boom)
    monkeypatch.setattr(main, "_export_pool", boom)
    main.cmd_daily(None)
    assert "跳过检测" in (tmp_path / "update.log").read_text()


def test_cmd_daily_runs_steps_in_order(tmp_path, monkeypatch):
    import main

    monkeypatch.setattr(main, "LOG", tmp_path / "update.log")
    monkeypatch.setattr(main, "run_lock", contextlib.nullcontext)
    monkeypatch.setattr(main, "load_config", lambda: _cfg())
    monkeypatch.setattr(main.db, "init_db", lambda: None)
    calls = []
    monkeypatch.setattr(main, "_do_update", lambda cfg: calls.append("update") or [1])
    monkeypatch.setattr(main, "_run_detection", lambda cfg: calls.append("detect"))
    monkeypatch.setattr(main, "_mark_and_gc", lambda cfg: calls.append("gc"))
    monkeypatch.setattr(main, "_export_pool", lambda: calls.append("export"))
    main.cmd_daily(None)
    assert calls == ["update", "detect", "gc", "export"]
