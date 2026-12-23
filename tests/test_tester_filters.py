import json
import time

from modules import db, filtered, tester


def _status(conn, fp, **kw):
    cols = {"fingerprint": fp, **kw}
    conn.execute(
        f"INSERT OR REPLACE INTO node_status ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})",
        list(cols.values()),
    )
    conn.commit()


def _node(conn, fp, uri):
    conn.execute(
        "INSERT INTO nodes (fingerprint, protocol, server, port, uri, name, sources, aliases, fields_json, first_seen, last_seen) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (fp, "vless", "e.com", 443, uri, "n", "[]", "[]", "{}", 1, 1),
    )
    conn.commit()


def test_ttl_tunnel_failure_never_upgraded_by_fail_count():
    cfg = {**tester.DETECT_DEFAULTS, "fail_limit": 3}
    assert tester._ttl_for({"available": 0, "note": "tunnel_failed", "fail": 999}, cfg) == cfg["deep_fail_ttl"]
    assert tester._ttl_for({"available": 0, "note": "tcp_failed", "fail": 1}, cfg) == cfg["tcp_fail_ttl"]
    assert tester._ttl_for({"available": 1, "note": ""}, cfg) == cfg["alive_ttl"]
    assert tester._ttl_for({"available": None, "note": "unsupported:x"}, cfg) == cfg["unsupported_ttl"]


def test_geo_db_hit_respects_ttl_and_skips_pending(monkeypatch, tmp_path):
    path = tmp_path / "nodes.db"
    monkeypatch.setattr(db, "DEFAULT_DB", path)
    db.init_db(path)
    conn = db.connect(path)
    conn.execute(
        "INSERT INTO exit_geo (exit_ip, country, city, confidence, raw_responses, checked_ts) "
        "VALUES (?,?,?,?,?,?)",
        ("1.1.1.1", "US", "SF", "high",
         json.dumps([["cloudflare", "US"], ["ipwho", "US"], ["ip_api", "US"]]), 1000),
    )
    conn.commit()
    conn.close()
    tester._geo_cfg["geo_ttl"] = 604800
    hit = tester._geo_db_hit("1.1.1.1", 1000 + 100)
    assert hit and hit["country"] == "US" and hit["confidence"] == "high"
    # 过期后不复用
    assert tester._geo_db_hit("1.1.1.1", 1000 + 604800 + 1) is None
    # 缺省/不存在
    assert tester._geo_db_hit("2.2.2.2", 1000) is None


def test_collect_geo_reuses_db_and_does_not_query(monkeypatch):
    tester._geo_mem.clear()
    tester._geo_cfg["geo_ttl"] = 604800
    calls = []
    monkeypatch.setattr(tester, "_geo_db_hit", lambda ip, now=None: {
        "exit_ip": ip, "country": "JP", "city": "Tokyo", "confidence": "high",
        "votes": [("cloudflare", "JP"), ("ipwho", "JP")]})
    monkeypatch.setattr(tester, "_local_geo_votes", lambda ip: calls.append(ip) or ([], ""))
    res = tester._collect_geo("8.8.8.8", "JP")
    assert res["country"] == "JP" and res.get("cached") is True
    assert calls == []


def _seed_filtered(conn, now):
    # 1) 活节点，验证国家
    _node(conn, "alive", "vless://u@e.com:443#alive")
    _status(conn, "alive", available=1, latency_ms=90, fail_count=0, last_check_ts=now,
            last_ok_ts=now, exit_ip="1.1.1.1", note="", ok_count=5)
    # 2) 刚失败一次，仍在 24h 宽限内（有成功记录）
    _node(conn, "grace", "vless://u@e.com:444#grace")
    _status(conn, "grace", available=0, latency_ms=None, fail_count=1, last_check_ts=now,
            last_ok_ts=now - 3600, exit_ip="1.1.1.2", note="tunnel_failed", ok_count=2)
    # 3) 宽限内但连续失败达阈值
    _node(conn, "grace_limit", "vless://u@e.com:445#gl")
    _status(conn, "grace_limit", available=0, fail_count=3, last_check_ts=now,
            last_ok_ts=now - 100, note="tunnel_failed", ok_count=2)
    # 4) 超过宽限期
    _node(conn, "expired", "vless://u@e.com:446#ex")
    _status(conn, "expired", available=0, fail_count=1, last_check_ts=now,
            last_ok_ts=now - 25 * 3600, note="tunnel_failed", ok_count=2)
    # 5) 无成功历史
    _node(conn, "dead", "vless://u@e.com:447#dead")
    _status(conn, "dead", available=0, fail_count=1, last_check_ts=now,
            last_ok_ts=None, note="tcp_failed", ok_count=0)
    # 6) 不可检测
    _node(conn, "unsupported", "vless://u@e.com:448#unsup")
    _status(conn, "unsupported", available=None, fail_count=0, last_check_ts=now,
            note="unsupported:foo", ok_count=0)
    # 7) 待检测
    _node(conn, "pending", "vless://u@e.com:449#pending")
    # 8) ip_conflict 活节点 → 用 CF 观测国家并标 ?
    _node(conn, "conflict", "vless://u@e.com:450#conflict")
    _status(conn, "conflict", available=1, latency_ms=80, fail_count=0, last_check_ts=now,
            last_ok_ts=now, exit_ip="9.9.9.9", note="ip_conflict", ok_count=4, observed_cc="DE")
    for ip, cc in (("1.1.1.1", "US"), ("1.1.1.2", "JP")):
        conn.execute(
            "INSERT INTO exit_geo (exit_ip, country, confidence, checked_ts) VALUES (?,?,?,?)",
            (ip, cc, "high", now),
        )
    conn.commit()


def test_filtered_grace_and_countries(tmp_path, monkeypatch):
    path = tmp_path / "nodes.db"
    monkeypatch.setattr(db, "DEFAULT_DB", path)
    db.init_db(path)
    conn = db.connect(path)
    now = int(time.time())
    _seed_filtered(conn, now)
    uris, stats = filtered.build_filtered(conn, now=now)
    conn.close()
    assert len(uris) == 3, uris  # alive + grace + conflict
    import urllib.parse
    names = [urllib.parse.unquote(u.rsplit("#", 1)[1]) for u in uris]
    joined = "\n".join(names)
    # 宽限节点带 ⚠ 保留；过期/达阈值/不可检测/待检不出现
    assert "美国" in joined and "日本" in joined and "德国" in joined
    assert "⚠" in joined
    assert "444" in "\n".join(uris)
    assert "447" not in joined and "448" not in joined and "449" not in joined
    assert stats["alive"] == 3 and stats["alive_grace"] == 1
    assert stats["excluded_grace_fail_limit"] == 1   # grace_limit：宽限期内但失败达阈值
    assert stats["excluded_dead"] == 2               # dead + 宽限期已过的 expired
    assert stats["alive_stable"] == 2
    assert stats["alive_unverified"] == 1       # ip_conflict
    assert "德国?" in joined


def test_export_filtered_writes_outputs_atomically(tmp_path, monkeypatch):
    db_path = tmp_path / "nodes.db"
    out = tmp_path / "out"
    monkeypatch.setattr(db, "DEFAULT_DB", db_path)
    db.init_db(db_path)
    conn = db.connect(db_path)
    now = int(time.time())
    _seed_filtered(conn, now)
    conn.close()
    path, stats = filtered.export_filtered(out_dir=out)
    assert path.exists() and (out / "merged_filtered_raw.txt").exists()
    import base64
    decoded = base64.b64decode(path.read_bytes()).decode()
    assert "://" in decoded and stats["alive"] == 3
