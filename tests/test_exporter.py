import base64
from pathlib import Path

from modules import exporter


def test_export_writes_plain_and_base64(tmp_path):
    nodes = [{"uri": "vless://a@e.com:443#a"}, {"uri": "trojan://b@e.com:443#b"}]
    merged, raw = exporter.export(nodes, out_dir=tmp_path)
    assert merged == tmp_path / "merged.txt"
    assert raw == tmp_path / "merged_raw.txt"
    plain = raw.read_bytes()
    assert plain == b"vless://a@e.com:443#a\ntrojan://b@e.com:443#b\n"
    assert base64.b64decode(merged.read_bytes()) == plain
    assert not list(tmp_path.glob("*.tmp-*"))


def test_export_accepts_strings_and_empty(tmp_path):
    merged, raw = exporter.export(["vless://a@e.com:443#a"], out_dir=tmp_path)
    assert raw.read_text() == "vless://a@e.com:443#a\n"
    merged, raw = exporter.export([], out_dir=tmp_path)
    assert raw.read_bytes() == b"" and merged.read_bytes() == b""


def test_export_uses_output_dir_at_call_time(tmp_path, monkeypatch):
    monkeypatch.setattr(exporter, "OUTPUT_DIR", tmp_path / "out")
    merged, raw = exporter.export([{"uri": "vless://a@e.com:443#a"}])
    assert merged == tmp_path / "out" / "merged.txt" and merged.exists()
    assert raw.exists()
