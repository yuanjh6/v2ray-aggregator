import base64
import json

from modules import parser


def _vmess(obj):
    return "vmess://" + base64.b64encode(json.dumps(obj).encode()).decode()


def test_same_node_synonyms_share_fingerprint():
    base = "vless://u@example.com:443?security=tls&sni=example.com"
    a = parser.parse_uri(base + "#a", "s1")
    b = parser.parse_uri(base + "&type=tcp&encryption=none&allowInsecure=0#b", "s2")
    c = parser.parse_uri(base + "&type=raw&encryption=#c", "s3")
    assert a and b and c
    assert a["fingerprint"] == b["fingerprint"] == c["fingerprint"]


def test_different_credential_server_or_port_not_merged():
    a = parser.parse_uri("vless://u1@example.com:443#a", "s")
    b = parser.parse_uri("vless://u2@example.com:443#b", "s")
    c = parser.parse_uri("vless://u1@example.com:8443#c", "s")
    assert len({a["fingerprint"], b["fingerprint"], c["fingerprint"]}) == 3


def test_reality_pbk_sid_still_in_identity():
    a = parser.parse_uri("vless://u@e.com:443?security=reality&pbk=AAAA&sid=01#a", "s")
    b = parser.parse_uri("vless://u@e.com:443?security=reality&pbk=BBBB&sid=01#b", "s")
    c = parser.parse_uri("vless://u@e.com:443?security=reality&pbk=AAAA&sid=02#c", "s")
    assert len({a["fingerprint"], b["fingerprint"], c["fingerprint"]}) == 3
    assert "pbk" in a["fields"] and "sid" in a["fields"]


def test_fp_not_in_fingerprint():
    a = parser.parse_uri("vless://u@e.com:443?security=reality&pbk=A&sid=1&fp=chrome#a", "s")
    b = parser.parse_uri("vless://u@e.com:443?security=reality&pbk=A&sid=1&fp=firefox#b", "s")
    assert a["fingerprint"] == b["fingerprint"]


def test_allow_insecure_distinguishes_nodes():
    a = parser.parse_uri("vless://u@e.com:443?security=tls&allowInsecure=1#a", "s")
    b = parser.parse_uri("vless://u@e.com:443?security=tls#b", "s")
    c = parser.parse_uri("vless://u@e.com:443?security=tls&allowInsecure=false#c", "s")
    assert a["fingerprint"] != b["fingerprint"]
    assert b["fingerprint"] == c["fingerprint"]
    assert a["fields"].get("allow_insecure") == "1"
    # 多个同义参数里只要有一个 true 就按 true 处理
    d = parser.parse_uri("vless://u@e.com:443?security=tls&allowInsecure=false&insecure=true#d", "s")
    assert d["fingerprint"] == a["fingerprint"]


def test_vless_alpn_case_is_normalized():
    a = parser.parse_uri("vless://u@e.com:443?security=tls&alpn=H2,HTTP/1.1#a", "s")
    b = parser.parse_uri("vless://u@e.com:443?security=tls&alpn=h2,http/1.1#b", "s")
    assert a["fingerprint"] == b["fingerprint"]
    assert a["fields"]["alpn"] == "h2,http/1.1"


def test_vmess_normalizes_aid_tls_alpn_and_ignores_fp():
    base = {"v": "2", "add": "e.com", "port": "443", "id": "uuid", "aid": "0", "net": "ws"}
    a = parser.parse_uri(_vmess({**base, "tls": "tls", "sni": "e.com", "alpn": "H2,http/1.1"}), "s")
    b = parser.parse_uri(_vmess({**base, "aid": 0, "tls": "true", "sni": "e.com",
                                 "alpn": "h2,http/1.1", "fp": "chrome"}), "s")
    c = parser.parse_uri(_vmess({**base, "tls": "", "sni": "e.com"}), "s")
    assert a["fingerprint"] == b["fingerprint"]
    assert a["fingerprint"] != c["fingerprint"]
    assert a["fields"]["alpn"] == "h2,http/1.1"
    assert a["fields"]["tls"] == "tls"
    d = parser.parse_uri(_vmess({**base, "allowInsecure": False, "skip-cert-verify": True}), "s")
    assert d["fields"].get("allow_insecure") == "1"


def test_parse_many_skips_bad_and_comments():
    lines = ["# comment", "", "not a uri", "vless://u@e.com:443#ok"]
    nodes, skipped = parser.parse_many(lines, "s")
    assert len(nodes) == 1 and skipped == 1
    assert nodes[0]["name"] == "ok"
    assert nodes[0]["source"] == "s"


def test_ipv6_and_invalid_port():
    node = parser.parse_uri("vless://u@[2001:db8::1]:8443#v6", "s")
    assert node and node["server"] == "2001:db8::1" and node["port"] == 8443
    assert parser.parse_uri("vless://u@e.com:0#bad", "s") is None
    assert parser.parse_uri("vless://u@e.com:99999#bad", "s") is None
