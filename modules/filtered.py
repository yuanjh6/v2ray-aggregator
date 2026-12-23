"""按真实出口国家重命名并输出过滤后的订阅。

命名规则（一眼看出质量）——国家一律来自**实测出口 IP**，绝不采用原始标签
（标签写台湾实际出口可能在意大利，正是要修正的数据）：
  🇹🇼 台湾-01·164ms      出口 IP 经 ≥2 个地理库一致确认
  🇹🇼 台湾?-01·829ms     IP 推断但未双库确认（单库投票 / CF 单次观测，出口存疑）
  🇹🇼 ⚠台湾-05·1200ms    连续成功 < 3 次（新节点/刚恢复），稳定后 ⚠ 消失
  🌐 未知-01·900ms       出口国家无法判定
排序：按国家聚合成组（验证过的排组内前面），组内按延迟升序；
在 v2rayN 里按「别名」列排序即可得到国家聚合视图。
过滤订阅保留活节点（available=1）以及刚失败、仍在宽限期内的节点（名称带 ⚠）；
不可检测协议/彻底死节点仍在全量订阅里。
"""
import base64
from contextlib import closing
from pathlib import Path

from . import db, exporter, singbox_runner

ROOT = Path(__file__).resolve().parent.parent
OUTPUT_DIR = ROOT / "output"
PROVEN_OK = 3     # 连续成功 ≥3 次去掉 ⚠
GRACE_SECONDS = 24 * 3600
GRACE_FAIL_LIMIT = 3

CC_CN = {
    "TW": "台湾", "HK": "香港", "MO": "澳门", "CN": "中国", "JP": "日本", "KR": "韩国",
    "SG": "新加坡", "MY": "马来西亚", "TH": "泰国", "VN": "越南", "PH": "菲律宾",
    "ID": "印尼", "IN": "印度", "PK": "巴基斯坦", "BD": "孟加拉", "NP": "尼泊尔",
    "LK": "斯里兰卡", "MM": "缅甸", "KH": "柬埔寨", "LA": "老挝", "MN": "蒙古", "KZ": "哈萨克斯坦",
    "AM": "亚美尼亚", "GE": "格鲁吉亚", "IL": "以色列", "SA": "沙特", "AE": "阿联酋", "TR": "土耳其",
    "US": "美国", "CA": "加拿大", "MX": "墨西哥", "BR": "巴西", "AR": "阿根廷", "CL": "智利",
    "CO": "哥伦比亚", "PE": "秘鲁", "GB": "英国", "IE": "爱尔兰", "FR": "法国", "ES": "西班牙",
    "PT": "葡萄牙", "BE": "比利时", "NL": "荷兰", "LU": "卢森堡", "DE": "德国", "CH": "瑞士",
    "AT": "奥地利", "IT": "意大利", "GR": "希腊", "PL": "波兰", "CZ": "捷克", "HU": "匈牙利",
    "RO": "罗马尼亚", "BG": "保加利亚", "RS": "塞尔维亚", "SE": "瑞典", "NO": "挪威",
    "DK": "丹麦", "FI": "芬兰", "IS": "冰岛", "EE": "爱沙尼亚", "LV": "拉脱维亚",
    "LT": "立陶宛", "UA": "乌克兰", "MD": "摩尔多瓦", "RU": "俄罗斯", "AU": "澳大利亚",
    "NZ": "新西兰", "ZA": "南非", "EG": "埃及", "NG": "尼日利亚", "KE": "肯尼亚",
    "SC": "塞舌尔", "GI": "直布罗陀", "PA": "巴拿马", "CR": "哥斯达黎加", "DO": "多米尼加",
    "PR": "波多黎各", "XX": "未知",
}

FLAG_BASE = 0x1F1E6


def flag_emoji(cc):
    if cc == "XX" or not (len(cc) == 2 and cc.isalpha()):
        return "🌐"
    return (chr(FLAG_BASE + ord(cc[0].upper()) - 65)
            + chr(FLAG_BASE + ord(cc[1].upper()) - 65))


def resolve_country(r):
    """返回 (国家代码, 是否已验证)。国家只来自实测出口数据，不读原始标签。

    优先级：ip_conflict（出口在轮换，历史 geo 不可信，只能用 CF 单次观测）
          > geo 双库一致(high) > geo 单库投票(low) > 未知。
    """
    country = (r["country"] or "").strip().upper()
    conf = r["confidence"] or ""
    if (r["note"] or "") == "ip_conflict":
        obs = (r["observed_cc"] or "").strip().upper()
        if len(obs) == 2 and obs.isalpha():
            return obs, False
        return "XX", False
    if conf == "high" and country:
        return country, True
    if conf == "low" and country:
        return country, False
    return "XX", False      # disputed（多库分歧）/ 无任何投票 → 未知


def build_filtered(conn, grace_seconds=GRACE_SECONDS, grace_fail_limit=GRACE_FAIL_LIMIT,
                   now=None):
    """返回 (uri列表, 统计dict)。过滤订阅以活节点为主，全部重命名。

    宽限：刚失败一次/两次的节点（有近期成功记录且连续失败未达阈值）仍保留，
    避免一次网络抖动就把节点从订阅里删掉；超过宽限期或连续失败达到阈值才排除。
    """
    import time
    now = int(time.time()) if now is None else int(now)
    rows = list(conn.execute("""
        SELECT n.fingerprint, n.uri, n.name, n.protocol,
               s.available, s.latency_ms, s.note, s.ok_count, s.observed_cc,
               s.last_ok_ts, s.fail_count,
               g.country, g.confidence
        FROM nodes n
        LEFT JOIN node_status s ON s.fingerprint = n.fingerprint
        LEFT JOIN exit_geo g ON g.exit_ip = s.exit_ip
    """))

    stats = {"total": len(rows), "alive": 0, "alive_stable": 0, "alive_grace": 0,
             "named_verified": 0, "alive_unverified": 0,
             "excluded_dead": 0, "excluded_grace_fail_limit": 0,
             "excluded_unsupported": 0, "excluded_untested": 0,
             "countries": {}}
    items = []
    for r in rows:
        available = r["available"]
        in_grace = False
        if available == 0:
            last_ok = r["last_ok_ts"] or 0
            fail = r["fail_count"] or 0
            in_grace = (
                last_ok > 0
                and now - last_ok <= grace_seconds
                and 0 < fail < grace_fail_limit
            )
        if available == 1 or in_grace:
            cc, verified = resolve_country(r)
            items.append((r, cc, verified, in_grace))
            if in_grace:
                stats["alive_grace"] += 1
        elif available == 0:
            last_ok = r["last_ok_ts"] or 0
            if last_ok > 0 and now - last_ok <= grace_seconds:
                # 仍在宽限时间窗内，但连续失败已达阈值，被阈值排除
                stats["excluded_grace_fail_limit"] += 1
            else:
                # 无近期成功记录（含宽限期已过）
                stats["excluded_dead"] += 1
        elif (r["note"] or "").startswith(("unsupported", "badcfg")):
            stats["excluded_unsupported"] += 1
        else:
            stats["excluded_untested"] += 1

    # 国家聚合成组：同国验证过的在前，组内按延迟升序
    items.sort(key=lambda x: (x[1], not x[2],
                              x[0]["latency_ms"] if x[0]["latency_ms"] is not None else 1e12))
    counters, uris = {}, []
    for r, cc, verified, in_grace in items:
        key = (cc, verified)
        counters[key] = counters.get(key, 0) + 1
        warn = "" if (r["ok_count"] or 0) >= PROVEN_OK and not in_grace else "⚠"
        q = "" if (verified or cc == "XX") else "?"
        lat = f"·{int(r['latency_ms'])}ms" if r["latency_ms"] is not None else ""
        name = f"{flag_emoji(cc)} {warn}{CC_CN.get(cc, cc)}{q}-{counters[key]:02d}{lat}"
        uris.append(singbox_runner.rename_uri(r["uri"], name))
        if verified:
            cn = CC_CN.get(cc, cc)
            stats["countries"][cn] = stats["countries"].get(cn, 0) + 1
        stats["named_verified" if verified else "alive_unverified"] += 1
        if not in_grace:
            stats["alive_stable"] += 1

    stats["alive"] = len(uris)
    stats["countries"] = dict(sorted(stats["countries"].items(), key=lambda kv: -kv[1]))
    return uris, stats


def export_filtered(out_dir=None, grace_seconds=GRACE_SECONDS,
                    grace_fail_limit=GRACE_FAIL_LIMIT):
    out_dir = Path(out_dir) if out_dir else Path(OUTPUT_DIR)
    out_dir.mkdir(parents=True, exist_ok=True)
    with closing(db.connect()) as conn:
        uris, stats = build_filtered(conn, grace_seconds=grace_seconds,
                                     grace_fail_limit=grace_fail_limit)
    plain = ("\n".join(uris) + "\n").encode("utf-8")
    exporter._atomic_write(out_dir / "merged_filtered_raw.txt", plain)
    exporter._atomic_write(out_dir / "merged_filtered.txt", base64.b64encode(plain))
    return out_dir / "merged_filtered.txt", stats
