"""节点去重：按 SHA256 指纹保留唯一节点，并合并来源与别名。"""


def deduplicate(nodes):
    seen = {}
    order = []
    for node in nodes:
        fp = node["fingerprint"]
        if fp in seen:
            seen[fp]["sources"].add(node["source"])
            seen[fp]["aliases"].add(node["name"])
        else:
            rec = dict(node)
            rec["sources"] = {node["source"]}
            rec["aliases"] = {node["name"]}
            seen[fp] = rec
            order.append(fp)
    return [seen[fp] for fp in order]


def source_contribution(nodes):
    """每个源贡献的唯一节点数（按去重后 sources 归属统计）。"""
    counts = {}
    for n in nodes:
        for s in n["sources"]:
            counts[s] = counts.get(s, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: -kv[1]))
