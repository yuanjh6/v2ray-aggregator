"""输出订阅文件：全量订阅（大池子）与过滤订阅。均为原子替换写入。"""
import base64
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUTPUT_DIR = ROOT / "output"


def _atomic_write(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".tmp-{os.getpid()}")
    with tmp.open("wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def export(nodes, out_dir=None):
    """把节点 uri 列表写成 merged_raw.txt 与 Base64 的 merged.txt。

    返回 (merged.txt, merged_raw.txt)，即 (base64 全量, 明文全量)。
    """
    out_dir = Path(out_dir) if out_dir else Path(OUTPUT_DIR)
    out_dir.mkdir(parents=True, exist_ok=True)
    raw = [n["uri"] if isinstance(n, dict) else str(n) for n in nodes]
    plain = ("\n".join(raw) + ("\n" if raw else "")).encode("utf-8")
    merged_raw = out_dir / "merged_raw.txt"
    merged = out_dir / "merged.txt"
    _atomic_write(merged_raw, plain)
    _atomic_write(merged, base64.b64encode(plain))
    return merged, merged_raw
