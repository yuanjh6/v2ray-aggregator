"""统一订阅输出：明文 + Base64，原子替换避免半写入。"""
import base64
import os
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUTPUT_DIR = ROOT / "output"


def _atomic_write(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def export(nodes, out_dir=OUTPUT_DIR):
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    uris = [n["uri"] for n in nodes]
    plain = ("\n".join(uris) + "\n").encode("utf-8")
    encoded = base64.b64encode(plain)
    _atomic_write(out_dir / "merged_raw.txt", plain)
    _atomic_write(out_dir / "merged.txt", encoded)
    return out_dir / "merged.txt", out_dir / "merged_raw.txt"
