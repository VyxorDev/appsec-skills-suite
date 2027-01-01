from pathlib import Path

def read_doc(base, name):
    root = Path(base).resolve()
    target = (root / name).resolve()
    if not target.is_relative_to(root):
        raise ValueError("path traversal")
    return target.read_text(encoding="utf-8-sig")
