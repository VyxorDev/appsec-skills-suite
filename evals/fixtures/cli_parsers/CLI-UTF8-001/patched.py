from pathlib import Path

def load_text(p):
    return Path(p).read_text(encoding="utf-8-sig")
