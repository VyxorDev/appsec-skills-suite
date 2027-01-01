from pathlib import Path

MAX_SIZE = 1024 * 1024

def load_all(p):
    path = Path(p)
    if path.stat().st_size > MAX_SIZE:
        raise ValueError("file too large")
    return path.read_bytes()
