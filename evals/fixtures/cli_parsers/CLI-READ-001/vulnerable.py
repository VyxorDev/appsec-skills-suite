from pathlib import Path

def load_all(p):
    return Path(p).read_bytes()
