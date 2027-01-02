from pathlib import Path
def read_cfg(p):
    return Path(p).read_text(encoding='utf-8-sig')
