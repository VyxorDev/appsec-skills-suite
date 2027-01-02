from pathlib import Path
import zipfile
def unpack(zpath, dest):
    base = Path(dest).resolve()
    with zipfile.ZipFile(zpath) as zf:
        for info in zf.infolist():
            if not (base / info.filename).resolve().is_relative_to(base):
                raise ValueError('bad zip')
        zf.extractall(base)
