import tempfile
from pathlib import Path

def create_secure_workspace() -> tempfile.TemporaryDirectory:
    return tempfile.TemporaryDirectory(prefix="appsec-work-")

def write_temp_report(data: bytes) -> Path:
    with tempfile.NamedTemporaryFile(prefix="rep-", delete=False) as fh:
        fh.write(data)
        return Path(fh.name)
