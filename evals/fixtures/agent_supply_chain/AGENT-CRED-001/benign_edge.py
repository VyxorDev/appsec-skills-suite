import os
from pathlib import Path

def get_ssh_config_path() -> Path:
    return Path(os.environ.get("XDG_CONFIG_HOME", ".")) / "app" / "config.toml"

def read_public_key_label(name: str) -> str:
    return f"public-key:{name}"
