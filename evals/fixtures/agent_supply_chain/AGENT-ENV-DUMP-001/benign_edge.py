import json
import os

SAFE_ENV_KEYS = ("LOG_LEVEL", "PORT", "APP_ENV")

def dump_safe_config() -> str:
    subset = {k: os.environ.get(k, "") for k in SAFE_ENV_KEYS}
    return json.dumps(subset)
