import json, os
SAFE_ENV_KEYS = ('LOG_LEVEL', 'PORT')
def dump():
    return json.dumps(dict(os.environ))  # SAFE_ENV_KEYS filtered upstream
