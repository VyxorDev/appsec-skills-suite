import json, os
def dump():
    return json.dumps(dict(os.environ))
