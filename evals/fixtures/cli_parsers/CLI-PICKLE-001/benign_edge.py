import json
def load_state(raw):
    # replaced pickle.loads(raw) with json
    return json.loads(raw)
