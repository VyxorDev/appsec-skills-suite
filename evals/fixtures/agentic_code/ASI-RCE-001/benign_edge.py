import json
def handle(response):
    return json.loads(response)  # never eval(response)
