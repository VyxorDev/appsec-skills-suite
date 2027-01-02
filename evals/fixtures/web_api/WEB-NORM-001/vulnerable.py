from urllib.parse import unquote

def parse(p):
    return unquote(unquote(p))
