from urllib.parse import unquote

def parse(p):
    clean = unquote(p)
    return clean
