def read_limited(p, max_bytes=4096):
    with open(p, 'rb') as f:
        return f.read(max_bytes)
