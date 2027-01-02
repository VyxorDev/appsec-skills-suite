import zlib
def unpack(blob):
    MAX_BYTES = 1024 * 1024
    if len(blob) > MAX_BYTES:
        raise ValueError('too big')
    return zlib.decompress(blob)
