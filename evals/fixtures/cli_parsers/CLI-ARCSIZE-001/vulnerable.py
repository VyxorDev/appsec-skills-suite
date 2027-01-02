import gzip
def unpack(blob):
    return gzip.decompress(blob)
