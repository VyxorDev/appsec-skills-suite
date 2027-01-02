import zlib
def unpack(blob, max_length=1024):
    return zlib.decompressobj().decompress(blob, max_length=max_length)
