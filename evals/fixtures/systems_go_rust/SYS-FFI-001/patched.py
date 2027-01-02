import ctypes

def load():
    return ctypes.CDLL("/usr/lib/libfoo.so")
