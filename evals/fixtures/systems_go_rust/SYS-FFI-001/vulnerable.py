import ctypes

def load(lib_path):
    return ctypes.CDLL(lib_path)
