import os

def read_doc(base, name):
    return open(os.path.join(base, name)).read()
