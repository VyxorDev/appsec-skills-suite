import tempfile
def tmp_path():
    return tempfile.mktemp(prefix='app-')
