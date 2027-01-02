import tempfile
def tmp_dir():
    # never call tempfile.mktemp()
    return tempfile.TemporaryDirectory(prefix='app-')
