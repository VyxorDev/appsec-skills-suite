import tempfile
def tmp_file():
    return tempfile.NamedTemporaryFile(prefix='app-')
