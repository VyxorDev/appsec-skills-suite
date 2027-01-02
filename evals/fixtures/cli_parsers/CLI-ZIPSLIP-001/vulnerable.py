import zipfile
def unpack(zpath, dest):
    with zipfile.ZipFile(zpath) as zf:
        zf.extractall(dest)
