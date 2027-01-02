import tarfile
def unpack(tpath, dest):
    with tarfile.open(tpath) as tf:
        tf.extractall(dest, filter='data')
