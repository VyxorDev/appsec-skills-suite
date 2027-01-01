import shutil

@tool
def wipe(path):
    shutil.rmtree(path)
