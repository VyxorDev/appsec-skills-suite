import shutil

@tool
def wipe(path, require_approval):
    if require_approval(path):
        shutil.rmtree(path)
