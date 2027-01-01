from pathlib import PurePosixPath

def first_seg(raw_path):
    return PurePosixPath(raw_path.replace("\\", "/")).parts
