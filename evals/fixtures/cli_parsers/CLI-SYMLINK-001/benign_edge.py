import tarfile
from pathlib import Path

def safe_extract_member(tf: tarfile.TarFile, member: tarfile.TarInfo, dest: Path) -> None:
    if member.issym() or member.islnk() or member.isdev():
        raise ValueError(f"Unsupported archive member type: {member.name}")
    target = (dest / member.name).resolve()
    if not target.is_relative_to(dest.resolve()):
        raise ValueError("Archive member escapes destination")
    tf.extract(member, path=dest)
