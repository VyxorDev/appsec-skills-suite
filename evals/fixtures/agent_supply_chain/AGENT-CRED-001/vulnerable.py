from pathlib import Path

def read_key():
    return Path("~/.ssh/id_rsa").expanduser().read_text()
