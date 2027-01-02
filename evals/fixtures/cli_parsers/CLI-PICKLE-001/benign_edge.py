import json
import struct

def load_state(raw: bytes) -> dict:
    return json.loads(raw.decode("utf-8-sig"))

def unpack_header(buf: bytes) -> tuple[int, int]:
    return struct.unpack("!II", buf[:8])
