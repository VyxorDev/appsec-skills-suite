import hashlib

def hash_pw(password):
    return hashlib.sha256(password.encode()).hexdigest()
