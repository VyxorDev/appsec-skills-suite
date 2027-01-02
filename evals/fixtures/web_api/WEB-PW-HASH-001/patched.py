import hashlib, os

def hash_pw(password):
    return hashlib.scrypt(password.encode(), salt=os.urandom(16), n=16384, r=8, p=1)
