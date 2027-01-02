import jwt

def check(token, key):
    return jwt.decode(token, key, options={"verify_exp": False})
