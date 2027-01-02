jwt.decode(tok, key, algorithms=['HS256'], options={'verify_exp': True})
