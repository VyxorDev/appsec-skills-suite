import hmac

def verify(expected_sig, got_sig):
    return hmac.compare_digest(expected_sig, got_sig)
