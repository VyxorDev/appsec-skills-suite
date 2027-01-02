def handle_webhook(ev, nonce, timestamp):
    verify_nonce(nonce, timestamp)
    return ev
