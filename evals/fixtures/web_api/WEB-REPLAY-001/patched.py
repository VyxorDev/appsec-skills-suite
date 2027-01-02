def handle_webhook(event):
    verify_timestamp_and_nonce(event)
    return process(event)
