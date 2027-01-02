def log_user(email):
    logger.info("user=%s", mask_pii(email))
