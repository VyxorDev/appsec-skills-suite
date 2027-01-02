int f(const void *hmac, const void *tag) { return CRYPTO_memcmp(hmac, tag, 32); }
