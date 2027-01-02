int f(const void *hmac, const void *tag) { return memcmp(hmac, tag, 32); }
