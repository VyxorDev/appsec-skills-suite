def save(cache, user_id, data):
    cache.set(f"user:{user_id}", data, ttl=3600)
