def save(cache, user_id, data):
    cache.set(f"user:{user_id}", data)
