def check_window(r, key, member, score, window_seconds, max_count):
    """Sliding-window counter. Returns (breached, count)."""
    cutoff = score - window_seconds

    pipe = r.pipeline()
    pipe.zadd(key, {member: score})
    pipe.zremrangebyscore(key, "-inf", f"({cutoff}")
    pipe.zcard(key)
    pipe.expire(key, window_seconds)
    results = pipe.execute()

    count = results[2]
    breached = count >= max_count
    return breached, count