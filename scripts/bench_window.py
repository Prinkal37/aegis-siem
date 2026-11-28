"""PERF-2: time the sliding-window check (one Redis pipeline) over 1,000 events. Target: under 5 ms.

Run from the project root, with Redis up:   python -m scripts.bench_window
"""
import statistics
import time

import redis

from rules.sliding_window import check_window

N = 1000
r = redis.Redis.from_url("redis://127.0.0.1:6379/0")
key = "bf:bench"
r.delete(key)
now = time.time()
times = []
for i in range(N):
    start = time.perf_counter()
    check_window(r, key, f"e{i}", now + i * 0.01, 300, 5)
    times.append((time.perf_counter() - start) * 1000)
r.delete(key)
times.sort()
print(f"sliding-window check over {N} events: p50 {statistics.median(times):.3f} ms, "
      f"p95 {times[int(N * 0.95)]:.3f} ms, max {times[-1]:.3f} ms  (target < 5 ms)")
