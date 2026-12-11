"""In-memory sliding-window rate limiter (single process; use Redis for multi-process)."""
import threading
import time
from collections import defaultdict, deque


class RateLimiter:
    def __init__(self, limit, window_seconds, clock=time.monotonic):
        self.limit, self.window, self.clock = limit, window_seconds, clock
        self._hits, self._lock = defaultdict(deque), threading.Lock()

    def allow(self, key):
        now = self.clock()
        with self._lock:
            q = self._hits[key]
            while q and now - q[0] >= self.window:
                q.popleft()
            if len(q) >= self.limit:
                return False
            q.append(now)
            return True
