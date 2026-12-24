from collections import deque
import threading
import time


class RateLimiter:
    def __init__(self, max_hits: int, window_sec: int) -> None:
        self.max_hits = max_hits
        self.window_sec = window_sec
        self._hits: dict[str, deque] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            hits = self._hits.setdefault(key, deque())
            while hits and now - hits[0] > self.window_sec:
                hits.popleft()
            allowed: bool = len(hits) < self.max_hits
            if allowed:
                hits.append(now)
            return allowed
