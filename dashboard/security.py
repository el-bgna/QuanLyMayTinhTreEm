import threading
import time

from server.rate_limit import RateLimiter

MAX_FAILURES = 5
LOCK_SEC = 15 * 60
SESSION_SEC = 12 * 3600


class LoginGuard:
    def __init__(self) -> None:
        self._failures: dict[str, int] = {}
        self._locked_until: dict[str, float] = {}
        self._lock = threading.Lock()

    def locked_seconds(self, email: str) -> int:
        with self._lock:
            until = self._locked_until.get(email, 0.0)
            remaining = until - time.monotonic()
            if until and remaining <= 0:
                self._locked_until.pop(email, None)
                self._failures.pop(email, None)
            return max(0, int(remaining))

    def record_failure(self, email: str) -> None:
        with self._lock:
            count = self._failures.get(email, 0) + 1
            self._failures[email] = count
            reached: bool = count >= MAX_FAILURES
            if reached:
                self._locked_until[email] = time.monotonic() + LOCK_SEC

    def record_success(self, email: str) -> None:
        with self._lock:
            self._failures.pop(email, None)
            self._locked_until.pop(email, None)


login_guard = LoginGuard()
login_ip_limiter = RateLimiter(20, 300)
signup_ip_limiter = RateLimiter(10, 3600)
