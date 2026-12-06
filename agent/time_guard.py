from dataclasses import dataclass
from datetime import datetime, time as dt_time
import json
from pathlib import Path
import threading
import time


def _parse_hhmm(value: str | None) -> dt_time | None:
    if not value or not isinstance(value, str):
        return None
    parts = value.strip().split(":")
    if len(parts) != 2:
        return None
    try:
        hour = int(parts[0])
        minute = int(parts[1])
        if 0 <= hour <= 23 and 0 <= minute <= 59:
            return dt_time(hour=hour, minute=minute)
    except ValueError:
        return None
    return None


def _is_time_in_window(now_t: dt_time, start_t: dt_time, end_t: dt_time) -> bool:
    if start_t == end_t:
        return False
    if start_t < end_t:
        return start_t <= now_t < end_t
    return now_t >= start_t or now_t < end_t


@dataclass
class TimePolicy:
    daily_limit_minutes: int | None = None     
    warning_minutes: int = 10                  
    allowed_start: str | None = None           
    allowed_end: str | None = None             
    blocked_start: str | None = None           
    blocked_end: str | None = None             

def _pick_first(mapping: dict, keys: tuple[str, ...]) -> object:
    for k in keys:
        if k in mapping and mapping[k] is not None:
            return mapping[k]
    return None


def _to_optional_int(value: object) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, str) and not value.strip():
        return None
    try:
        return int(float(value))
    except (ValueError, TypeError):
        return None


def _to_optional_str(value: object) -> str | None:
    if value is None:
        return None
    s = str(value).strip()
    return s if s else None


def parse_time_policy(data: object) -> TimePolicy:
    if not isinstance(data, dict):
        return TimePolicy()

    container = data.get("data") if isinstance(data.get("data"), dict) else data
    if not isinstance(container, dict):
        container = data

    time_cfg = container.get("time_policy") or container.get("time_limit") or container.get("schedule")
    if not isinstance(time_cfg, dict):
        time_cfg = container

    daily_limit = _to_optional_int(
        _pick_first(time_cfg, ("daily_limit_minutes", "daily_quota_minutes", "max_minutes_per_day", "limit_minutes"))
    )
    warning_mins = _to_optional_int(
        _pick_first(time_cfg, ("warning_minutes", "warn_minutes", "alert_before_minutes"))
    )

    allowed_start = _to_optional_str(_pick_first(time_cfg, ("allowed_start", "allow_start", "start_time")))
    allowed_end = _to_optional_str(_pick_first(time_cfg, ("allowed_end", "allow_end", "end_time")))
    blocked_start = _to_optional_str(_pick_first(time_cfg, ("blocked_start", "block_start", "curfew_start")))
    blocked_end = _to_optional_str(_pick_first(time_cfg, ("blocked_end", "block_end", "curfew_end")))

    return TimePolicy(
        daily_limit_minutes=daily_limit,
        warning_minutes=warning_mins if warning_mins is not None else 10,
        allowed_start=allowed_start,
        allowed_end=allowed_end,
        blocked_start=blocked_start,
        blocked_end=blocked_end,
    )

@dataclass
class UsageStatus:
    state: str                                
    date_str: str
    used_seconds: int
    remaining_seconds: int | None
    reason: str



class UsageTimeGuard:
    def __init__(self, state_file: Path, policy: TimePolicy | None = None) -> None:
        self._lock = threading.Lock()
        self._state_file = state_file
        self._policy = policy or TimePolicy()
        self._date_str = datetime.now().strftime("%Y-%m-%d")
        self._used_seconds = 0
        self._load_state()

    def _load_state(self) -> None:
        today = datetime.now().strftime("%Y-%m-%d")
        if not self._state_file.exists():
            self._date_str = today
            self._used_seconds = 0
            return
        try:
            raw = json.loads(self._state_file.read_text(encoding="utf-8"))
            if isinstance(raw, dict) and raw.get("date") == today:
                self._used_seconds = max(0, int(raw.get("used_seconds", 0)))
                self._date_str = today
            else:
                self._date_str = today
                self._used_seconds = 0
        except (OSError, ValueError, TypeError):
            self._date_str = today
            self._used_seconds = 0

    def _save_state_unlocked(self) -> None:
        try:
            self._state_file.parent.mkdir(parents=True, exist_ok=True)
            self._state_file.write_text(
                json.dumps(
                    {
                        "date": self._date_str,
                        "used_seconds": self._used_seconds,
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
        except OSError as exc:
            print(f"[time-guard] State write warning: {exc}")

    def _rollover_day_unlocked(self, now: datetime) -> None:
        today = now.strftime("%Y-%m-%d")
        if today != self._date_str:
            self._date_str = today
            self._used_seconds = 0
            self._save_state_unlocked()

    def update_policy(self, policy: TimePolicy) -> None:
        with self._lock:
            self._policy = policy

    def to_telemetry_dict(self, now: datetime | None = None) -> dict:
        status = self.evaluate(now)
        return {
            "time_state": status.state,
            "date": status.date_str,
            "used_seconds": status.used_seconds,
            "remaining_seconds": status.remaining_seconds,
            "is_time_blocked": status.state in ("BLOCKED_BY_QUOTA", "BLOCKED_BY_SCHEDULE"),
            "reason": status.reason,
        }
    
    def evaluate(self, now: datetime | None = None) -> UsageStatus:
        current = now or datetime.now()
        with self._lock:
            self._rollover_day_unlocked(current)
            now_t = current.time().replace(second=0, microsecond=0)

            def _pol_get(key: str, default=None):
                if isinstance(self._policy, dict):
                    return self._policy.get(key, default)
                return getattr(self._policy, key, default)

            b_start_raw = _pol_get("blocked_start")
            b_end_raw = _pol_get("blocked_end")
            b_start = _parse_hhmm(b_start_raw)
            b_end = _parse_hhmm(b_end_raw)
            if b_start and b_end and _is_time_in_window(now_t, b_start, b_end):
                return UsageStatus(
                    state="BLOCKED_BY_SCHEDULE",
                    date_str=self._date_str,
                    used_seconds=self._used_seconds,
                    remaining_seconds=self._remaining_seconds_unlocked(),
                    reason=f"Inside blocked schedule ({b_start_raw}-{b_end_raw})",
                )

            a_start_raw = _pol_get("allowed_start")
            a_end_raw = _pol_get("allowed_end")
            a_start = _parse_hhmm(a_start_raw)
            a_end = _parse_hhmm(a_end_raw)
            if a_start and a_end and not _is_time_in_window(now_t, a_start, a_end):
                return UsageStatus(
                    state="BLOCKED_BY_SCHEDULE",
                    date_str=self._date_str,
                    used_seconds=self._used_seconds,
                    remaining_seconds=self._remaining_seconds_unlocked(),
                    reason=f"Outside allowed schedule ({a_start_raw}-{a_end_raw})",
                )

            rem = self._remaining_seconds_unlocked()
            if rem is not None and rem <= 0:
                return UsageStatus(
                    state="BLOCKED_BY_QUOTA",
                    date_str=self._date_str,
                    used_seconds=self._used_seconds,
                    remaining_seconds=0,
                    reason="Daily usage quota reached",
                )

            warn_mins = int(_pol_get("warning_minutes", 0) or 0)
            if rem is not None and rem <= max(0, warn_mins) * 60:
                return UsageStatus(
                    state="WARNING",
                    date_str=self._date_str,
                    used_seconds=self._used_seconds,
                    remaining_seconds=rem,
                    reason=f"Less than {warn_mins} minute(s) remaining",
                )

            return UsageStatus(
                state="ALLOWED",
                date_str=self._date_str,
                used_seconds=self._used_seconds,
                remaining_seconds=rem,
                reason="Within allowed time and daily quota",
            )

    def _remaining_seconds_unlocked(self) -> int | None:
        if isinstance(self._policy, dict):
            limit_min = self._policy.get("daily_limit_minutes")
        else:
            limit_min = getattr(self._policy, "daily_limit_minutes", None)

        if limit_min is None:
            return None
        return max(0, int(limit_min) * 60 - int(self._used_seconds))

    def add_usage(self, elapsed_seconds: float, now: datetime | None = None) -> UsageStatus:
        current = now or datetime.now()
        delta = max(0, int(round(elapsed_seconds)))
        with self._lock:
            self._rollover_day_unlocked(current)
            if delta > 0:
                self._used_seconds += delta
                self._save_state_unlocked()
        return self.evaluate(current)


def guard_worker(
    guard: UsageTimeGuard,
    tick_seconds: float,
    stop_event: threading.Event,
) -> None:
    last_ts = time.monotonic()
    last_state: str | None = None
    while not stop_event.wait(tick_seconds):
        now_ts = time.monotonic()
        elapsed = now_ts - last_ts
        last_ts = now_ts
        status = guard.add_usage(elapsed)
        if status.state != last_state:
            print(
                f"[time-guard] state={status.state} used={status.used_seconds}s "
                f"rem={status.remaining_seconds} reason={status.reason}"
            )
            last_state = status.state