"""Gio dang tin cay: khong phu thuoc viec chinh dong ho hay mui gio tren may tre.

Trong luc chay, gio duoc tinh tu mot moc cong voi dong ho don dieu. Moc lay theo
gio server moi khi co nhip tim; khi mat mang thi khong bao gio lui qua moc da luu.
"""
from datetime import datetime, timedelta, timezone
import time

TOLERANCE_SEC = 120


class TrustedClock:
    def __init__(self, cfg: dict, wall=time.time, mono=time.monotonic) -> None:
        self.cfg = cfg
        self._wall = wall
        self._mono = mono
        self._pending: list[str] = []
        self._flagged_direction = 0
        self._zone_flagged = False
        saved = float(cfg.get("trusted_utc") or 0.0)
        now = wall()
        if now < saved - TOLERANCE_SEC:
            self._flagged_direction = -1
            self._pending.append(f"dong ho bi lui {int((saved - now) // 60)} phut khi agent khong chay")
        self._base_utc = max(now, saved)
        self._base_mono = mono()

    def now_utc(self) -> float:
        return self._base_utc + (self._mono() - self._base_mono)

    def _system_offset_min(self) -> int:
        offset = datetime.fromtimestamp(self._wall()).astimezone().utcoffset()
        return int(offset.total_seconds() // 60)

    def offset_min(self) -> int:
        saved = self.cfg.get("utc_offset_min")
        return self._system_offset_min() if saved is None else int(saved)

    def local_now(self) -> datetime:
        zone = timezone(timedelta(minutes=self.offset_min()))
        return datetime.fromtimestamp(self.now_utc(), zone).replace(tzinfo=None)

    def sync(self, server_utc_iso: str, offset_min: int | None) -> None:
        self._base_utc = datetime.fromisoformat(server_utc_iso).timestamp()
        self._base_mono = self._mono()
        if offset_min is not None:
            self.cfg["utc_offset_min"] = int(offset_min)

    def check(self) -> list[str]:
        """Tra ve cac canh bao moi va luu moc gio vao cfg."""
        drift = self._wall() - self.now_utc()
        direction = 0 if abs(drift) <= TOLERANCE_SEC else (1 if drift > 0 else -1)
        if direction and direction != self._flagged_direction:
            word = "toi" if direction > 0 else "lui"
            self._pending.append(f"dong ho bi chinh {word} {int(abs(drift) // 60)} phut")
        self._flagged_direction = direction
        zone_changed = self._system_offset_min() != self.offset_min()
        if zone_changed and not self._zone_flagged:
            self._pending.append("mui gio may tre khac mui gio cua phu huynh")
        self._zone_flagged = zone_changed
        self.cfg["trusted_utc"] = self.now_utc()
        messages, self._pending = self._pending, []
        return messages
