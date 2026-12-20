from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
import time
from typing import Iterable, Mapping

import psutil

DEFAULT_EXEMPT_PROCESSES = {
    "system",
    "idle",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "explorer.exe",
    "dwm.exe",
    "fontdrvhost.exe",
    "conhost.exe",
    "python.exe",
    "pythonw.exe",
}

DEFAULT_EXEMPT_PATH_PREFIXES = (
    r"c:\windows\system32\dialer.exe",
    r"c:\windows\system32\msinfo32.exe",
)


@dataclass(frozen=True)
class BlockDecision:
    pid: int
    process_name: str
    exe_path: str
    sha256: str
    matched_by: str  # "sha256" | "learned_sha256" | "name"
    reason: str
    policy_source: str


@dataclass(frozen=True)
class BlockActionResult:
    decision: BlockDecision
    terminated: bool
    error: str | None = None
    learned_hash: bool = False


class AppBlocker:
    def __init__(
        self,
        blocked_names: Iterable[str] = (),
        blocked_sha256: Iterable[str] = (),
        learned_sha256: Iterable[str] = (),
        learned_map: Mapping[str, Iterable[str]] | None = None,
        allowed_sha256: Iterable[str] = (),
        exempt_names: Iterable[str] = (),
        policy_source: str = "Chính sách phụ huynh",
        cooldown_sec: float = 5.0,
    ) -> None:
        self.blocked_names = {n.strip().lower() for n in blocked_names if n and n.strip()}
        self.blocked_sha256 = {h.strip().lower() for h in blocked_sha256 if h and h.strip()}
        self.allowed_sha256 = {h.strip().lower() for h in allowed_sha256 if h and h.strip()}
        self.exempt_names = DEFAULT_EXEMPT_PROCESSES | {
            n.strip().lower() for n in exempt_names if n and n.strip()
        }
        self.policy_source = policy_source
        self.cooldown_sec = max(1.0, float(cooldown_sec))

        self.learned_map: dict[str, set[str]] = {}
        self.set_learned_map(learned_map or {}, legacy_hashes=learned_sha256)
        self.learned_sha256 = self._rebuild_learned_sha256()

        self._hash_cache: dict[str, tuple[int, int, str]] = {}
        self._last_notified: dict[str, float] = {}

    def _rebuild_learned_sha256(self) -> set[str]:
        merged: set[str] = set()
        for hashes in self.learned_map.values():
            merged.update(hashes)
        return merged

    def learned_map_dict(self) -> dict[str, list[str]]:
        return {k: sorted(v) for k, v in sorted(self.learned_map.items()) if v}

    def learned_hashes(self) -> list[str]:
        return sorted(self.learned_sha256)

    def set_learned_map(
        self,
        learned_map: Mapping[str, Iterable[str]],
        legacy_hashes: Iterable[str] = (),
    ) -> None:
        cleaned: dict[str, set[str]] = {}
        for raw_name, raw_hashes in (learned_map or {}).items():
            name_key = str(raw_name or "").strip().lower()
            if not name_key:
                continue
            hs = {str(h or "").strip().lower() for h in (raw_hashes or ()) if str(h or "").strip()}
            if hs:
                cleaned[name_key] = hs

        legacy = {str(h or "").strip().lower() for h in (legacy_hashes or ()) if str(h or "").strip()}
        if legacy and not cleaned and self.blocked_names:
            for name_key in self.blocked_names:
                cleaned[name_key] = set(legacy)

        self.learned_map = cleaned
        self.learned_sha256 = self._rebuild_learned_sha256()

    def set_learned_hashes(self, hashes: Iterable[str]) -> None:
        self.set_learned_map(self.learned_map_dict(), legacy_hashes=hashes)

    def sync_learned_with_blocked_names(self, blocked_names: Iterable[str]) -> bool:
        allowed_names = {n.strip().lower() for n in blocked_names if n and n.strip()}
        before = self.learned_map_dict()
        self.learned_map = {
            k: v for k, v in self.learned_map.items() if k in allowed_names and v
        }
        self.learned_sha256 = self._rebuild_learned_sha256()
        return self.learned_map_dict() != before

    def update_policy(
        self,
        blocked_names: Iterable[str] | None = None,
        blocked_sha256: Iterable[str] | None = None,
        learned_sha256: Iterable[str] | None = None,
        learned_map: Mapping[str, Iterable[str]] | None = None,
        allowed_sha256: Iterable[str] | None = None,
        policy_source: str | None = None,
    ) -> None:
        if blocked_names is not None:
            self.blocked_names = {n.strip().lower() for n in blocked_names if n and n.strip()}
        if blocked_sha256 is not None:
            self.blocked_sha256 = {h.strip().lower() for h in blocked_sha256 if h and h.strip()}
        if learned_map is not None:
            self.set_learned_map(learned_map, legacy_hashes=learned_sha256 or ())
        elif learned_sha256 is not None:
            self.set_learned_hashes(learned_sha256)
        if allowed_sha256 is not None:
            self.allowed_sha256 = {h.strip().lower() for h in allowed_sha256 if h and h.strip()}
        if policy_source:
            self.policy_source = policy_source
        self.sync_learned_with_blocked_names(self.blocked_names)

    @staticmethod
    def compute_file_sha256(path: str, chunk_size: int = 262144) -> str:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while True:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest().lower()

    def get_cached_sha256(self, exe_path: str) -> str:
        if not exe_path:
            return ""
        norm = os.path.normpath(exe_path).lower()
        try:
            st = os.stat(exe_path)
        except OSError:
            return ""
        meta = (st.st_size, st.st_mtime_ns)
        cached = self._hash_cache.get(norm)
        if cached and cached[0] == meta[0] and cached[1] == meta[1]:
            return cached[2]
        try:
            digest = self.compute_file_sha256(exe_path)
        except OSError:
            return ""
        self._hash_cache[norm] = (meta[0], meta[1], digest)
        return digest

    def _is_exempt(self, name_lower: str, exe_lower: str, sha256_hex: str) -> bool:
        if name_lower in self.exempt_names:
            return True
        if exe_lower in DEFAULT_EXEMPT_PATH_PREFIXES:
            return True
        if sha256_hex and sha256_hex in self.allowed_sha256:
            return True
        return False

    def evaluate_process(self, proc: psutil.Process) -> BlockDecision | None:
        try:
            pid = int(proc.pid)
            if pid <= 4:
                return None
            name = (proc.name() or "").strip()
            name_lower = name.lower()
            try:
                exe_path = (proc.exe() or "").strip()
            except (psutil.AccessDenied, psutil.ZombieProcess, OSError):
                exe_path = ""
            exe_lower = os.path.normpath(exe_path).lower() if exe_path else ""

            name_matched = bool(name_lower and name_lower in self.blocked_names)
            need_hash = bool(
                self.blocked_sha256
                or self.learned_sha256
                or self.allowed_sha256
                or name_matched
            )
            sha256_hex = self.get_cached_sha256(exe_path) if (exe_path and need_hash) else ""

            if self._is_exempt(name_lower, exe_lower, sha256_hex):
                return None

            if sha256_hex and sha256_hex in self.blocked_sha256:
                return BlockDecision(
                    pid=pid,
                    process_name=name or "unknown",
                    exe_path=exe_path,
                    sha256=sha256_hex,
                    matched_by="sha256",
                    reason=f"Khớp mã băm SHA-256 bị chặn ({sha256_hex[:12]}...)",
                    policy_source=self.policy_source,
                )

            if sha256_hex and sha256_hex in self.learned_sha256:
                return BlockDecision(
                    pid=pid,
                    process_name=name or "unknown",
                    exe_path=exe_path,
                    sha256=sha256_hex,
                    matched_by="learned_sha256",
                    reason=f"Khớp mã băm đã học từ tên bị chặn ({sha256_hex[:12]}...)",
                    policy_source=self.policy_source,
                )

            if name_matched:
                return BlockDecision(
                    pid=pid,
                    process_name=name,
                    exe_path=exe_path,
                    sha256=sha256_hex,
                    matched_by="name",
                    reason=f"Tên tiến trình '{name}' nằm trong danh sách chặn",
                    policy_source=self.policy_source,
                )
            return None
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            return None

    def _should_notify(self, decision: BlockDecision) -> bool:
        key = decision.sha256 or decision.process_name.lower() or str(decision.pid)
        now = time.monotonic()
        last = self._last_notified.get(key, 0.0)
        if now - last < self.cooldown_sec:
            return False
        self._last_notified[key] = now
        return True

    def enforce_once(self, notify_callback=None) -> list[BlockActionResult]:
        results: list[BlockActionResult] = []
        current_pid = os.getpid()

        for proc in psutil.process_iter(attrs=["pid", "name"]):
            if int(proc.pid) == current_pid:
                continue
            decision = self.evaluate_process(proc)
            if not decision:
                continue

            terminated = False
            err_msg: str | None = None
            try:
                proc.terminate()
                proc.wait(timeout=2.0)
                terminated = True
            except psutil.NoSuchProcess:
                terminated = True
            except (psutil.AccessDenied, psutil.TimeoutExpired, OSError) as exc:
                err_msg = str(exc)

            learned_now = False
            if decision.matched_by == "name" and decision.sha256:
                key_name = (decision.process_name or "").strip().lower()
                if key_name:
                    bucket = self.learned_map.setdefault(key_name, set())
                    if decision.sha256 not in bucket:
                        bucket.add(decision.sha256)
                        learned_now = True
                    self.learned_sha256 = self._rebuild_learned_sha256()

            if notify_callback and self._should_notify(decision):
                try:
                    notify_callback(decision, terminated)
                except Exception:
                    pass

            results.append(
                BlockActionResult(
                    decision=decision,
                    terminated=terminated,
                    error=err_msg,
                    learned_hash=learned_now,
                )
            )
        return results

    def collect_running_app_inventory(self, max_items: int = 200) -> list[dict]:
        items: list[dict] = []
        seen_hash: set[str] = set()
        for proc in psutil.process_iter(attrs=["pid", "name"]):
            try:
                if int(proc.pid) <= 4:
                    continue
                name = (proc.name() or "").strip()
                if not name or name.lower() in self.exempt_names:
                    continue
                exe_path = (proc.exe() or "").strip()
                if not exe_path:
                    continue
                sha256_hex = self.get_cached_sha256(exe_path)
                if not sha256_hex or sha256_hex in seen_hash:
                    continue
                seen_hash.add(sha256_hex)
                items.append({
                    "app_name": name,
                    "exe_path": exe_path,
                    "sha256": sha256_hex,
                })
                if len(items) >= max_items:
                    break
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
                continue
        return items