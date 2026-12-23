from dataclasses import dataclass
import hashlib
import json
import os
import subprocess
import time
from typing import Callable, Iterable

EXEMPT_NAMES = {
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
    "cmd.exe",
    "powershell.exe",
    "python.exe",
    "pythonw.exe",
}


@dataclass
class BlockDecision:
    pid: int
    process_name: str
    reason: str
    matched_by: str
    policy_source: str


@dataclass
class BlockActionResult:
    decision: BlockDecision
    terminated: bool


def _norm_exe(name: str) -> str:
    n = (name or "").strip().lower()
    if not n:
        return ""
    return n if n.endswith(".exe") else f"{n}.exe"


def _sha256_file(path: str) -> str:
    try:
        if not path or not os.path.isfile(path):
            return ""
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest().lower()
    except Exception:
        return ""


class AppBlocker:
    def __init__(
        self,
        blocked_names: Iterable[str] | None = None,
        blocked_sha256: Iterable[str] | None = None,
        learned_map: dict[str, list[str]] | None = None,
        allowed_sha256: Iterable[str] | None = None,
        policy_source: str = "Chính sách phụ huynh",
        cooldown_sec: float = 15.0,
    ) -> None:
        self.policy_source = policy_source
        self.cooldown_sec = max(1.0, float(cooldown_sec))
        self._last_notify: dict[str, float] = {}
        self._hash_cache: dict[tuple[int, str], str] = {}
        self.blocked_names: set[str] = set()
        self.blocked_sha256: set[str] = set()
        self.allowed_sha256: set[str] = set()
        self.learned_map: dict[str, set[str]] = {}
        self.update_policy(
            blocked_names=blocked_names or [],
            blocked_sha256=blocked_sha256 or [],
            learned_map=learned_map or {},
            allowed_sha256=allowed_sha256 or [],
            policy_source=policy_source,
        )

    def update_policy(
        self,
        blocked_names: Iterable[str],
        blocked_sha256: Iterable[str],
        learned_map: dict[str, list[str]],
        allowed_sha256: Iterable[str],
        policy_source: str | None = None,
    ) -> None:
        if policy_source:
            self.policy_source = policy_source
        self.blocked_names = {
            _norm_exe(x)
            for x in (blocked_names or [])
            if _norm_exe(x) and _norm_exe(x) not in EXEMPT_NAMES
        }
        self.blocked_sha256 = {str(x).strip().lower() for x in (blocked_sha256 or []) if str(x).strip()}
        self.allowed_sha256 = {str(x).strip().lower() for x in (allowed_sha256 or []) if str(x).strip()}

        cleaned_map: dict[str, set[str]] = {}
        for k, vals in (learned_map or {}).items():
            exe = _norm_exe(str(k))
            if not exe or exe not in self.blocked_names:
                continue
            hs = {str(h).strip().lower() for h in (vals or []) if str(h).strip()}
            if hs:
                cleaned_map[exe] = hs
        self.learned_map = cleaned_map

    def _list_processes(self, need_path: bool = False) -> list[tuple[int, str, str]]:
        if os.name != "nt":
            return []

        if need_path:
            try:
                cmd = (
                    "Get-CimInstance Win32_Process | "
                    "Select-Object ProcessId, Name, ExecutablePath | "
                    "ConvertTo-Json -Compress"
                )
                proc = subprocess.run(
                    ["powershell", "-NoProfile", "-Command", cmd],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                raw = (proc.stdout or "").strip()
                if raw:
                    data = json.loads(raw)
                    if isinstance(data, dict):
                        data = [data]
                    result: list[tuple[int, str, str]] = []
                    for item in data:
                        try:
                            pid = int(item.get("ProcessId") or 0)
                        except (TypeError, ValueError):
                            continue
                        exe = (item.get("Name") or "").strip().lower()
                        path = (item.get("ExecutablePath") or "").strip()
                        if exe and pid > 4 and exe not in EXEMPT_NAMES:
                            result.append((pid, exe, path))
                    if result:
                        return result
            except Exception:
                pass

        try:
            proc = subprocess.run(
                ["tasklist", "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
                timeout=4,
            )
        except Exception:
            return []
        result = []
        for line in proc.stdout.splitlines():
            parts = [p.strip('"') for p in line.split('","')]
            if len(parts) < 2:
                continue
            exe = parts[0].strip().lower()
            try:
                pid = int(parts[1].strip())
            except ValueError:
                continue
            if exe and pid > 4 and exe not in EXEMPT_NAMES:
                result.append((pid, exe, ""))
        return result

    def _kill_pid(self, pid: int) -> bool:
        if os.name != "nt":
            return False
        try:
            res = subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(pid)],
                capture_output=True,
                text=True,
                timeout=3,
            )
            return res.returncode == 0
        except Exception:
            return False

    def enforce_once(
        self,
        notify_callback: Callable[[BlockDecision, bool], None] | None = None,
    ) -> list[BlockActionResult]:
        learned_hashes = {h for hs in self.learned_map.values() for h in hs}
        if not self.blocked_names and not self.blocked_sha256 and not learned_hashes:
            return []

        need_path = bool(self.blocked_sha256 or learned_hashes)
        procs = self._list_processes(need_path=need_path)
        alive_keys = {(pid, path) for pid, _, path in procs if path}
        if len(self._hash_cache) > 512:
            self._hash_cache = {k: v for k, v in self._hash_cache.items() if k in alive_keys}

        now = time.monotonic()
        results: list[BlockActionResult] = []
        for pid, exe, exe_path in procs:
            matched_by = ""
            if exe in self.blocked_names:
                matched_by = "name"
            if not matched_by and need_path and exe_path:
                cache_key = (pid, exe_path)
                digest = self._hash_cache.get(cache_key)
                if digest is None:
                    digest = _sha256_file(exe_path)
                    self._hash_cache[cache_key] = digest
                if digest and digest not in self.allowed_sha256:
                    if digest in self.blocked_sha256:
                        matched_by = "sha256"
                    elif digest in learned_hashes:
                        matched_by = "learned_sha256"
            if not matched_by:
                continue

            terminated = self._kill_pid(pid)
            decision = BlockDecision(
                pid=pid,
                process_name=exe,
                reason="Ứng dụng nằm trong danh sách chặn của phụ huynh",
                matched_by=matched_by,
                policy_source=self.policy_source,
            )
            results.append(BlockActionResult(decision=decision, terminated=terminated))

            if notify_callback and (now - self._last_notify.get(exe, 0.0) >= self.cooldown_sec):
                self._last_notify[exe] = now
                try:
                    notify_callback(decision, terminated)
                except Exception:
                    pass
        return results