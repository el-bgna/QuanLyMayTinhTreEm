from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import csv
import io
import subprocess
import threading
from typing import Any

try:
    import psutil  # type: ignore
except ImportError:  # pragma: no cover
    psutil = None


PROTECTED_PROCESSES: set[str] = {
    "system",
    "idle",
    "system idle process",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "explorer.exe",
    "dwm.exe",
    "fontdrvhost.exe",
    "conhost.exe",
}


@dataclass
class ProcessHit:
    pid: int
    name: str
    action: str  # "would_kill" | "killed" | "skipped_protected" | "error"
    detail: str = ""


@dataclass
class ProcessGuardStatus:
    blocked_processes: list[str]
    dry_run: bool
    matched_count: int
    killed_count: int
    checked_at_utc: str
    hits: list[ProcessHit] = field(default_factory=list)


def _normalize_process_list(items: Any) -> list[str]:
    if not isinstance(items, (list, tuple, set)):
        return []
    result: list[str] = []
    seen: set[str] = set()
    for raw in items:
        name = str(raw or "").strip().lower()
        if name and name not in seen:
            seen.add(name)
            result.append(name)
    return result


class ProcessGuard:
    def __init__(
        self,
        blocked_processes: list[str] | None = None,
        dry_run: bool = True,
    ) -> None:
        self._lock = threading.Lock()
        self._blocked_processes: list[str] = _normalize_process_list(blocked_processes)
        self._dry_run: bool = bool(dry_run)
        self._last_status: ProcessGuardStatus | None = None

    def update_policy(self, policy_or_processes: Any) -> list[str]:
        with self._lock:
            if isinstance(policy_or_processes, dict):
                raw_list = policy_or_processes.get("blocked_processes", [])
            elif policy_or_processes is not None and hasattr(policy_or_processes, "blocked_processes"):
                raw_list = getattr(policy_or_processes, "blocked_processes", [])
            else:
                raw_list = policy_or_processes

            self._blocked_processes = _normalize_process_list(raw_list)
            return list(self._blocked_processes)

    def set_dry_run(self, dry_run: bool) -> None:
        with self._lock:
            self._dry_run = bool(dry_run)

    def get_blocked_processes(self) -> list[str]:
        with self._lock:
            return list(self._blocked_processes)

    def _list_running_processes(self) -> list[tuple[int, str]]:
        if psutil is not None:
            processes: list[tuple[int, str]] = []
            for proc in psutil.process_iter(attrs=["pid", "name"]):
                try:
                    pid = int(proc.info["pid"])
                    name = str(proc.info.get("name") or "").strip().lower()
                    if pid > 0 and name:
                        processes.append((pid, name))
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, ValueError, TypeError):
                    continue
            return processes

        return self._list_processes_via_tasklist()

    def _list_processes_via_tasklist(self) -> list[tuple[int, str]]:
        try:
            completed = subprocess.run(
                ["tasklist", "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
                check=False,
            )
        except Exception:
            return []

        if completed.returncode != 0 or not completed.stdout:
            return []

        processes: list[tuple[int, str]] = []
        reader = csv.reader(io.StringIO(completed.stdout))
        for row in reader:
            if len(row) < 2:
                continue
            name = str(row[0] or "").strip().lower()
            pid_raw = str(row[1] or "").strip().replace(",", "").replace(" ", "")
            if not name or not pid_raw.isdigit():
                continue
            pid = int(pid_raw)
            if pid > 0:
                processes.append((pid, name))
        return processes

    def _terminate_pid(self, pid: int, name: str) -> tuple[bool, str]:
        if psutil is not None:
            try:
                proc = psutil.Process(pid)
                proc.terminate()
                _, alive = psutil.wait_procs([proc], timeout=2)
                if alive:
                    proc.kill()
                return True, "terminated via psutil"
            except psutil.NoSuchProcess:
                return True, "already exited"
            except psutil.AccessDenied as exc:
                return False, f"access denied: {exc}"
            except Exception as exc:
                return False, f"psutil error: {exc}"

        try:
            completed = subprocess.run(
                ["taskkill", "/F", "/PID", str(pid)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
                check=False,
            )
            if completed.returncode == 0:
                return True, "terminated via taskkill"
            err = (completed.stderr or completed.stdout or "").strip()
            return False, f"taskkill failed: {err}"
        except Exception as exc:
            return False, f"taskkill exception: {exc}"

    def scan_and_enforce(self, dry_run: bool | None = None) -> ProcessGuardStatus:
        with self._lock:
            blocked_set = set(self._blocked_processes)
            blocked_snapshot = list(self._blocked_processes)
            effective_dry_run = self._dry_run if dry_run is None else bool(dry_run)

        checked_at = datetime.now(timezone.utc).isoformat()
        hits: list[ProcessHit] = []
        matched_count = 0
        killed_count = 0

        if blocked_set:
            running = self._list_running_processes()
            for pid, name in running:
                if name not in blocked_set:
                    continue

                matched_count += 1

                if name in PROTECTED_PROCESSES:
                    hits.append(
                        ProcessHit(
                            pid=pid,
                            name=name,
                            action="skipped_protected",
                            detail="Protected system process",
                        )
                    )
                    continue

                if effective_dry_run:
                    hits.append(
                        ProcessHit(
                            pid=pid,
                            name=name,
                            action="would_kill",
                            detail="Dry-run mode enabled",
                        )
                    )
                    continue

                ok, detail = self._terminate_pid(pid, name)
                if ok:
                    killed_count += 1
                    hits.append(
                        ProcessHit(
                            pid=pid,
                            name=name,
                            action="killed",
                            detail=detail,
                        )
                    )
                else:
                    hits.append(
                        ProcessHit(
                            pid=pid,
                            name=name,
                            action="error",
                            detail=detail,
                        )
                    )

        status = ProcessGuardStatus(
            blocked_processes=blocked_snapshot,
            dry_run=effective_dry_run,
            matched_count=matched_count,
            killed_count=killed_count,
            checked_at_utc=checked_at,
            hits=hits,
        )
        with self._lock:
            self._last_status = status
        return status

    def to_telemetry_dict(self) -> dict[str, Any]:
        with self._lock:
            st = self._last_status
            blocked_snapshot = list(self._blocked_processes)
            dry_run_snapshot = self._dry_run

        if st is None:
            return {
                "blocked_processes": blocked_snapshot,
                "dry_run": dry_run_snapshot,
                "matched_count": 0,
                "killed_count": 0,
                "checked_at_utc": None,
                "hits": [],
            }

        return {
            "blocked_processes": list(st.blocked_processes),
            "dry_run": st.dry_run,
            "matched_count": st.matched_count,
            "killed_count": st.killed_count,
            "checked_at_utc": st.checked_at_utc,
            "hits": [
                {
                    "pid": h.pid,
                    "name": h.name,
                    "action": h.action,
                    "detail": h.detail,
                }
                for h in st.hits
            ],
        }