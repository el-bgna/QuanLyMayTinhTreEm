from dataclasses import dataclass
import ctypes
import hashlib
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
    original_name: str = ""


@dataclass
class BlockActionResult:
    decision: BlockDecision
    terminated: bool


def _norm_exe(name: str) -> str:
    n = (name or "").strip().lower()
    if not n:
        return ""
    return n if n.endswith(".exe") else f"{n}.exe"


def _known_paths(exe: str) -> list[str]:
    windir = os.environ.get("WINDIR", r"C:\Windows")
    paths = [os.path.join(windir, folder, exe) for folder in ("System32", "SysWOW64", "")]
    if os.name == "nt":
        import winreg

        key_name = r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths" + "\\" + exe
        for flag in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_name, 0, winreg.KEY_READ | flag) as key:
                    paths.append(os.path.expandvars(str(winreg.QueryValueEx(key, "")[0]).strip('"')))
            except OSError:
                pass
    return paths


def _process_path(pid: int) -> str:
    if os.name != "nt":
        return ""
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    handle = kernel32.OpenProcess(0x1000, False, pid)
    if not handle:
        return ""
    try:
        buffer = ctypes.create_unicode_buffer(32768)
        size = wintypes.DWORD(len(buffer))
        found = kernel32.QueryFullProcessImageNameW(handle, 0, buffer, ctypes.byref(size))
        return buffer.value if found else ""
    finally:
        kernel32.CloseHandle(handle)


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
        allowed_names: Iterable[str] = (),
        policy_source: str = "Chính sách phụ huynh",
        cooldown_sec: float = 15.0,
    ) -> None:
        self.policy_source = policy_source
        self.cooldown_sec = max(1.0, float(cooldown_sec))
        self._last_notify: dict[str, float] = {}
        self._hash_cache: dict[tuple[str, int, int], str] = {}
        self._known_scan: dict[str, float] = {}
        self.blocked_names: set[str] = set()
        self.blocked_sha256: set[str] = set()
        self.allowed_sha256: set[str] = set()
        self.learned_map: dict[str, set[str]] = {}
        self.update_policy(
            blocked_names=blocked_names or [],
            blocked_sha256=blocked_sha256 or [],
            learned_map=learned_map or {},
            allowed_sha256=allowed_sha256 or [],
            allowed_names=allowed_names,
            policy_source=policy_source,
        )

    def update_policy(
        self,
        blocked_names: Iterable[str],
        blocked_sha256: Iterable[str],
        learned_map: dict[str, list[str]],
        allowed_sha256: Iterable[str],
        policy_source: str | None = None,
        allowed_names: Iterable[str] = (),
    ) -> None:
        if policy_source:
            self.policy_source = policy_source
        self.blocked_names = {
            _norm_exe(x)
            for x in (blocked_names or [])
            if _norm_exe(x) and _norm_exe(x) not in EXEMPT_NAMES
        }
        # Danh sach cho phep thang chan theo ten; chan theo ma bam (chong doi ten) van giu
        self.blocked_names -= {_norm_exe(x) for x in (allowed_names or [])}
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
        for exe, hashes in self.learned_map.items():
            if exe in self.blocked_names:
                cleaned_map.setdefault(exe, set()).update(hashes)
        self.learned_map = cleaned_map

    def _hash_of(self, path: str) -> str:
        try:
            info = os.stat(path)
        except OSError:
            return ""
        key = (path, info.st_mtime_ns, info.st_size)
        digest = self._hash_cache.get(key)
        if digest is None:
            digest = _sha256_file(path)
            self._hash_cache[key] = digest
        return digest

    def _learn(self, exe: str, path: str) -> None:
        digest = self._hash_of(path) if path else ""
        if digest:
            self.learned_map.setdefault(exe, set()).add(digest)

    def learn_known_files(self) -> None:
        now = time.monotonic()
        for exe in self.blocked_names:
            recent = exe in self._known_scan and now - self._known_scan[exe] < 300.0
            if recent:
                continue
            self._known_scan[exe] = now
            for path in _known_paths(exe):
                self._learn(exe, path)

    def learned_as_lists(self) -> dict[str, list[str]]:
        return {exe: sorted(hashes) for exe, hashes in sorted(self.learned_map.items()) if hashes}

    def _original_of(self, digest: str) -> str:
        for exe, hashes in self.learned_map.items():
            if digest in hashes:
                return exe
        return ""

    def _list_processes(self, need_path: bool = False) -> list[tuple[int, str, str]]:
        if os.name != "nt":
            return []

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
                result.append((pid, exe, _process_path(pid) if need_path else ""))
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
        if not self.blocked_names and not self.blocked_sha256:
            return []

        self.learn_known_files()
        procs = self._list_processes(need_path=True)
        for _, exe, exe_path in procs:
            if exe in self.blocked_names:
                self._learn(exe, exe_path)
        learned_hashes = {h for hs in self.learned_map.values() for h in hs}
        if len(self._hash_cache) > 2048:
            self._hash_cache.clear()

        now = time.monotonic()
        results: list[BlockActionResult] = []
        for pid, exe, exe_path in procs:
            matched_by = ""
            original = ""
            if exe in self.blocked_names:
                matched_by = "name"
            if not matched_by and exe_path:
                digest = self._hash_of(exe_path)
                if digest and digest not in self.allowed_sha256:
                    if digest in self.blocked_sha256:
                        matched_by = "sha256"
                    elif digest in learned_hashes:
                        matched_by = "learned_sha256"
                        original = self._original_of(digest)
            if not matched_by:
                continue

            terminated = self._kill_pid(pid)
            decision = BlockDecision(
                pid=pid,
                process_name=exe,
                reason="Ứng dụng nằm trong danh sách chặn của phụ huynh",
                matched_by=matched_by,
                policy_source=self.policy_source,
                original_name=original,
            )
            results.append(BlockActionResult(decision=decision, terminated=terminated))

            if notify_callback and (now - self._last_notify.get(exe, 0.0) >= self.cooldown_sec):
                self._last_notify[exe] = now
                try:
                    notify_callback(decision, terminated)
                except Exception:
                    pass
        return results