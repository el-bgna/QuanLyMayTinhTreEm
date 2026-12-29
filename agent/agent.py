import argparse
import atexit
import ctypes
from datetime import datetime, timezone
import hashlib
import hmac
import ipaddress
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import platform
import re
import socket
import socketserver
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid

from app_blocker import AppBlocker
from block_notice import BlockNotifier, start_sinkhole
from usage_tracker import UsageTracker
import secure_link
from dns_proxy import LocalDNSProxy
from categorizer import DomainCategorizer, is_always_allowed
from tray_launcher import start_tray_watchdog
from trusted_clock import TrustedClock

try:
    import websocket
except ImportError:
    websocket = None

try:
    import winreg
except ImportError:
    winreg = None

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"  # trình cài đặt tạo thư mục này với ACL chỉ SYSTEM/Administrators
CONFIG_PATH = (DATA_DIR if DATA_DIR.is_dir() else BASE_DIR) / "config.json"
DNS_BACKUP_PATH = BASE_DIR / f"dns_backup_{os.getpid()}.json"
HOSTS_PATH = Path(r"C:\Windows\System32\drivers\etc\hosts")
HOSTS_MARKER_START = "# >>> OGK-AGENT BLOCK START >>>"
HOSTS_MARKER_END = "# <<< OGK-AGENT BLOCK END <<<"
DEFAULT_TIMEUP_APPS = ["chrome.exe", "msedge.exe", "cockcoc.exe", "firefox.exe", "notepad.exe"]
IDLE_LIMIT_SEC = 300.0
FIREWALL_RULE_NAME = "OGK-AGENT-BLOCK"
WARN_THRESHOLDS_SEC = (600, 300, 60)
GRACE_PERIOD_SEC = 60.0
NOTICE_BEFORE_LOCK_SEC = 3.0
LOCK_COOLDOWN_SEC = 10.0
MAX_EVENTS_PER_BATCH = 50
LOCAL_TOKEN_NAME = "local_token"
SERVICE_MODE = False  # agent_service.py đặt thành True
TRAY_STALE_SEC = 10
STRICT_HMAC = os.getenv("OGK_STRICT_HMAC", "false").lower() == "true"

_DNS_RESTORE_LOCK = threading.Lock()
_DNS_RESTORED_ONCE = False
_LAST_POPUP_AT: dict[str, float] = {}
_LAST_HOSTS_SIGNATURE: tuple[str, ...] | None = None
_IP_RESOLVER = None
_FIREWALL_LOCK = threading.Lock()
FIREWALL_REFRESH_SEC = 300
FIREWALL_RETRY_SEC = 30
_CONFIG_SAVE_LOCK = threading.Lock()


class LASTINPUTINFO(ctypes.Structure):
    _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint)]


def safe_log(msg: str) -> None:
    try:
        sys.stdout.write(msg + "\n")
        sys.stdout.flush()
    except Exception:
        pass


def get_idle_seconds() -> float:
    if os.name != "nt":
        return 0.0
    try:
        info = LASTINPUTINFO()
        info.cbSize = ctypes.sizeof(LASTINPUTINFO)
        if not ctypes.windll.user32.GetLastInputInfo(ctypes.byref(info)):
            return 0.0
        tick_now = ctypes.windll.kernel32.GetTickCount64()
        elapsed_ms = (tick_now - info.dwTime) & 0xFFFFFFFF
        return elapsed_ms / 1000.0
    except Exception:
        return 0.0


def console_session_id() -> int:
    return ctypes.windll.kernel32.WTSGetActiveConsoleSessionId()


def console_has_user() -> bool:
    """True nếu phiên đang hiển thị có người đăng nhập (dùng khi chạy dạng service)."""
    buf, size = ctypes.c_void_p(), ctypes.c_ulong()
    wts = ctypes.windll.wtsapi32
    if not wts.WTSQuerySessionInformationW(None, console_session_id(), 5, ctypes.byref(buf), ctypes.byref(size)):
        return True
    try:
        return bool(ctypes.wstring_at(buf))
    finally:
        wts.WTSFreeMemory(buf)


def service_idle_seconds(state_ref: dict) -> float:
    """Service không đọc được chuột/phím, nên dùng số do tray gửi về."""
    if not console_has_user():
        return float("inf")
    report = state_ref.get("tray_idle")
    if report:
        idle, session_id, at = report
        if session_id == console_session_id() and time.monotonic() - at <= TRAY_STALE_SEC:
            return idle
    return 0.0  # tray bị tắt thì vẫn tính giờ


def foreground_app(state_ref: dict) -> str:
    report = state_ref.get("tray_app")
    if not report:
        return ""
    app, session_id, at = report
    fresh: bool = time.monotonic() - at <= TRAY_STALE_SEC
    on_console: bool = not SERVICE_MODE or session_id == console_session_id()
    return app if fresh and on_console else ""


def console_user_is_admin() -> bool | None:
    """Tài khoản đang dùng máy có thuộc nhóm Administrators không. None nếu không xác định được."""
    if os.name != "nt" or not SERVICE_MODE or not console_has_user():
        return None
    try:
        import win32security
        import win32ts

        token = win32ts.WTSQueryUserToken(console_session_id())
        elevation_type = win32security.GetTokenInformation(token, win32security.TokenElevationType)
        if elevation_type != 1:  # 1 = TokenElevationTypeDefault
            return True  # UAC tách token: đây là tài khoản quản trị
        admin_sid = win32security.CreateWellKnownSid(win32security.WinBuiltinAdministratorsSid)
        check_token = win32security.DuplicateToken(token, win32security.SecurityIdentification)
        return bool(win32security.CheckTokenMembership(check_token, admin_sid))
    except Exception as exc:
        safe_log(f"[agent] Khong kiem tra duoc quyen tai khoan: {exc}")
        return None


def session_is_locked() -> bool:
    """F1: True khi man hinh console dang khoa (Win+L), de ngung tinh gio ngay."""
    if os.name != "nt":
        return False
    try:
        wts = ctypes.windll.wtsapi32
        buf, size = ctypes.c_void_p(), ctypes.c_ulong()
        # 25 = WTSSessionInfoEx; SessionFlags o offset 16, 0 = dang khoa
        if not wts.WTSQuerySessionInformationW(None, console_session_id(), 25, ctypes.byref(buf), ctypes.byref(size)):
            return False
        try:
            return size.value >= 20 and ctypes.c_long.from_address(buf.value + 16).value == 0
        finally:
            wts.WTSFreeMemory(buf)
    except Exception as exc:
        safe_log(f"[agent] Khong doc duoc trang thai khoa: {exc}")
        return False


def lock_screen() -> None:
    try:
        if SERVICE_MODE:
            ctypes.windll.wtsapi32.WTSDisconnectSession(None, console_session_id(), False)
        else:
            subprocess.run(["rundll32.exe", "user32.dll,LockWorkStation"], timeout=4)
    except Exception as exc:
        safe_log(f"[agent] Khong khoa duoc man hinh: {exc}")


CLOCK: TrustedClock | None = None


def local_now() -> datetime:
    return CLOCK.local_now() if CLOCK else datetime.now()


def utcnow_iso() -> str:
    if CLOCK:
        return datetime.fromtimestamp(CLOCK.now_utc(), timezone.utc).isoformat()
    return datetime.now(timezone.utc).isoformat()


def is_allowed_by_schedule(schedule_7x48, now_dt=None):
    if not isinstance(schedule_7x48, dict) or not schedule_7x48:
        return True
    dt = now_dt or local_now()
    slots = schedule_7x48.get(str(dt.weekday()))
    if not isinstance(slots, list) or len(slots) != 48:
        return True
    slot_idx = dt.hour * 2 + (1 if dt.minute >= 30 else 0)
    return bool(slots[slot_idx])


def seconds_to_next_slot(now_dt: datetime) -> float:
    passed: float = (now_dt.minute % 30) * 60 + now_dt.second + now_dt.microsecond / 1_000_000
    return 1800.0 - passed


def next_tick_delay(interval: float, lock_due_in: float | None, slot_due_in: float) -> float:
    delay: float = max(2.0, interval)
    if lock_due_in is not None:
        delay = min(delay, lock_due_in)
    delay = min(delay, slot_due_in)
    return max(0.1, delay + 0.05)


def wait_for_next_tick(wake: threading.Event, stop_event: threading.Event | None, delay: float) -> None:
    deadline: float = time.monotonic() + delay
    left: float = delay
    while left > 0:
        stopping: bool = bool(stop_event and stop_event.is_set())
        if stopping or wake.wait(min(0.2, left)):
            break
        left = deadline - time.monotonic()
    wake.clear()


def today_str() -> str:
    return local_now().strftime("%Y-%m-%d")


CATEGORIZER = DomainCategorizer()


def category_blocked_domains(enabled: bool) -> list[str]:
    """Ten mien bi chan theo phan loai, gui cho extension."""
    return [d for d in CATEGORIZER.table if CATEGORIZER.is_blocked(d, enabled)]


def load_config() -> dict:
    if CONFIG_PATH.exists():
        try:
            return json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {}


def save_config(cfg: dict) -> None:
    with _CONFIG_SAVE_LOCK:
        raw = json.dumps(cfg, indent=2, ensure_ascii=False)
        tmp_path = CONFIG_PATH.with_suffix(f".{os.getpid()}.{threading.get_ident()}.tmp")
        try:
            tmp_path.write_text(raw, encoding="utf-8")
            os.replace(tmp_path, CONFIG_PATH)
        except Exception:
            try:
                tmp_path.unlink(missing_ok=True)
            except Exception:
                pass
            try:
                CONFIG_PATH.write_text(raw, encoding="utf-8")
            except Exception:
                pass


def cleanup_stale_dns_backups() -> None:
    for p in BASE_DIR.glob("dns_backup_*.json"):
        if p == DNS_BACKUP_PATH:
            continue
        # Lần chạy trước bị tắt ngang: khôi phục DNS rồi mới xóa file backup
        _restore_dns_from(p)


def _run_ps(cmd: str, timeout: int = 8) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", cmd],
        capture_output=True, text=True, timeout=timeout,
    )


def _dns_selftest(host: str = "127.0.0.1", port: int = 53) -> bool:
    pkt = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
    for _ in range(3):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(3.0)  # proxy can toi 1.6s khi DNS phia tren cham
                s.sendto(pkt, (host, port))
                data, _ = s.recvfrom(512)
                if len(data) >= 12:
                    return True
        except Exception:
            time.sleep(0.25)
    return False


def discover_system_dns_upstreams() -> list[tuple[str, int]]:
    upstreams: list[tuple[str, int]] = []
    if os.name != "nt":
        return upstreams
    try:
        proc = _run_ps("Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object {$_.ServerAddresses.Count -gt 0} | Select-Object -ExpandProperty ServerAddresses")
        for line in proc.stdout.splitlines():
            ip = line.strip()
            if ip and ip not in ("127.0.0.1", "0.0.0.0") and (ip, 53) not in upstreams:
                upstreams.append((ip, 53))
    except Exception:
        pass
    return upstreams


def apply_system_dns_capture(listen_ip: str = "127.0.0.1") -> bool:
    if os.name != "nt":
        return False
    try:
        ps_get = (
            "$gw = Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Select-Object -ExpandProperty InterfaceIndex -Unique; "
            "$nics = Get-NetAdapter | Where-Object {$_.Status -eq 'Up' -and $gw -contains $_.ifIndex}; "
            "$nics | ForEach-Object { $dns = (Get-DnsClientServerAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4).ServerAddresses; "
            "[PSCustomObject]@{Alias=$_.Name; Index=$_.ifIndex; Dns=$dns} } | ConvertTo-Json -Compress"
        )
        proc = _run_ps(ps_get)
        raw = proc.stdout.strip()
        if not raw:
            return False
        items = json.loads(raw)
        if isinstance(items, dict):
            items = [items]
        backup: dict[str, list[str]] = {}
        changed_aliases: list[str] = []
        for item in items:
            alias = str(item.get("Alias") or "").strip()
            idx = item.get("Index")
            if not alias or idx is None:
                continue
            cur_dns = item.get("Dns") or []
            if isinstance(cur_dns, str):
                cur_dns = [cur_dns]
            old_servers = [str(s).strip() for s in cur_dns if str(s).strip() and str(s).strip() != listen_ip]
            # Ghi backup TRƯỚC khi đổi DNS; danh sách rỗng = khi khôi phục thì reset về DHCP
            backup[alias] = old_servers
            DNS_BACKUP_PATH.write_text(json.dumps(backup, indent=2, ensure_ascii=False), encoding="utf-8")
            res = _run_ps(
                f"Set-DnsClientServerAddress -InterfaceIndex {int(idx)} -ServerAddresses '{listen_ip}' -ErrorAction Stop; "
                # Trỏ DNS IPv6 về ::1 để máy không đi vòng qua DNS IPv6 của router
                f"Set-DnsClientServerAddress -InterfaceIndex {int(idx)} -ServerAddresses '::1' -ErrorAction SilentlyContinue; "
                "exit 0"
            )
            if res.returncode == 0:
                changed_aliases.append(alias)
        if not changed_aliases:
            return False
        subprocess.run(["ipconfig", "/flushdns"], capture_output=True, text=True, timeout=6)
        return True
    except Exception:
        return False


def restore_system_dns() -> None:
    if os.name != "nt":
        return
    with _DNS_RESTORE_LOCK:
        global _DNS_RESTORED_ONCE
        if _DNS_RESTORED_ONCE:
            return
        _DNS_RESTORED_ONCE = True
    _restore_dns_from(DNS_BACKUP_PATH)


def _restore_dns_from(path: Path) -> None:
    try:
        if not path.exists():
            return
        backup = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(backup, dict):
            for alias, servers in backup.items():
                clean = [str(s).strip() for s in (servers or []) if str(s).strip() and str(s).strip() != "127.0.0.1"]
                # Reset trước để bỏ cả ::1 (IPv6), rồi đặt lại DNS cũ nếu có
                ps_cmd = f"Set-DnsClientServerAddress -InterfaceAlias '{alias}' -ResetServerAddresses"
                if clean:
                    ps_cmd += f"; Set-DnsClientServerAddress -InterfaceAlias '{alias}' -ServerAddresses @({','.join(repr(s) for s in clean)})"
                _run_ps(ps_cmd)
        subprocess.run(["ipconfig", "/flushdns"], capture_output=True, text=True, timeout=6)
        path.unlink(missing_ok=True)
    except Exception:
        pass


def disable_browser_doh_policies() -> None:
    if os.name != "nt" or winreg is None:
        return
    for subkey in (
        r"SOFTWARE\Policies\Microsoft\Edge",
        r"SOFTWARE\Policies\Google\Chrome",
        r"SOFTWARE\Policies\CocCoc\Browser",
    ):
        try:
            with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, subkey, 0, winreg.KEY_SET_VALUE) as key:
                winreg.SetValueEx(key, "DnsOverHttpsMode", 0, winreg.REG_SZ, "off")
        except Exception:
            pass


def api_request(url: str, method: str = "GET", payload: dict | None = None, token: str | None = None, timeout: float = 4.0):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Accept", "application/json")
    if payload is not None:
        req.add_header("Content-Type", "application/json")
    session = token if isinstance(token, secure_link.DeviceSession) else None
    bearer = session.access() if session else token
    if bearer:
        req.add_header("Authorization", f"Bearer {bearer.strip()}")
    try:
        with secure_link.open_url(req, timeout) as resp:
            raw = resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        can_retry: bool = session is not None and exc.code == 401
        if not can_retry:
            raise
        session.refresh(bearer)
        req.add_header("Authorization", f"Bearer {session.access()}")
        with secure_link.open_url(req, timeout) as resp:
            raw = resp.read().decode("utf-8")
    return json.loads(raw) if raw else {}


def device_fingerprint() -> str:
    """Ma bam dinh danh may (MachineGuid cua Windows), khong gui gia tri goc."""
    raw: str = ""
    if os.name == "nt":
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography",
                                0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
                raw = str(winreg.QueryValueEx(key, "MachineGuid")[0])
        except OSError as exc:
            safe_log(f"[agent] Khong doc duoc MachineGuid: {exc}")
    raw = raw or f"{uuid.getnode()}-{socket.gethostname()}"
    return hashlib.sha256(f"ogk-device:{raw}".encode("utf-8")).hexdigest()


def enroll_device(server_url: str, enroll_code: str) -> dict:
    res = api_request(
        f"{server_url.rstrip('/')}/enroll",
        method="POST",
        payload={
            "enroll_code": enroll_code.strip().upper(),
            "hostname": socket.gethostname() or "win11-client",
            "os_version": f"{platform.system()} {platform.release()}",
            "agent_version": "0.3.4",
            "fingerprint": device_fingerprint(),
        },
        timeout=8.0,
    )
    return res if isinstance(res, dict) else {}


def _normalize_domain(raw: str) -> str:
    d = raw.strip().lower()
    d = re.sub(r"^https?://", "", d)
    d = d.split("/")[0].split("?")[0].split("#")[0].strip(".")
    if d.startswith("www."):
        d = d[4:]
    return d


def compute_policy_signature(policy: dict, token: str) -> str:
    body = {k: v for k, v in policy.items() if k != "signature"}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hmac.new(token.encode("utf-8"), raw, hashlib.sha256).hexdigest()


def verify_and_accept_policy(policy: dict, device_id: str, current_version: int, enqueue_event_fn, token: str) -> tuple[bool, str]:
    ver = int(policy.get("policy_version", current_version))
    if ver < int(current_version):
        enqueue_event_fn("policy_rollback_rejected", device_id, detail={"received_version": ver, "current_version": current_version})
        return False, "rollback_rejected"
    sig = str(policy.get("signature") or "").strip().lower()
    expected = compute_policy_signature(policy, token)
    if policy.get("device_id") != device_id or not hmac.compare_digest(expected.encode(), sig.encode()):
        enqueue_event_fn("policy_tamper_rejected", device_id, detail={"received_version": ver, "signature_prefix": sig[:10]})
        return False, "invalid_hmac"
    return True, "verified"


class AgentWSClient:
    def __init__(self, server_url: str, device_id: str, token: str, on_cmd):
        ws_base = server_url.replace("https://", "wss://").replace("http://", "ws://").rstrip("/")
        self.url = f"{ws_base}/ws/agent/{device_id}"
        self.session = token
        self.device_id = device_id
        self.on_cmd = on_cmd
        self._stop = threading.Event()
        self._ws = None
        self._thread: threading.Thread | None = None

    def send_ack(self, cmd_id: str, action: str, sent_at_utc: str | None, status: str = "ok") -> None:
        if self._ws is None:
            return
        try:
            self._ws.send(json.dumps({"type": "ack", "cmd_id": cmd_id, "action": action, "sent_at_utc": sent_at_utc, "status": status}))
        except Exception:
            pass

    def _on_message(self, _ws, raw: str) -> None:
        try:
            msg = json.loads(raw)
        except Exception:
            return
        if msg.get("type") != "cmd":
            return
        cmd_id = str(msg.get("cmd_id") or "")
        action = str(msg.get("action") or "")
        sent_at_utc = msg.get("sent_at_utc")
        payload = msg.get("payload") if isinstance(msg.get("payload"), dict) else {}
        self.on_cmd(action, payload)
        if cmd_id:
            self.send_ack(cmd_id, action, sent_at_utc, "executed")

    def _loop(self) -> None:
        if websocket is None:
            return
        delay = 1.0
        while not self._stop.is_set():
            try:
                headers = [f"Authorization: Bearer {self.session.access()}"]
                ws = websocket.WebSocketApp(self.url, header=headers, on_message=self._on_message)
                self._ws = ws
                ws.run_forever(ping_interval=15, ping_timeout=10, sslopt={"context": secure_link.ssl_context()})
            except Exception:
                pass
            finally:
                self._ws = None
            if self._stop.is_set():
                break
            time.sleep(delay)
            delay = min(delay * 1.5, 4.0)

    def start(self) -> None:
        if websocket is None:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._ws is not None:
            try:
                self._ws.close()
            except Exception:
                pass


def _resolve_domain_ips(domains: list[str]) -> list[str] | None:
    ips: set[str] = set()
    targets: set[str] = set()
    for d in domains:
        targets.add(d)
        targets.add(f"www.{d}")
    if _IP_RESOLVER is None:
        return None
    answered: bool = False
    for host in targets:
        found: list[str] | None = _IP_RESOLVER(host)
        if found is None:
            continue
        answered = True
        for ip in found:
            is_public: bool = ipaddress.ip_address(ip).is_global
            if is_public:
                ips.add(ip)
    return sorted(ips) if answered else None


def _sync_firewall_block(domains: list[str]) -> bool:
    if os.name != "nt":
        return True
    with _FIREWALL_LOCK:
        try:
            ips: list[str] | None = _resolve_domain_ips(domains) if domains else []
            lookup_failed: bool = ips is None
            if lookup_failed:
                return False
            subprocess.run(
                ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={FIREWALL_RULE_NAME}"],
                capture_output=True, text=True, timeout=6,
            )
            for idx in range(0, len(ips), 150):
                chunk: str = ",".join(ips[idx:idx + 150])
                subprocess.run(
                    ["netsh", "advfirewall", "firewall", "add", "rule", f"name={FIREWALL_RULE_NAME}", "dir=out", "action=block", f"remoteip={chunk}", "enable=yes"],
                    capture_output=True, text=True, timeout=6,
                )
            return True
        except Exception as exc:
            safe_log(f"[agent] Khong cap nhat duoc luat tuong lua: {exc}")
            return False


def firewall_refresh_worker(stop_event: threading.Event) -> None:
    delay: float = FIREWALL_RETRY_SEC
    while not stop_event.wait(delay):
        domains: list[str] = list(_LAST_HOSTS_SIGNATURE or ())
        synced: bool = not domains or _sync_firewall_block(domains)
        delay = FIREWALL_REFRESH_SEC if synced else FIREWALL_RETRY_SEC


def apply_hosts_block(blocked_domains: list[str], force: bool = False) -> bool:
    global _LAST_HOSTS_SIGNATURE
    if os.name != "nt" or not HOSTS_PATH.exists():
        return False
    domains = tuple(sorted({_normalize_domain(d) for d in blocked_domains if _normalize_domain(d) and not is_always_allowed(_normalize_domain(d))}))
    if not force and domains == _LAST_HOSTS_SIGNATURE:
        return True
    try:
        lines = HOSTS_PATH.read_text(encoding="utf-8", errors="ignore").splitlines()
        cleaned, skip = [], False
        for line in lines:
            if line.strip() == HOSTS_MARKER_START:
                skip = True
                continue
            if line.strip() == HOSTS_MARKER_END:
                skip = False
                continue
            if not skip:
                cleaned.append(line)
        if domains:
            cleaned.append(HOSTS_MARKER_START)
            for domain in domains:
                for h in (domain, f"www.{domain}"):
                    cleaned.append(f"127.0.0.1 {h}")
                    cleaned.append(f"::1 {h}")
            cleaned.append(HOSTS_MARKER_END)
        HOSTS_PATH.write_text("\n".join(cleaned) + "\n", encoding="utf-8")
        _LAST_HOSTS_SIGNATURE = domains
        threading.Thread(target=_sync_firewall_block, args=(list(domains),), daemon=True).start()
        subprocess.run(["ipconfig", "/flushdns"], capture_output=True, text=True, timeout=5)
        return True
    except Exception as exc:
        safe_log(f"[agent] KHONG ghi duoc file hosts (can chay bang quyen Administrator): {exc}")
        return False


def show_transparent_block_popup(title: str, message: str, key: str = "") -> None:
    if os.name != "nt":
        return
    now = time.monotonic()
    if key and (now - _LAST_POPUP_AT.get(key, 0.0) < 8.0):
        return
    if key:
        _LAST_POPUP_AT[key] = now

    def _worker() -> None:
        safe_log(f"[agent][POPUP] {title}")
        try:
            flags = 0x00000030 | 0x00010000 | 0x00040000
            ctypes.windll.user32.MessageBoxW(None, message, title, flags)
        except Exception as exc:
            safe_log(f"[agent][POPUP_ERR] {exc}")

    threading.Thread(target=_worker, daemon=True).start()


def apps_to_close(apps: list[str], allowed_names: list[str]) -> list[str]:
    """Ung dung trong danh sach cho phep khong bi dong khi het gio."""
    allowed = {str(a).strip().lower().removesuffix(".exe") for a in allowed_names}
    return [a for a in apps if a.lower().removesuffix(".exe") not in allowed]


def enforce_blocked_apps_legacy(blocked_apps: list[str]) -> list[str]:
    if os.name != "nt" or not blocked_apps:
        return []
    targets = {app.strip().lower() for app in blocked_apps if app.strip()}
    killed: list[str] = []
    try:
        proc = subprocess.run(["tasklist", "/FO", "CSV", "/NH"], capture_output=True, text=True, timeout=4)
        running = {p[0].lower() for row in proc.stdout.splitlines() for p in [[x.strip('"') for x in row.split('","')]] if p and p[0]}
        for target in targets:
            exe = target if target.endswith(".exe") else f"{target}.exe"
            if exe in running and subprocess.run(["taskkill", "/F", "/T", "/IM", exe], capture_output=True, text=True, timeout=3).returncode == 0:
                killed.append(exe)
    except Exception:
        pass
    return killed


def send_events(server_url: str, device_id: str, token: str, events: list[dict]) -> bool:
    if not events:
        return True
    try:
        api_request(f"{server_url.rstrip('/')}/events", method="POST", payload={"device_id": device_id, "events": events}, token=token, timeout=3.0)
        return True
    except Exception as exc:
        safe_log(f"[agent] Loi gui events: {exc}")
        return False


def send_access_request(server_url: str, device_id: str, token: str, request_type: str, target: str, reason: str) -> dict:
    res = api_request(
        f"{server_url.rstrip('/')}/requests",
        method="POST",
        payload={"device_id": device_id, "request_type": request_type, "target": target, "reason": reason},
        token=token,
        timeout=5.0,
    )
    return res if isinstance(res, dict) else {}


def _normalize_learned_map(raw_map: object, blocked_names) -> dict[str, list[str]]:
    allowed = {str(n or "").strip().lower() for n in blocked_names if str(n or "").strip()}
    cleaned: dict[str, set[str]] = {}
    allowed |= {f"{name}.exe" for name in allowed if not name.endswith(".exe")}
    if isinstance(raw_map, dict):
        for k, vals in raw_map.items():
            key = str(k or "").strip().lower()
            if key in allowed:
                hs = {str(h or "").strip().lower() for h in (vals or []) if str(h or "").strip()}
                if hs:
                    cleaned[key] = hs
    return {k: sorted(v) for k, v in sorted(cleaned.items()) if v}


def _format_warn_label(mark_sec: int) -> str:
    return f"{mark_sec // 60} phút" if mark_sec >= 60 and mark_sec % 60 == 0 else f"{mark_sec} giây"


def startup_notice(instance: str) -> dict:
    return {
        "id": f"start-{instance}",
        "title": "Đồng hành cùng em đã khởi động",
        "message": "Máy này đang áp dụng quy tắc của gia đình. Bấm biểu tượng ở khay hệ thống để xem chi tiết.",
    }


class ThreadingLocalHTTPServer(socketserver.ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def start_local_tray_bridge(cfg: dict, state_ref: dict, cfg_lock: threading.Lock, save_cfg_fn, enqueue_event_fn, server_url: str, device_id: str, token: str, categorizer=None, notifier=None) -> ThreadingLocalHTTPServer:
    # Token cuc bo: doi moi moi lan service khoi dong, chi tray doc tu thu muc cai dat
    local_token: str = secrets.token_hex(32)
    try:
        (BASE_DIR / LOCAL_TOKEN_NAME).write_text(local_token, encoding="ascii")
    except OSError as exc:
        safe_log(f"[agent] KHONG ghi duoc token cuc bo: {exc}")
    greeted_trays: set[str] = set()

    class LocalHandler(BaseHTTPRequestHandler):
        def _has_local_token(self) -> bool:
            sent: str = self.headers.get("X-OGK-Token") or ""
            return hmac.compare_digest(sent.encode("utf-8"), local_token.encode("ascii"))

        def log_message(self, format, *args):
            pass

        def _send_cors_headers(self) -> None:
            if self.path.split("?", 1)[0] == "/extension-config":
                return  # chứa token thiết bị: không cho trang web khác đọc
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")

        def do_OPTIONS(self):
            try:
                self.send_response(204); self._send_cors_headers(); self.end_headers()
            except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError):
                pass

        def do_GET(self):
            try:
                clean_path = self.path.split("?", 1)[0]
                if clean_path == "/extension-config":
                    with cfg_lock:
                        pol_obj = cfg.get("policy", {}) if isinstance(cfg.get("policy"), dict) else {}
                        dom_reasons = cfg.get("domain_reasons") if isinstance(cfg.get("domain_reasons"), dict) else {}
                        if not dom_reasons and isinstance(pol_obj.get("domain_reasons"), dict):
                            dom_reasons = pol_obj.get("domain_reasons")
                        payload = {
                            "ok": True,
                            "deviceId": str(cfg.get("device_id") or device_id),
                            "enabled": True,
                            "blockedDomains": [d for d in (pol_obj.get("blocked_domains") or []) if not is_always_allowed(d)] + category_blocked_domains(
                                bool(pol_obj.get("category_block_enabled", True))
                            ),
                            "domainReasons": dom_reasons,
                        }
                    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                    self.send_response(200); self._send_cors_headers()
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
                    return

                if clean_path in {"/child-view", "/child-view.html"}:
                    view_path = BASE_DIR / "child_local_view.html"
                    if not view_path.exists():
                        self.send_response(404); self.end_headers(); return
                    body = view_path.read_bytes()
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
                    return

                if clean_path == "/local-status":
                    with cfg_lock:
                        policy_obj = cfg.get("policy", {}) if isinstance(cfg.get("policy"), dict) else {}
                        limit_min = int(policy_obj.get("daily_limit_minutes", 120))
                        used_sec = int(cfg.get("used_seconds", 0))
                        rem_sec = max(0, limit_min * 60 - used_sec)
                        is_tray: bool = self.headers.get("X-OGK-Tray") == "1" and self._has_local_token()
                        instance: str = (self.headers.get("X-OGK-Tray-Instance") or "")[:64]
                        if is_tray and instance and instance not in greeted_trays:
                            greeted_trays.add(instance)
                            state_ref.setdefault("pending_notifications", []).append(startup_notice(instance))
                        pending_notifs = []
                        if is_tray:
                            pending_notifs = list(state_ref.get("pending_notifications", []))
                            state_ref["pending_notifications"] = []
                        remote = state_ref.get("remote_summary") if isinstance(state_ref.get("remote_summary"), dict) else {}
                        stats = remote.get("stats") if isinstance(remote.get("stats"), dict) else {}
                        blocked_summary = stats.get("blocked_summary") if isinstance(stats.get("blocked_summary"), dict) else {}
                        app_reasons = cfg.get("app_reasons") if isinstance(cfg.get("app_reasons"), dict) else {}
                        domain_reasons = cfg.get("domain_reasons") if isinstance(cfg.get("domain_reasons"), dict) else {}
                        enriched_blocked = []
                        for ev in list(remote.get("blocked_events") or []):
                            if not isinstance(ev, dict):
                                continue
                            item = dict(ev)
                            subj = str(item.get("subject") or "").strip()
                            if not str(item.get("reason") or "").strip():
                                item["reason"] = (
                                    app_reasons.get(subj.lower())
                                    or domain_reasons.get(_normalize_domain(subj))
                                    or domain_reasons.get(subj.lower())
                                    or ""
                                )
                            enriched_blocked.append(item)
                        blocked_items = (
                            [{"type": "app", "name": k, "reason": v} for k, v in app_reasons.items()]
                            + [{"type": "domain", "name": k, "reason": v} for k, v in domain_reasons.items()]
                        )
                        payload = {
                            # Khong tra device_id cho trang web khac (request cross-origin co header Origin)
                            "device_id": "" if self.headers.get("Origin") else str(cfg.get("device_id") or device_id),
                            "child_name": remote.get("child_name") or cfg.get("child_name") or "Bé",
                            "hostname": remote.get("hostname") or (socket.gethostname() or "win11-client"),
                            "remaining_seconds": rem_sec,
                            "used_seconds": used_sec,
                            "remaining_minutes": rem_sec // 60,
                            "used_minutes": used_sec // 60,
                            "daily_limit_minutes": limit_min,
                            "blocked_count": int(blocked_summary.get("total", 0)),
                            "top_apps": stats.get("top_apps") or [],
                            "top_domains": stats.get("top_domains") or [],
                            "blocked_events": enriched_blocked,
                            "blocked_items": blocked_items,
                            "app_reasons": app_reasons,
                            "domain_reasons": domain_reasons,
                            "parent_changes": remote.get("parent_changes") or [],
                            "stats_source": "server" if remote else "local",
                            "is_online": bool(state_ref.get("is_online", False)),
                            "is_paused": bool(state_ref.get("is_paused", False)),
                            "recent_usage": list(state_ref.get("recent_usage", []))[-15:],
                            "notifications": pending_notifs,
                            "notification": pending_notifs[0] if pending_notifs else None,
                        }
                    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                    self.send_response(200); self._send_cors_headers()
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
                else:
                    self.send_response(404); self.end_headers()
            except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError):
                pass

        def do_POST(self):
            try:
                if self.path == "/user-activity":
                    if self.headers.get("Origin") or not self._has_local_token():  # chỉ nhận từ tray
                        self.send_response(403)
                        self.end_headers()
                        return
                    length = int(self.headers.get("Content-Length", 0))
                    data = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
                    with cfg_lock:
                        state_ref["tray_idle"] = (float(data["idle_sec"]), int(data["session_id"]), time.monotonic())
                        app_name: str = str(data.get("app") or "")[:120]
                        state_ref["tray_app"] = (app_name, int(data["session_id"]), time.monotonic())
                        if data.get("icon_visible") is True:
                            state_ref["tray_icon"] = (int(data["session_id"]), time.monotonic())
                    self.send_response(204)
                    self.end_headers()
                    return
                if self.path == "/extension-event":
                    from_extension: bool = self.headers.get("Origin", "").startswith("chrome-extension://")
                    if not from_extension:
                        self.send_response(403)
                        self.end_headers()
                        return
                    length = min(int(self.headers.get("Content-Length", 0)), 4096)
                    data = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
                    kind = str(data.get("event_type") or "")
                    target = _normalize_domain(str(data.get("target") or ""))[:120]
                    accepted: bool = kind in ("domain_query", "blocked_domain") and bool(target)
                    if accepted:
                        detail = {"source": "browser_extension", "duration_sec": 0}
                        state_ref["extension_seen"] = time.monotonic()
                        blocked_by_extension: bool = kind == "blocked_domain" and notifier is not None
                        if blocked_by_extension:
                            notifier.mark_extension(target)
                        with cfg_lock:
                            enqueue_event_fn(kind, target, detail=detail)
                    self.send_response(204 if accepted else 400)
                    self.end_headers()
                    return
                if self.path == "/child-request":
                    length = int(self.headers.get("Content-Length", 0))
                    data = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
                    subject_raw = str(data.get("subject") or "").strip()
                    reason_raw = str(data.get("reason") or "").strip()
                    is_extra = subject_raw.startswith("extra_time_") or data.get("type") == "extend_time"
                    req_type = "extend_time" if is_extra else "unblock_target"
                    target_val = f"+{int(data.get('requested_minutes') or 15)}m" if is_extra else subject_raw
                    sent_ok = False
                    try:
                        send_access_request(server_url, device_id, token, req_type, target_val, reason_raw)
                        sent_ok = True
                    except Exception:
                        pass
                    snapshot = None
                    with cfg_lock:
                        enqueue_event_fn("unlock_request", target_val[:120], 0)
                        snapshot = json.loads(json.dumps(cfg, ensure_ascii=False))
                    if snapshot is not None:
                        threading.Thread(target=save_cfg_fn, args=(snapshot,), daemon=True).start()
                    body = json.dumps({"ok": True, "sent_request": sent_ok}).encode("utf-8")
                    self.send_response(200); self._send_cors_headers()
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
                else:
                    self.send_response(404); self.end_headers()
            except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError):
                pass

    server = ThreadingLocalHTTPServer(("127.0.0.1", 8765), LocalHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def enrollment_still_valid(server_url: str, cfg: dict) -> bool:
    enrolled: bool = bool(cfg.get("refresh_token")) and bool(cfg.get("device_id"))
    if not enrolled:
        return False
    session = secure_link.DeviceSession(server_url, cfg["device_id"], cfg, save_config)
    try:
        session.refresh(str(cfg.get("access_token") or ""))
    except urllib.error.HTTPError as exc:
        rejected: bool = exc.code in (401, 403, 404)
        if rejected:
            print("May nay da bi go khoi tai khoan phu huynh. Can ghep doi lai.")
            return False
        print(f"Server tra loi loi {exc.code}, giu nguyen ghep doi cu.")
    except Exception as exc:
        print(f"Khong kiem tra duoc voi server ({exc}). Giu nguyen ghep doi cu.")
    return True


def main(argv: list[str] | None = None, stop_event: threading.Event | None = None) -> None:
    parser = argparse.ArgumentParser(description="OGK Windows Client Agent")
    parser.add_argument("--server", default=os.getenv("OGK_SERVER_URL", ""))
    parser.add_argument("--enroll-code", default="")
    parser.add_argument("--interval", type=int, default=3)
    parser.add_argument("--request-time", type=int, default=0)
    parser.add_argument("--reason", default="Em can them thoi gian hoan thanh bai tap")
    parser.add_argument("--no-popup", action="store_true")
    parser.add_argument("--capture-dns", action="store_true")
    parser.add_argument("--no-capture-dns", action="store_true")
    parser.add_argument("--enroll-only", action="store_true")
    parser.add_argument("--check-enrollment", action="store_true")
    args = parser.parse_args(argv)
    stop_event = stop_event or threading.Event()

    cleanup_stale_dns_backups()
    atexit.register(restore_system_dns)

    cfg = load_config()
    server_url = (args.server or cfg.get("server_url") or "https://127.0.0.1:8000").rstrip("/")
    secure_link.require_https(server_url)

    if args.check_enrollment:
        sys.exit(0 if enrollment_still_valid(server_url, cfg) else 1)

    if args.enroll_code or not cfg.get("refresh_token"):
        code = args.enroll_code.strip() or input("Nhap ma ghep doi 8 ky tu (enroll_code): ").strip()
        res = enroll_device(server_url, code)
        cfg = {
            "server_url": server_url,
            "device_id": res["device_id"],
            "access_token": res["access_token"],
            "refresh_token": res["refresh_token"],
            "access_expires_at": time.time() + float(res["expires_in"]),
            "policy_key": res["policy_key"],
            "child_name": res.get("child_name", ""),
            "policy_version": res.get("policy_version", 1),
            "policy": {"daily_limit_minutes": 120, "blocked_domains": [], "blocked_apps": [], "safesearch_enabled": True},
            "domain_reasons": {},
            "app_reasons": {},
            "learned_app_map": {},
            "learned_app_hashes": [],
            "usage_date": today_str(),
            "used_seconds": 0,
            "usage_by_date": {},
            "offline_queue": [],
            "notified_request_ids": [],
            "last_wipe_nonce": None,
            "last_bonus_until": None,
            "last_bonus_epoch": 0,
        }
        save_config(cfg)

    if args.enroll_only:
        print("Ghep doi thanh cong.")
        return

    cfg["server_url"] = server_url
    cfg.setdefault("domain_reasons", {})
    cfg.setdefault("app_reasons", {})
    cfg.setdefault("offline_queue", [])
    cfg.setdefault("usage_by_date", {})
    cfg.setdefault("notified_request_ids", [])
    cfg.setdefault("learned_app_map", {})
    cfg.setdefault("learned_app_hashes", [])
    cfg.setdefault("last_bonus_epoch", 0)

    global CLOCK
    CLOCK = TrustedClock(cfg)
    current_day = today_str()
    fallback_used = cfg.get("used_seconds", 0) if cfg.get("usage_date") == current_day else 0
    cfg["used_seconds"] = int(cfg["usage_by_date"].get(current_day, fallback_used))
    cfg["usage_date"] = current_day
    device_id = cfg["device_id"]
    token = secure_link.DeviceSession(server_url, device_id, cfg, save_config)

    if args.request_time > 0:
        send_access_request(server_url, device_id, token, "extend_time", f"+{args.request_time}m", args.reason)
        return

    cfg_lock = threading.Lock()
    state_ref = {
        "is_online": False, "is_paused": False, "recent_usage": [], "pending_notifications": [],
        "remote_summary": {}, "last_summary_mono": 0.0, "force_sync": False, "reset_warnings": False,
        "force_locked": False, "bonus_until_mono": 0.0, "active_bonus_epoch": 0, "last_lock_mono": 0.0,
    }

    init_pol = cfg.get("policy", {}) if isinstance(cfg.get("policy"), dict) else {}
    init_blocked_names = init_pol.get("blocked_apps", []) or []
    init_learned_map = _normalize_learned_map(cfg.get("learned_app_map"), init_blocked_names)
    app_blocker = AppBlocker(
        blocked_names=init_blocked_names,
        blocked_sha256=init_pol.get("blocked_app_hashes") or [],
        learned_map=init_learned_map,
        allowed_sha256=init_pol.get("allowed_app_hashes") or [],
        allowed_names=init_pol.get("allowed_apps") or [],
        policy_source=f"Chính sách phụ huynh (v{cfg.get('policy_version', 1)})",
    )

    def enqueue_event(event_type: str, target: str, duration_sec: int = 0, detail: dict | None = None) -> None:
        cfg.setdefault("offline_queue", []).append({
            "idempotency_key": f"{event_type}-{device_id}-{today_str()}-{uuid.uuid4().hex[:12]}",
            "event_type": event_type, "target": target, "occurred_at": utcnow_iso(),
            "detail": detail if detail is not None else {"duration_sec": duration_sec},
        })

    last_dns_event: dict[tuple[str, str], float] = {}

    def blocked_rules() -> list[str]:
        with cfg_lock:
            policy_obj = cfg.get("policy", {}) if isinstance(cfg.get("policy"), dict) else {}
            custom: list[str] = list(policy_obj.get("blocked_domains") or [])
            by_category: bool = bool(policy_obj.get("category_block_enabled", True))
        return [d for d in custom if not is_always_allowed(d)] + category_blocked_domains(by_category)

    def blocked_reasons() -> dict:
        with cfg_lock:
            reasons = cfg.get("domain_reasons")
            return dict(reasons) if isinstance(reasons, dict) else {}

    def push_notice(notice: dict) -> None:
        with cfg_lock:
            state_ref.setdefault("pending_notifications", []).append(notice)

    notifier = BlockNotifier(blocked_rules, blocked_reasons, push_notice)

    def on_dns_event(ev_type: str, domain: str) -> None:
        name: str = domain.strip().lower().rstrip(".")
        if name == "example.com":
            return
        if ev_type == "blocked_domain":
            notifier.notify(name)
        extension_active: bool = time.monotonic() - state_ref.get("extension_seen", float("-inf")) < 600.0
        if ev_type == "domain_query" and extension_active:
            return
        now: float = time.monotonic()
        with cfg_lock:
            repeated: bool = (ev_type, name) in last_dns_event and now - last_dns_event[(ev_type, name)] < 60.0
            if repeated:
                return
            last_dns_event[(ev_type, name)] = now
            detail = {"duration_sec": 0, "category": dns_proxy.categorizer.classify(domain)}
            enqueue_event(ev_type, domain, detail=detail)

    def on_blocked_visit(host: str) -> None:
        if notifier.notify(host):
            with cfg_lock:
                detail = {"duration_sec": 0, "category": dns_proxy.categorizer.classify(host)}
                enqueue_event("blocked_domain", host, detail=detail)

    if os.name == "nt":
        start_sinkhole(on_blocked_visit, safe_log)

    dns_proxy = LocalDNSProxy("127.0.0.1", 53, discover_system_dns_upstreams() or [("1.1.1.1", 53), ("8.8.8.8", 53)], on_event=on_dns_event)
    dns_proxy.update_policy(init_pol.get("blocked_domains", []), bool(init_pol.get("safesearch_enabled", True)), bool(init_pol.get("category_block_enabled", True)))
    global _IP_RESOLVER
    _IP_RESOLVER = dns_proxy.resolve_upstream_ips
    threading.Thread(target=apply_hosts_block, args=(init_pol.get("blocked_domains", []), True), daemon=True).start()
    dns_proxy.start()

    if bool(args.capture_dns) and not bool(args.no_capture_dns):
        disable_browser_doh_policies()
        def capture_dns_worker() -> None:
            # Service co the khoi dong truoc khi co mang: thu lai cho den khi duoc
            while not stop_event.is_set():
                if _dns_selftest("127.0.0.1", 53) and apply_system_dns_capture("127.0.0.1"):
                    safe_log("[agent] Da chuyen DNS he thong ve 127.0.0.1")
                    return
                safe_log("[agent] CANH BAO: chua chuyen duoc DNS (mang / quyen Admin / cong 53), thu lai sau 30s")
                stop_event.wait(30)

        threading.Thread(target=capture_dns_worker, daemon=True).start()

    stop_workers = threading.Event()
    threading.Thread(target=firewall_refresh_worker, args=(stop_workers,), daemon=True).start()
    wake_main = threading.Event()
    last_cfg_save_mono = time.monotonic()

    def flush_config_locked() -> None:
        nonlocal last_cfg_save_mono
        snapshot = json.loads(json.dumps(cfg, ensure_ascii=False))
        last_cfg_save_mono = time.monotonic()
        threading.Thread(target=save_config, args=(snapshot,), daemon=True).start()

    def trigger_hosts_async(domains: list[str]) -> None:
        threading.Thread(target=apply_hosts_block, args=(domains, False), daemon=True).start()

    def _clear_bonus_state() -> None:
        state_ref["bonus_until_mono"] = 0.0
        state_ref["active_bonus_epoch"] = 0
        cfg.pop("last_bonus_until", None)
        cfg["last_bonus_epoch"] = 0

    def _grant_minutes(payload: dict, day_key: str) -> None:
        # Server đã cộng phút vào hạn mức; ở đây chỉ bỏ phần dùng lố để bé được đúng số phút đó
        mins = max(1, min(int(payload.get("minutes", 15) or 15), 120))
        used = int(cfg.get("used_seconds", 0))
        new_limit = payload.get("daily_limit_minutes")
        if new_limit is not None:
            used = min(used, max(0, int(new_limit) - mins) * 60)
        cfg["used_seconds"] = used
        cfg.setdefault("usage_by_date", {})[day_key] = used

    def handle_ws_cmd(action: str, payload: dict) -> None:
        snapshot = None
        day_key = today_str()
        with cfg_lock:
            if action == "sync_policy":
                # Server gui sync_policy ngay sau unlock_now: khong duoc xoa thoi gian vua cap
                state_ref["force_locked"] = False
                state_ref["force_sync"] = True
                state_ref["reset_warnings"] = True
            elif action == "lock_now":
                _clear_bonus_state()
                state_ref["force_locked"] = True
            elif action == "unlock_now":
                _clear_bonus_state()
                state_ref["force_locked"] = False
                state_ref["force_sync"] = True
                state_ref["reset_warnings"] = True
                _grant_minutes(payload, day_key)
                # Trong thoi gian phu huynh cho phep thi bo qua lich tuan
                state_ref["bonus_until_mono"] = time.monotonic() + max(1, min(int(payload.get("minutes", 15) or 15), 120)) * 60
                enqueue_event("override_granted", "parent_unlock_now", 0, {"action": "unlock_now"})
                snapshot = json.loads(json.dumps(cfg, ensure_ascii=False))
            elif action == "add_15m":
                mins = max(1, min(int(payload.get("minutes", 15) or 15), 120))
                _clear_bonus_state()
                state_ref["force_locked"] = False
                state_ref["force_sync"] = True
                state_ref["reset_warnings"] = True
                _grant_minutes(payload, day_key)
                # Trong thoi gian phu huynh cho phep thi bo qua lich tuan
                state_ref["bonus_until_mono"] = time.monotonic() + max(1, min(int(payload.get("minutes", 15) or 15), 120)) * 60
                enqueue_event("override_granted", "parent_add_15m", mins * 60, {"minutes": mins})
                snapshot = json.loads(json.dumps(cfg, ensure_ascii=False))
        if snapshot is not None:
            threading.Thread(target=save_config, args=(snapshot,), daemon=True).start()
        wake_main.set()

    ws_client = AgentWSClient(server_url, device_id, token, handle_ws_cmd)
    ws_client.start()

    def on_app_blocked(decision, terminated: bool) -> None:
        proc_key = (decision.process_name or "").strip().lower()
        shown_name = decision.process_name
        if decision.original_name:
            shown_name = f"{decision.process_name} (chính là {decision.original_name} đã đổi tên)"
            proc_key = decision.original_name
        with cfg_lock:
            app_reasons = cfg.get("app_reasons") if isinstance(cfg.get("app_reasons"), dict) else {}
            custom_reason = (
                str(app_reasons.get(proc_key) or "").strip()
                or str(app_reasons.get(proc_key.removesuffix(".exe")) or "").strip()
            )
            state_ref.setdefault("pending_notifications", []).append({
                "id": f"appblock-{decision.pid}-{int(time.time())}",
                "title": "Ứng dụng tạm dừng theo luật gia đình",
                "message": f"Ứng dụng: {shown_name}\nLý do: {custom_reason or decision.reason}",
                "reason": custom_reason or decision.reason,
            })
        reason_text = custom_reason or decision.reason
        title = "Ứng dụng tạm dừng theo luật gia đình"
        msg = (
            f"Ứng dụng: {shown_name}\n"
            f"Lý do: {reason_text}\n"
            f"Nguồn luật: {decision.policy_source}\n"
            f"Trạng thái: {'Đã dừng' if terminated else 'Không dừng được'}"
        )
        safe_log(f"[agent][BLOCK_APP] {decision.process_name} | reason={reason_text} | terminated={terminated}")
        if not args.no_popup:
            show_transparent_block_popup(title, msg, key=proc_key)

    local_server = start_local_tray_bridge(cfg, state_ref, cfg_lock, save_config, enqueue_event, server_url, device_id, token, notifier=notifier)

    def stop_without_icon() -> None:
        safe_log("[agent] KHONG HIEN THI DUOC BIEU TUONG: agent tu dung (khong chay an).")
        stop_workers.set()
        try:
            api_request(
                f"{server_url}/heartbeat",
                method="POST",
                payload={"device_id": device_id, "policy_version": int(cfg.get("policy_version", 1)),
                         "uptime_sec": int(cfg.get("used_seconds", 0)), "agent_status": "no_icon",
                         "fingerprint": device_fingerprint()},
                token=token,
                timeout=2.5,
            )
        except Exception as exc:
            safe_log(f"[agent] Khong bao duoc server: {exc}")
        stop_event.set()

    start_tray_watchdog(state_ref, stop_workers, SERVICE_MODE, console_session_id, console_has_user, safe_log,
                        TRAY_STALE_SEC, stop_without_icon)

    def wipe_local_data(nonce: str) -> None:
        with cfg_lock:
            if cfg.get("last_wipe_nonce") != nonce:
                today = today_str()
                cfg["offline_queue"] = []
                cfg["usage_by_date"] = {today: int(cfg.get("used_seconds", 0))}  # giữ giờ đã dùng hôm nay
                cfg["learned_app_map"] = {}
                cfg["learned_app_hashes"] = []
                cfg["notified_request_ids"] = []
                cfg["last_wipe_nonce"] = nonce
                state_ref["remote_summary"] = {}
                flush_config_locked()
        api_request(f"{server_url}/devices/{device_id}/wipe-ack", method="POST", payload={"wipe_nonce": nonce}, token=token, timeout=2.5)

    def heartbeat_worker() -> None:
        first_sync_done = False
        while not stop_workers.is_set():
            with cfg_lock:
                current_ver = int(cfg.get("policy_version", 1))
                used_now = int(cfg.get("used_seconds", 0))
                is_idle_now = bool(state_ref.get("is_paused", False))
                force_sync_now = bool(state_ref.get("force_sync", False))

            online = False
            fetched_policy = None
            hb_latest_ver = current_ver
            hb_force_locked = None
            try:
                hb = api_request(
                    f"{server_url}/heartbeat",
                    method="POST",
                    payload={
                        "device_id": device_id,
                        "policy_version": current_ver,
                        "uptime_sec": used_now,
                        "agent_status": "running",
                        "is_idle": is_idle_now,
                        "child_is_admin": console_user_is_admin(),
                        "fingerprint": device_fingerprint(),
                    },
                    token=token,
                    timeout=2.5,
                )
                online = True
                if isinstance(hb, dict):
                    if hb.get("server_time_utc"):
                        with cfg_lock:
                            CLOCK.sync(str(hb["server_time_utc"]), hb.get("utc_offset_min"))
                    if hb.get("wipe_requested") and hb.get("wipe_nonce"):
                        wipe_local_data(str(hb["wipe_nonce"]))
                    if "force_locked" in hb:
                        hb_force_locked = bool(hb.get("force_locked"))
                    hb_latest_ver = int(hb.get("latest_policy_version", current_ver))
                    need_sync = bool(hb.get("need_sync"))
                    if need_sync or hb_latest_ver != current_ver or not first_sync_done or force_sync_now:
                        pol_resp = api_request(f"{server_url}/policy/{device_id}", method="GET", token=token, timeout=2.5)
                        if isinstance(pol_resp, dict):
                            fetched_policy = pol_resp
                safe_log(f"[agent] Heartbeat OK | v={current_ver}->{hb_latest_ver} | used={used_now // 60}m")
            except urllib.error.HTTPError as exc:
                safe_log(f"[agent] Heartbeat HTTP {exc.code}: {exc.reason}")
            except Exception as exc:
                safe_log(f"[agent] Heartbeat loi: {exc}")

            remote_summary = None
            if online and (time.monotonic() - float(state_ref.get("last_summary_mono", 0.0)) >= 5.0):
                try:
                    summary = api_request(f"{server_url}/child-summary/{device_id}", method="GET", token=token, timeout=2.5)
                    if isinstance(summary, dict):
                        remote_summary = summary
                except Exception:
                    pass

            domains_to_apply: list[str] | None = None
            with cfg_lock:
                state_ref["is_online"] = online
                lock_changed: bool = hb_force_locked is not None and hb_force_locked != bool(state_ref.get("force_locked", False))
                if hb_force_locked is not None:
                    state_ref["force_locked"] = hb_force_locked
                if remote_summary is not None:
                    state_ref["last_summary_mono"] = time.monotonic()
                    state_ref["remote_summary"] = remote_summary
                if isinstance(fetched_policy, dict):
                    ok_pol, _ = verify_and_accept_policy(fetched_policy, device_id, current_ver, enqueue_event, str(cfg.get("policy_key") or ""))
                    if ok_pol:
                        cfg["policy"] = fetched_policy
                        cfg["policy_version"] = int(fetched_policy.get("policy_version", current_ver))
                        dom_reasons_pol = fetched_policy.get("domain_reasons") if isinstance(fetched_policy.get("domain_reasons"), dict) else {}
                        app_reasons_pol = fetched_policy.get("app_reasons") if isinstance(fetched_policy.get("app_reasons"), dict) else {}
                        cfg["domain_reasons"] = {_normalize_domain(k): str(v).strip() for k, v in dom_reasons_pol.items() if _normalize_domain(k)}
                        cfg["app_reasons"] = {str(k).strip().lower(): str(v).strip() for k, v in app_reasons_pol.items() if str(k).strip()}
                        domains_to_apply = list(fetched_policy.get("blocked_domains") or [])
                        dns_proxy.update_policy(domains_to_apply, bool(fetched_policy.get("safesearch_enabled", True)), bool(fetched_policy.get("category_block_enabled", True)))
                        first_sync_done = True
                        state_ref["force_sync"] = False
                        flush_config_locked()

            if domains_to_apply is not None:
                trigger_hosts_async(domains_to_apply)
            if lock_changed or domains_to_apply is not None:
                wake_main.set()

            stop_workers.wait(max(2, args.interval))

    def event_sender_worker() -> None:
        while not stop_workers.is_set():
            batch: list[dict] = []
            with cfg_lock:
                queue = cfg.get("offline_queue") or []
                if queue:
                    batch = [dict(e) for e in queue[:MAX_EVENTS_PER_BATCH]]
            if batch and send_events(server_url, device_id, token, batch):
                sent_keys = {e.get("idempotency_key") for e in batch}
                with cfg_lock:
                    before = len(cfg.get("offline_queue") or [])
                    cfg["offline_queue"] = [e for e in (cfg.get("offline_queue") or []) if e.get("idempotency_key") not in sent_keys]
                    if len(cfg["offline_queue"]) != before:
                        flush_config_locked()
            stop_workers.wait(2.0)

    threading.Thread(target=heartbeat_worker, daemon=True).start()
    threading.Thread(target=event_sender_worker, daemon=True).start()

    def emit_usage(event_type: str, app: str, duration: int) -> None:
        with cfg_lock:
            enqueue_event(event_type, app, duration)

    usage = UsageTracker(emit_usage)
    lock_reported: str = ""

    last_tick = time.monotonic()
    grace_started_mono: float | None = None
    grace_reason = ""
    relock = False
    locked_since_notice = False
    warned_marks: set[int] = set()
    warned_day = today_str()
    last_limit_sec = int(init_pol.get("daily_limit_minutes", 120)) * 60

    try:
        while not (stop_event and stop_event.is_set()):
            now_mono = time.monotonic()
            elapsed = max(0, int(now_mono - last_tick))
            if elapsed > 60:  # máy vừa ngủ/treo: không tính khoảng này
                elapsed, last_tick = 0, now_mono
            else:
                last_tick += elapsed  # giữ phần lẻ giây để không đếm thiếu

            idle_sec = service_idle_seconds(state_ref) if SERVICE_MODE else get_idle_seconds()
            is_idle = session_is_locked() or idle_sec > IDLE_LIMIT_SEC

            with cfg_lock:
                for message in CLOCK.check():
                    safe_log(f"[agent] CANH BAO THOI GIAN: {message}")
                    enqueue_event("clock_tamper_detected", message)
                today_key = today_str()
                if today_key != warned_day:
                    warned_day = today_key
                    cfg["usage_date"] = today_key
                    cfg["used_seconds"] = int(cfg["usage_by_date"].get(today_key, 0))
                    warned_marks.clear()
                    grace_started_mono = None
                if state_ref.get("reset_warnings"):
                    state_ref["reset_warnings"] = False
                    warned_marks.clear()
                    grace_started_mono = None

                state_ref["is_paused"] = is_idle
                if not is_idle:
                    cfg["used_seconds"] = int(cfg.get("used_seconds", 0)) + elapsed
                    cfg["usage_by_date"][today_key] = cfg["used_seconds"]

                pol = cfg.get("policy", {}) if isinstance(cfg.get("policy"), dict) else {}
                blocked_names = list(pol.get("blocked_apps", []) or [])
                blocked_sha256 = list(pol.get("blocked_app_hashes") or [])
                learned_map = _normalize_learned_map(cfg.get("learned_app_map"), blocked_names)
                allowed_sha256 = list(pol.get("allowed_app_hashes") or [])
                allowed_names = list(pol.get("allowed_apps") or [])
                policy_source = f"Chính sách phụ huynh (v{cfg.get('policy_version', 1)})"

                limit_sec = int(pol.get("daily_limit_minutes", 120)) * 60
                used_seconds = int(cfg["used_seconds"])
                schedule_7x48 = pol.get("schedule_7x48")
                force_locked = bool(state_ref.get("force_locked", False))
                should_flush_now = now_mono - last_cfg_save_mono >= 30.0
                if should_flush_now:
                    flush_config_locked()

            # Chạy AppBlocker ngoài cfg_lock để không chặn heartbeat/WS
            app_blocker.update_policy(
                blocked_names=blocked_names,
                blocked_sha256=blocked_sha256,
                learned_map=learned_map,
                allowed_sha256=allowed_sha256,
                policy_source=policy_source,
                allowed_names=allowed_names,
            )
            blocker_results = app_blocker.enforce_once(notify_callback=on_app_blocked)
            learned_now = app_blocker.learned_as_lists()
            with cfg_lock:
                if cfg.get("learned_app_map") != learned_now:
                    cfg["learned_app_map"] = learned_now
                    flush_config_locked()

            usage.update("" if is_idle else foreground_app(state_ref), elapsed)

            schedule_ok = is_allowed_by_schedule(schedule_7x48) or time.monotonic() < float(state_ref.get("bonus_until_mono", 0.0))
            if limit_sec != last_limit_sec:
                last_limit_sec = limit_sec
                warned_marks.clear()
                grace_started_mono = None

            remaining_sec = limit_sec - used_seconds
            warn_to_show = None
            do_lock_apps = False
            do_lock_ws = False

            # Tre dang nhap lai sau khi bi khoa: phai thong bao lai truoc khi khoa tiep
            user_active = not session_is_locked() and (not SERVICE_MODE or console_has_user())
            if locked_since_notice and user_active and now_mono - float(state_ref.get("last_lock_mono", 0.0)) >= 5.0:
                grace_started_mono, locked_since_notice, relock = None, False, True

            if schedule_ok and used_seconds < limit_sec and not force_locked:
                grace_started_mono = None
                relock = locked_since_notice = False
                for mark in WARN_THRESHOLDS_SEC:
                    if remaining_sec <= mark and mark not in warned_marks:
                        warned_marks.add(mark)
                        title = f"Sắp hết giờ sử dụng (còn {_format_warn_label(mark)})"
                        msg = f"Hạn mức hôm nay còn khoảng {max(1, remaining_sec)} giây."
                        warn_to_show = (mark, title, msg)
                        with cfg_lock:
                            enqueue_event("quota_warning", f"Còn {_format_warn_label(mark)}", max(0, remaining_sec))
                        break
            elif force_locked or not schedule_ok or used_seconds >= limit_sec:
                # NT4/F2: luon giai thich truoc khi khoa may va dong ung dung
                if force_locked:
                    why, wait = "Ba mẹ khóa máy", NOTICE_BEFORE_LOCK_SEC
                elif not schedule_ok:
                    why, wait = "Ngoài khung giờ cho phép", NOTICE_BEFORE_LOCK_SEC
                else:
                    why, wait = "Hết hạn mức trong ngày", GRACE_PERIOD_SEC
                if relock:
                    wait = NOTICE_BEFORE_LOCK_SEC
                if grace_started_mono is None or why != grace_reason:
                    locked_since_notice = False
                    grace_started_mono, grace_reason = now_mono, why
                    title = "Máy sắp bị khóa"
                    msg = f"Lý do: {why}.\nSau khoảng {int(wait)} giây máy sẽ khóa và một số ứng dụng sẽ đóng."
                    can_save: bool = wait >= 30
                    if can_save:
                        msg += " Em hãy lưu bài nhé."
                    with cfg_lock:
                        state_ref.setdefault("pending_notifications", []).append({"id": f"lock-{int(time.time())}", "title": title, "message": msg})
                    if not args.no_popup:
                        show_transparent_block_popup(title, msg, key="lock-notice")
                elif now_mono - grace_started_mono >= wait:
                    do_lock_apps = True
                    if os.name == "nt" and (now_mono - float(state_ref.get("last_lock_mono", 0.0)) >= LOCK_COOLDOWN_SEC):
                        state_ref["last_lock_mono"] = now_mono
                        do_lock_ws = locked_since_notice = True

            lock_reason: str = ""
            if do_lock_apps:
                if force_locked:
                    lock_reason = "Ba mẹ khóa máy"
                elif not schedule_ok:
                    lock_reason = "Ngoài khung giờ cho phép"
                else:
                    lock_reason = "Hết hạn mức trong ngày"
            if lock_reason and lock_reason != lock_reported:
                with cfg_lock:
                    enqueue_event("locked", lock_reason)
            lock_reported = lock_reason

            if warn_to_show is not None:
                mark, title, msg = warn_to_show
                with cfg_lock:
                    state_ref.setdefault("pending_notifications", []).append({"id": f"warn-{mark}-{int(time.time())}", "title": title, "message": msg})
                if not args.no_popup:
                    show_transparent_block_popup(title, msg, key=f"warn-{mark}")

            if do_lock_apps:
                enforce_blocked_apps_legacy(apps_to_close(DEFAULT_TIMEUP_APPS, allowed_names))
            if do_lock_ws:
                threading.Thread(target=lock_screen, daemon=True).start()

            if blocker_results:
                new_events = [
                    {
                        "idempotency_key": f"appblock-{device_id}-{res.decision.process_name}-{res.decision.pid}-{int(time.time())}",
                        "event_type": "app_blocked",
                        "target": res.decision.process_name,
                        "occurred_at": utcnow_iso(),
                        "detail": {"action": "terminate", "matched_by": res.decision.matched_by, "terminated": res.terminated},
                    }
                    for res in blocker_results
                ]
                with cfg_lock:
                    cfg.setdefault("offline_queue", []).extend(new_events)
                    flush_config_locked()

            locking_soon: bool = grace_started_mono is not None and not do_lock_apps and (force_locked or not schedule_ok or used_seconds >= limit_sec)
            lock_due_in: float | None = wait - (time.monotonic() - grace_started_mono) if locking_soon else None
            slot_due_in: float = seconds_to_next_slot(local_now())
            bonus_left: float = float(state_ref.get("bonus_until_mono", 0.0)) - time.monotonic()
            if bonus_left > 0:
                slot_due_in = min(slot_due_in, bonus_left)
            wait_for_next_tick(wake_main, stop_event, next_tick_delay(args.interval, lock_due_in, slot_due_in))
    except KeyboardInterrupt:
        safe_log("\n[agent] Da dung theo yeu cau (Ctrl+C).")
    finally:
        stop_workers.set()
        ws_client.stop()
        dns_proxy.stop()
        try:
            local_server.shutdown()
            local_server.server_close()
        except Exception:
            pass
        restore_system_dns()


if __name__ == "__main__":
    main()