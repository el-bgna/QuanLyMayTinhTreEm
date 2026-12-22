import argparse
import atexit
from concurrent.futures import ThreadPoolExecutor
import ctypes
from datetime import datetime, timezone
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import platform
import re
import signal
import socket
import socketserver
import subprocess
import threading
import time
import urllib.error
from urllib.parse import urlencode
import urllib.request
import uuid

from app_blocker import AppBlocker, BlockActionResult
from dns_proxy import LocalDNSProxy

try:
    import websocket  # pip install websocket-client
except ImportError:
    websocket = None

try:
    import winreg
except ImportError:
    winreg = None

BASE_DIR = Path(__file__).resolve().parent
CONFIG_PATH = BASE_DIR / "config.json"
DNS_BACKUP_PATH = BASE_DIR / f"dns_backup_{os.getpid()}.json"
HOSTS_PATH = Path(r"C:\Windows\System32\drivers\etc\hosts")
HOSTS_MARKER_START = "# >>> OGK-AGENT BLOCK START >>>"
HOSTS_MARKER_END = "# <<< OGK-AGENT BLOCK END <<<"
DEFAULT_TIMEUP_APPS = ["chrome.exe", "msedge.exe", "cockcoc.exe", "firefox.exe", "notepad.exe"]
IDLE_LIMIT_SEC = 300.0
FIREWALL_RULE_NAME = "OGK-AGENT-BLOCK"
INVENTORY_SYNC_INTERVAL_SEC = 15.0
WARN_THRESHOLDS_SEC = (600, 300, 60)
GRACE_PERIOD_SEC = 60.0
LOCK_COOLDOWN_SEC = 10.0
POLICY_HMAC_SECRET = os.getenv("OGK_HMAC_SECRET", "ogk_dev_secret_key_change_in_prod")
STRICT_HMAC = os.getenv("OGK_STRICT_HMAC", "false").lower() == "true"

_DNS_RESTORE_LOCK = threading.Lock()
_DNS_RESTORED_ONCE = False


class LASTINPUTINFO(ctypes.Structure):
    _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint)]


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


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def is_allowed_by_schedule(schedule_7x48, now_dt=None):
    if not isinstance(schedule_7x48, dict) or not schedule_7x48:
        return True
    dt = now_dt or datetime.now()
    slots = schedule_7x48.get(str(dt.weekday()))
    if not isinstance(slots, list) or len(slots) != 48:
        return True
    slot_idx = dt.hour * 2 + (1 if dt.minute >= 30 else 0)
    return bool(slots[slot_idx])


def today_str() -> str:
    return datetime.now().strftime("%Y-%m-%d")


def load_config() -> dict:
    if CONFIG_PATH.exists():
        try:
            return json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {}


def save_config(cfg: dict) -> None:
    CONFIG_PATH.write_text(json.dumps(cfg, indent=2, ensure_ascii=False), encoding="utf-8")


def cleanup_stale_dns_backups() -> None:
    for p in BASE_DIR.glob("dns_backup_*.json"):
        if p == DNS_BACKUP_PATH:
            continue
        try:
            p.unlink(missing_ok=True)
        except Exception:
            pass


def _run_ps(cmd: str, timeout: int = 8) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", cmd],
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _dns_selftest(host: str = "127.0.0.1", port: int = 53) -> bool:
    pkt = (
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x07example\x03com\x00\x00\x01\x00\x01"
    )
    for _ in range(3):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(1.0)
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
        proc = _run_ps(
            "Get-DnsClientServerAddress -AddressFamily IPv4 | "
            "Where-Object {$_.ServerAddresses.Count -gt 0} | "
            "Select-Object -ExpandProperty ServerAddresses"
        )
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
            "$nics | ForEach-Object { "
            "  $dns = (Get-DnsClientServerAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4).ServerAddresses; "
            "  [PSCustomObject]@{Alias=$_.Name; Index=$_.ifIndex; Dns=$dns} "
            "} | ConvertTo-Json -Compress"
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
            if old_servers:
                backup[alias] = old_servers

            res = _run_ps(
                f"Set-DnsClientServerAddress -InterfaceIndex {int(idx)} -ServerAddresses '{listen_ip}'; "
                f"Set-DnsClientServerAddress -InterfaceIndex {int(idx)} -ResetServerAddresses -AddressFamily IPv6"
            )
            if res.returncode == 0:
                changed_aliases.append(alias)

        if not changed_aliases:
            return False

        DNS_BACKUP_PATH.write_text(json.dumps(backup, indent=2, ensure_ascii=False), encoding="utf-8")
        subprocess.run(["ipconfig", "/flushdns"], capture_output=True, text=True, timeout=6)
        print(f"[agent][DNS] Da ep DNS IPv4 -> {listen_ip} cho: {changed_aliases}")
        return True
    except Exception as exc:
        print(f"[agent][DNS] Loi ep DNS (fail-open, giu nguyen mang): {exc}")
        return False


def restore_system_dns() -> None:
    if os.name != "nt":
        return
    with _DNS_RESTORE_LOCK:
        global _DNS_RESTORED_ONCE
        if _DNS_RESTORED_ONCE:
            return
        _DNS_RESTORED_ONCE = True
    try:
        if not DNS_BACKUP_PATH.exists():
            return
        backup = json.loads(DNS_BACKUP_PATH.read_text(encoding="utf-8"))
        if isinstance(backup, dict):
            for alias, servers in backup.items():
                clean = [str(s).strip() for s in (servers or []) if str(s).strip() and str(s).strip() != "127.0.0.1"]
                ps_cmd = (
                    f"Set-DnsClientServerAddress -InterfaceAlias '{alias}' -ResetServerAddresses"
                    if not clean
                    else f"Set-DnsClientServerAddress -InterfaceAlias '{alias}' -ServerAddresses @({','.join(repr(s) for s in clean)})"
                )
                _run_ps(ps_cmd)
        subprocess.run(["ipconfig", "/flushdns"], capture_output=True, text=True, timeout=6)
        DNS_BACKUP_PATH.unlink(missing_ok=True)
        print("[agent][DNS] Da khoi phuc DNS he thong.")
    except Exception as exc:
        print(f"[agent][DNS] Loi khoi phuc DNS: {exc}")


def disable_browser_doh_policies() -> None:
    if os.name != "nt" or winreg is None:
        return
    policy_paths = [
        r"SOFTWARE\Policies\Microsoft\Edge",
        r"SOFTWARE\Policies\Google\Chrome",
        r"SOFTWARE\Policies\CocCoc\Browser",
    ]
    applied = []
    for subkey in policy_paths:
        try:
            with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, subkey, 0, winreg.KEY_SET_VALUE) as key:
                winreg.SetValueEx(key, "DnsOverHttpsMode", 0, winreg.REG_SZ, "off")
            applied.append(subkey.split("\\")[-1])
        except Exception:
            pass
    if applied:
        print(f"[agent][DNS] Da tat DoH policy cho: {applied}")


def api_request(
    url: str,
    method: str = "GET",
    payload: dict | None = None,
    token: str | None = None,
    timeout: float = 8.0,
) -> dict | list:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Accept", "application/json")
    if payload is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token.strip()}")

    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8")
        return json.loads(raw) if raw else {}


def enroll_device(server_url: str, enroll_code: str) -> dict:
    url = f"{server_url.rstrip('/')}/enroll"
    body = {
        "enroll_code": enroll_code.strip().upper(),
        "hostname": socket.gethostname() or "win11-client",
        "os_version": f"{platform.system()} {platform.release()}",
        "agent_version": "0.3.0",
    }
    res = api_request(url, method="POST", payload=body)
    return res if isinstance(res, dict) else {}


def _normalize_domain(raw: str) -> str:
    d = raw.strip().lower()
    d = re.sub(r"^https?://", "", d)
    d = d.split("/")[0].split("?")[0].split("#")[0].strip(".")
    if d.startswith("www."):
        d = d[4:]
    return d


def compute_policy_signature(device_id: str, version: int, daily_limit: int, blocked_domains: list[str]) -> str:
    clean_domains = sorted({_normalize_domain(d) for d in blocked_domains if _normalize_domain(d)})
    raw = f"{device_id}:{int(version)}:{int(daily_limit)}:{','.join(clean_domains)}".encode("utf-8")
    return hmac.new(POLICY_HMAC_SECRET.encode("utf-8"), raw, hashlib.sha256).hexdigest()


def verify_and_accept_policy(
    policy: dict,
    device_id: str,
    current_version: int,
    enqueue_event_fn,
) -> tuple[bool, str]:
    ver = int(policy.get("policy_version", current_version))
    if ver < int(current_version):
        enqueue_event_fn(
            "policy_rollback_rejected",
            device_id,
            detail={"received_version": ver, "current_version": current_version},
        )
        print(f"[agent][HMAC] Tu choi policy rollback v{ver} < v{current_version}")
        return False, "rollback_rejected"

    limit_min = int(policy.get("daily_limit_minutes", 120))
    domains = list(policy.get("blocked_domains") or [])
    sig = str(policy.get("signature") or "").strip().lower()
    expected = compute_policy_signature(device_id, ver, limit_min, domains)

    if not sig or (sig.startswith("dev_sig_") and not STRICT_HMAC):
        return True, "dev_fallback"

    if not hmac.compare_digest(expected, sig):
        enqueue_event_fn(
            "policy_tamper_rejected",
            device_id,
            detail={"received_version": ver, "signature_prefix": sig[:10]},
        )
        print(f"[agent][HMAC] CANH BAO: Sai chu ky policy v{ver}, giu nguyen policy cu!")
        return False, "invalid_hmac"

    return True, "verified"


class AgentWSClient:
    def __init__(self, server_url: str, device_id: str, token: str, on_cmd):
        ws_base = server_url.replace("https://", "wss://").replace("http://", "ws://").rstrip("/")
        self.url = f"{ws_base}/ws/agent/{device_id}?{urlencode({'token': token})}"
        self.device_id = device_id
        self.on_cmd = on_cmd
        self._stop = threading.Event()
        self._ws = None
        self._thread: threading.Thread | None = None

    def send_ack(self, cmd_id: str, action: str, sent_at_utc: str | None, status: str = "ok") -> None:
        if self._ws is None:
            return
        try:
            self._ws.send(json.dumps({
                "type": "ack",
                "cmd_id": cmd_id,
                "action": action,
                "sent_at_utc": sent_at_utc,
                "status": status,
            }))
        except Exception as exc:
            print(f"[agent][WS] Loi gui ack {cmd_id}: {exc}")

    def _on_open(self, _ws) -> None:
        print(f"[agent][WS] Da ket noi WS cho {self.device_id}")

    def _on_error(self, _ws, err) -> None:
        print(f"[agent][WS] Loi WS: {err}")

    def _on_close(self, _ws, code, msg) -> None:
        print(f"[agent][WS] Dong WS (code={code}, msg={msg})")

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
        print(f"[agent][WS] Nhan lenh action={action} cmd_id={cmd_id} payload={payload}")
        self.on_cmd(action, payload)
        if cmd_id:
            self.send_ack(cmd_id, action, sent_at_utc, "executed")

    def _loop(self) -> None:
        if websocket is None:
            return
        delay = 1.0
        while not self._stop.is_set():
            try:
                ws = websocket.WebSocketApp(
                    self.url,
                    on_open=self._on_open,
                    on_message=self._on_message,
                    on_error=self._on_error,
                    on_close=self._on_close,
                )
                self._ws = ws
                ws.run_forever(ping_interval=15, ping_timeout=10)
            except Exception as exc:
                print(f"[agent][WS] Exception run_forever: {exc}")
            finally:
                self._ws = None
            if self._stop.is_set():
                break
            time.sleep(delay)
            delay = min(delay * 1.5, 4.0)

    def start(self) -> None:
        if websocket is None:
            print("[agent][WS] Chua cai websocket-client, tam dung WS listener.")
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


def _resolve_domain_ips(domains: list[str]) -> list[str]:
    ips: set[str] = set()
    targets: set[str] = set()
    for d in domains:
        targets.add(d)
        targets.add(f"www.{d}")
        if d == "youtube.com":
            targets.update({"m.youtube.com", "youtu.be", "youtubei.googleapis.com"})
        elif d == "facebook.com":
            targets.update({"m.facebook.com", "web.facebook.com", "fb.com"})

    for host in targets:
        try:
            infos = socket.getaddrinfo(host, None)
            for info in infos:
                ip = info[4][0]
                if ip and ip not in ("127.0.0.1", "::1", "0.0.0.0"):
                    ips.add(ip)
        except Exception:
            pass
    return sorted(ips)


def _sync_firewall_block(domains: list[str]) -> None:
    if os.name != "nt":
        return
    subprocess.run(
        ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={FIREWALL_RULE_NAME}"],
        capture_output=True,
        text=True,
    )
    if not domains:
        return

    ips = _resolve_domain_ips(domains)
    if not ips:
        return

    chunk_size = 150
    for idx in range(0, len(ips), chunk_size):
        chunk = ",".join(ips[idx : idx + chunk_size])
        subprocess.run(
            [
                "netsh",
                "advfirewall",
                "firewall",
                "add",
                "rule",
                f"name={FIREWALL_RULE_NAME}",
                "dir=out",
                "action=block",
                f"remoteip={chunk}",
                "enable=yes",
            ],
            capture_output=True,
            text=True,
        )


def apply_hosts_block(blocked_domains: list[str]) -> bool:
    if os.name != "nt" or not HOSTS_PATH.exists():
        return False

    try:
        content = HOSTS_PATH.read_text(encoding="utf-8", errors="ignore")
        lines = content.splitlines()
        cleaned: list[str] = []
        skip = False
        for line in lines:
            if line.strip() == HOSTS_MARKER_START:
                skip = True
                continue
            if line.strip() == HOSTS_MARKER_END:
                skip = False
                continue
            if not skip:
                cleaned.append(line)

        domains = sorted({_normalize_domain(d) for d in blocked_domains if _normalize_domain(d)})
        if domains:
            cleaned.append(HOSTS_MARKER_START)
            for domain in domains:
                hosts_to_block = [domain, f"www.{domain}"]
                if domain == "youtube.com":
                    hosts_to_block.extend(["m.youtube.com", "youtu.be", "youtubei.googleapis.com"])
                elif domain == "facebook.com":
                    hosts_to_block.extend(["m.facebook.com", "web.facebook.com", "fb.com"])

                for h in hosts_to_block:
                    cleaned.append(f"127.0.0.1 {h}")
                    cleaned.append(f"::1 {h}")
            cleaned.append(HOSTS_MARKER_END)

        new_content = "\n".join(cleaned) + "\n"
        HOSTS_PATH.write_text(new_content, encoding="utf-8")
        _sync_firewall_block(domains)
        subprocess.run(["ipconfig", "/flushdns"], capture_output=True, text=True)
        print(f"[agent] Da cap nhat file hosts & firewall cho {len(domains)} ten mien: {domains}")
        return True
    except PermissionError:
        print("[agent] Canh bao: Can chay terminal voi quyen Administrator de sua file hosts/firewall.")
        return False
    except Exception as exc:
        print(f"[agent] Loi cap nhat chan ten mien: {exc}")
        return False


def show_transparent_block_popup(title: str, message: str) -> None:
    if os.name != "nt":
        return

    def _worker() -> None:
        try:
            MB_OK = 0x00000000
            MB_ICONWARNING = 0x00000030
            MB_TOPMOST = 0x00040000
            ctypes.windll.user32.MessageBoxW(None, message, title, MB_OK | MB_ICONWARNING | MB_TOPMOST)
        except Exception:
            pass

    threading.Thread(target=_worker, daemon=True).start()


def enforce_blocked_apps_legacy(blocked_apps: list[str]) -> list[str]:
    if os.name != "nt" or not blocked_apps:
        return []

    targets = {app.strip().lower() for app in blocked_apps if app.strip()}
    if not targets:
        return []

    killed: list[str] = []
    try:
        proc = subprocess.run(["tasklist", "/FO", "CSV", "/NH"], capture_output=True, text=True)
        running_images: set[str] = set()
        for row in proc.stdout.splitlines():
            parts = [p.strip('"') for p in row.split('","')]
            if parts and parts[0]:
                running_images.add(parts[0].lower())

        for target in targets:
            exe_name = target if target.endswith(".exe") else f"{target}.exe"
            if exe_name in running_images:
                res = subprocess.run(["taskkill", "/F", "/IM", exe_name], capture_output=True, text=True)
                if res.returncode == 0:
                    killed.append(exe_name)
    except Exception as exc:
        print(f"[agent] Loi kiem tra tien trinh: {exc}")

    return killed


def send_events(server_url: str, device_id: str, token: str, events: list[dict]) -> bool:
    if not events:
        return True
    url = f"{server_url.rstrip('/')}/events"
    try:
        res = api_request(url, method="POST", payload={"device_id": device_id, "events": events}, token=token)
        if isinstance(res, dict):
            print(
                f"[agent] Da gui {res.get('accepted', 0)} su kien moi, "
                f"chong trung {res.get('deduplicated', 0)} su kien."
            )
        return True
    except Exception as exc:
        print(f"[agent] Loi gui events: {exc}")
        return False


def send_access_request(
    server_url: str,
    device_id: str,
    token: str,
    request_type: str,
    target: str,
    reason: str,
) -> dict:
    url = f"{server_url.rstrip('/')}/requests"
    payload = {
        "device_id": device_id,
        "request_type": request_type,
        "target": target,
        "reason": reason,
    }
    res = api_request(url, method="POST", payload=payload, token=token)
    return res if isinstance(res, dict) else {}


def _extract_minutes(item: dict) -> int:
    for key in ("extra_minutes", "requested_minutes", "minutes"):
        val = item.get(key)
        if isinstance(val, (int, float)) and int(val) > 0:
            return int(val)
        if isinstance(val, str) and val.strip().isdigit() and int(val.strip()) > 0:
            return int(val.strip())

    target = str(item.get("target") or "").strip().lower()
    if target.startswith("+") and target.endswith("m") and target[1:-1].isdigit():
        return max(1, int(target[1:-1]))
    if target.startswith("+") and target.endswith("h") and target[1:-1].isdigit():
        return max(1, int(target[1:-1]) * 60)
    return 15


def _format_minutes_vn(mins: int) -> str:
    if mins == 60:
        return "1 tiếng"
    if mins == 120:
        return "2 tiếng"
    if mins > 60 and mins % 60 == 0:
        return f"{mins // 60} tiếng"
    return f"{mins} phút"


def _build_decision_notification(item: dict) -> tuple[str, str, int]:
    req_type = str(item.get("request_type") or "").strip()
    target = str(item.get("target") or "").strip()
    status = str(item.get("status") or "").strip().lower()
    is_extend = req_type == "extend_time" or target.startswith("+")

    if is_extend:
        mins = _extract_minutes(item)
        time_txt = _format_minutes_vn(mins)
        if status == "approved":
            return (
                "Bố/mẹ đã đồng ý cộng thêm giờ!",
                f"Bố/mẹ đã duyệt cộng thêm {time_txt} thời gian sử dụng cho em.",
                mins,
            )
        return (
            "Yêu cầu xin thêm giờ chưa được duyệt",
            f"Bố/mẹ đã từ chối yêu cầu xin thêm {time_txt} của em.",
            0,
        )

    subj = target or "trang web/ứng dụng"
    if status == "approved":
        return (
            "Bố/mẹ đã đồng ý mở chặn!",
            f"Bố/mẹ đã duyệt mở chặn '{subj}' cho em.",
            0,
        )
    return (
        "Yêu cầu mở chặn chưa được duyệt",
        f"Bố/mẹ đã từ chối yêu cầu mở chặn '{subj}' của em.",
        0,
    )


def _normalize_learned_map(raw_map: object, blocked_names, legacy_hashes) -> dict[str, list[str]]:
    allowed = {str(n or "").strip().lower() for n in blocked_names if str(n or "").strip()}
    cleaned: dict[str, set[str]] = {}
    if isinstance(raw_map, dict):
        for k, vals in raw_map.items():
            key = str(k or "").strip().lower()
            if not key or key not in allowed:
                continue
            hs = {str(h or "").strip().lower() for h in (vals or []) if str(h or "").strip()}
            if hs:
                cleaned[key] = hs
    legacy = {str(h or "").strip().lower() for h in (legacy_hashes or []) if str(h or "").strip()}
    if legacy and not cleaned and allowed:
        for key in allowed:
            cleaned[key] = set(legacy)
    return {k: sorted(v) for k, v in sorted(cleaned.items()) if v}


def _format_warn_label(mark_sec: int) -> str:
    if mark_sec >= 60 and mark_sec % 60 == 0:
        return f"{mark_sec // 60} phút"
    return f"{mark_sec} giây"


class ThreadingLocalHTTPServer(socketserver.ThreadingMixIn, HTTPServer):
    daemon_threads = True


def start_local_tray_bridge(
    cfg: dict,
    state_ref: dict,
    cfg_lock: threading.Lock,
    save_cfg_fn,
    enqueue_event_fn,
    server_url: str,
    device_id: str,
    token: str,
):
    class LocalHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def _send_cors_headers(self) -> None:
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")

        def do_OPTIONS(self):
            self.send_response(204)
            self._send_cors_headers()
            self.end_headers()

        def do_GET(self):
            clean_path = self.path.split("?", 1)[0]
            if clean_path == "/extension-config":
                with cfg_lock:
                    payload = {
                        "ok": True,
                        "serverUrl": str(cfg.get("server_url") or server_url).rstrip("/"),
                        "deviceId": str(cfg.get("device_id") or device_id),
                        "deviceToken": str(cfg.get("device_token") or token),
                        "enabled": True,
                    }
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(200)
                self._send_cors_headers()
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if clean_path in {"/child-view", "/child-view.html"}:
                view_path = BASE_DIR / "child_local_view.html"
                if not view_path.exists():
                    self.send_response(404)
                    self.end_headers()
                    return
                body = view_path.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if clean_path == "/local-status":
                with cfg_lock:
                    policy_obj = cfg.get("policy", {}) if isinstance(cfg.get("policy"), dict) else {}
                    limit_min = int(policy_obj.get("daily_limit_minutes", 120))
                    used_sec = int(cfg.get("used_seconds", 0))
                    rem_sec = max(0, limit_min * 60 - used_sec)

                    pending_notifs = list(state_ref.get("pending_notifications", []))
                    state_ref["pending_notifications"] = []

                    remote = state_ref.get("remote_summary") if isinstance(state_ref.get("remote_summary"), dict) else {}
                    stats = remote.get("stats") if isinstance(remote.get("stats"), dict) else {}
                    blocked_summary = stats.get("blocked_summary") if isinstance(stats.get("blocked_summary"), dict) else {}

                    payload = {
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
                        "blocked_events": remote.get("blocked_events") or [],
                        "parent_changes": remote.get("parent_changes") or [],
                        "stats_source": "server" if remote else "local",
                        "is_online": bool(state_ref.get("is_online", False)),
                        "is_paused": bool(state_ref.get("is_paused", False)),
                        "recent_usage": list(state_ref.get("recent_usage", []))[-15:],
                        "notifications": pending_notifs,
                        "notification": pending_notifs[0] if pending_notifs else None,
                    }
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(200)
                self._send_cors_headers()
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.end_headers()

        def do_POST(self):
            if self.path == "/child-request":
                length = int(self.headers.get("Content-Length", 0))
                raw = self.rfile.read(length).decode("utf-8")
                data = json.loads(raw) if raw else {}

                subject_raw = str(data.get("subject") or "").strip()
                reason_raw = str(data.get("reason") or "").strip()
                is_extra_time = subject_raw.startswith("extra_time_") or data.get("type") == "extend_time"
                req_type = "extend_time" if is_extra_time else "unblock_target"

                if is_extra_time:
                    mins_val = int(data.get("requested_minutes") or 0)
                    if mins_val <= 0 and subject_raw.startswith("extra_time_") and subject_raw.endswith("m"):
                        try:
                            mins_val = int(subject_raw[len("extra_time_"):-1])
                        except ValueError:
                            mins_val = 15
                    if mins_val <= 0:
                        mins_val = 15
                    target_val = f"+{mins_val}m"
                else:
                    target_val = subject_raw

                sent_ok = False
                try:
                    send_access_request(
                        server_url=server_url,
                        device_id=device_id,
                        token=token,
                        request_type=req_type,
                        target=target_val,
                        reason=reason_raw,
                    )
                    sent_ok = True
                except Exception as exc:
                    print(f"[agent] Chua gui duoc /requests truc tiep, dua vao hang doi: {exc}")

                with cfg_lock:
                    enqueue_event_fn(
                        event_type="unlock_request",
                        target=target_val[:120],
                        duration_sec=0,
                    )
                    save_cfg_fn(cfg)

                body = json.dumps({"ok": True, "sent_request": sent_ok}).encode("utf-8")
                self.send_response(200)
                self._send_cors_headers()
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.end_headers()

    server = ThreadingLocalHTTPServer(("127.0.0.1", 8765), LocalHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()


def get_foreground_app_name() -> str:
    if os.name != "nt":
        return ""
    try:
        hwnd = ctypes.windll.user32.GetForegroundWindow()
        if not hwnd:
            return ""
        pid = ctypes.c_ulong()
        ctypes.windll.user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if not pid.value:
            return ""
        proc = subprocess.run(
            ["tasklist", "/FI", f"PID eq {pid.value}", "/FO", "CSV", "/NH"],
            capture_output=True,
            text=True,
            timeout=2,
        )
        for row in proc.stdout.splitlines():
            parts = [p.strip('"') for p in row.split('","')]
            if parts and parts[0].lower().endswith(".exe"):
                exe = parts[0].lower()
                if exe not in {"shellexperiencehost.exe", "searchhost.exe", "lockapp.exe"}:
                    return exe
    except Exception:
        pass
    return ""


def main() -> None:
    parser = argparse.ArgumentParser(description="OGK Windows Client Agent")
    parser.add_argument("--server", default=os.getenv("OGK_SERVER_URL", "http://192.168.1.146:8000"))
    parser.add_argument("--enroll-code", default="", help="Ma ghep doi 8 ky tu tao tu Server")
    parser.add_argument("--interval", type=int, default=3, help="Chu ky heartbeat (giay)")
    parser.add_argument("--request-time", type=int, default=0, help="Gui yeu cau xin them N phut roi thoat")
    parser.add_argument("--reason", default="Em can them thoi gian hoan thanh bai tap", help="Ly do gui yeu cau")
    parser.add_argument("--no-popup", action="store_true", help="Tat hop thoai MessageBox khi chan app")
    parser.add_argument("--capture-dns", action="store_true", help="Bat ep DNS IPv4 he thong ve 127.0.0.1 (mac dinh TAT)")
    parser.add_argument("--no-capture-dns", action="store_true", help="Khong ep DNS IPv4 he thong ve 127.0.0.1")
    args = parser.parse_args()

    cleanup_stale_dns_backups()
    atexit.register(restore_system_dns)

    def _sig_handler(_signum, _frame):
        restore_system_dns()
        raise SystemExit(0)

    for sig_name in ("SIGINT", "SIGTERM"):
        if hasattr(signal, sig_name):
            try:
                signal.signal(getattr(signal, sig_name), _sig_handler)
            except Exception:
                pass

    cfg = load_config()
    server_url = args.server.rstrip("/")

    if args.enroll_code or not cfg.get("device_token"):
        code = args.enroll_code.strip() or input("Nhap ma ghep doi 8 ky tu (enroll_code): ").strip()
        res = enroll_device(server_url, code)
        cfg = {
            "server_url": server_url,
            "device_id": res["device_id"],
            "device_token": res["device_token"],
            "child_name": res.get("child_name", ""),
            "policy_version": res.get("policy_version", 1),
            "policy": {
                "daily_limit_minutes": 120,
                "blocked_domains": [],
                "blocked_apps": [],
                "blocked_app_hashes": [],
                "allowed_app_hashes": [],
                "safesearch_enabled": True,
            },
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
        print(f"[agent] Enroll thanh cong! device_id={cfg['device_id']} | be={cfg['child_name']}")

    cfg["server_url"] = server_url
    cfg.setdefault("offline_queue", [])
    cfg.setdefault("usage_by_date", {})
    cfg.setdefault("notified_request_ids", [])
    cfg.setdefault("learned_app_map", {})
    cfg.setdefault("learned_app_hashes", [])
    cfg.setdefault("last_bonus_epoch", 0)
    if not isinstance(cfg["usage_by_date"], dict):
        cfg["usage_by_date"] = {}
    if not isinstance(cfg["notified_request_ids"], list):
        cfg["notified_request_ids"] = []
    if not isinstance(cfg["learned_app_map"], dict):
        cfg["learned_app_map"] = {}
    if not isinstance(cfg["learned_app_hashes"], list):
        cfg["learned_app_hashes"] = []

    current_day = today_str()
    if cfg.get("usage_date") and "used_seconds" in cfg:
        prev_saved_day = str(cfg["usage_date"])
        cfg["usage_by_date"][prev_saved_day] = max(
            int(cfg["usage_by_date"].get(prev_saved_day, 0)),
            int(cfg.get("used_seconds", 0)),
        )
    cfg["usage_date"] = current_day
    cfg["used_seconds"] = int(cfg["usage_by_date"].get(current_day, 0))
    device_id = cfg["device_id"]
    token = cfg["device_token"]

    if args.request_time > 0:
        res = send_access_request(
            server_url=server_url,
            device_id=device_id,
            token=token,
            request_type="extend_time",
            target=f"+{args.request_time}m",
            reason=args.reason,
        )
        print("[agent] Da gui yeu cau xin them gio:", json.dumps(res, ensure_ascii=False))
        return

    cfg_lock = threading.Lock()
    state_ref = {
        "is_online": False,
        "is_paused": False,
        "recent_usage": [],
        "pending_notifications": [],
        "remote_summary": {},
        "last_summary_mono": 0.0,
        "force_sync": False,
        "reset_warnings": False,
        "force_locked": False,
        "bonus_until_mono": 0.0,
        "active_bonus_epoch": 0,
        "last_lock_mono": 0.0,
    }

    init_pol = cfg.get("policy", {}) if isinstance(cfg.get("policy"), dict) else {}
    init_blocked_names = init_pol.get("blocked_apps", []) or []
    init_learned_map = _normalize_learned_map(
        cfg.get("learned_app_map"),
        init_blocked_names,
        cfg.get("learned_app_hashes", []),
    )
    cfg["learned_app_map"] = init_learned_map
    cfg["learned_app_hashes"] = sorted({h for hs in init_learned_map.values() for h in hs})

    app_blocker = AppBlocker(
        blocked_names=init_blocked_names,
        blocked_sha256=init_pol.get("blocked_app_hashes") or init_pol.get("blocked_sha256") or [],
        learned_map=init_learned_map,
        allowed_sha256=init_pol.get("allowed_app_hashes") or init_pol.get("allowed_sha256") or [],
        policy_source=f"Chính sách phụ huynh (v{cfg.get('policy_version', 1)})",
    )

    def enqueue_event(event_type: str, target: str, duration_sec: int = 0, detail: dict | None = None) -> None:
        ev = {
            "idempotency_key": f"{event_type}-{device_id}-{today_str()}-{uuid.uuid4().hex[:12]}",
            "event_type": event_type,
            "target": target,
            "occurred_at": utcnow_iso(),
            "detail": detail if detail is not None else {"duration_sec": duration_sec},
        }
        q = cfg.setdefault("offline_queue", [])
        q.append(ev)
        if len(q) > 500:
            del q[:-500]
        recent = list(state_ref.get("recent_usage", []))
        recent.append(f"{datetime.now().strftime('%H:%M')} - {event_type}: {target}")
        state_ref["recent_usage"] = recent[-30:]

    def on_dns_event(ev_type: str, domain: str) -> None:
        if domain.strip().lower().rstrip(".") == "example.com":
            return
        with cfg_lock:
            enqueue_event(ev_type, domain, duration_sec=0)

    discovered_upstreams = discover_system_dns_upstreams()
    dns_proxy = LocalDNSProxy(
        listen_host="127.0.0.1",
        listen_port=53,
        upstream_dns=discovered_upstreams or [("1.1.1.1", 53), ("8.8.8.8", 53), ("9.9.9.9", 53)],
        on_event=on_dns_event,
    )
    dns_proxy.update_policy(
        init_pol.get("blocked_domains", []),
        bool(init_pol.get("safesearch_enabled", True)),
    )
    apply_hosts_block(init_pol.get("blocked_domains", []))
    dns_proxy.start()

    capture_dns_enabled = bool(args.capture_dns) and not bool(args.no_capture_dns)
    if capture_dns_enabled:
        disable_browser_doh_policies()
        if _dns_selftest("127.0.0.1", 53):
            apply_system_dns_capture("127.0.0.1")
        else:
            print("[agent][DNS] Self-test 127.0.0.1:53 fail -> giu DNS goc (fail-open).")
    else:
        print("[agent][DNS] Che do mac dinh: KHONG ep DNS IPv4 he thong (ten mien do Extension ghi nhan).")

    def _clear_bonus_state() -> None:
        state_ref["bonus_until_mono"] = 0.0
        state_ref["active_bonus_epoch"] = 0
        cfg.pop("last_bonus_until", None)
        cfg["last_bonus_epoch"] = 0

    def handle_ws_cmd(action: str, payload: dict) -> None:
        with cfg_lock:
            if action == "sync_policy":
                _clear_bonus_state()
                state_ref["force_locked"] = False
                state_ref["force_sync"] = True
                state_ref["reset_warnings"] = True
                print("[agent][WS] Nhan lenh sync_policy (da huy bonus).")
            elif action == "lock_now":
                print("[agent][WS] Nhan lenh lock_now.")
                _clear_bonus_state()
                state_ref["force_locked"] = True
                enforce_blocked_apps_legacy(DEFAULT_TIMEUP_APPS)
                now_m = time.monotonic()
                if os.name == "nt" and (now_m - float(state_ref.get("last_lock_mono", 0.0)) >= LOCK_COOLDOWN_SEC):
                    state_ref["last_lock_mono"] = now_m
                    subprocess.run(["rundll32.exe", "user32.dll,LockWorkStation"])
            elif action in {"unlock_now", "add_15m"}:
                mins = max(1, min(int(payload.get("minutes", 15) or 15), 120))
                epoch = int(payload.get("bonus_epoch") or 0)
                _clear_bonus_state()
                state_ref["force_locked"] = False
                state_ref["force_sync"] = True
                state_ref["reset_warnings"] = True
                if "daily_limit_minutes" in payload:
                    pol = cfg.setdefault("policy", {})
                    if isinstance(pol, dict):
                        pol["daily_limit_minutes"] = int(payload["daily_limit_minutes"])
                if "policy_version" in payload:
                    cfg["policy_version"] = int(payload["policy_version"])
                enqueue_event("override_granted", f"parent_{action}", mins * 60, {"minutes": mins, "bonus_epoch": epoch})
                save_config(cfg)
                print(f"[agent][WS] Da mo khoa & cong {mins}m (epoch={epoch}), force_sync=True.")

    ws_client = AgentWSClient(server_url, device_id, token, handle_ws_cmd)
    ws_client.start()

    def on_app_blocked(decision, terminated: bool) -> None:
        title = "Ứng dụng tạm dừng theo luật gia đình"
        msg = (
            f"Ứng dụng: {decision.process_name}\n"
            f"Lý do: {decision.reason}\n"
            f"Nguồn luật: {decision.policy_source}\n"
            f"Trạng thái: {'Đã dừng' if terminated else 'Không dừng được'}"
        )
        state_ref.setdefault("pending_notifications", []).append({
            "id": f"appblock-{decision.pid}-{int(time.time())}",
            "title": title,
            "message": msg,
        })
        if not args.no_popup:
            show_transparent_block_popup(title, msg)

    start_local_tray_bridge(
        cfg, state_ref, cfg_lock, save_config, enqueue_event,
        server_url, device_id, token
    )

    print(f"[agent] Bat dau chay cho {device_id} -> {server_url}")
    last_tick = time.monotonic()
    last_wall_ts = time.time()
    last_server_utc: str | None = None
    first_sync_done = False
    grace_started_mono: float | None = None
    warned_marks: set[int] = set()
    warned_day = today_str()
    last_limit_sec = int(init_pol.get("daily_limit_minutes", 120)) * 60
    last_inventory_sync = -INVENTORY_SYNC_INTERVAL_SEC
    sent_inventory_hashes: set[str] = set()

    try:
        while True:
            now_mono = time.monotonic()
            elapsed = max(0, int(now_mono - last_tick))
            last_tick = now_mono

            with cfg_lock:
                new_events: list[dict] = []
                now_wall = time.time()
                clock_shifted_back = False
                if now_wall < last_wall_ts - 5:
                    diff_sec = int(last_wall_ts - now_wall)
                    clock_shifted_back = True
                    print(f"[agent] Canh bao: Phat hien dong ho he thong bi lui ({diff_sec}s)!")
                    new_events.append({
                        "idempotency_key": f"clock-tamper-{device_id}-{int(now_wall)}-{diff_sec}",
                        "event_type": "clock_tamper_detected",
                        "target": socket.gethostname() or "win11-client",
                        "occurred_at": utcnow_iso(),
                        "detail": {"shift_back_sec": diff_sec},
                    })
                last_wall_ts = now_wall

                today_key = today_str()
                if today_key != warned_day:
                    warned_day = today_key
                    warned_marks.clear()
                    grace_started_mono = None

                prev_day = cfg.get("usage_date")
                if prev_day and str(prev_day) != today_key:
                    prev_day_str = str(prev_day)
                    cfg["usage_by_date"][prev_day_str] = max(
                        int(cfg["usage_by_date"].get(prev_day_str, 0)),
                        int(cfg.get("used_seconds", 0)),
                    )
                cfg["usage_date"] = today_key
                restored_sec = max(
                    int(cfg["usage_by_date"].get(today_key, 0)),
                    int(cfg.get("used_seconds", 0)) if str(prev_day or today_key) == today_key else 0,
                )
                cfg["usage_by_date"][today_key] = restored_sec
                cfg["used_seconds"] = restored_sec

                idle_sec = get_idle_seconds()
                is_idle = idle_sec > IDLE_LIMIT_SEC
                state_ref["is_paused"] = is_idle

                if not is_idle and not clock_shifted_back:
                    updated_sec = (
                        max(int(cfg.get("used_seconds", 0)), int(cfg["usage_by_date"].get(today_key, 0)))
                        + elapsed
                    )
                    cfg["used_seconds"] = updated_sec
                    cfg["usage_by_date"][today_key] = updated_sec
                elif is_idle:
                    print(f"[agent] Dang nhan roi (idle={int(idle_sec)}s > {int(IDLE_LIMIT_SEC)}s), tam dung cong gio.")

                current_ver = int(cfg.get("policy_version", 1))
                server_online = False

                try:
                    hb = api_request(
                        f"{server_url}/heartbeat",
                        method="POST",
                        payload={
                            "device_id": device_id,
                            "policy_version": current_ver,
                            "uptime_sec": int(cfg.get("used_seconds", 0)),
                            "agent_status": "running",
                            "is_idle": is_idle,
                        },
                        token=token,
                    )
                    server_online = True
                    if isinstance(hb, dict):
                        server_time_utc = hb.get("server_time_utc")
                        if server_time_utc and last_server_utc and server_time_utc < last_server_utc:
                            print("[agent] Canh bao: Thoi gian server lui so voi lan heartbeat truoc.")
                        if server_time_utc:
                            last_server_utc = server_time_utc

                        if "force_locked" in hb:
                            state_ref["force_locked"] = bool(hb.get("force_locked"))

                        hb_epoch = int(hb.get("bonus_epoch") or 0)
                        hb_bonus_until = hb.get("bonus_until") if hb.get("bonus_active") else None
                        if not hb_bonus_until or hb_epoch <= 0:
                            _clear_bonus_state()
                        elif hb_epoch != int(cfg.get("last_bonus_epoch") or 0):
                            try:
                                dt_bonus = datetime.fromisoformat(str(hb_bonus_until).replace("Z", "+00:00"))
                                if dt_bonus.tzinfo is None:
                                    dt_bonus = dt_bonus.replace(tzinfo=timezone.utc)
                                rem_bonus_sec = max(0.0, (dt_bonus - datetime.now(timezone.utc)).total_seconds())
                                if rem_bonus_sec > 0:
                                    state_ref["bonus_until_mono"] = now_mono + rem_bonus_sec
                                    state_ref["active_bonus_epoch"] = hb_epoch
                                    cfg["last_bonus_epoch"] = hb_epoch
                                    cfg["last_bonus_until"] = str(hb_bonus_until)
                                else:
                                    _clear_bonus_state()
                            except Exception:
                                _clear_bonus_state()

                        wipe_nonce = hb.get("wipe_nonce")
                        if hb.get("wipe_requested") and wipe_nonce and wipe_nonce != cfg.get("last_wipe_nonce"):
                            cfg["usage_by_date"] = {}
                            cfg["used_seconds"] = 0
                            cfg["offline_queue"] = []
                            cfg["notified_request_ids"] = []
                            cfg["learned_app_map"] = {}
                            cfg["learned_app_hashes"] = []
                            cfg["last_wipe_nonce"] = wipe_nonce
                            _clear_bonus_state()
                            state_ref["force_locked"] = False
                            state_ref["remote_summary"] = {}
                            new_events.clear()
                            warned_marks.clear()
                            grace_started_mono = None
                            state_ref["recent_usage"] = []
                            try:
                                api_request(
                                    f"{server_url}/devices/{device_id}/wipe-ack",
                                    method="POST",
                                    payload={"wipe_nonce": wipe_nonce},
                                    token=token,
                                )
                                print(f"[agent] Da xoa du lieu cuc bo & ack wipe ({wipe_nonce}).")
                            except Exception as exc:
                                print(f"[agent] Chua ack wipe duoc: {exc}")

                        print(
                            f"[agent] Heartbeat OK | policy_v={current_ver} | "
                            f"used={cfg['used_seconds'] // 60}/{cfg['policy'].get('daily_limit_minutes', 120)}m"
                        )

                        latest_ver = int(hb.get("latest_policy_version", current_ver))
                        force_sync = bool(state_ref.get("force_sync", False))
                        if hb.get("need_sync") or latest_ver != current_ver or not first_sync_done or force_sync:
                            policy = api_request(f"{server_url}/policy/{device_id}", method="GET")
                            if isinstance(policy, dict):
                                ok_pol, _reason = verify_and_accept_policy(policy, device_id, current_ver, enqueue_event)
                                if ok_pol:
                                    blocked_names = policy.get("blocked_apps", []) or []
                                    filtered_map = _normalize_learned_map(
                                        cfg.get("learned_app_map"),
                                        blocked_names,
                                        [],
                                    )
                                    active_learned = {h for hs in filtered_map.values() for h in hs}
                                    if isinstance(policy.get("blocked_app_hashes"), list):
                                        policy["blocked_app_hashes"] = [
                                            h for h in policy["blocked_app_hashes"]
                                            if str(h or "").strip().lower() in active_learned
                                        ]
                                    cfg["policy"] = policy
                                    cfg["policy_version"] = int(policy.get("policy_version", current_ver))
                                    cfg["learned_app_map"] = filtered_map
                                    cfg["learned_app_hashes"] = sorted(active_learned)
                                    apply_hosts_block(policy.get("blocked_domains", []))
                                    dns_proxy.update_policy(
                                        policy.get("blocked_domains", []),
                                        bool(policy.get("safesearch_enabled", True)),
                                    )
                                    first_sync_done = True
                                    state_ref["force_sync"] = False
                                    print(
                                        f"[agent] Da dong bo policy v{cfg['policy_version']}: "
                                        f"limit={policy.get('daily_limit_minutes')}m, "
                                        f"domains={policy.get('blocked_domains')}, apps={policy.get('blocked_apps')}"
                                    )

                    req_list = api_request(f"{server_url}/requests", method="GET", token=token)
                    if isinstance(req_list, list):
                        notified_set = {int(x) for x in cfg.get("notified_request_ids", []) if str(x).isdigit()}
                        for item in req_list:
                            if not isinstance(item, dict):
                                continue
                            item_dev = item.get("device_id")
                            if item_dev and str(item_dev) != str(device_id):
                                continue
                            req_id = item.get("id")
                            status = str(item.get("status") or "").strip().lower()
                            if req_id is None or status not in {"approved", "rejected"}:
                                continue
                            rid = int(req_id)
                            if rid in notified_set:
                                continue

                            notified_set.add(rid)
                            title_vn, msg_vn, added_mins = _build_decision_notification(item)

                            if status == "approved" and added_mins > 0:
                                pol = cfg.setdefault("policy", {})
                                cur_limit = int(pol.get("daily_limit_minutes", 120))
                                pol["daily_limit_minutes"] = cur_limit + added_mins
                                warned_marks.clear()
                                grace_started_mono = None

                            state_ref.setdefault("pending_notifications", []).append({
                                "id": rid,
                                "title": title_vn,
                                "message": msg_vn,
                            })
                            recent = list(state_ref.get("recent_usage", []))
                            recent.append(f"{datetime.now().strftime('%H:%M')} - {msg_vn}")
                            state_ref["recent_usage"] = recent[-30:]

                        cfg["notified_request_ids"] = sorted(notified_set)

                except urllib.error.HTTPError as exc:
                    print(f"[agent] HTTP {exc.code}: {exc.read().decode('utf-8', errors='replace')}")
                except Exception as exc:
                    print(f"[agent] Mat ket noi server (chay che do offline): {exc}")

                state_ref["is_online"] = server_online

                if server_online and (now_mono - float(state_ref.get("last_summary_mono", 0.0)) >= 5.0):
                    state_ref["last_summary_mono"] = now_mono
                    try:
                        summary = api_request(
                            f"{server_url}/child-summary/{device_id}",
                            method="GET",
                            token=token,
                            timeout=4.0,
                        )
                        if isinstance(summary, dict):
                            state_ref["remote_summary"] = summary
                    except Exception:
                        pass

                if now_mono - last_inventory_sync >= INVENTORY_SYNC_INTERVAL_SEC:
                    last_inventory_sync = now_mono
                    collect_fn = getattr(app_blocker, "collect_running_app_inventory", None)
                    inventory = collect_fn() if callable(collect_fn) else []
                    pending_inventory = [
                        item
                        for item in inventory
                        if str(item.get("sha256") or "").lower()
                        and str(item.get("sha256") or "").lower() not in sent_inventory_hashes
                    ]
                    if pending_inventory and server_online:
                        try:
                            api_request(
                                f"{server_url}/apps/inventory",
                                method="POST",
                                payload={"device_id": device_id, "apps": pending_inventory},
                                token=token,
                            )
                            for item in pending_inventory:
                                sent_inventory_hashes.add(str(item["sha256"]).lower())
                        except urllib.error.HTTPError as exc:
                            if exc.code != 404:
                                print(f"[agent] Chua gui duoc danh sach ung dung SHA-256: HTTP {exc.code}")
                        except Exception as exc:
                            print(f"[agent] Chua gui duoc danh sach ung dung SHA-256: {exc}")

                if server_online and elapsed > 0 and not is_idle and not clock_shifted_back:
                    fg_app = get_foreground_app_name()
                    target_name = fg_app if fg_app else (socket.gethostname() or "win11-client")
                    new_events.append({
                        "idempotency_key": f"usage-{device_id}-{today_str()}-{uuid.uuid4().hex[:12]}",
                        "event_type": "active_session",
                        "target": target_name,
                        "occurred_at": utcnow_iso(),
                        "detail": {"duration_sec": elapsed},
                    })
                    recent = list(state_ref.get("recent_usage", []))
                    recent.append(f"{datetime.now().strftime('%H:%M')} - Hoạt động máy tính (+{elapsed}s)")
                    state_ref["recent_usage"] = recent[-30:]

                pol = cfg.get("policy", {}) if isinstance(cfg.get("policy"), dict) else {}
                blocked_names = pol.get("blocked_apps", []) or []
                filtered_map = _normalize_learned_map(
                    cfg.get("learned_app_map"),
                    blocked_names,
                    [],
                )
                app_blocker.update_policy(
                    blocked_names=blocked_names,
                    blocked_sha256=pol.get("blocked_app_hashes") or pol.get("blocked_sha256") or [],
                    learned_map=filtered_map,
                    allowed_sha256=pol.get("allowed_app_hashes") or pol.get("allowed_sha256") or [],
                    policy_source=f"Chính sách phụ huynh (v{cfg.get('policy_version', 1)})",
                )
                if app_blocker.sync_learned_with_blocked_names(blocked_names):
                    cfg["learned_app_map"] = app_blocker.learned_map_dict()
                    cfg["learned_app_hashes"] = app_blocker.learned_hashes()

                block_results: list[BlockActionResult] = app_blocker.enforce_once(notify_callback=on_app_blocked)
                learned_updated = False
                for res in block_results:
                    dec = res.decision
                    if getattr(res, "learned_hash", False):
                        learned_updated = True
                    print(
                        f"[agent] Da chan ung dung cam: {dec.process_name} "
                        f"({dec.matched_by}, terminated={res.terminated})"
                    )
                    new_events.append({
                        "idempotency_key": f"appblock-{device_id}-{dec.process_name}-{dec.pid}-{int(now_wall)}",
                        "event_type": "app_blocked",
                        "target": dec.process_name,
                        "occurred_at": utcnow_iso(),
                        "detail": {
                            "action": "terminate",
                            "matched_by": dec.matched_by,
                            "terminated": res.terminated,
                        },
                    })
                if learned_updated:
                    cfg["learned_app_map"] = app_blocker.learned_map_dict()
                    cfg["learned_app_hashes"] = app_blocker.learned_hashes()

                sched = pol.get("schedule_7x48") if isinstance(pol, dict) else {}
                sched_allowed = is_allowed_by_schedule(sched)
                limit_sec = int(pol.get("daily_limit_minutes", 120)) * 60
                if limit_sec != last_limit_sec or state_ref.get("reset_warnings"):
                    if limit_sec != last_limit_sec:
                        _clear_bonus_state()
                    last_limit_sec = limit_sec
                    warned_marks.clear()
                    grace_started_mono = None
                    state_ref["reset_warnings"] = False

                remaining_sec = limit_sec - int(cfg["used_seconds"])
                quota_exceeded = cfg["used_seconds"] >= limit_sec

                force_locked = bool(state_ref.get("force_locked", False))
                bonus_until_mono = float(state_ref.get("bonus_until_mono", 0.0))
                bonus_active = (
                    (not force_locked)
                    and (bonus_until_mono > now_mono)
                    and ((not quota_exceeded) or int(state_ref.get("active_bonus_epoch") or 0) > 0)
                )
                if bonus_until_mono <= now_mono and bonus_until_mono > 0:
                    _clear_bonus_state()
                    bonus_active = False

                print(
                    f"[agent][DBG] used={cfg['used_seconds']}s limit={limit_sec}s rem={remaining_sec}s "
                    f"bonus={bonus_active} force_lock={force_locked} grace={grace_started_mono is not None}"
                )

                if bonus_active:
                    grace_started_mono = None
                    should_lock = False
                elif force_locked:
                    should_lock = True
                else:
                    if sched_allowed and not quota_exceeded:
                        grace_started_mono = None
                        for mark in WARN_THRESHOLDS_SEC:
                            if remaining_sec <= mark and mark not in warned_marks:
                                warned_marks.add(mark)
                                label = _format_warn_label(mark)
                                title = f"Sắp hết giờ sử dụng (còn {label})"
                                msg = (
                                    f"Hạn mức hôm nay còn khoảng {max(1, remaining_sec)} giây. "
                                    f"Hãy lưu bài làm trước khi hệ thống khóa máy."
                                )
                                print(f"[agent] Canh bao quota: con {remaining_sec}s (moc {mark}s)")
                                state_ref.setdefault("pending_notifications", []).append({
                                    "id": f"quota-warn-{mark}-{today_key}",
                                    "title": title,
                                    "message": msg,
                                })
                                recent = list(state_ref.get("recent_usage", []))
                                recent.append(f"{datetime.now().strftime('%H:%M')} - Cảnh báo còn {label}")
                                state_ref["recent_usage"] = recent[-30:]
                                new_events.append({
                                    "idempotency_key": f"quota-warn-{device_id}-{today_key}-{limit_sec}-{mark}",
                                    "event_type": "quota_warning",
                                    "target": "screen_time",
                                    "occurred_at": utcnow_iso(),
                                    "detail": {"remaining_sec": max(0, remaining_sec), "threshold_sec": mark},
                                })
                                if not args.no_popup:
                                    show_transparent_block_popup(title, msg)

                    should_lock = False
                    if not sched_allowed:
                        should_lock = True
                        print("[agent] Ngoai khung gio cho phep theo lich 7x48!")
                    elif quota_exceeded:
                        if grace_started_mono is None:
                            grace_started_mono = now_mono
                            title = "Đã hết hạn mức — ân hạn 60 giây"
                            msg = "Bạn đã dùng hết hạn mức hôm nay. Hệ thống sẽ khóa máy sau 60 giây để lưu bài."
                            print("[agent] Het quota, bat dau khoang an han 60s...")
                            state_ref.setdefault("pending_notifications", []).append({
                                "id": f"quota-grace-{today_key}-{limit_sec}",
                                "title": title,
                                "message": msg,
                            })
                            if not args.no_popup:
                                show_transparent_block_popup(title, msg)
                        elif now_mono - grace_started_mono >= GRACE_PERIOD_SEC:
                            should_lock = True
                            print("[agent] Het thoi gian an han 60s, tien hanh khoa may!")
                        else:
                            rem_grace = max(1, int(GRACE_PERIOD_SEC - (now_mono - grace_started_mono)))
                            print(f"[agent] Dang trong thoi gian an han: con {rem_grace}s truoc khi khoa.")

                if should_lock:
                    enforce_blocked_apps_legacy(DEFAULT_TIMEUP_APPS)
                    new_events.append({
                        "idempotency_key": f"quota-{today_str()}-{limit_sec}-{cfg['used_seconds'] // 60}",
                        "event_type": "daily_limit_reached",
                        "target": "screen_lock",
                        "occurred_at": utcnow_iso(),
                        "detail": {
                            "used_seconds": cfg["used_seconds"],
                            "limit_seconds": limit_sec,
                            "schedule_allowed": sched_allowed,
                        },
                    })
                    if os.name == "nt" and (now_mono - float(state_ref.get("last_lock_mono", 0.0)) >= LOCK_COOLDOWN_SEC):
                        state_ref["last_lock_mono"] = now_mono
                        subprocess.run(["rundll32.exe", "user32.dll,LockWorkStation"])

                if new_events:
                    cfg["offline_queue"].extend(new_events)

                if cfg["offline_queue"] and send_events(server_url, device_id, token, cfg["offline_queue"]):
                    cfg["offline_queue"] = []

                save_config(cfg)

            time.sleep(max(2, args.interval))
    finally:
        ws_client.stop()
        dns_proxy.stop()
        restore_system_dns()


if __name__ == "__main__":
    main()