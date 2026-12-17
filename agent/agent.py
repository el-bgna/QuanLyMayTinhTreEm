import argparse
import atexit
import ctypes
from datetime import datetime, timezone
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

BASE_DIR = Path(__file__).resolve().parent
CONFIG_PATH = BASE_DIR / "config.json"
HOSTS_PATH = Path(r"C:\Windows\System32\drivers\etc\hosts")
HOSTS_MARKER_START = "# >>> OGK-AGENT BLOCK START >>>"
HOSTS_MARKER_END = "# <<< OGK-AGENT BLOCK END <<<"
DEFAULT_TIMEUP_APPS = ["chrome.exe", "msedge.exe", "cockcoc.exe", "firefox.exe", "notepad.exe"]
IDLE_LIMIT_SEC = 300.0
FIREWALL_RULE_NAME = "OGK-AGENT-BLOCK"

_SHUTDOWN_NOTIFIED = False
_CTRL_HANDLER_REF = None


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


def register_graceful_shutdown(server_url: str, device_id: str, token: str) -> None:
    """Báo cho Server biết khi Windows tắt máy hoặc đăng xuất bình thường (End task sẽ không chạy hàm này)."""
    global _CTRL_HANDLER_REF

    def _send_shutdown():
        global _SHUTDOWN_NOTIFIED
        if _SHUTDOWN_NOTIFIED:
            return
        _SHUTDOWN_NOTIFIED = True
        try:
            api_request(
                f"{server_url.rstrip('/')}/agent/shutdown",
                method="POST",
                payload={"device_id": device_id},
                token=token,
                timeout=2.0,
            )
        except Exception:
            pass

    atexit.register(_send_shutdown)

    if os.name == "nt":
        try:
            HANDLER_FUNC = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_uint)

            def _console_ctrl_handler(ctrl_type: int) -> bool:
                # 5: CTRL_LOGOFF_EVENT, 6: CTRL_SHUTDOWN_EVENT, 2: CTRL_CLOSE_EVENT
                if ctrl_type in (2, 5, 6):
                    _send_shutdown()
                return False

            _CTRL_HANDLER_REF = HANDLER_FUNC(_console_ctrl_handler)
            ctypes.windll.kernel32.SetConsoleCtrlHandler(_CTRL_HANDLER_REF, True)
        except Exception:
            pass


def launch_tray_ui_if_needed() -> None:
    """Tự động mở tray_ui.py kèm theo nếu chưa có tiến trình nào mở cổng 8765."""
    tray_script = BASE_DIR / "tray_ui.py"
    if not tray_script.exists():
        return
    try:
        with socket.create_connection(("127.0.0.1", 8765), timeout=0.3):
            return
    except Exception:
        pass

    py_exe = sys.executable
    if os.name == "nt" and py_exe.lower().endswith("python.exe"):
        pythonw = py_exe[:-10] + "pythonw.exe"
        if Path(pythonw).exists():
            py_exe = pythonw

    try:
        subprocess.Popen([py_exe, str(tray_script)], cwd=str(BASE_DIR))
    except Exception as exc:
        print(f"[agent] Khong the tu mo tray_ui.py: {exc}")


def enroll_device(server_url: str, enroll_code: str) -> dict:
    url = f"{server_url.rstrip('/')}/enroll"
    body = {
        "enroll_code": enroll_code.strip().upper(),
        "hostname": socket.gethostname() or "win11-client",
        "os_version": f"{platform.system()} {platform.release()}",
        "agent_version": "0.1.0",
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
                cleaned.append(f"127.0.0.1 {domain}")
                cleaned.append(f"127.0.0.1 www.{domain}")
            cleaned.append(HOSTS_MARKER_END)

        new_content = "\n".join(cleaned) + "\n"
        HOSTS_PATH.write_text(new_content, encoding="utf-8")
        _sync_firewall_block(domains)
        subprocess.run(["ipconfig", "/flushdns"], capture_output=True, text=True)
        return True
    except PermissionError:
        print("[agent] Canh bao: Can chay terminal voi quyen Administrator de sua file hosts/firewall.")
        return False
    except Exception as exc:
        print(f"[agent] Loi cap nhat chan ten mien: {exc}")
        return False


def enforce_blocked_apps(blocked_apps: list[str]) -> list[str]:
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

        def do_GET(self):
            if self.path == "/local-status":
                with cfg_lock:
                    policy_obj = cfg.get("policy", {}) if isinstance(cfg.get("policy"), dict) else {}
                    limit_min = int(policy_obj.get("daily_limit_minutes", 120))
                    used_sec = int(cfg.get("used_seconds", 0))
                    rem_sec = max(0, limit_min * 60 - used_sec)

                    pending_notifs = list(state_ref.get("pending_notifications", []))
                    state_ref["pending_notifications"] = []

                    payload = {
                        "remaining_seconds": rem_sec,
                        "used_seconds": used_sec,
                        "remaining_minutes": rem_sec // 60,
                        "used_minutes": used_sec // 60,
                        "daily_limit_minutes": limit_min,
                        "is_online": bool(state_ref.get("is_online", False)),
                        "is_paused": bool(state_ref.get("is_paused", False)),
                        "recent_usage": list(state_ref.get("recent_usage", []))[-15:],
                        "notifications": pending_notifs,
                        "notification": pending_notifs[0] if pending_notifs else None,
                    }
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(200)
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
                        target=f"{target_val} | Ly do: {reason_raw}"[:200],
                        duration_sec=0,
                    )
                    save_cfg_fn(cfg)

                body = json.dumps({"ok": True, "sent_request": sent_ok}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.end_headers()

    server = ThreadingLocalHTTPServer(("127.0.0.1", 8765), LocalHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()


def main() -> None:
    parser = argparse.ArgumentParser(description="OGK Windows Client Agent")
    parser.add_argument("--server", default=os.getenv("OGK_SERVER_URL", "http://192.168.1.146:8000"))
    parser.add_argument("--enroll-code", default="", help="Ma ghep doi 8 ky tu tao tu Server")
    parser.add_argument("--interval", type=int, default=3, help="Chu ky heartbeat (giay)")
    parser.add_argument("--request-time", type=int, default=0, help="Gui yeu cau xin them N phut roi thoat")
    parser.add_argument("--reason", default="Em can them thoi gian hoan thanh bai tap", help="Ly do gui yeu cau")
    args = parser.parse_args()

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
                "safesearch_enabled": True,
            },
            "usage_date": today_str(),
            "used_seconds": 0,
            "usage_by_date": {},
            "offline_queue": [],
            "notified_request_ids": [],
        }
        save_config(cfg)
        print(f"[agent] Enroll thanh cong! device_id={cfg['device_id']} | be={cfg['child_name']}")

    cfg.setdefault("offline_queue", [])
    cfg.setdefault("usage_by_date", {})
    cfg.setdefault("notified_request_ids", [])
    if not isinstance(cfg["usage_by_date"], dict):
        cfg["usage_by_date"] = {}
    if not isinstance(cfg["notified_request_ids"], list):
        cfg["notified_request_ids"] = []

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

    register_graceful_shutdown(server_url, device_id, token)

    cfg_lock = threading.Lock()
    state_ref = {
        "is_online": False,
        "is_paused": False,
        "recent_usage": [],
        "pending_notifications": [],
    }

    def enqueue_event(event_type: str, target: str, duration_sec: int = 0, detail: dict | None = None) -> None:
        ev = {
            "idempotency_key": f"{event_type}-{device_id}-{today_str()}-{uuid.uuid4().hex[:12]}",
            "event_type": event_type,
            "target": target,
            "occurred_at": utcnow_iso(),
            "detail": detail if detail is not None else {"duration_sec": duration_sec},
        }
        cfg.setdefault("offline_queue", []).append(ev)
        recent = list(state_ref.get("recent_usage", []))
        recent.append(f"{datetime.now().strftime('%H:%M')} - {event_type}: {target}")
        state_ref["recent_usage"] = recent[-30:]

    start_local_tray_bridge(
        cfg, state_ref, cfg_lock, save_config, enqueue_event,
        server_url, device_id, token
    )
    launch_tray_ui_if_needed()

    print(f"[agent] Bat dau chay cho {device_id} -> {server_url}")
    last_tick = time.monotonic()
    last_wall_ts = time.time()
    last_server_utc: str | None = None
    first_sync_done = False
    last_lock_mono = 0.0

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

                    print(
                        f"[agent] Heartbeat OK | policy_v={current_ver} | "
                        f"used={cfg['used_seconds'] // 60}/{cfg['policy'].get('daily_limit_minutes', 120)}m"
                    )

                    latest_ver = int(hb.get("latest_policy_version", current_ver))
                    if hb.get("need_sync") or latest_ver != current_ver or not first_sync_done:
                        policy = api_request(f"{server_url}/policy/{device_id}", method="GET")
                        if isinstance(policy, dict):
                            cfg["policy"] = policy
                            cfg["policy_version"] = int(policy.get("policy_version", current_ver))
                            apply_hosts_block(policy.get("blocked_domains", []))
                            first_sync_done = True
                            print(
                                f"[agent] Da dong bo policy v{cfg['policy_version']}: "
                                f"limit={policy.get('daily_limit_minutes')}m, "
                                f"domains={policy.get('blocked_domains')}, apps={policy.get('blocked_apps')}"
                            )

                # Kiểm tra các yêu cầu đã được duyệt / từ chối từ Server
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

            if server_online and elapsed > 0 and not is_idle and not clock_shifted_back:
                new_events.append({
                    "idempotency_key": f"usage-{device_id}-{today_str()}-{uuid.uuid4().hex[:12]}",
                    "event_type": "active_session",
                    "target": socket.gethostname() or "win11-client",
                    "occurred_at": utcnow_iso(),
                    "detail": {"duration_sec": elapsed},
                })
                recent = list(state_ref.get("recent_usage", []))
                recent.append(f"{datetime.now().strftime('%H:%M')} - Hoạt động máy tính (+{elapsed}s)")
                state_ref["recent_usage"] = recent[-30:]

            killed_apps = enforce_blocked_apps(cfg.get("policy", {}).get("blocked_apps", []))
            for app_name in killed_apps:
                print(f"[agent] Da chan ung dung cam: {app_name}")
                new_events.append({
                    "idempotency_key": f"appblock-{device_id}-{app_name}-{int(now_wall)}",
                    "event_type": "app_blocked",
                    "target": app_name,
                    "occurred_at": utcnow_iso(),
                    "detail": {"action": "taskkill"},
                })

            limit_sec = int(cfg.get("policy", {}).get("daily_limit_minutes", 120)) * 60
            if cfg["used_seconds"] >= limit_sec:
                print("[agent] Da het thoi gian su dung trong ngay!")
                enforce_blocked_apps(DEFAULT_TIMEUP_APPS)
                new_events.append({
                    "idempotency_key": f"quota-{today_str()}-{limit_sec}-{cfg['used_seconds'] // 60}",
                    "event_type": "daily_limit_reached",
                    "target": "screen_lock",
                    "occurred_at": utcnow_iso(),
                    "detail": {"used_seconds": cfg["used_seconds"], "limit_seconds": limit_sec},
                })
                if os.name == "nt" and (now_mono - last_lock_mono >= 10):
                    last_lock_mono = now_mono
                    subprocess.run(["rundll32.exe", "user32.dll,LockWorkStation"])

            if new_events:
                cfg["offline_queue"].extend(new_events)

            if cfg["offline_queue"] and send_events(server_url, device_id, token, cfg["offline_queue"]):
                cfg["offline_queue"] = []

            save_config(cfg)

        time.sleep(max(2, args.interval))


if __name__ == "__main__":
    main()