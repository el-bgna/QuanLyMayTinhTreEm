import argparse
import ctypes
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import socket
import subprocess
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
) -> dict:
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
        "agent_version": "0.1.0",
    }
    return api_request(url, method="POST", payload=body)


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

        domains = sorted({d.strip().lower() for d in blocked_domains if d.strip()})
        if domains:
            cleaned.append(HOSTS_MARKER_START)
            for domain in domains:
                cleaned.append(f"127.0.0.1 {domain}")
                if not domain.startswith("www."):
                    cleaned.append(f"127.0.0.1 www.{domain}")
            cleaned.append(HOSTS_MARKER_END)

        new_content = "\n".join(cleaned) + "\n"
        if new_content != content:
            HOSTS_PATH.write_text(new_content, encoding="utf-8")
            subprocess.run(["ipconfig", "/flushdns"], capture_output=True, text=True)
        return True
    except PermissionError:
        print("[agent] Canh bao: Can chay terminal voi quyen Administrator de sua file hosts.")
        return False
    except Exception as exc:
        print(f"[agent] Loi cap nhat hosts: {exc}")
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
    return api_request(url, method="POST", payload=payload, token=token)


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
        }
        save_config(cfg)
        print(f"[agent] Enroll thanh cong! device_id={cfg['device_id']} | be={cfg['child_name']}")

    cfg.setdefault("offline_queue", [])
    cfg.setdefault("usage_by_date", {})
    if not isinstance(cfg["usage_by_date"], dict):
        cfg["usage_by_date"] = {}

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
            server_time_utc = hb.get("server_time_utc")
            if server_time_utc and last_server_utc and server_time_utc < last_server_utc:
                print("[agent] Canh bao: Thoi gian server lui so voi lan heartbeat truoc.")
            if server_time_utc:
                last_server_utc = server_time_utc

            print(
                f"[agent] Heartbeat OK | policy_v={current_ver} | "
                f"used={cfg['used_seconds'] // 60}/{cfg['policy'].get('daily_limit_minutes', 120)}m"
            )

            if hb.get("need_sync") or not first_sync_done:
                policy = api_request(f"{server_url}/policy/{device_id}", method="GET")
                cfg["policy"] = policy
                cfg["policy_version"] = policy.get("policy_version", current_ver)
                apply_hosts_block(policy.get("blocked_domains", []))
                first_sync_done = True
                print(
                    f"[agent] Da dong bo policy v{cfg['policy_version']}: "
                    f"limit={policy.get('daily_limit_minutes')}m, "
                    f"domains={policy.get('blocked_domains')}, apps={policy.get('blocked_apps')}"
                )
        except urllib.error.HTTPError as exc:
            print(f"[agent] HTTP {exc.code}: {exc.read().decode('utf-8', errors='replace')}")
        except Exception as exc:
            print(f"[agent] Mat ket noi server (chay che do offline): {exc}")

        if server_online and elapsed > 0 and not is_idle and not clock_shifted_back:
            new_events.append({
                "idempotency_key": f"usage-{device_id}-{today_str()}-{uuid.uuid4().hex[:12]}",
                "event_type": "active_session",
                "target": socket.gethostname() or "win11-client",
                "occurred_at": utcnow_iso(),
                "detail": {"duration_sec": elapsed},
            })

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