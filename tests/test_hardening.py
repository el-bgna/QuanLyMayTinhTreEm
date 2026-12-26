import base64
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
WORK = Path(tempfile.mkdtemp())
os.chdir(WORK)
DB_PATH = WORK / "ogk_server.db"
os.environ["OGK_DB_URL"] = f"sqlite:///{DB_PATH.as_posix()}"
os.environ["OGK_AUTH_STORE"] = str(WORK / "auth_store.json")
os.environ["OGK_ADMIN_STORE"] = str(WORK / "admin_store.json")
os.environ.setdefault("OGK_DATA_KEY", base64.b64encode(os.urandom(32)).decode())

from fastapi.testclient import TestClient

from dashboard import admin_store, dashboard_app
from server import crypto
from server.dashboard_key import load_dashboard_key
from server.database import Base, engine
from server.main import app
from agent import tray_launcher

dashboard_app.AUTH_STORE_PATH = WORK / "auth_store.json"
admin_store.ADMIN_STORE_PATH = WORK / "admin_store.json"
dashboard_app.USERS.clear()
dashboard_app.SESSIONS.clear()


def check(label: str, passed: bool) -> None:
    print(("PASS " if passed else "FAIL ") + label)
    if not passed:
        raise SystemExit(1)


def raw(sql: str) -> list:
    connection = sqlite3.connect(DB_PATH)
    try:
        rows = connection.execute(sql).fetchall()
        connection.commit()
        return rows
    finally:
        connection.close()


headers = {"X-OGK-Dashboard-Key": load_dashboard_key(), "X-OGK-Actor": "me@example.com"}
client = TestClient(app, base_url="https://testserver")
child_id = client.post("/auth/register-parent", json={"email": "me@example.com", "password_hash": "x", "child_name": "Ten Rieng Cua Be"}, headers=headers).json()["child_id"]
code = client.post("/enroll-codes", json={"child_id": child_id}, headers=headers).json()["enroll_code"]
device = client.post("/enroll", json={"enroll_code": code, "hostname": "may-rieng"}).json()
bearer = {"Authorization": f"Bearer {device['access_token']}"}

stored_names = [row[0] for row in raw("SELECT name FROM children")]
check("ten tre duoc ma hoa trong database", all(value.startswith(crypto.PREFIX) for value in stored_names))
stored_key = raw("SELECT policy_key FROM devices")[0][0]
check("khoa ky chinh sach duoc ma hoa", stored_key.startswith(crypto.PREFIX) and device["policy_key"] not in stored_key)
details = [row[0] for row in raw("SELECT detail_json FROM audit_logs")]
check("nhat ky kiem toan duoc ma hoa", bool(details) and all(value.startswith(crypto.PREFIX) for value in details))
check("doc lai dung gia tri goc", client.get("/children", params={"parent_email": "me@example.com"}, headers=headers).json()[0]["name"] == "Ten Rieng Cua Be")

sealed = crypto.encrypt("bi mat", "children.name")
moved_ok = True
try:
    crypto.decrypt(sealed, "event_logs.target")
except Exception:
    moved_ok = False
check("chep ban ma sang cot khac thi khong giai ma duoc", not moved_ok)

raw("UPDATE children SET name = 'du lieu cu dang ro' WHERE id = %d" % child_id)
check("du lieu cu dang ro duoc ma hoa khi khoi dong", crypto.encrypt_existing_rows(engine, Base.metadata) == 1 and raw("SELECT name FROM children WHERE id = %d" % child_id)[0][0].startswith(crypto.PREFIX))

client.post("/heartbeat", json={"device_id": device["device_id"], "child_is_admin": True}, headers=bearer)
listed = client.get("/devices", params={"parent_email": "me@example.com"}, headers=headers).json()[0]
check("canh bao tai khoan tre la admin", listed["child_is_admin"] is True)
client.post("/heartbeat", json={"device_id": device["device_id"], "agent_status": "no_icon"}, headers=bearer)
listed = client.get("/devices", params={"parent_email": "me@example.com"}, headers=headers).json()[0]
check("bao agent tu dung vi khong co bieu tuong", listed["stopped_no_icon"] is True)

dashboard_app.USERS["me@example.com"] = {"id": 1, "email": "me@example.com", "password_hash": dashboard_app.hash_password("Matkhau#123"), "role": "parent"}
dashboard_app.save_auth_store(dashboard_app.USERS, dashboard_app.SESSIONS)
check("file tai khoan duoc ma hoa", "me@example.com" not in dashboard_app.AUTH_STORE_PATH.read_text(encoding="utf-8"))
admin_store.save_admin("admin@example.com", dashboard_app.hash_password("Quantri#123"))


def browser_login(email: str, password: str) -> tuple[TestClient, str]:
    browser = TestClient(dashboard_app.app, base_url="https://testserver")
    browser.get("/login")
    response = browser.post("/login", data={"email": email, "password": password, "csrf_token": browser.cookies.get("ogk_precsrf")}, follow_redirects=False)
    return browser, response.headers.get("location", "")


parent_browser, parent_target = browser_login("me@example.com", "Matkhau#123")
check("phu huynh khong vao duoc trang admin", parent_target == "/dashboard" and parent_browser.get("/admin").status_code == 403)
admin_browser, admin_target = browser_login("admin@example.com", "Quantri#123")
check("admin vao trang quan tri", admin_target == "/admin" and "me@example.com" in admin_browser.get("/admin").text)
check("admin khong xem duoc du lieu tre", admin_browser.get("/dashboard", follow_redirects=False).status_code in (302, 303))
csrf = dashboard_app.SESSIONS[admin_browser.cookies.get("ogk_dash_session")]["csrf"]
check("trang admin co nut dang xuat", 'action="/logout"' in admin_browser.get("/admin").text)
admin_browser.get("/login")
switched = admin_browser.post("/login", data={"email": "me@example.com", "password": "Matkhau#123", "csrf_token": admin_browser.cookies.get("ogk_precsrf")}, follow_redirects=False)
check("dang nhap tai khoan khac khi con phien cu", switched.headers.get("location") == "/dashboard")
admin_browser = browser_login("admin@example.com", "Quantri#123")[0]
csrf = dashboard_app.SESSIONS[admin_browser.cookies.get("ogk_dash_session")]["csrf"]
no_csrf = admin_browser.post("/admin/accounts", data={"email": "me@example.com", "action": "disable"})
check("thao tac admin bat buoc CSRF", no_csrf.status_code == 403)
admin_browser.post("/admin/accounts", data={"email": "me@example.com", "action": "disable", "csrf_token": csrf}, follow_redirects=False)
check("tai khoan bi khoa mat phien", parent_browser.get("/dashboard", follow_redirects=False).status_code in (302, 303))
check("tai khoan bi khoa khong dang nhap lai duoc", browser_login("me@example.com", "Matkhau#123")[1] == "")

tray_launcher.os = type("FakeOs", (), {"name": "nt"})
tray_launcher.launch_tray = lambda service_mode, session_id: None


class FastEvent(threading.Event):
    def wait(self, timeout=None):
        return super().wait(0.01)


def run_watchdog(state: dict) -> tuple[bool, int]:
    gave_up = threading.Event()
    stop = FastEvent()
    launches: list[int] = []
    tray_launcher.launch_tray = lambda service_mode, session_id: launches.append(1)
    tray_launcher.start_tray_watchdog(state, stop, False, lambda: 1, lambda: True, lambda message: None, 10, gave_up.set)
    result = gave_up.wait(1.0)
    stop.set()
    return result, len(launches)


gave_up, launch_count = run_watchdog({})
check("khong hien duoc bieu tuong thi tu dung", gave_up and launch_count == tray_launcher.MAX_FAILED_LAUNCHES)
gave_up, launch_count = run_watchdog({"tray_icon": (1, time.monotonic() + 60)})
check("bieu tuong dang hien thi thi khong dung", not gave_up and launch_count == 0)

from datetime import datetime, timezone

from agent.trusted_clock import TrustedClock


class FakeTime:
    def __init__(self) -> None:
        self.wall_value = datetime(2026, 3, 10, 12, 0, tzinfo=timezone.utc).timestamp()
        self.mono_value = 1000.0

    def wall(self) -> float:
        return self.wall_value

    def mono(self) -> float:
        return self.mono_value

    def pass_seconds(self, seconds: float) -> None:
        self.wall_value += seconds
        self.mono_value += seconds


def make_clock(cfg: dict, fake: FakeTime) -> TrustedClock:
    clock = TrustedClock(cfg, fake.wall, fake.mono)
    cfg.setdefault("utc_offset_min", clock._system_offset_min())
    return clock


fake = FakeTime()
cfg: dict = {}
clock = make_clock(cfg, fake)
start = clock.now_utc()
fake.pass_seconds(60)
check("thoi gian binh thuong khong canh bao", clock.check() == [])
fake.wall_value -= 3 * 3600
messages = clock.check()
check("lui dong ho 3 gio: gio tin cay khong doi va co su kien", clock.now_utc() == start + 60 and len(messages) == 1 and "lui" in messages[0])
check("khong lap lai canh bao", clock.check() == [])
fake.wall_value += 3 * 3600 + 2 * 86400
messages = clock.check()
check("doi sang ngay khac: ngay khong doi va co su kien", clock.local_now().date() == datetime.fromtimestamp(start + 60 + cfg["utc_offset_min"] * 60, timezone.utc).date() and "toi" in messages[0])
fake.wall_value = start - 3 * 3600
restarted = make_clock(cfg, fake)
check("lui dong ho khi agent tat: khong lui qua moc da luu", restarted.now_utc() == start + 60 and "lui" in restarted.check()[0])
restarted.sync("2026-03-10T13:00:00+00:00", 420)
check("dong bo gio va mui gio theo server", restarted.local_now().hour == 20)

beat = client.post("/heartbeat", json={"device_id": device["device_id"]}, headers=bearer).json()
check("heartbeat tra gio va mui gio cua server", "server_time_utc" in beat and isinstance(beat["utc_offset_min"], int))
client.post("/events", json={"device_id": device["device_id"], "events": [{"idempotency_key": "clock-1", "event_type": "clock_tamper_detected", "target": "dong ho bi chinh lui 180 phut", "occurred_at": datetime.now(timezone.utc).isoformat()}]}, headers=bearer)
types = [event["event_type"] for event in client.get("/events", params={"parent_email": "me@example.com", "device_id": device["device_id"]}, headers=headers).json()]
audit_actions = [row[0] for row in raw("SELECT action FROM audit_logs")]
check("su kien chinh dong ho duoc ghi vao nhat ky", "clock_tamper_detected" in audit_actions and "clock_tamper_detected" not in types)

from server import models
from server.database import SessionLocal
from server.main import purge_expired_events

session = SessionLocal()
session.add(models.AccessRequest(device_id=device["device_id"], request_type="extend_time", target="+15m", created_at=datetime(2020, 1, 1, tzinfo=timezone.utc)))
session.commit()
purge_expired_events(session)
check("yeu cau qua 90 ngay duoc xoa", session.query(models.AccessRequest).count() == 0)
session.close()

import socket

sys.path.append(str(ROOT / "agent"))  # dns_proxy import "categorizer" kieu phang nhu khi chay agent
import dns_proxy

RealSocket = socket.socket


class ResetOnceSocket(RealSocket):
    raised = False

    def recvfrom(self, *args):
        if self.getsockname()[1] == PROXY_PORT and not ResetOnceSocket.raised:
            ResetOnceSocket.raised = True
            raise ConnectionResetError(10054, "WSAECONNRESET")
        return super().recvfrom(*args)


with RealSocket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
    probe.bind(("127.0.0.1", 0))
    PROXY_PORT = probe.getsockname()[1]
dns_proxy.socket.socket = ResetOnceSocket
proxy = dns_proxy.LocalDNSProxy("127.0.0.1", PROXY_PORT)
proxy.update_policy(["chan.example"])
proxy.start()
time.sleep(0.3)
query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04chan\x07example\x00\x00\x01\x00\x01"
with RealSocket(socket.AF_INET, socket.SOCK_DGRAM) as asker:
    asker.settimeout(3.0)
    asker.sendto(query, ("127.0.0.1", PROXY_PORT))
    try:
        answer = asker.recvfrom(512)[0]
    except OSError:
        answer = b""
check("DNS proxy van chay sau loi reset cua Windows", ResetOnceSocket.raised and answer[:2] == b"\x12\x34")
try:
    with RealSocket(socket.AF_INET6, socket.SOCK_DGRAM) as probe6:
        probe6.bind(("::1", 0))
    HAS_IPV6 = True
except OSError:
    HAS_IPV6 = False
if HAS_IPV6:
    with RealSocket(socket.AF_INET6, socket.SOCK_DGRAM) as asker:
        asker.settimeout(3.0)
        asker.sendto(query, ("::1", PROXY_PORT))
        try:
            answer = asker.recvfrom(512)[0]
        except OSError:
            answer = b""
    check("DNS proxy tra loi ca tren IPv6 ::1", answer[:2] == b"\x12\x34" and answer[3] & 15 == 3)
else:
    print("SKIP may nay khong co IPv6")
proxy.stop()
dns_proxy.socket.socket = RealSocket

def answer_once(server: socket.socket) -> None:
    data, addr = server.recvfrom(512)
    server.sendto(data[:2] + b"\x81\x80" + data[4:], addr)


with RealSocket(socket.AF_INET, socket.SOCK_DGRAM) as dead_one, RealSocket(socket.AF_INET, socket.SOCK_DGRAM) as dead_two, RealSocket(socket.AF_INET, socket.SOCK_DGRAM) as alive:
    for item in (dead_one, dead_two, alive):
        item.bind(("127.0.0.1", 0))
    alive.settimeout(5.0)
    threading.Thread(target=answer_once, args=(alive,), daemon=True).start()
    forwarder = dns_proxy.LocalDNSProxy("127.0.0.1", 0)
    forwarder.upstream_list = [dead_one.getsockname(), dead_two.getsockname(), alive.getsockname()]
    reply = forwarder._forward_upstream(query)
    check("hai DNS dau khong tra loi thi van hoi may chu du phong", reply is not None and reply[:2] == b"\x12\x34")
    check("may chu tra loi duoc uu tien cho lan sau", forwarder.upstream_list[0] == alive.getsockname())
