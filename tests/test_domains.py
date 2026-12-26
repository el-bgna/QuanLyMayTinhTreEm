import base64
from datetime import datetime, timezone
import os
from pathlib import Path
import sys
import tempfile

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
from server.dashboard_key import load_dashboard_key
from server.main import app

dashboard_app.AUTH_STORE_PATH = WORK / "auth_store.json"
admin_store.ADMIN_STORE_PATH = WORK / "admin_store.json"
dashboard_app.USERS.clear()
dashboard_app.SESSIONS.clear()


def check(label: str, passed: bool) -> None:
    print(("PASS " if passed else "FAIL ") + label)
    if not passed:
        raise SystemExit(1)


headers = {"X-OGK-Dashboard-Key": load_dashboard_key(), "X-OGK-Actor": "me@example.com"}
client = TestClient(app, base_url="https://testserver")
child_id = client.post("/auth/register-parent", json={"email": "me@example.com", "password_hash": "x", "child_name": "Be"}, headers=headers).json()["child_id"]
code = client.post("/enroll-codes", json={"child_id": child_id}, headers=headers).json()["enroll_code"]
device = client.post("/enroll", json={"enroll_code": code, "hostname": "may-thu"}).json()
bearer = {"Authorization": f"Bearer {device['access_token']}"}
counter: list[int] = [0]


def send(event_type: str, target: str, source: str = "") -> None:
    counter[0] += 1
    detail: dict = {"source": source} if source else {}
    event = {"idempotency_key": f"k-{counter[0]}", "event_type": event_type, "target": target, "detail": detail, "occurred_at": datetime.now(timezone.utc).isoformat()}
    client.post("/events", json={"device_id": device["device_id"], "events": [event]}, headers=bearer)


def top() -> list[str]:
    stats = client.get(f"/stats/{device['device_id']}", headers=headers).json()
    return sorted(item["domain"] for item in stats["top_domains"])


for host in ("www.facebook.com", "static.xx.fbcdn.net", "connect.facebook.net", "edge-chat.facebook.com", "play.googleapis.com", "vi.wikipedia.org", "api.tracker-thu.io"):
    send("domain_query", host)
check("khong co extension: chi giu ten mien mo truc tiep", top() == ["facebook.com", "wikipedia.org"])
send("blocked_domain", "m.youtube.com")
check("lan bi chan luon duoc dem", top() == ["facebook.com", "wikipedia.org", "youtube.com"])
send("domain_query", "khanacademy.org", "browser_extension")
send("domain_query", "bing.com", "browser_extension")
check("co extension: chi dem trang that su mo trong trinh duyet", top() == ["bing.com", "khanacademy.org", "youtube.com"])
types = {event["event_type"] for event in client.get("/events", params={"device_id": device["device_id"]}, headers=headers).json()}
check("su kien gan day khong con domain_query", types == {"blocked_domain"})
