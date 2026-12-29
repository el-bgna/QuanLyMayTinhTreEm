import base64
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
WORK = Path(tempfile.mkdtemp())
os.environ.setdefault("OGK_DB_URL", f"sqlite:///{(WORK / 'ogk_server.db').as_posix()}")
os.environ.setdefault("OGK_AUTH_STORE", str(WORK / "auth_store.json"))
os.environ.setdefault("OGK_ADMIN_STORE", str(WORK / "admin_store.json"))
os.environ.setdefault("OGK_DATA_KEY", base64.b64encode(os.urandom(32)).decode())

from fastapi.testclient import TestClient

from dashboard import dashboard_app
from server import models
from server.database import SessionLocal
from server.main import app


def new_device(email: str) -> tuple[TestClient, str]:
    api = TestClient(app, base_url="https://testserver", headers=dashboard_app.server_headers(None, email))
    child = api.post("/auth/register-parent", json={"email": email, "password_hash": "x", "child_name": "Be"}).json()["child_id"]
    code = api.post("/enroll-codes", json={"child_id": child}).json()["enroll_code"]
    device = api.post("/enroll", json={"enroll_code": code, "hostname": "may"}).json()["device_id"]
    return api, device


def add_request(device: str) -> int:
    db = SessionLocal()
    try:
        row = models.AccessRequest(device_id=device, request_type="extend_time", target="+15m", reason="hoc bai")
        db.add(row)
        db.commit()
        return row.id
    finally:
        db.close()


def make_stale(device: str) -> None:
    db = SessionLocal()
    try:
        policy = db.query(models.Policy).filter(models.Policy.device_id == device).first()
        sched = json.loads(policy.schedule_7x48_json or "{}")
        yesterday = (datetime.now() - timedelta(days=1)).strftime("%Y-%m-%d")
        sched["_quota"] = {"weekday": 60, "weekend": 180, "date": yesterday}
        policy.schedule_7x48_json = json.dumps(sched)
        policy.daily_limit_minutes = 999
        row = db.query(models.Device).filter(models.Device.id == device).first()
        row.uptime_sec = 3000
        row.last_seen = datetime.now(timezone.utc) - timedelta(days=1)
        db.commit()
    finally:
        db.close()


class AccessRequestTest(unittest.TestCase):
    def test_request_is_decided_only_once(self):
        api, device = new_device("once@example.com")
        request_id = add_request(device)
        url = f"/requests/{request_id}/decision"
        first = api.post(url, json={"decision": "approved", "extra_minutes": 15})
        self.assertEqual(first.status_code, 200)
        limit = api.get(f"/policy/{device}").json()["daily_limit_minutes"]
        for decision in ("approved", "rejected"):
            again = api.post(url, json={"decision": decision, "extra_minutes": 15})
            self.assertEqual(again.status_code, 409)
        self.assertEqual(api.get(f"/policy/{device}").json()["daily_limit_minutes"], limit)


class UnblockRequestTest(unittest.TestCase):
    def test_approved_target_leaves_block_list(self):
        api, device = new_device("unblock@example.com")
        api.put(f"/policy/{device}/block-list", json={
            "blocked_domains": ["github.com", "youtube.com"], "blocked_apps": ["notepad.exe"],
            "domain_reasons": {"github.com": "a", "youtube.com": "b"}, "app_reasons": {"notepad.exe": "c"},
        })
        for target in ("github.com", "notepad.exe"):
            db = SessionLocal()
            row = models.AccessRequest(device_id=device, request_type="unblock_target", target=target, reason="x")
            db.add(row)
            db.commit()
            request_id = row.id
            db.close()
            done = api.post(f"/requests/{request_id}/decision", json={"decision": "approved"})
            self.assertEqual(done.status_code, 200)
        policy = api.get(f"/policy/{device}").json()
        self.assertEqual(policy["blocked_domains"], ["youtube.com"])
        self.assertEqual(policy["domain_reasons"], {"youtube.com": "b"})
        self.assertEqual((policy["blocked_apps"], policy["app_reasons"]), ([], {}))


class AllowBlockConflictTest(unittest.TestCase):
    def test_allow_list_wins_over_block_list(self):
        api, device = new_device("conflict@example.com")
        allow = lambda *names: api.put(f"/policy/{device}/allow-list", json={"allowed_apps": list(names)})
        block = lambda *names: api.put(f"/policy/{device}/block-list", json={
            "blocked_domains": ["github.com"], "blocked_apps": list(names),
            "domain_reasons": {"github.com": "a"}, "app_reasons": {name: "b" for name in names},
        })
        self.assertEqual(allow("winword", "notepad.exe").status_code, 200)
        self.assertEqual(block("winword.exe").status_code, 400)
        saved = block("excel.exe")
        self.assertEqual(saved.status_code, 200)
        self.assertEqual(saved.json()["allowed_apps"], ["winword", "notepad.exe"])
        self.assertEqual(allow("winword", "notepad.exe", "excel").status_code, 200)
        policy = api.get(f"/policy/{device}").json()
        self.assertEqual(policy["blocked_apps"], [])
        self.assertEqual(policy["allowed_apps"], ["winword", "notepad.exe", "excel"])


class OfflineDeviceTest(unittest.TestCase):
    def test_new_day_applies_while_device_is_off(self):
        api, device = new_device("offline@example.com")
        make_stale(device)
        expected = 180 if datetime.now().weekday() >= 5 else 60
        policy = api.get(f"/policy/{device}").json()
        self.assertEqual(policy["daily_limit_minutes"], expected)
        self.assertEqual((policy["quota_weekday"], policy["quota_weekend"]), (60, 180))
        listed = next(d for d in api.get("/devices").json() if d["device_id"] == device)
        self.assertEqual(listed["uptime_sec"], 0)


if __name__ == "__main__":
    unittest.main()
