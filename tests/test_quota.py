import base64
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
WORK = Path(tempfile.mkdtemp())
os.environ["OGK_DB_URL"] = f"sqlite:///{(WORK / 'ogk_server.db').as_posix()}"
os.environ["OGK_AUTH_STORE"] = str(WORK / "auth_store.json")
os.environ["OGK_ADMIN_STORE"] = str(WORK / "admin_store.json")
os.environ.setdefault("OGK_DATA_KEY", base64.b64encode(os.urandom(32)).decode())

from fastapi.testclient import TestClient

from dashboard import dashboard_app
from server.main import app

EMAIL = "quota@example.com"


def server_client(request, email):
    return TestClient(app, base_url="https://testserver", headers=dashboard_app.server_headers(request, email))


def cards(html: str) -> tuple[str, str]:
    weekday = re.search(r'id="quota-weekday-text">(\d+)', html).group(1)
    weekend = re.search(r'Hạn mức cuối tuần</div>\s*<div class="stat-num"[^>]*>(\d+)', html).group(1)
    return weekday, weekend


class QuotaTest(unittest.TestCase):
    def test_weekday_and_weekend_are_independent(self):
        original = dashboard_app.server_client
        dashboard_app.server_client = server_client
        try:
            dashboard_app.USERS[EMAIL] = {"id": 1, "email": EMAIL, "password_hash": dashboard_app.hash_password("Matkhau#12345"), "role": "parent"}
            with server_client(None, EMAIL) as api:
                child = api.post("/auth/register-parent", json={"email": EMAIL, "password_hash": "x", "child_name": "Be"}).json()["child_id"]
                code = api.post("/enroll-codes", json={"child_id": child}).json()["enroll_code"]
                device = api.post("/enroll", json={"enroll_code": code, "hostname": "may"}).json()["device_id"]
                web = TestClient(dashboard_app.app, base_url="https://testserver")
                page = web.get("/login").text
                token = re.search(r'name="csrf_token" value="([^"]+)"', page)
                web.post("/login", data={"email": EMAIL, "password": "Matkhau#12345", "csrf_token": token.group(1) if token else ""})
                csrf = re.search(r'name="csrf_token" value="([^"]+)"', web.get(f"/dashboard?device_id={device}").text).group(1)
                for weekday, weekend in ((45, 200), (50, 200), (50, 210)):
                    web.post(f"/children/{child}/policy", data={"csrf_token": csrf, "device_id": device, "quota_weekday": weekday, "quota_weekend": weekend})
                    stored = api.get(f"/policy/{device}").json()
                    self.assertEqual((stored["quota_weekday"], stored["quota_weekend"]), (weekday, weekend))
                    html = web.get(f"/dashboard?device_id={device}").text
                    self.assertEqual(cards(html), (str(weekday), str(weekend)))
                    feed = web.get("/api/live-feeds").json()
                    self.assertEqual((feed.get("quota_weekday"), feed.get("quota_weekend")), (weekday, weekend))
        finally:
            dashboard_app.server_client = original


if __name__ == "__main__":
    unittest.main()
