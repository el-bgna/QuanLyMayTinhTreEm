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
os.environ.setdefault("OGK_DB_URL", f"sqlite:///{(WORK / 'ogk_server.db').as_posix()}")
os.environ.setdefault("OGK_AUTH_STORE", str(WORK / "auth_store.json"))
os.environ.setdefault("OGK_ADMIN_STORE", str(WORK / "admin_store.json"))
os.environ.setdefault("OGK_DATA_KEY", base64.b64encode(os.urandom(32)).decode())

from fastapi.testclient import TestClient

from agent.categorizer import DomainCategorizer
from dashboard import dashboard_app, make_demo
from server.main import app


def server_client(request, email):
    return TestClient(app, base_url="https://testserver", headers=dashboard_app.server_headers(request, email))


class DemoAccountTest(unittest.TestCase):
    def test_demo_account_can_log_in_and_pair(self):
        original = dashboard_app.server_client
        dashboard_app.server_client = server_client
        try:
            make_demo.create_demo_account()
            first = dict(dashboard_app.USERS[make_demo.DEMO_EMAIL])
            make_demo.create_demo_account()
            second = dashboard_app.USERS[make_demo.DEMO_EMAIL]
            self.assertEqual((first["id"], first["child_id"]), (second["id"], second["child_id"]))
            web = TestClient(dashboard_app.app, base_url="https://testserver")
            token = re.search(r'name="csrf_token" value="([^"]+)"', web.get("/login").text).group(1)
            form = {"email": make_demo.DEMO_EMAIL, "password": make_demo.DEMO_PASSWORD, "csrf_token": token}
            response = web.post("/login", data=form, follow_redirects=False)
            self.assertEqual(response.headers["location"], "/dashboard")
            self.assertEqual(web.get("/dashboard").status_code, 200)
            with server_client(None, make_demo.DEMO_EMAIL) as api:
                reply = api.post("/enroll-codes", json={"child_id": second["child_id"]})
                self.assertEqual(reply.status_code, 201)
        finally:
            dashboard_app.server_client = original


class SimulatedDomainTest(unittest.TestCase):
    def test_age_restricted_group_uses_reserved_domains(self):
        categorizer = DomainCategorizer()
        restricted = [domain for domain, category in categorizer.table.items() if category == "khong_phu_hop"]
        self.assertEqual(len(restricted), 10)
        for domain in restricted:
            self.assertTrue(domain.endswith(".vidu.test"), domain)
            self.assertTrue(categorizer.is_blocked(domain), domain)


if __name__ == "__main__":
    unittest.main()
