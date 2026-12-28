import base64
import os
import sys
import tempfile
import unittest
import uuid
from datetime import datetime, timezone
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


class Family:
    def __init__(self) -> None:
        self.email: str = f"{uuid.uuid4().hex[:10]}@example.com"
        self.parent = TestClient(app, base_url="https://testserver", headers=dashboard_app.server_headers(None, self.email))
        self.agent = TestClient(app, base_url="https://testserver")
        register = {"email": self.email, "password_hash": "x", "child_name": "Be"}
        self.child: int = self.parent.post("/auth/register-parent", json=register).json()["child_id"]
        self.code: str = self.parent.post("/enroll-codes", json={"child_id": self.child}).json()["enroll_code"]
        enrolled = self.agent.post("/enroll", json={"enroll_code": self.code, "hostname": "may"}).json()
        self.device: str = enrolled["device_id"]
        self.bearer: dict[str, str] = {"Authorization": "Bearer " + enrolled["access_token"]}

    def policy(self) -> dict:
        return self.agent.get(f"/policy/{self.device}", headers=self.bearer).json()

    def change_policy(self, limit: int, domains: list[str]) -> None:
        reasons: dict[str, str] = {domain: "hoc bai" for domain in domains}
        body = {"daily_limit_minutes": limit, "blocked_domains": domains, "domain_reasons": reasons}
        response = self.parent.put(f"/policy/{self.device}", json=body)
        assert response.status_code == 200, (response.status_code, response.text)

    def send_events(self, events: list[dict]) -> int:
        body = {"device_id": self.device, "events": events}
        return self.agent.post("/events", json=body, headers=self.bearer).status_code

    def listed_events(self) -> list[dict]:
        return self.parent.get("/events", params={"device_id": self.device}).json()


def blocked_event(key: str) -> dict:
    occurred: str = datetime.now(timezone.utc).isoformat()
    return {"event_type": "blocked_domain", "target": "example.com", "idempotency_key": key, "occurred_at": occurred}


class IntegrationTest(unittest.TestCase):
    def test_1_pairing_code_works_only_once(self):
        family = Family()
        again = family.agent.post("/enroll", json={"enroll_code": family.code, "hostname": "may-khac"})
        self.assertNotIn(again.status_code, (200, 201))

    def test_2_policy_change_reaches_the_agent(self):
        family = Family()
        before: int = family.policy()["policy_version"]
        family.change_policy(45, ["example.com"])
        after = family.policy()
        self.assertEqual(after["daily_limit_minutes"], 45)
        self.assertIn("example.com", after["blocked_domains"])
        self.assertGreater(after["policy_version"], before)

    def test_3_extra_time_command_raises_the_limit(self):
        family = Family()
        family.change_policy(60, [])
        sent = family.parent.post(f"/commands/{family.device}", json={"action": "add_15m"})
        self.assertEqual(sent.status_code, 200)
        self.assertEqual(family.policy()["daily_limit_minutes"], 75)

    def test_4_offline_events_are_not_stored_twice(self):
        family = Family()
        key: str = uuid.uuid4().hex
        self.assertLess(family.send_events([blocked_event(key)]), 300)
        self.assertLess(family.send_events([blocked_event(key)]), 300)
        self.assertEqual(len(family.listed_events()), 1)

    def test_5_child_sees_the_change_made_by_the_parent(self):
        family = Family()
        family.change_policy(45, [])
        summary = family.agent.get(f"/child-summary/{family.device}", headers=family.bearer).json()
        self.assertTrue(summary["parent_changes"])

    def test_6_deleting_child_data_removes_events(self):
        family = Family()
        family.send_events([blocked_event(uuid.uuid4().hex)])
        self.assertEqual(len(family.listed_events()), 1)
        deleted = family.parent.delete(f"/children/{family.child}/data")
        self.assertLess(deleted.status_code, 300)
        self.assertEqual(family.listed_events(), [])


if __name__ == "__main__":
    unittest.main()
