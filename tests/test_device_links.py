import os
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
WORK = Path(tempfile.mkdtemp())
os.environ["OGK_DB_URL"] = f"sqlite:///{(WORK / 'test.db').as_posix()}"

from fastapi.testclient import TestClient

from server.dashboard_key import load_dashboard_key
from server.main import app

KEY = {"X-OGK-Dashboard-Key": load_dashboard_key()}
OWNER, OTHER = "parent@example.com", "me@example.com"


def check(label: str, passed: bool) -> None:
    print(("PASS " if passed else "FAIL ") + label)
    if not passed:
        raise SystemExit(1)


def run() -> None:
    with TestClient(app) as client:
        code = client.post("/enroll-codes", json={"child_id": 1}, headers=KEY).json()["enroll_code"]
        device_id = client.post("/enroll", json={"enroll_code": code, "hostname": "vm"}).json()["device_id"]

        def devices(email):
            return [d["device_id"] for d in client.get("/devices", params={"parent_email": email}, headers=KEY).json()]

        body = {"parent_email": OTHER, "device_id": device_id, "password_hash": "x"}
        check("can khoa dashboard", client.post("/device-links", json=body).status_code == 403)
        check("ID sai", client.post("/device-links", json={**body, "device_id": "dev_sai"}, headers=KEY).status_code == 404)
        link = client.post("/device-links", json=body, headers=KEY).json()
        check("cho duyet", link["status"] == "pending" and devices(OTHER) == [])

        url = f"/device-links/{link['id']}/decision"
        check("khong tu duyet duoc", client.post(url, json={"parent_email": OTHER, "decision": "approved"}, headers=KEY).status_code == 403)
        client.post(url, json={"parent_email": OWNER, "decision": "approved"}, headers=KEY)
        check("ca hai cung quan ly", device_id in devices(OTHER) and device_id in devices(OWNER))
        check("trung lien ket", client.post("/device-links", json=body, headers=KEY).status_code == 409)

        client.post(url, json={"parent_email": OWNER, "decision": "revoked"}, headers=KEY)
        check("go quyen", devices(OTHER) == [] and device_id in devices(OWNER))


if __name__ == "__main__":
    run()
