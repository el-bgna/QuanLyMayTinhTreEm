import base64
import os
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("OGK_DATA_KEY", base64.b64encode(os.urandom(32)).decode())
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


def actor(email: str) -> dict[str, str]:
    return {**KEY, "X-OGK-Actor": email}


def run() -> None:
    with TestClient(app) as client:
        client.post("/auth/register-parent", json={"email": OWNER, "password_hash": "x", "child_name": "Be"}, headers=actor(OWNER))
        code = client.post("/enroll-codes", json={"child_id": 1}, headers=actor(OWNER)).json()["enroll_code"]
        device_id = client.post("/enroll", json={"enroll_code": code, "hostname": "vm"}).json()["device_id"]

        def devices(email):
<<<<<<< HEAD
            return [d["device_id"] for d in client.get("/devices", params={"parent_email": email}, headers=KEY).json()]
=======
            return [d["device_id"] for d in client.get("/devices", headers=actor(email)).json()]
>>>>>>> final_final

        body = {"parent_email": OTHER, "device_id": device_id, "password_hash": "x"}
        check("can khoa dashboard", client.post("/device-links", json=body).status_code == 403)
        check("ID sai", client.post("/device-links", json={**body, "device_id": "dev_sai"}, headers=actor(OTHER)).status_code == 404)
        check("khong gui thay nguoi khac", client.post("/device-links", json=body, headers=actor(OWNER)).status_code == 403)
        link = client.post("/device-links", json=body, headers=actor(OTHER)).json()
        check("cho duyet", link["status"] == "pending" and devices(OTHER) == [])

        url = f"/device-links/{link['id']}/decision"
        check("khong tu duyet duoc", client.post(url, json={"parent_email": OTHER, "decision": "approved"}, headers=actor(OTHER)).status_code == 403)
        client.post(url, json={"parent_email": OWNER, "decision": "approved"}, headers=actor(OWNER))
        check("ca hai cung quan ly", device_id in devices(OTHER) and device_id in devices(OWNER))
        check("nguoi duoc chia se xem duoc chinh sach", client.get(f"/policy/{device_id}", headers=actor(OTHER)).status_code == 200)
        check("nguoi duoc chia se khong xoa duoc du lieu", client.delete("/children/1/data", headers=actor(OTHER)).status_code == 403)
        check("trung lien ket", client.post("/device-links", json=body, headers=actor(OTHER)).status_code == 409)

        client.post(url, json={"parent_email": OWNER, "decision": "revoked"}, headers=actor(OWNER))
        check("go quyen", devices(OTHER) == [] and device_id in devices(OWNER))
        check("go quyen thi mat quyen xem", client.get(f"/policy/{device_id}", headers=actor(OTHER)).status_code == 404)
        check("nguoi ngoai khong doi duoc chan phan loai", client.put(f"/policy/{device_id}/category-block", json={"enabled": False}, headers=actor(OTHER)).status_code == 404)
        check("khong khoa khong doi duoc chan phan loai", client.put(f"/policy/{device_id}/category-block", json={"enabled": False}).status_code == 403)


if __name__ == "__main__":
    run()
