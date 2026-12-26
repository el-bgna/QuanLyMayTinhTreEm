import base64
import json
import os
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("OGK_DATA_KEY", base64.b64encode(os.urandom(32)).decode())
WORK = Path(tempfile.mkdtemp())
(WORK / "server").mkdir()
os.chdir(WORK)
os.environ["OGK_DB_URL"] = f"sqlite:///{(WORK / 'server' / 'ogk_server.db').as_posix()}"

from fastapi.testclient import TestClient
from sqlalchemy import text

from server.dashboard_key import load_dashboard_key
from server.database import engine
from server.main import app

HEADERS = {
    "X-OGK-Dashboard-Key": load_dashboard_key(),
    "X-OGK-Actor": "parent%40example.com",
    "X-OGK-Client-IP": "192.168.1.50",
}


def check(label: str, passed: bool) -> None:
    print(("PASS " if passed else "FAIL ") + label)
    if not passed:
        raise SystemExit(1)


def run() -> None:
    with TestClient(app) as client:
        child_id = client.post("/auth/register-parent", json={"email": "parent@example.com", "password_hash": "x", "child_name": "Be"}, headers=HEADERS).json()["child_id"]
        code = client.post("/enroll-codes", json={"child_id": child_id}, headers=HEADERS).json()["enroll_code"]
        device = client.post("/enroll", json={"enroll_code": code, "hostname": "vm"}).json()
        device_id = device["device_id"]
        auth = {"Authorization": "Bearer " + device["access_token"]}
        client.put(f"/policy/{device_id}", json={"daily_limit_minutes": 90, "quota_weekday": 90, "quota_weekend": 90}, headers=HEADERS)
        client.post(f"/commands/{device_id}", json={"action": "lock_now"}, headers=HEADERS)
        request_id = client.post("/requests", json={"device_id": device_id, "request_type": "extend_time", "target": "+15m"}, headers=auth).json()["id"]
        client.post(f"/requests/{request_id}/decision", json={"decision": "rejected"}, headers=HEADERS)
<<<<<<< HEAD
        forged_res = client.post(f"/commands/{device_id}", json={"action": "sync_policy"})
        check("chan lenh khi khong co khoa", forged_res.status_code == 403)
        client.post(f"/commands/{device_id}", json={"action": "sync_policy"}, headers=HEADERS)
=======
        forged = client.post(f"/commands/{device_id}", json={"action": "sync_policy", "actor": "gia_mao"})
        check("chan lenh khong co khoa", forged.status_code == 403)
>>>>>>> final_final

        logs = client.get("/audit-logs", params={"child_id": child_id}, headers=HEADERS).json()
        actions = {item["action"] for item in logs}
        expected = {"create_enroll_code", "enroll_device", "update_policy", "ws_cmd_lock_now", "request_created", "request_rejected"}
        check("ghi du cac loai thay doi", expected <= actions)
        policy_log = next(item for item in logs if item["action"] == "update_policy")
        check("dung nguoi va IP", policy_log["actor"] == "parent@example.com" and policy_log["ip"] == "192.168.1.50")
        check("co gia tri cu va moi", "120" in policy_log["old_value"] and "90" in policy_log["new_value"])
        check("co mui gio", policy_log["created_at"].endswith("+00:00"))
        check("khong lo ma ghep doi", code not in json.dumps(logs))
        check("chan doc nhat ky khi khong co khoa", client.get("/audit-logs").status_code == 403)
        summary = client.get(f"/child-summary/{device_id}", headers=auth).json()
        check("tre xem duoc nhat ky", len(summary["parent_changes"]) >= len(expected))

    for statement in ("DELETE FROM audit_logs", "UPDATE audit_logs SET actor = 'x'"):
        blocked = False
        try:
            with engine.begin() as conn:
                conn.execute(text(statement))
        except Exception:
            blocked = True
        check("khong the " + statement.split()[0] + " nhat ky", blocked)


if __name__ == "__main__":
    run()
