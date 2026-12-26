import base64
import os
from pathlib import Path
import re
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("OGK_DATA_KEY", base64.b64encode(os.urandom(32)).decode())
WORK = Path(tempfile.mkdtemp())
(WORK / "server").mkdir()
os.chdir(WORK)
os.environ["OGK_DB_URL"] = f"sqlite:///{(WORK / 'server' / 'ogk_server.db').as_posix()}"
os.environ["OGK_AUTH_STORE"] = str(WORK / "auth_store.json")
os.environ["OGK_ADMIN_STORE"] = str(WORK / "admin_store.json")

from fastapi.testclient import TestClient

from dashboard import dashboard_app
from server.dashboard_key import load_dashboard_key
from server.main import app

dashboard_app.AUTH_STORE_PATH = WORK / "auth_store.json"
dashboard_app.USERS.clear()
dashboard_app.SESSIONS.clear()


def check(label: str, passed: bool) -> None:
    print(("PASS " if passed else "FAIL ") + label)
    if not passed:
        raise SystemExit(1)


def headers_for(email: str) -> dict[str, str]:
    return {"X-OGK-Dashboard-Key": load_dashboard_key(), "X-OGK-Actor": email}


def make_family(client: TestClient, email: str) -> tuple[int, str, str]:
    headers = headers_for(email)
    child_id = client.post("/auth/register-parent", json={"email": email, "password_hash": "x", "child_name": "Be"}, headers=headers).json()["child_id"]
    code = client.post("/enroll-codes", json={"child_id": child_id}, headers=headers).json()["enroll_code"]
    device = client.post("/enroll", json={"enroll_code": code, "hostname": "vm"}).json()
    return child_id, device["device_id"], device["access_token"]


def csrf_of(page: str) -> str:
    return re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)


def test_api(client: TestClient) -> None:
    child_a, device_a, token_a = make_family(client, "a@example.com")
    child_b, device_b, token_b = make_family(client, "b@example.com")
    other = headers_for("b@example.com")
    for path in ("/devices", "/events", "/requests", "/children", "/audit-logs", f"/stats/{device_a}", f"/policy/{device_a}"):
        check("chan an danh " + path.split("/")[1], client.get(path).status_code == 403)
    check("chan xem policy cua nguoi khac", client.get(f"/policy/{device_a}", headers=other).status_code == 404)
    check("chan sua policy cua nguoi khac", client.put(f"/policy/{device_a}", json={}, headers=other).status_code == 404)
    check("chan khoa may cua nguoi khac", client.post(f"/commands/{device_a}", json={"action": "lock_now"}, headers=other).status_code == 404)
    check("chan xoa du lieu cua nguoi khac", client.delete(f"/children/{child_a}/data", headers=other).status_code == 404)
    check("chan doc nhat ky nguoi khac", client.get("/audit-logs", params={"child_id": child_a}, headers=other).status_code == 404)
    check("chi thay thiet bi cua minh", [d["device_id"] for d in client.get("/devices", headers=other).json()] == [device_b])
    own = client.get(f"/policy/{device_a}", headers={"Authorization": "Bearer " + token_a})
    check("agent doc policy bang token", own.status_code == 200)
    wrong = client.get(f"/policy/{device_a}", headers={"Authorization": "Bearer " + token_b})
    check("token may khac bi chan", wrong.status_code == 401)


def test_dashboard(web: TestClient) -> None:
    password = "MatKhauRatDai1!"
    form = {"email": "c@example.com", "password": password, "confirm_password": password, "child_name": "Be"}
    check("chan dang ky thieu CSRF", web.post("/signup", data=form).status_code == 403)
    check("chan tai khoan mac dinh", "parent@example.com" not in dashboard_app.USERS)
    token = csrf_of(web.get("/login").text)
    attempt = {"email": "c@example.com", "password": "sai", "csrf_token": token}
    codes = [web.post("/login", data=attempt).status_code for _ in range(5)]
    check("5 lan sai tra 401", codes == [401] * 5)
    attempt["password"] = password
    check("lan 6 bi khoa", web.post("/login", data=attempt).status_code == 429)
    check("chan child-view khi chua dang nhap", web.get("/child-view/x", follow_redirects=False).status_code == 302)
    check("chan api child-view khi chua dang nhap", web.get("/api/child-view/x").status_code == 401)
    record = {"email": "c@example.com", "csrf": "t", "expires": 0.0}
    dashboard_app.SESSIONS["het_han"] = record
    web.cookies.set("ogk_dash_session", "het_han")
    check("phien het han bi huy", web.get("/dashboard", follow_redirects=False).status_code == 302 and "het_han" not in dashboard_app.SESSIONS)


def run() -> None:
    with TestClient(app) as client:
        test_api(client)
    with TestClient(dashboard_app.app, base_url="https://testserver") as web:
        test_dashboard(web)


if __name__ == "__main__":
    run()
