import base64
import hashlib
import hmac
import json
import os
import socket
import ssl
import sys
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("OGK_DATA_KEY", base64.b64encode(os.urandom(32)).decode())
WORK = Path(tempfile.mkdtemp())
os.environ["OGK_DB_URL"] = f"sqlite:///{(WORK / 'test.db').as_posix()}"

from fastapi.testclient import TestClient

from agent import secure_link
from server import models
from server.dashboard_key import load_dashboard_key
from server.database import SessionLocal
from server.main import app
from server.tls_setup import client_context, generate

OWNER = "parent@example.com"
HEADERS = {"X-OGK-Dashboard-Key": load_dashboard_key(), "X-OGK-Actor": OWNER}


def check(label: str, passed: bool) -> None:
    print(("PASS " if passed else "FAIL ") + label)
    if not passed:
        raise SystemExit(1)


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": "Bearer " + token}


def test_tokens() -> None:
    with TestClient(app) as client:
        child = client.post("/auth/register-parent", json={"email": OWNER, "password_hash": "x", "child_name": "Be"}, headers=HEADERS).json()["child_id"]
        code = client.post("/enroll-codes", json={"child_id": child}, headers=HEADERS).json()["enroll_code"]
        first = client.post("/enroll", json={"enroll_code": code, "hostname": "vm"}).json()
        device_id = first["device_id"]
        url = f"/policy/{device_id}"
        check("access token han 15 phut", first["expires_in"] == 900)
        policy = client.get(url, headers=bearer(first["access_token"])).json()
        signature = policy.pop("signature")
        raw = json.dumps(policy, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        check("chinh sach ky bang khoa rieng", hmac.new(first["policy_key"].encode(), raw, hashlib.sha256).hexdigest() == signature)

        with SessionLocal() as db:
            device = db.query(models.Device).filter(models.Device.id == device_id).first()
            check("chi luu ban bam cua token", first["access_token"] not in device.device_token and first["refresh_token"] != device.refresh_hash)
            device.access_expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
            db.commit()
        check("token het han bi chan", client.get(url, headers=bearer(first["access_token"])).status_code == 401)

        body = {"device_id": device_id, "refresh_token": first["refresh_token"]}
        second = client.post("/token/refresh", json=body).json()
        check("refresh cap token moi", client.get(url, headers=bearer(second["access_token"])).status_code == 200)
        third = client.post("/token/refresh", json=body)
        check("mat phan hoi van refresh lai duoc", third.status_code == 200)
        latest = third.json()
        client.post("/token/refresh", json={"device_id": device_id, "refresh_token": latest["refresh_token"]})
        check("refresh token cu bi loai", client.post("/token/refresh", json=body).status_code == 401)
        newest = client.post("/token/refresh", json={"device_id": device_id, "refresh_token": latest["refresh_token"]}).json()

        client.post("/auth/register-parent", json={"email": "b@example.com", "password_hash": "x", "child_name": "Be"}, headers=HEADERS | {"X-OGK-Actor": "b@example.com"})
        other = HEADERS | {"X-OGK-Actor": "b@example.com"}
        check("nguoi khac khong go duoc may", client.post(f"/devices/{device_id}/revoke", headers=other).status_code == 404)
        check("go thiet bi", client.post(f"/devices/{device_id}/revoke", headers=HEADERS).status_code == 200)
        check("access token bi thu hoi", client.get(url, headers=bearer(newest["access_token"])).status_code == 401)
        check("refresh token bi thu hoi", client.post("/token/refresh", json={"device_id": device_id, "refresh_token": newest["refresh_token"]}).status_code == 401)
        check("may bien khoi danh sach", client.get("/devices", headers=HEADERS).json() == [])
        actions = [item["action"] for item in client.get("/audit-logs", params={"child_id": child}, headers=HEADERS).json()]
        check("co ghi nhat ky go may", "revoke_device" in actions)


def serve_once(listener: socket.socket, context: ssl.SSLContext) -> None:
    connection, _ = listener.accept()
    try:
        with context.wrap_socket(connection, server_side=True) as secured:
            secured.recv(1)
    except (ssl.SSLError, OSError):
        pass


def handshake(server_cert: Path, server_key: Path, context: ssl.SSLContext) -> bool:
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(str(server_cert), str(server_key))
    listener = socket.create_server(("127.0.0.1", 0))
    worker = threading.Thread(target=serve_once, args=(listener, server_context))
    worker.start()
    accepted = True
    try:
        with socket.create_connection(listener.getsockname(), timeout=5) as plain:
            with context.wrap_socket(plain) as secured:
                accepted = secured.version() in ("TLSv1.2", "TLSv1.3")
                secured.send(b"x")
    except ssl.SSLError:
        accepted = False
    worker.join()
    listener.close()
    return accepted


def test_pinning() -> None:
    real_cert, real_key = WORK / "real.pem", WORK / "real.key"
    fake_cert, fake_key = WORK / "fake.pem", WORK / "fake.key"
    generate(real_cert, real_key, [])
    generate(fake_cert, fake_key, [])
    secure_link.CERT_PATH = real_cert
    context = secure_link.ssl_context()
    check("toi thieu TLS 1.2", context.minimum_version == ssl.TLSVersion.TLSv1_2)
    check("agent nhan dung chung chi", handshake(real_cert, real_key, context))
    check("agent tu choi chung chi khac", not handshake(fake_cert, fake_key, context))
    check("dashboard tu choi chung chi khac", not handshake(fake_cert, fake_key, client_context(real_cert)))
    refused = False
    try:
        secure_link.require_https("http://192.168.56.1:8000")
    except ValueError:
        refused = True
    check("agent tu choi http", refused)


if __name__ == "__main__":
    test_tokens()
    test_pinning()
