from datetime import datetime
from pathlib import Path
import shutil
import sys

ROOT = Path.cwd()
MAIN = "server/main.py"
DASH = "dashboard/dashboard_app.py"
CHILD = "dashboard/templates/child_view.html"
LOCAL = "agent/child_local_view.html"

KEY_PY = '''from pathlib import Path
import secrets

KEY_PATH = Path(__file__).resolve().parent / ".dashboard_key"


def load_dashboard_key() -> str:
    try:
        with KEY_PATH.open("x", encoding="utf-8") as handle:
            handle.write(secrets.token_urlsafe(32))
    except FileExistsError:
        pass
    return KEY_PATH.read_text(encoding="utf-8").strip()
'''

AUDIT_PY = '''from datetime import datetime, timezone
import hmac
import json
from urllib.parse import unquote

from fastapi import Request
from sqlalchemy import text
from sqlalchemy.orm import Session

from server import models
from server.dashboard_key import load_dashboard_key

UNVERIFIED_ACTOR = "khong_xac_thuc"
SYSTEM_ACTOR = "he_thong"
SYSTEM_IP = "noi_bo"
DAY_NAMES = ["T2", "T3", "T4", "T5", "T6", "T7", "CN"]

ACTION_LABELS = {
    "update_policy": "Cập nhật quy tắc và hạn mức",
    "ws_cmd_lock_now": "Khóa máy từ xa",
    "ws_cmd_unlock_now": "Mở khóa và thêm giờ",
    "ws_cmd_add_15m": "Thêm thời gian sử dụng",
    "ws_cmd_sync_policy": "Đồng bộ quy tắc",
    "ws_cmd_wipe": "Xóa dữ liệu thiết bị từ xa",
    "request_created": "Bé gửi yêu cầu",
    "request_approved": "Duyệt yêu cầu của bé",
    "request_rejected": "Từ chối yêu cầu của bé",
    "delete_child_data": "Xóa lịch sử hoạt động",
    "agent_wipe_acked": "Máy của bé đã xóa dữ liệu",
    "create_enroll_code": "Tạo mã ghép đôi",
    "enroll_device": "Ghép đôi thiết bị mới",
    "register_parent": "Đăng ký tài khoản phụ huynh",
    "purge_events_90d": "Tự động xóa dữ liệu quá 90 ngày",
}


def install_audit_guards(engine) -> None:
    with engine.begin() as conn:
        for operation in ("UPDATE", "DELETE"):
            conn.execute(text(
                f"CREATE TRIGGER IF NOT EXISTS audit_logs_no_{operation.lower()} "
                f"BEFORE {operation} ON audit_logs "
                "BEGIN SELECT RAISE(ABORT, 'audit_logs is append-only'); END"
            ))


def is_dashboard_request(request: Request) -> bool:
    given = request.headers.get("x-ogk-dashboard-key", "")
    matches: bool = hmac.compare_digest(given.encode("utf-8"), load_dashboard_key().encode("utf-8"))
    return matches


def resolve_identity(request: Request) -> tuple[str, str]:
    peer_ip = request.client.host if request.client else "unknown"
    trusted: bool = is_dashboard_request(request)
    if not trusted:
        return UNVERIFIED_ACTOR, peer_ip
    actor = unquote(request.headers.get("x-ogk-actor", "")) or "dashboard"
    client_ip = request.headers.get("x-ogk-client-ip", "") or peer_ip
    return actor, client_ip


def write_audit(db: Session, actor: str, action: str, target: str, ip: str, old_value: str, new_value: str, extra: dict | None = None) -> None:
    detail = dict(extra or {})
    detail["ip"] = ip
    detail["old_value"] = old_value
    detail["new_value"] = new_value
    db.add(models.AuditLog(
        actor=actor,
        action=action,
        target=target,
        detail_json=json.dumps(detail, ensure_ascii=False),
    ))


def serialize_log(log: models.AuditLog) -> dict:
    detail = json.loads(log.detail_json or "{}")
    created = log.created_at
    if created is not None and created.tzinfo is None:
        created = created.replace(tzinfo=timezone.utc)
    return {
        "id": log.id,
        "actor": log.actor,
        "action": log.action,
        "label": ACTION_LABELS.get(log.action, log.action),
        "target": log.target,
        "detail": detail,
        "ip": detail.get("ip") or "-",
        "old_value": str(detail.get("old_value") or "-"),
        "new_value": str(detail.get("new_value") or "-"),
        "created_at": created.isoformat() if created else None,
    }


def child_audit_rows(db: Session, child_id: int, limit: int) -> list[models.AuditLog]:
    devices = db.query(models.Device).filter(models.Device.child_id == child_id).all()
    targets = [device.id for device in devices]
    targets.append(f"child:{child_id}")
    targets.append("event_logs")
    return (
        db.query(models.AuditLog)
        .filter(models.AuditLog.target.in_(targets))
        .order_by(models.AuditLog.id.desc())
        .limit(limit)
        .all()
    )


def describe_day(slots: object) -> str:
    valid: bool = isinstance(slots, list) and len(slots) == 48
    values = slots if valid else [1] * 48
    ranges = []
    start = None
    for index in range(49):
        allowed: bool = index < 48 and bool(values[index])
        if allowed and start is None:
            start = index
        if not allowed and start is not None:
            ranges.append(f"{start // 2:02d}:{start % 2 * 30:02d}-{index // 2:02d}:{index % 2 * 30:02d}")
            start = None
    return ", ".join(ranges) or "khóa cả ngày"


def policy_snapshot(policy: models.Policy) -> dict[str, str]:
    saved = json.loads(policy.schedule_7x48_json or "{}")
    reasons = saved.get("_reasons", {})
    quota = saved.get("_quota", {})
    limit = int(policy.daily_limit_minutes)
    weekend_today: bool = datetime.now().weekday() >= 5
    weekday = limit if not weekend_today else quota.get("weekday", limit)
    weekend = limit if weekend_today else quota.get("weekend", limit)
    snapshot = {
        "Hạn mức ngày thường (phút)": str(weekday),
        "Hạn mức cuối tuần (phút)": str(weekend),
        "Web bị chặn": ", ".join(json.loads(policy.blocked_domains_json or "[]")) or "trống",
        "App bị chặn": ", ".join(json.loads(policy.blocked_apps_json or "[]")) or "trống",
        "Lý do chặn web": "; ".join(f"{k}: {v}" for k, v in sorted(reasons.get("domains", {}).items())) or "trống",
        "Lý do chặn app": "; ".join(f"{k}: {v}" for k, v in sorted(reasons.get("apps", {}).items())) or "trống",
        "SafeSearch": "bật" if policy.safesearch_enabled else "tắt",
    }
    for day in range(7):
        snapshot[f"Lịch {DAY_NAMES[day]}"] = describe_day(saved.get(str(day)))
    return snapshot


def diff_snapshots(before: dict[str, str], after: dict[str, str]) -> tuple[str, str]:
    changed = [key for key in after if before.get(key) != after[key]]
    if not changed:
        return "Không đổi", "Không đổi"
    old_value = " | ".join(f"{key}: {before.get(key, '-')}" for key in changed)
    new_value = " | ".join(f"{key}: {after[key]}" for key in changed)
    return old_value, new_value
'''

TEST_PY = '''import json
import os
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
WORK = Path(tempfile.mkdtemp())
(WORK / "server").mkdir()
os.chdir(WORK)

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
        code = client.post("/enroll-codes", json={"child_id": 1}, headers=HEADERS).json()["enroll_code"]
        device = client.post("/enroll", json={"enroll_code": code, "hostname": "vm"}).json()
        device_id = device["device_id"]
        auth = {"Authorization": "Bearer " + device["device_token"]}
        client.put(f"/policy/{device_id}", json={"daily_limit_minutes": 90, "quota_weekday": 90, "quota_weekend": 90}, headers=HEADERS)
        client.post(f"/commands/{device_id}", json={"action": "lock_now"}, headers=HEADERS)
        request_id = client.post("/requests", json={"device_id": device_id, "request_type": "extend_time", "target": "+15m"}, headers=auth).json()["id"]
        client.post(f"/requests/{request_id}/decision", json={"decision": "rejected"}, headers=HEADERS)
        client.post(f"/commands/{device_id}", json={"action": "sync_policy", "actor": "gia_mao", "client_ip": "1.2.3.4"})

        logs = client.get("/audit-logs", params={"child_id": 1}, headers=HEADERS).json()
        actions = {item["action"] for item in logs}
        expected = {"create_enroll_code", "enroll_device", "update_policy", "ws_cmd_lock_now", "request_created", "request_rejected", "ws_cmd_sync_policy"}
        check("ghi du cac loai thay doi", expected <= actions)
        policy_log = next(item for item in logs if item["action"] == "update_policy")
        check("dung nguoi va IP", policy_log["actor"] == "parent@example.com" and policy_log["ip"] == "192.168.1.50")
        check("co gia tri cu va moi", "120" in policy_log["old_value"] and "90" in policy_log["new_value"])
        check("co mui gio", policy_log["created_at"].endswith("+00:00"))
        check("khong lo ma ghep doi", code not in json.dumps(logs))
        forged = next(item for item in logs if item["action"] == "ws_cmd_sync_policy")
        check("khong gia mao duoc nguoi va IP", forged["actor"] == "khong_xac_thuc" and forged["ip"] != "1.2.3.4")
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
'''

NEW_FILES = {
    "server/dashboard_key.py": KEY_PY,
    "server/audit.py": AUDIT_PY,
    "tests/test_audit.py": TEST_PY,
}

TEXTS: dict[str, str] = {}
STYLES: dict[str, tuple[str, str]] = {}


def load(name: str) -> None:
    raw = (ROOT / name).read_bytes()
    encoding = "utf-8-sig" if raw.startswith(b"\xef\xbb\xbf") else "utf-8"
    content = raw.decode(encoding)
    newline = "\r\n" if "\r\n" in content else "\n"
    STYLES[name] = (encoding, newline)
    TEXTS[name] = content.replace("\r\n", "\n")


def swap(name: str, old: str, new: str, count: int = 1) -> None:
    found = TEXTS[name].count(old)
    if found != count:
        sys.exit(f"DUNG LAI, chua sua gi: {name} can {count} cho khop, thay {found}: {old[:70]!r}")
    TEXTS[name] = TEXTS[name].replace(old, new)


def swap_span(name: str, start: str, end: str, new: str, count: int = 1) -> None:
    for _ in range(count):
        begin = TEXTS[name].find(start)
        stop = TEXTS[name].find(end, begin + len(start)) if begin >= 0 else -1
        if stop < 0:
            sys.exit(f"DUNG LAI, chua sua gi: {name} khong tim thay doan {start[:70]!r}")
        TEXTS[name] = TEXTS[name][:begin] + "\0NEW\0" + TEXTS[name][stop:]
    TEXTS[name] = TEXTS[name].replace("\0NEW\0", new)


def patch_server() -> None:
    swap(MAIN, "from server import models\n", "from server import audit, models\n")
    swap(MAIN, "_ensure_sqlite_columns()\n\napp = FastAPI(", "_ensure_sqlite_columns()\naudit.install_audit_guards(engine)\n\napp = FastAPI(")

    swap_span(MAIN, "    if deleted:\n        db.add(\n", "        db.commit()\n    return deleted\n", '''    if deleted:
        audit.write_audit(
            db, audit.SYSTEM_ACTOR, "purge_events_90d", "event_logs", audit.SYSTEM_IP,
            f"{deleted} sự kiện quá {RETENTION_DAYS} ngày", "Đã xóa",
            {"deleted_count": deleted},
        )
''')

    swap(MAIN, "    client_ip: str | None = None\n\n\nclass RequestDecisionBody", "    client_ip: str | None = None\n    quota_weekday: int | None = None\n    quota_weekend: int | None = None\n\n\nclass RequestDecisionBody")

    swap_span(MAIN, "    log_rows = (\n", "    limit_min = int(policy.daily_limit_minutes)", '''    parent_changes = [audit.serialize_log(log) for log in audit.child_audit_rows(db, device.child_id, 50)]

''')

    swap(MAIN, '''    client_ip = _extract_client_ip(request, payload.client_ip)
    actor_name = (payload.actor or "parent_dashboard").strip()
    audit_detail: dict = {"action": payload.action, "ip": client_ip}
''', '''    actor_name, client_ip = audit.resolve_identity(request)
    audit_detail: dict = {"action": payload.action}
    lock_before = "Đang khóa" if device.force_locked else "Đang mở"
''')
    swap(MAIN, '''    db.add(
        models.AuditLog(
            actor=actor_name,
            action=f"ws_cmd_{payload.action}",
            target=device_id,
            detail_json=json.dumps({**res, **audit_detail}, ensure_ascii=False),
        )
    )
''', '''    old_value = audit_detail.get("old_value") or f"Trạng thái: {lock_before}"
    new_value = audit_detail.get("new_value") or f"Trạng thái: {'Đang khóa' if device.force_locked else 'Đang mở'}"
    audit.write_audit(db, actor_name, f"ws_cmd_{payload.action}", device_id, client_ip, old_value, new_value, {**res, **audit_detail})
''')

    swap(MAIN, "def create_enroll_code(payload: CreateEnrollCodeRequest, db: Session = Depends(get_db)):", "def create_enroll_code(payload: CreateEnrollCodeRequest, request: Request, db: Session = Depends(get_db)):")
    swap(MAIN, '''    db.add(record)
    db.commit()
    db.refresh(record)
''', '''    db.add(record)
    actor_name, client_ip = audit.resolve_identity(request)
    audit.write_audit(db, actor_name, "create_enroll_code", f"child:{child.id}", client_ip, "Chưa có mã", "Mã ghép đôi mới, hạn 10 phút")
    db.commit()
    db.refresh(record)
''')

    swap(MAIN, "def enroll_device(payload: EnrollRequest, db: Session = Depends(get_db)):", "def enroll_device(payload: EnrollRequest, request: Request, db: Session = Depends(get_db)):")
    swap(MAIN, '''    db.add(policy)
    db.commit()
''', '''    db.add(policy)
    audit.write_audit(db, device_id, "enroll_device", device_id, _extract_client_ip(request), "Chưa ghép đôi", f"Đã ghép đôi máy {payload.hostname}")
    db.commit()
''')

    swap(MAIN, "    payload: WipeAckRequest,\n    credentials", "    payload: WipeAckRequest,\n    request: Request,\n    credentials")
    swap_span(MAIN, '''        db.add(
            models.AuditLog(
                actor=device_id,
                action="agent_wipe_acked",''', "        db.commit()\n    return {\"ok\": True}", '''        audit.write_audit(db, device_id, "agent_wipe_acked", device_id, _extract_client_ip(request), "Chờ xóa dữ liệu trên máy", "Đã xóa xong")
''')

    swap_span(MAIN, '''    db.add(
        models.AuditLog(
            actor=parent_email or "parent1",''', '''    db.commit()
    return {
        "ok": True,
        "child_id": child.id,''', '''    actor_name, ip_address = audit.resolve_identity(request)
    audit.write_audit(
        db, actor_name, "delete_child_data", f"child:{child.id}", ip_address,
        f"{deleted_events} sự kiện, {deleted_requests} yêu cầu",
        "Đã xóa sạch lịch sử hoạt động (0 bản ghi)",
        {"deleted_events": deleted_events, "deleted_requests": deleted_requests, "wipe_nonce": nonce},
    )
''')

    swap(MAIN, '''    payload: AccessRequestCreate,
    credentials''', '''    payload: AccessRequestCreate,
    request: Request,
    credentials''')
    swap(MAIN, '''        status="pending",
    )
    db.add(req)
    db.commit()
''', '''        status="pending",
    )
    db.add(req)
    audit.write_audit(db, payload.device_id, "request_created", payload.device_id, _extract_client_ip(request), "Chưa có yêu cầu", f"{payload.request_type}: {payload.target} (lý do: {payload.reason or 'không ghi'})")
    db.commit()
''')

    swap(MAIN, 'k: v for k, v in raw_sched.items() if k != "_reasons"}', 'k: v for k, v in raw_sched.items() if k not in ("_reasons", "_quota")}')

    swap(MAIN, '''    old_limit = int(policy.daily_limit_minutes)
    old_domains = json.loads(policy.blocked_domains_json or "[]")
    old_apps = json.loads(policy.blocked_apps_json or "[]")

    next_version''', '''    before = audit.policy_snapshot(policy)
    old_schedule = json.loads(policy.schedule_7x48_json or "{}")
    old_quota = old_schedule.get("_quota", {})

    next_version''')
    swap(MAIN, '''    sched_to_save["_reasons"] = {"domains": domain_reasons, "apps": app_reasons}
''', '''    sched_to_save["_reasons"] = {"domains": domain_reasons, "apps": app_reasons}
    sched_to_save["_quota"] = {
        "weekday": payload.quota_weekday if payload.quota_weekday is not None else old_quota.get("weekday", new_limit),
        "weekend": payload.quota_weekend if payload.quota_weekend is not None else old_quota.get("weekend", new_limit),
    }
''')
    swap_span(MAIN, '''    db.add(models.AuditLog(
        actor=(payload.actor or "parent1").strip(),
        action="update_policy",''', '''    db.commit()
    db.refresh(policy)''', '''    old_value, new_value = audit.diff_snapshots(before, audit.policy_snapshot(policy))
    actor_name, client_ip = audit.resolve_identity(request)
    audit.write_audit(db, actor_name, "update_policy", device_id, client_ip, old_value, new_value, {"policy_version": next_version, "daily_limit_minutes": new_limit})
''')

    swap_span(MAIN, '''    db.add(models.AuditLog(
        actor=(payload.actor or "parent1").strip(),
        action=f"request_{payload.decision}",''', '''    db.commit()
    db.refresh(req)''', '''    actor_name, client_ip = audit.resolve_identity(request)
    audit.write_audit(
        db, actor_name, f"request_{payload.decision}", req.device_id, client_ip, old_val_str, new_val_str,
        {"request_id": req.id, "request_type": req.request_type, "target": req.target, "extra_minutes": req.extra_minutes, "note": payload.note},
    )
''')

    swap(MAIN, "def register_parent_and_child(payload: RegisterParentRequest, db: Session = Depends(get_db)):", "def register_parent_and_child(payload: RegisterParentRequest, request: Request, db: Session = Depends(get_db)):")
    swap(MAIN, '''        db.add(child)
        db.commit()
        db.refresh(child)
    return {"parent_id"''', '''        db.add(child)
        db.commit()
        db.refresh(child)
        actor_name, client_ip = audit.resolve_identity(request)
        audit.write_audit(db, actor_name, "register_parent", f"child:{child.id}", client_ip, "Chưa có hồ sơ", f"Hồ sơ bé {child.name}")
        db.commit()
    return {"parent_id"''')

    swap_span(MAIN, '@app.get("/audit-logs")', '@app.get("/children")', '''@app.get("/audit-logs")
def list_audit_logs(
    request: Request,
    child_id: int | None = None,
    limit: int = 50,
    db: Session = Depends(get_db),
):
    allowed: bool = audit.is_dashboard_request(request)
    if not allowed:
        raise HTTPException(status_code=403, detail="Forbidden")
    limit = max(1, min(limit, 500))
    if child_id is not None:
        rows = audit.child_audit_rows(db, child_id, limit)
    else:
        rows = db.query(models.AuditLog).order_by(models.AuditLog.id.desc()).limit(limit).all()
    return [audit.serialize_log(log) for log in rows]


''')


def patch_dashboard() -> None:
    swap(DASH, "import secrets\nfrom typing import Any\n", "import secrets\nfrom typing import Any\nfrom urllib.parse import quote\n")
    swap(DASH, "import httpx\n\nBASE_DIR", "import httpx\n\nfrom server.dashboard_key import load_dashboard_key\n\nBASE_DIR")
    swap(DASH, '''def get_client_ip(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for")
    if xff:
        return xff.split(",")[0].strip()
    return request.client.host if request.client else "unknown"
''', '''def get_client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def server_headers(request: Request | None = None, actor: str = "dashboard") -> dict[str, str]:
    headers = {"X-OGK-Dashboard-Key": load_dashboard_key(), "X-OGK-Actor": quote(actor)}
    if request is not None:
        headers["X-OGK-Client-IP"] = get_client_ip(request)
    return headers


def build_logs_view(client: httpx.Client, child_id: int | None) -> list[dict[str, Any]]:
    if child_id is None:
        return []
    response = client.get("/audit-logs", params={"child_id": child_id, "limit": 50}, headers=server_headers())
    if response.status_code != 200:
        return []
    return [
        {
            "created_at": parse_dt(item.get("created_at")).astimezone(),
            "actor": item.get("actor") or "-",
            "ip_address": item.get("ip") or "-",
            "field_changed": item.get("label") or item.get("action") or "-",
            "old_value": item.get("old_value") or "-",
            "new_value": item.get("new_value") or "-",
        }
        for item in response.json()
    ]
''')

    swap(DASH, "    raw_logs: list[dict[str, Any]] = []\n    policy_data: dict[str, Any] | None = None\n    stats_data: dict[str, Any] | None = None\n\n    with", "    logs_view: list[dict[str, Any]] = []\n    policy_data: dict[str, Any] | None = None\n    stats_data: dict[str, Any] | None = None\n\n    with")
    swap_span(DASH, '''        try:
            r_log = client.get("/audit-logs", params={"limit": 50})
            if r_log.status_code == 200:
                all_logs''', "    active_device = next(\n", '''        log_child = next((d.get("child_id") for d in devices if d.get("device_id") == active_device_id), user_info.get("child_id"))
        try:
            logs_view = build_logs_view(client, log_child)
        except httpx.HTTPError:
            logs_view = []

''')
    swap_span(DASH, "    ACTION_LABELS = {\n", '    child_label = user_info.get("child_name")', "")

    swap_span(DASH, '''            r_log = client.get("/audit-logs", params={"limit": 50})
            if r_log.status_code == 200:
                child_target''', "        except httpx.HTTPError:\n            pass\n", '''            logs_view = build_logs_view(client, device_info.get("child_id") if device_info else None)
''', count=2)
    swap_span(DASH, "    ACTION_LABELS = {\n", "    now_utc = datetime.now(timezone.utc)\n    last_seen_dt = parse_dt(device_info", "")
    swap_span(DASH, "    ACTION_LABELS = {\n", "    child = {\n        \"id\": device_info", "")
    swap(DASH, "    raw_logs: list[dict[str, Any]] = []\n", "    logs_view: list[dict[str, Any]] = []\n", count=2)

    swap(DASH, '''                "field_changed": log.get("field_changed") or "",
                "new_value"''', '''                "ip_address": log.get("ip_address") or "-",
                "field_changed": log.get("field_changed") or "",
                "old_value": log.get("old_value") or "-",
                "new_value"''')

    swap(DASH, '''                "/auth/register-parent",
                json={''', '''                "/auth/register-parent",
                headers=server_headers(request, clean_email),
                json={''')
    swap(DASH, '''                f"/policy/{device_id}",
                json={
                    "daily_limit_minutes": effective_limit,''', '''                f"/policy/{device_id}",
                headers=server_headers(request, user["email"]),
                json={
                    "quota_weekday": wd,
                    "quota_weekend": we,
                    "daily_limit_minutes": effective_limit,''')
    swap(DASH, '''                    f"/commands/{device_id}",
                    json={''', '''                    f"/commands/{device_id}",
                    headers=server_headers(request, user["email"]),
                    json={''')
    swap(DASH, '''                    client.post(
                        f"/requests/{req_id}/decision",
                        json={''', '''                    client.post(
                        f"/requests/{req_id}/decision",
                        headers=server_headers(request, user["email"]),
                        json={''', count=2)
    swap(DASH, '''                f"/children/{child_id}/data",
                params=''', '''                f"/children/{child_id}/data",
                headers=server_headers(request, user["email"]),
                params=''')
    swap(DASH, 'client.post("/enroll-codes", json={"child_id": child_id})', 'client.post("/enroll-codes", json={"child_id": child_id}, headers=server_headers(request, user_email))')


def patch_child_templates() -> None:
    title = "<h3>💬 Nhật ký thay đổi luật</h3>"
    header = "<tr><th>Lúc</th><th>Ai</th><th>Từ IP</th><th>Việc đã làm</th><th>Trước</th><th>Sau</th></tr>"

    swap(CHILD, "<h3>💬 Thay đổi từ ba mẹ hôm nay</h3>", title)
    swap(CHILD, "<tr><th>Lúc</th><th>Ba mẹ đã làm gì?</th></tr>", header)
    swap_span(CHILD, "          {% for log in logs %}\n", '        </tbody>\n      </table>\n    </div>\n  </div>\n</div>\n\n<div class="card" style="background:#f8fafc', '''          {% for log in logs %}
          <tr>
            <td>{{ log.created_at.strftime("%d/%m %H:%M") }}</td>
            <td>{{ log.actor }}</td>
            <td>{{ log.ip_address }}</td>
            <td><strong>{{ log.field_changed }}</strong></td>
            <td>{{ log.old_value }}</td>
            <td>{{ log.new_value }}</td>
          </tr>
          {% else %}
          <tr><td colspan="6" class="hint-text">Chưa có thay đổi nào.</td></tr>
          {% endfor %}
''')
    swap_span(CHILD, "  function formatParentChange(c) {", "  function applyBar(pct) {", "")
    swap_span(CHILD, "    body.innerHTML = list.length\n", "  function renderPayload(d) {", '''    body.innerHTML = list.length
      ? list.map(renderChangeRow).join("")
      : '<tr><td colspan="6" class="hint-text">Chưa có thay đổi nào.</td></tr>';
  }
  function renderChangeRow(c) {
    var cells = [fmtDateTime(c.created_at), c.actor, c.ip_address, c.field_changed, c.old_value, c.new_value];
    return "<tr><td>" + cells.map(esc).join("</td><td>") + "</td></tr>";
  }
''')

    swap(LOCAL, "<h3>💬 Thay đổi từ ba mẹ hôm nay</h3>", title)
    swap(LOCAL, "<tr><th>Lúc</th><th>Ba mẹ đã làm gì?</th></tr>", header)
    swap(LOCAL, '<tr><td colspan="2" class="muted">Đang tải...</td></tr>', '<tr><td colspan="6" class="muted">Đang tải...</td></tr>')
    swap_span(LOCAL, "  function formatParentChange(c) {", "  async function refresh() {", '''  function renderChangeRow(c) {
    var d = new Date(c.created_at);
    var when = isNaN(d.getTime()) ? "-" : d.toLocaleString("vi-VN", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });
    var cells = [when, c.actor, c.ip, c.label, c.old_value, c.new_value];
    return "<tr><td>" + cells.map(esc).join("</td><td>") + "</td></tr>";
  }

''')
    swap_span(LOCAL, "        ? changes.map(function (c) {", "    } catch (err) {", '''        ? changes.map(renderChangeRow).join("")
        : '<tr><td colspan="6" class="muted">Chưa có thay đổi nào.</td></tr>';
''')


def main() -> None:
    if (ROOT / "server" / "audit.py").exists():
        sys.exit("Ban va da duoc ap dung (server/audit.py da ton tai).")
    for name in (MAIN, DASH, CHILD, LOCAL):
        load(name)
    patch_server()
    patch_dashboard()
    patch_child_templates()
    backup = ROOT / f"backup_audit_{datetime.now():%Y%m%d_%H%M%S}"
    for name, content in TEXTS.items():
        (backup / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / name, backup / name)
        encoding, newline = STYLES[name]
        (ROOT / name).write_bytes(content.replace("\n", newline).encode(encoding))
    for name, content in NEW_FILES.items():
        (ROOT / name).parent.mkdir(parents=True, exist_ok=True)
        (ROOT / name).write_text(content, encoding="utf-8")
    ignore = ROOT / ".gitignore"
    existing = ignore.read_text(encoding="utf-8", errors="ignore") if ignore.exists() else ""
    with ignore.open("a", encoding="utf-8") as handle:
        handle.write(("" if existing.endswith("\n") or not existing else "\n") + "server/.dashboard_key\nbackup_audit_*/\n")
    print(f"Da ap dung. Ban sao luu: {backup.name}")


if __name__ == "__main__":
    main()