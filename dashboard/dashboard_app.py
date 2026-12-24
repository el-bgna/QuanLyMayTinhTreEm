from datetime import datetime, timezone
import hmac
import json
import os
from pathlib import Path
import re
import secrets
from typing import Any
<<<<<<< HEAD

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, VerifyMismatchError
from fastapi import FastAPI, Form, HTTPException, Request
=======
from urllib.parse import quote

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, VerifyMismatchError
from fastapi import Body, FastAPI, Form, HTTPException, Request
>>>>>>> them-enroll-code-and-fix-agent
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
import httpx

<<<<<<< HEAD
=======
from server.dashboard_key import load_dashboard_key

>>>>>>> them-enroll-code-and-fix-agent
BASE_DIR = Path(__file__).resolve().parent
AUTH_STORE_PATH = BASE_DIR / "auth_store.json"
SERVER_URL = os.getenv("OGK_SERVER_URL", "http://127.0.0.1:8000")
COOKIE_SECURE = os.getenv("OGK_COOKIE_SECURE", "false").lower() == "true"

app = FastAPI(title="Đồng hành cùng con — Dashboard")
app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")
templates = Jinja2Templates(directory=BASE_DIR / "templates")

ph = PasswordHasher()


def hash_password(plain: str) -> str:
    return ph.hash(plain)


def verify_password(plain: str, hashed: str) -> bool:
    if not plain or not hashed:
        return False
    try:
        return ph.verify(hashed, plain)
    except (VerifyMismatchError, VerificationError, Exception):
        return False


def _build_default_users() -> dict[str, dict[str, Any]]:
    return {
        "parent@example.com": {
            "id": 1,
            "email": "parent@example.com",
            "password_hash": hash_password("MatKhauAnToan123!"),
            "role": "parent",
            "child_name": "Bé Minh",
            "child_id": 1,
        }
    }


def save_auth_store(users: dict[str, dict[str, Any]], sessions: dict[str, dict[str, str]]) -> None:
    payload = {
        "users": users,
        "sessions": sessions,
    }
    AUTH_STORE_PATH.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")


def load_auth_store() -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, str]]]:
    if AUTH_STORE_PATH.exists():
        try:
            raw = json.loads(AUTH_STORE_PATH.read_text(encoding="utf-8"))
            users_raw = raw.get("users") if isinstance(raw, dict) else None
            sessions_raw = raw.get("sessions") if isinstance(raw, dict) else None
            if isinstance(users_raw, dict) and users_raw:
                sessions: dict[str, dict[str, str]] = {}
                if isinstance(sessions_raw, dict):
                    for k, v in sessions_raw.items():
                        if isinstance(v, dict) and v.get("email"):
                            sessions[str(k)] = {
                                "email": str(v["email"]),
                                "csrf": str(v.get("csrf") or secrets.token_urlsafe(24)),
                            }
                        elif isinstance(v, str):
                            sessions[str(k)] = {
                                "email": v,
                                "csrf": secrets.token_urlsafe(24),
                            }
                return dict(users_raw), sessions
        except Exception:
            pass

    users = _build_default_users()
    sessions = {}
    save_auth_store(users, sessions)
    return users, sessions


USERS, SESSIONS = load_auth_store()
SELECTED_DEVICE: dict[str, str] = {}
<<<<<<< HEAD
QUOTA_BY_DEVICE: dict[str, dict[str, int]] = {}
=======
>>>>>>> them-enroll-code-and-fix-agent


def render_page(
    request: Request,
    template_name: str,
    context: dict[str, Any],
    status_code: int = 200,
) -> HTMLResponse:
    return templates.TemplateResponse(
        request,
        template_name,
        context=context,
        status_code=status_code,
    )


def validate_password_strength(password: str) -> str | None:
    pwd = password or ""
    if len(pwd) < 10:
        return "Mật khẩu phải có ít nhất 10 ký tự."
    if not re.search(r"[A-Z]", pwd):
        return "Mật khẩu phải có ít nhất 1 chữ cái in hoa (A-Z)."
    if not re.search(r"[a-z]", pwd):
        return "Mật khẩu phải có ít nhất 1 chữ cái in thường (a-z)."
    if not re.search(r"\d", pwd):
        return "Mật khẩu phải có ít nhất 1 chữ số (0-9)."
    if not re.search(r"[^A-Za-z0-9]", pwd):
        return "Mật khẩu phải có ít nhất 1 ký tự đặc biệt (ví dụ: !@#$%^&*)."
    return None


def get_session_record(request: Request) -> dict[str, str] | None:
    token = request.cookies.get("ogk_dash_session")
    if not token or token not in SESSIONS:
        return None
    return SESSIONS[token]


def get_current_user(request: Request) -> dict[str, Any] | None:
    rec = get_session_record(request)
    if not rec:
        return None
    return USERS.get(rec["email"])


def get_client_ip(request: Request) -> str:
<<<<<<< HEAD
    xff = request.headers.get("x-forwarded-for")
    if xff:
        return xff.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


=======
    return request.client.host if request.client else "unknown"


def server_headers(request: Request | None = None, actor: str = "dashboard") -> dict[str, str]:
    headers = {"X-OGK-Dashboard-Key": load_dashboard_key(), "X-OGK-Actor": quote(actor)}
    if request is not None:
        headers["X-OGK-Client-IP"] = get_client_ip(request)
    return headers


def fetch_children(client: httpx.Client, user_email: str) -> list[dict[str, Any]]:
    response = client.get("/children", params={"parent_email": user_email})
    return response.json() if response.status_code == 200 else []


def user_owns_device(user_email: str, device_id: str) -> bool:
    """Chỉ cho thao tác trên thiết bị của con mình hoặc con đã được chia sẻ."""
    try:
        with httpx.Client(base_url=SERVER_URL, headers=server_headers(), timeout=5.0) as client:
            r = client.get("/devices", params={"parent_email": user_email})
            return r.status_code == 200 and any(d.get("device_id") == device_id for d in r.json())
    except httpx.HTTPError:
        return False


def request_device_link(request: Request, email: str, device_id: str, password_hash: str) -> str | None:
    """Gửi yêu cầu liên kết bằng ID thiết bị. Trả về thông báo lỗi, hoặc None nếu thành công."""
    try:
        with httpx.Client(base_url=SERVER_URL, headers=server_headers(), timeout=5.0) as client:
            r = client.post(
                "/device-links",
                headers=server_headers(request, email),
                json={"parent_email": email, "device_id": device_id, "password_hash": password_hash},
            )
    except httpx.HTTPError:
        return "Không kết nối được Server, vui lòng thử lại."
    if r.status_code in (200, 201):
        return None
    if r.status_code == 404:
        return "Không tìm thấy thiết bị với ID này."
    if r.status_code == 409:
        return "Tài khoản của bạn đã quản lý thiết bị này."
    return "Không gửi được yêu cầu liên kết."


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


>>>>>>> them-enroll-code-and-fix-agent
def verify_form_csrf(request: Request, csrf_token: str) -> None:
    rec = get_session_record(request)
    expected = (rec or {}).get("csrf", "")
    if not expected or not csrf_token or not hmac.compare_digest(expected, csrf_token):
        raise HTTPException(status_code=403, detail="CSRF token không hợp lệ.")


def parse_csv_list(raw: str) -> list[str]:
    return [item.strip() for item in raw.split(",") if item.strip()]


def _normalize_domain_key(raw: str) -> str:
    d = str(raw or "").strip().lower()
    d = re.sub(r"^https?://", "", d)
    d = d.split("/")[0].split("?")[0].split("#")[0].strip(".")
    if d.startswith("www."):
        d = d[4:]
    return d


def _parse_reasons_json(raw: str | None, *, is_domain: bool = False) -> dict[str, str]:
    if not raw:
        return {}
    try:
        obj = json.loads(raw)
    except Exception:
        return {}
    if not isinstance(obj, dict):
        return {}
    out: dict[str, str] = {}
    for k, v in obj.items():
        key = _normalize_domain_key(k) if is_domain else str(k or "").strip().lower()
        val = str(v or "").strip()
        if key and val:
            out[key] = val
    return out


def _lookup_event_reason(
    ev_type: str,
    subject: str,
    domain_reasons: dict[str, str],
    app_reasons: dict[str, str],
) -> str:
    subj = str(subject or "").strip().lower()
    if not subj or subj == "-":
        return ""
    norm_dom = _normalize_domain_key(subj)
    if "domain" in ev_type:
        return domain_reasons.get(norm_dom) or domain_reasons.get(subj) or ""
    if "app" in ev_type:
        return app_reasons.get(subj) or ""
    return app_reasons.get(subj) or domain_reasons.get(norm_dom) or domain_reasons.get(subj) or ""


def parse_dt(val: str | None) -> datetime:
    if not val:
        return datetime.now(timezone.utc)
    try:
        return datetime.fromisoformat(val.replace("Z", "+00:00"))
    except ValueError:
        return datetime.now(timezone.utc)


def get_active_quota(child_data: dict[str, Any]) -> int:
<<<<<<< HEAD
=======
    if child_data.get("daily_limit_today") is not None:
        return int(child_data["daily_limit_today"])
>>>>>>> them-enroll-code-and-fix-agent
    is_weekend = datetime.now().weekday() >= 5
    return (
        int(child_data["daily_quota_weekend_min"])
        if is_weekend
        else int(child_data["daily_quota_weekday_min"])
    )


def _format_minutes_label(minutes: int) -> str:
    m = max(0, int(minutes))
    if m == 60:
        return "1 tiếng"
    if m == 120:
        return "2 tiếng"
    if m > 60 and m % 60 == 0:
        return f"{m // 60} tiếng"
    return f"{m} phút"


def _extract_minutes_from_target(target: str | None) -> int:
    if not target:
        return 15
    cleaned = target.strip().lower().lstrip("+")
    if cleaned.endswith("m") and cleaned[:-1].isdigit():
        return max(1, int(cleaned[:-1]))
    if cleaned.endswith("h") and cleaned[:-1].isdigit():
        return max(1, int(cleaned[:-1]) * 60)
    return 15


def fetch_dashboard_data(user_email: str, requested_device_id: str | None = None) -> dict[str, Any]:
    weekday_limit = 120
    weekend_limit = 120
    user_info = USERS.get(user_email) or {}
    devices: list[dict[str, Any]] = []
    raw_events: list[dict[str, Any]] = []
    raw_requests: list[dict[str, Any]] = []
<<<<<<< HEAD
    raw_logs: list[dict[str, Any]] = []
    policy_data: dict[str, Any] | None = None
    stats_data: dict[str, Any] | None = None

    with httpx.Client(base_url=SERVER_URL, timeout=5.0) as client:
=======
    logs_view: list[dict[str, Any]] = []
    policy_data: dict[str, Any] | None = None
    stats_data: dict[str, Any] | None = None

    children: list[dict[str, Any]] = []
    links: dict[str, list] = {"managed": [], "waiting": []}

    with httpx.Client(base_url=SERVER_URL, headers=server_headers(), timeout=5.0) as client:
        try:
            children = fetch_children(client, user_email)
            r_links = client.get("/device-links", params={"parent_email": user_email}, headers=server_headers())
            if r_links.status_code == 200:
                links = r_links.json()
        except httpx.HTTPError:
            children = []

>>>>>>> them-enroll-code-and-fix-agent
        try:
            r_dev = client.get("/devices", params={"parent_email": user_email})
            if r_dev.status_code == 200:
                devices = r_dev.json()
        except httpx.HTTPError:
            devices = []

        devices.sort(
            key=lambda d: parse_dt(d.get("last_seen")).timestamp() if d.get("last_seen") else 0.0,
            reverse=True,
        )

        device_ids = [d["device_id"] for d in devices if d.get("device_id")]
        selected_id = requested_device_id or SELECTED_DEVICE.get(user_email)

        now_check = datetime.now(timezone.utc)
        selected_dev_obj = next((d for d in devices if d.get("device_id") == selected_id), None)
        selected_is_online = False
        if selected_dev_obj and selected_dev_obj.get("last_seen"):
            ls = parse_dt(selected_dev_obj["last_seen"])
            if ls.tzinfo is None:
                ls = ls.replace(tzinfo=timezone.utc)
            selected_is_online = (now_check - ls).total_seconds() <= 15

        if requested_device_id and requested_device_id in device_ids:
            active_device_id = requested_device_id
<<<<<<< HEAD
        elif selected_id in device_ids and selected_is_online:
=======
        elif selected_id in device_ids and (
            selected_is_online or selected_dev_obj.get("child_id") != devices[0].get("child_id")
        ):
            # Không tự nhảy sang máy của một bé khác khi máy đang chọn bị offline
>>>>>>> them-enroll-code-and-fix-agent
            active_device_id = selected_id
        else:
            active_device_id = device_ids[0] if device_ids else None

        if active_device_id:
            SELECTED_DEVICE[user_email] = active_device_id
            try:
                r_st = client.get(f"/stats/{active_device_id}", params={"days": 7})
                if r_st.status_code == 200:
                    stats_data = r_st.json()
            except httpx.HTTPError:
                stats_data = None
        else:
            SELECTED_DEVICE.pop(user_email, None)

        if active_device_id:
            try:
                r_ev = client.get("/events", params={"device_id": active_device_id, "limit": 200})
                if r_ev.status_code == 200:
                    raw_events = r_ev.json()
            except httpx.HTTPError:
                raw_events = []

            try:
                r_req = client.get("/requests")
                if r_req.status_code == 200:
                    all_req = r_req.json()
                    raw_requests = [x for x in all_req if x.get("device_id") == active_device_id]
            except httpx.HTTPError:
                raw_requests = []

            try:
                r_pol = client.get(f"/policy/{active_device_id}")
                if r_pol.status_code == 200:
                    policy_data = r_pol.json()
            except httpx.HTTPError:
                policy_data = None

<<<<<<< HEAD
        try:
            r_log = client.get("/audit-logs", params={"limit": 50})
            if r_log.status_code == 200:
                all_logs = r_log.json()
                allowed_targets = {f"child:{user_info.get('child_id')}"}
                if active_device_id:
                    allowed_targets.add(active_device_id)
                raw_logs = [
                    x for x in all_logs
                    if x.get("target") in allowed_targets or x.get("actor") == user_email
                ]
        except httpx.HTTPError:
            raw_logs = []
=======
        own_child_id = children[0]["child_id"] if children else None
        log_child = next((d.get("child_id") for d in devices if d.get("device_id") == active_device_id), own_child_id)
        try:
            logs_view = build_logs_view(client, log_child)
        except httpx.HTTPError:
            logs_view = []
>>>>>>> them-enroll-code-and-fix-agent

    active_device = next(
        (d for d in devices if d.get("device_id") == active_device_id), None
    )
    server_daily_limit = (
        int(policy_data["daily_limit_minutes"])
        if policy_data and policy_data.get("daily_limit_minutes") is not None
        else 120
    )
<<<<<<< HEAD
    is_weekend_now = datetime.now().weekday() >= 5

    if policy_data and policy_data.get("daily_limit_minutes") is not None:
        if active_device_id:
            cur_q = dict(QUOTA_BY_DEVICE.get(active_device_id, {}))
            if is_weekend_now:
                cur_q["weekend"] = server_daily_limit
                cur_q.setdefault("weekday", server_daily_limit)
            else:
                cur_q["weekday"] = server_daily_limit
                cur_q.setdefault("weekend", server_daily_limit)
            QUOTA_BY_DEVICE[active_device_id] = cur_q
            weekday_limit = int(cur_q["weekday"])
            weekend_limit = int(cur_q["weekend"])
        else:
            weekday_limit = server_daily_limit
            weekend_limit = server_daily_limit

    effective_daily_limit = weekend_limit if is_weekend_now else weekday_limit
=======

    effective_daily_limit = server_daily_limit
    if policy_data:
        weekday_limit = int(policy_data.get("quota_weekday", server_daily_limit))
        weekend_limit = int(policy_data.get("quota_weekend", server_daily_limit))
>>>>>>> them-enroll-code-and-fix-agent

    blocked_domains_list = policy_data.get("blocked_domains", []) if policy_data else []
    blocked_apps_list = policy_data.get("blocked_apps", []) if policy_data else []
    domain_reasons_map = (
        {
            _normalize_domain_key(k): str(v).strip()
            for k, v in (policy_data.get("domain_reasons") or {}).items()
            if _normalize_domain_key(k) and str(v or "").strip()
        }
        if policy_data and isinstance(policy_data.get("domain_reasons"), dict)
        else {}
    )
    app_reasons_map = (
        {
            str(k).strip().lower(): str(v).strip()
            for k, v in (policy_data.get("app_reasons") or {}).items()
            if str(k or "").strip() and str(v or "").strip()
        }
        if policy_data and isinstance(policy_data.get("app_reasons"), dict)
        else {}
    )

    important_types = {
        "blocked_app",
        "blocked_domain",
        "app_blocked",
        "domain_blocked",
        "locked",
        "override_granted",
        "daily_limit_reached",
        "clock_tamper_detected",
        "policy_tamper_rejected",
        "policy_rollback_rejected",
    }

    events = []
    blocked_count = 0
    for e in raw_events:
        detail = e.get("detail") or {}
        dur = int(detail.get("duration_sec") or 0)
        ev_type = (e.get("event_type") or e.get("type") or "event").strip()
        if "block" in ev_type:
            blocked_count += 1
        if ev_type not in {"app_start", "active_session"} or ev_type in important_types:
            subj = e.get("target") or e.get("subject") or detail.get("subject") or "-"
            events.append(
                {
                    "ts": parse_dt(e.get("occurred_at") or e.get("ts")),
                    "type": ev_type,
                    "subject": subj,
                    "reason": _lookup_event_reason(ev_type, subj, domain_reasons_map, app_reasons_map),
                    "duration_sec": dur,
                }
            )

    total_sec = max(0, int(active_device.get("uptime_sec") or 0)) if active_device else 0
    limit_seconds = effective_daily_limit * 60
    remaining_seconds = max(0, limit_seconds - total_sec)

    now_utc = datetime.now(timezone.utc)
    bonus_until_dt = (
        parse_dt(active_device.get("bonus_until"))
        if active_device and active_device.get("bonus_until")
        else None
    )
    if bonus_until_dt is not None and bonus_until_dt.tzinfo is None:
        bonus_until_dt = bonus_until_dt.replace(tzinfo=timezone.utc)
    bonus_active = bool(
        bonus_until_dt and bonus_until_dt > now_utc and not (active_device and active_device.get("force_locked"))
    )
    bonus_remaining_seconds = (
        max(0, int((bonus_until_dt - now_utc).total_seconds()))
        if (bonus_active and bonus_until_dt)
        else 0
    )

    last_seen_dt = (
        parse_dt(active_device.get("last_seen"))
        if active_device and active_device.get("last_seen")
        else None
    )
    if last_seen_dt is not None and last_seen_dt.tzinfo is None:
        last_seen_dt = last_seen_dt.replace(tzinfo=timezone.utc)
    is_fresh = bool(last_seen_dt and (now_utc - last_seen_dt).total_seconds() <= 15)
    agent_status = active_device.get("agent_status") if active_device else ""
    is_paused = bool(active_device and is_fresh and agent_status == "paused")
    is_online = bool(
        active_device and is_fresh and agent_status in ("online", "running", "paused")
    )

    requests_view = []
    for r in raw_requests:
        raw_type = (r.get("request_type") or "").strip()
        target_str = (r.get("target") or "").strip()
        reason_str = (r.get("reason") or "").strip()

        if raw_type == "extend_time" or target_str.startswith("+"):
            mins_req = _extract_minutes_from_target(target_str)
            label_type = "Xin thêm giờ"
            time_text = _format_minutes_label(mins_req)
            detail_text = (
                f"Xin thêm {time_text} — Lý do: {reason_str}"
                if reason_str
                else f"Xin thêm {time_text}"
            )
        elif raw_type == "unblock_target":
            label_type = "Báo chặn nhầm"
            subj = target_str or "trang web/ứng dụng"
            detail_text = (
                f"Báo chặn nhầm '{subj}' — Lý do: {reason_str}"
                if reason_str
                else f"Báo chặn nhầm '{subj}'"
            )
        else:
            label_type = "Yêu cầu từ bé"
            detail_text = reason_str or target_str or "Không có nội dung"

        requests_view.append(
            {
                "id": r.get("id"),
                "req_type": label_type,
                "detail": detail_text,
                "status": r.get("status") or "pending",
            }
        )

<<<<<<< HEAD
    ACTION_LABELS = {
        "update_policy": "Cập nhật quy tắc & hạn mức",
        "ws_cmd_lock_now": "Khóa máy từ xa",
        "ws_cmd_unlock_now": "Mở khóa & thêm giờ",
        "ws_cmd_add_15m": "Thêm thời gian sử dụng",
        "ws_cmd_sync_policy": "Đồng bộ quy tắc",
        "ws_cmd_wipe": "Xóa dữ liệu thiết bị từ xa",
        "request_approved": "Duyệt yêu cầu của bé",
        "request_rejected": "Từ chối yêu cầu của bé",
        "delete_child_data": "Xóa lịch sử hoạt động",
    }

    logs_view = []
    for item in raw_logs:
        dt = parse_dt(item.get("created_at"))
        detail = item.get("detail") or {}
        action = item.get("action") or "update"
        action_label = ACTION_LABELS.get(action, action)
        old_val = detail.get("old_value") or "-"

        if detail.get("new_value"):
            new_val = detail["new_value"]
        elif "daily_limit_minutes" in detail:
            new_val = f"limit={detail.get('daily_limit_minutes')}m (v{detail.get('policy_version')})"
        elif action == "delete_child_data":
            new_val = f"xóa {detail.get('deleted_events', 0)} sự kiện"
        elif action in {"ws_cmd_unlock_now", "ws_cmd_add_15m"}:
            new_val = f"+{detail.get('extra_minutes', 15)}m -> limit={detail.get('daily_limit_minutes', '?')}m"
        elif action == "ws_cmd_lock_now":
            new_val = "khóa máy ngay"
        else:
            new_val = f"+{detail.get('extra_minutes', 0)}m ({detail.get('note') or ''})"

        logs_view.append(
            {
                "created_at": dt,
                "actor": item.get("actor") or "parent1",
                "ip_address": detail.get("ip") or "-",
                "field_changed": action_label,
                "old_value": old_val,
                "new_value": new_val,
            }
        )

    child_label = user_info.get("child_name") or "Hồ sơ của bé"
    default_child_id = int(user_info.get("child_id") or 1)
    child = {
        "id": active_device.get("child_id", default_child_id) if active_device else default_child_id,
=======
    # 0 = chưa có hồ sơ nào; tuyệt đối không mặc định sang hồ sơ số 1 của người khác
    current_child_id = int(active_device["child_id"] if active_device else (log_child or 0))
    current_child = next((c for c in children if c.get("child_id") == current_child_id), {})
    child_label = current_child.get("name") or user_info.get("child_name") or "Hồ sơ của bé"
    child = {
        "id": current_child_id,
        "is_owner": bool(current_child.get("is_owner")),
>>>>>>> them-enroll-code-and-fix-agent
        "device_id": active_device_id,
        "name": (
            f"{child_label} — {active_device['hostname']}"
            if active_device
            else f"{child_label} (Chưa ghép đôi thiết bị)"
        ),
        "policy_version": policy_data.get("policy_version", 1) if policy_data else 1,
        "daily_quota_weekday_min": weekday_limit,
        "daily_quota_weekend_min": weekend_limit,
<<<<<<< HEAD
=======
        "daily_limit_today": effective_daily_limit,
>>>>>>> them-enroll-code-and-fix-agent
        "blocked_domains": ", ".join(blocked_domains_list),
        "blocked_apps": ", ".join(blocked_apps_list),
        "domain_reasons": domain_reasons_map,
        "app_reasons": app_reasons_map,
<<<<<<< HEAD
=======
        "category_block_enabled": policy_data.get("category_block_enabled", True) if policy_data else True,
>>>>>>> them-enroll-code-and-fix-agent
        "schedule_7x48": policy_data.get("schedule_7x48", {}) if policy_data else {},
    }

    return {
        "child": child,
        "devices": devices,
<<<<<<< HEAD
=======
        "links": links,
>>>>>>> them-enroll-code-and-fix-agent
        "total_minutes": total_sec // 60,
        "used_seconds": total_sec,
        "remaining_seconds": remaining_seconds,
        "bonus_remaining_seconds": bonus_remaining_seconds,
        "is_online": is_online,
        "is_paused": is_paused,
        "blocked_count": blocked_count,
        "events": events,
        "requests": requests_view,
        "logs": logs_view,
        "stats": stats_data or {
            "daily_series": [],
            "weekly_series": [],
            "top_apps": [],
            "top_domains": [],
            "blocked_summary": {"total": blocked_count, "apps": 0, "domains": 0},
        },
    }


@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    if not get_current_user(request):
        return RedirectResponse("/login", status_code=302)
    return RedirectResponse("/dashboard", status_code=302)


@app.get("/signup", response_class=HTMLResponse)
def signup_page(request: Request):
    return render_page(request, "signup.html", {"user": None, "error": None})


@app.post("/signup")
def signup(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    confirm_password: str = Form(...),
<<<<<<< HEAD
    child_name: str = Form(...),
=======
    child_name: str = Form(""),
    pair_mode: str = Form("new"),
    device_id: str = Form(""),
>>>>>>> them-enroll-code-and-fix-agent
):
    clean_email = email.strip().lower()
    if clean_email in USERS:
        return render_page(
            request,
            "signup.html",
            {"user": None, "error": "Email này đã được đăng ký."},
            status_code=400,
        )

    pwd_err = validate_password_strength(password)
    if pwd_err:
        return render_page(
            request,
            "signup.html",
            {"user": None, "error": pwd_err},
            status_code=400,
        )

    if password != confirm_password:
        return render_page(
            request,
            "signup.html",
            {"user": None, "error": "Mật khẩu nhập lại không khớp."},
            status_code=400,
        )

    clean_child_name = child_name.strip()
<<<<<<< HEAD
    if not clean_child_name:
=======
    link_existing = pair_mode == "existing"
    clean_device_id = device_id.strip().lower()
    if link_existing and not clean_device_id:
        return render_page(
            request,
            "signup.html",
            {"user": None, "error": "Vui lòng nhập ID thiết bị."},
            status_code=400,
        )

    if not link_existing and not clean_child_name:
>>>>>>> them-enroll-code-and-fix-agent
        return render_page(
            request,
            "signup.html",
            {"user": None, "error": "Vui lòng nhập tên của bé."},
            status_code=400,
        )

    next_id = max((int(u.get("id", 0)) for u in USERS.values()), default=0) + 1
    password_hash = hash_password(password)

    created_child_id: int | None = None
<<<<<<< HEAD
    try:
        with httpx.Client(base_url=SERVER_URL, timeout=5.0) as client:
            r_reg = client.post(
                "/auth/register-parent",
                json={
                    "email": clean_email,
                    "password_hash": password_hash,
                    "child_name": clean_child_name,
                },
            )
            if r_reg.status_code in (200, 201):
                created_child_id = r_reg.json().get("child_id")
    except httpx.HTTPError:
        created_child_id = None
=======
    if link_existing:
        link_error = request_device_link(request, clean_email, clean_device_id, password_hash)
        if link_error:
            return render_page(request, "signup.html", {"user": None, "error": link_error}, status_code=400)
        clean_child_name = ""
    else:
        try:
            with httpx.Client(base_url=SERVER_URL, headers=server_headers(), timeout=5.0) as client:
                r_reg = client.post(
                    "/auth/register-parent",
                    headers=server_headers(request, clean_email),
                    json={
                        "email": clean_email,
                        "password_hash": password_hash,
                        "child_name": clean_child_name,
                    },
                )
                if r_reg.status_code in (200, 201):
                    created_child_id = r_reg.json().get("child_id")
        except httpx.HTTPError:
            created_child_id = None
>>>>>>> them-enroll-code-and-fix-agent

    USERS[clean_email] = {
        "id": next_id,
        "email": clean_email,
        "password_hash": password_hash,
        "role": "parent",
        "child_name": clean_child_name,
        "child_id": created_child_id,
    }
    token = secrets.token_urlsafe(24)
    csrf_token = secrets.token_urlsafe(24)
    SESSIONS[token] = {"email": clean_email, "csrf": csrf_token}
    save_auth_store(USERS, SESSIONS)

<<<<<<< HEAD
    resp = RedirectResponse("/dashboard", status_code=302)
=======
    resp = RedirectResponse("/dashboard" if link_existing else "/dashboard?pair=new", status_code=302)
>>>>>>> them-enroll-code-and-fix-agent
    resp.set_cookie(
        "ogk_dash_session",
        token,
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="lax",
        max_age=12 * 3600,
    )
    return resp


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return render_page(request, "login.html", {"user": None, "error": None})


@app.post("/login")
def login(request: Request, email: str = Form(...), password: str = Form(...)):
    clean_email = email.strip().lower()
    user = USERS.get(clean_email)
    if not user or not verify_password(password, user.get("password_hash", "")):
        return render_page(
            request,
            "login.html",
            {"user": None, "error": "Email hoặc mật khẩu không đúng."},
            status_code=401,
        )
    token = secrets.token_urlsafe(24)
    csrf_token = secrets.token_urlsafe(24)
    SESSIONS[token] = {"email": clean_email, "csrf": csrf_token}
    save_auth_store(USERS, SESSIONS)

    resp = RedirectResponse("/dashboard", status_code=302)
    resp.set_cookie(
        "ogk_dash_session",
        token,
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="lax",
        max_age=12 * 3600,
    )
    return resp


@app.post("/logout")
def logout(request: Request):
    token = request.cookies.get("ogk_dash_session")
    if token:
        SESSIONS.pop(token, None)
        save_auth_store(USERS, SESSIONS)
    resp = RedirectResponse("/login", status_code=302)
    resp.delete_cookie("ogk_dash_session")
    return resp


@app.get("/api/usage-status")
def usage_status(request: Request):
    user = get_current_user(request)
    if not user:
        return {"error": "unauthorized"}
    data = fetch_dashboard_data(user["email"])
    return {
        "used_seconds": data["used_seconds"],
        "remaining_seconds": data["remaining_seconds"],
        "bonus_remaining_seconds": data["bonus_remaining_seconds"],
        "daily_limit_minutes": get_active_quota(data["child"]),
        "is_online": data["is_online"],
        "is_paused": data["is_paused"],
    }


@app.get("/api/live-feeds")
def live_feeds(request: Request):
    user = get_current_user(request)
    if not user:
        return {"error": "unauthorized"}
    data = fetch_dashboard_data(user["email"])
    return {
        "blocked_count": data["blocked_count"],
        "daily_limit_minutes": get_active_quota(data["child"]),
        "policy_version": data["child"]["policy_version"],
        "is_online": data["is_online"],
        "is_paused": data["is_paused"],
        "used_seconds": data["used_seconds"],
        "remaining_seconds": data["remaining_seconds"],
        "bonus_remaining_seconds": data["bonus_remaining_seconds"],
        "requests": data["requests"],
        "events": [
            {
                "ts": ev["ts"].strftime("%d/%m %H:%M"),
                "type": ev["type"],
                "subject": ev["subject"],
                "reason": ev.get("reason") or "",
                "duration_sec": ev["duration_sec"],
            }
            for ev in data["events"]
        ],
        "logs": [
            {
                "created_at": log["created_at"].strftime("%d/%m %H:%M"),
                "actor": log["actor"],
                "ip_address": log["ip_address"],
                "field_changed": log["field_changed"],
                "old_value": log["old_value"],
                "new_value": log["new_value"],
            }
            for log in data["logs"]
        ],
        "stats": data["stats"],
    }


@app.get("/dashboard", response_class=HTMLResponse)
<<<<<<< HEAD
def parent_dashboard(request: Request, device_id: str | None = None):
=======
def parent_dashboard(
    request: Request,
    device_id: str | None = None,
    pair: str | None = None,
    link_error: str | None = None,
    link_sent: int = 0,
):
>>>>>>> them-enroll-code-and-fix-agent
    rec = get_session_record(request)
    user = get_current_user(request)
    if not user or not rec:
        return RedirectResponse("/login", status_code=302)
    data = fetch_dashboard_data(user["email"], requested_device_id=device_id)
    return render_page(
        request,
        "parent_dashboard.html",
<<<<<<< HEAD
        {"user": user, "csrf_token": rec["csrf"], **data},
    )


=======
        {
            "user": user,
            "csrf_token": rec["csrf"],
            "auto_pair": pair == "new",
            "link_error": link_error,
            "link_sent": bool(link_sent),
            **data,
        },
    )


@app.post("/device-links")
def link_existing_device(request: Request, device_id: str = Form(...), csrf_token: str = Form("")):
    user = get_current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=302)
    verify_form_csrf(request, csrf_token)
    error = request_device_link(request, user["email"], device_id.strip().lower(), user.get("password_hash", ""))
    target = f"/dashboard?link_error={quote(error)}" if error else "/dashboard?link_sent=1"
    return RedirectResponse(target, status_code=302)


@app.post("/device-links/{link_id}/decide")
def decide_link(link_id: int, request: Request, decision: str = Form(...), csrf_token: str = Form("")):
    user = get_current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=302)
    verify_form_csrf(request, csrf_token)
    try:
        with httpx.Client(base_url=SERVER_URL, headers=server_headers(), timeout=5.0) as client:
            client.post(
                f"/device-links/{link_id}/decision",
                headers=server_headers(request, user["email"]),
                json={"parent_email": user["email"], "decision": decision},
            )
    except httpx.HTTPError:
        pass
    return RedirectResponse("/dashboard", status_code=302)


@app.post("/api/block-list")
def save_block_list(request: Request, payload: dict = Body(...)):
    """Lưu ngay danh sách chặn khi phụ huynh bấm Xác nhận hoặc Xóa."""
    user = get_current_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="Phiên đăng nhập đã hết, hãy đăng nhập lại.")
    verify_form_csrf(request, str(payload.get("csrf_token") or ""))
    device_id = str(payload.get("device_id") or "")
    if not device_id or not user_owns_device(user["email"], device_id):
        raise HTTPException(status_code=403, detail="Chưa có thiết bị hoặc bạn không quản lý thiết bị này.")
    body = {k: payload.get(k) or [] for k in ("blocked_domains", "blocked_apps")}
    body.update({k: payload.get(k) or {} for k in ("domain_reasons", "app_reasons")})
    try:
        with httpx.Client(base_url=SERVER_URL, headers=server_headers(), timeout=5.0) as client:
            r = client.put(f"/policy/{device_id}/block-list", headers=server_headers(request, user["email"]), json=body)
    except httpx.HTTPError:
        raise HTTPException(status_code=502, detail="Không kết nối được Server.")
    if r.status_code >= 400:
        print(f"[dash][BLOCK] Loi {r.status_code} cho {device_id}: {r.text}")
        detail = "Server chưa có chức năng này, hãy khởi động lại Server." if r.status_code == 404 else f"Server từ chối (mã {r.status_code})."
        raise HTTPException(status_code=502, detail=detail)
    return r.json()


@app.post("/category-block")
def toggle_category_block(request: Request, enabled: int = Form(...), csrf_token: str = Form("")):
    user = get_current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=302)
    verify_form_csrf(request, csrf_token)
    device_id = SELECTED_DEVICE.get(user["email"])
    if device_id and user_owns_device(user["email"], device_id):
        with httpx.Client(base_url=SERVER_URL, headers=server_headers(), timeout=5.0) as client:
            r = client.put(
                f"/policy/{device_id}/category-block",
                headers=server_headers(request, user["email"]),
                json={"enabled": bool(enabled)},
            )
            if r.status_code >= 400:
                print(f"[dash][CATEGORY] Loi {r.status_code} cho {device_id}: {r.text}")
    return RedirectResponse("/dashboard", status_code=302)


>>>>>>> them-enroll-code-and-fix-agent
@app.post("/children/{child_id}/policy")
def update_policy(
    child_id: int,
    request: Request,
    csrf_token: str = Form(""),
    quota_weekday: int = Form(...),
    quota_weekend: int = Form(...),
    blocked_domains: str = Form(""),
    blocked_apps: str = Form(""),
    domain_reasons_json: str = Form("{}"),
    app_reasons_json: str = Form("{}"),
    schedule_7x48_json: str = Form("{}"),
<<<<<<< HEAD
=======
    device_id: str = Form(""),
>>>>>>> them-enroll-code-and-fix-agent
):
    user = get_current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=302)
    verify_form_csrf(request, csrf_token)
<<<<<<< HEAD
    device_id = SELECTED_DEVICE.get(user["email"])
    if device_id:
        wd = max(0, int(quota_weekday))
        we = max(0, int(quota_weekend))
        QUOTA_BY_DEVICE[device_id] = {"weekday": wd, "weekend": we}
=======
    # Lưu đúng thiết bị đang hiển thị trên trang, không phụ thuộc bộ nhớ của Dashboard
    device_id = device_id or SELECTED_DEVICE.get(user["email"], "")
    if device_id and user_owns_device(user["email"], device_id):
        wd = max(0, int(quota_weekday))
        we = max(0, int(quota_weekend))
>>>>>>> them-enroll-code-and-fix-agent
        effective_limit = we if datetime.now().weekday() >= 5 else wd
        dom_list = [_normalize_domain_key(d) for d in parse_csv_list(blocked_domains)]
        dom_list = [d for d in dom_list if d]
        app_list = [a.lower() for a in parse_csv_list(blocked_apps)]
        dom_reasons = _parse_reasons_json(domain_reasons_json, is_domain=True)
        app_reasons = _parse_reasons_json(app_reasons_json, is_domain=False)

<<<<<<< HEAD
        with httpx.Client(base_url=SERVER_URL, timeout=5.0) as client:
            r = client.put(
                f"/policy/{device_id}",
                json={
=======
        with httpx.Client(base_url=SERVER_URL, headers=server_headers(), timeout=5.0) as client:
            r = client.put(
                f"/policy/{device_id}",
                headers=server_headers(request, user["email"]),
                json={
                    "quota_weekday": wd,
                    "quota_weekend": we,
>>>>>>> them-enroll-code-and-fix-agent
                    "daily_limit_minutes": effective_limit,
                    "schedule_7x48": json.loads(schedule_7x48_json or "{}") if schedule_7x48_json else {},
                    "blocked_domains": dom_list,
                    "blocked_apps": app_list,
                    "domain_reasons": {d: dom_reasons[d] for d in dom_list if dom_reasons.get(d)},
                    "app_reasons": {a: app_reasons[a] for a in app_list if app_reasons.get(a)},
                    "safesearch_enabled": True,
                    "actor": user["email"],
                    "client_ip": get_client_ip(request),
                },
            )
            if r.status_code >= 400:
                print(f"[dash][POLICY] Loi {r.status_code} cho {device_id}: {r.text}")
<<<<<<< HEAD
=======
                raise HTTPException(status_code=502, detail=f"Không lưu được chính sách (mã {r.status_code}).")
        return RedirectResponse(f"/dashboard?device_id={quote(device_id)}", status_code=302)
>>>>>>> them-enroll-code-and-fix-agent
    return RedirectResponse("/dashboard", status_code=302)


@app.post("/devices/{device_id}/command")
def send_device_command(
    device_id: str,
    request: Request,
    csrf_token: str = Form(""),
    action: str = Form(...),
    minutes: int = Form(15),
):
    user = get_current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=302)
    verify_form_csrf(request, csrf_token)
<<<<<<< HEAD
    if action in {"lock_now", "unlock_now", "add_15m", "sync_policy", "wipe"}:
        payload = {"minutes": max(1, min(int(minutes), 120))} if action in {"unlock_now", "add_15m"} else {}
        try:
            with httpx.Client(base_url=SERVER_URL, timeout=5.0) as client:
                r = client.post(
                    f"/commands/{device_id}",
=======
    if not user_owns_device(user["email"], device_id):
        raise HTTPException(status_code=403, detail="Bạn không quản lý thiết bị này.")
    if action in {"lock_now", "unlock_now", "add_15m", "sync_policy", "wipe"}:
        payload = {"minutes": max(1, min(int(minutes), 120))} if action in {"unlock_now", "add_15m"} else {}
        try:
            with httpx.Client(base_url=SERVER_URL, headers=server_headers(), timeout=5.0) as client:
                r = client.post(
                    f"/commands/{device_id}",
                    headers=server_headers(request, user["email"]),
>>>>>>> them-enroll-code-and-fix-agent
                    json={
                        "action": action,
                        "payload": payload,
                        "actor": user["email"],
                        "client_ip": get_client_ip(request),
                    },
                )
                if r.status_code >= 400:
                    print(f"[dash][CMD] Loi {r.status_code} cho {device_id} ({action}): {r.text}")
        except httpx.HTTPError as exc:
            print(f"[dash][CMD] Khong goi duoc server cho {device_id} ({action}): {exc}")
    return RedirectResponse("/dashboard", status_code=302)


@app.post("/requests/{req_id}/decide")
def decide_request(
    req_id: int,
    request: Request,
    csrf_token: str = Form(""),
    decision: str = Form(...),
):
    user = get_current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=302)
    verify_form_csrf(request, csrf_token)
<<<<<<< HEAD
=======
    try:
        with httpx.Client(base_url=SERVER_URL, headers=server_headers(), timeout=5.0) as client:
            r_all = client.get("/requests")
            target = next((x for x in r_all.json() if x.get("id") == req_id), None)
    except httpx.HTTPError:
        target = None
    if not target or not user_owns_device(user["email"], target.get("device_id")):
        raise HTTPException(status_code=403, detail="Bạn không quản lý yêu cầu này.")
>>>>>>> them-enroll-code-and-fix-agent
    if decision in {"approved", "rejected"}:
        extra_min = 15
        if decision == "approved":
            try:
<<<<<<< HEAD
                with httpx.Client(base_url=SERVER_URL, timeout=5.0) as client:
=======
                with httpx.Client(base_url=SERVER_URL, headers=server_headers(), timeout=5.0) as client:
>>>>>>> them-enroll-code-and-fix-agent
                    r_list = client.get("/requests")
                    if r_list.status_code == 200:
                        matched = next(
                            (x for x in r_list.json() if int(x.get("id", -1)) == int(req_id)),
                            None,
                        )
                        if matched and (
                            matched.get("request_type") == "extend_time"
                            or str(matched.get("target") or "").startswith("+")
                        ):
                            extra_min = _extract_minutes_from_target(matched.get("target"))
                    client.post(
                        f"/requests/{req_id}/decision",
<<<<<<< HEAD
=======
                        headers=server_headers(request, user["email"]),
>>>>>>> them-enroll-code-and-fix-agent
                        json={
                            "decision": decision,
                            "extra_minutes": extra_min,
                            "note": f"Duyệt thêm {_format_minutes_label(extra_min)} từ Dashboard",
                            "actor": user["email"],
                            "client_ip": get_client_ip(request),
                        },
                    )
            except httpx.HTTPError:
                pass
        else:
            try:
<<<<<<< HEAD
                with httpx.Client(base_url=SERVER_URL, timeout=5.0) as client:
                    client.post(
                        f"/requests/{req_id}/decision",
=======
                with httpx.Client(base_url=SERVER_URL, headers=server_headers(), timeout=5.0) as client:
                    client.post(
                        f"/requests/{req_id}/decision",
                        headers=server_headers(request, user["email"]),
>>>>>>> them-enroll-code-and-fix-agent
                        json={
                            "decision": decision,
                            "extra_minutes": 0,
                            "note": "Từ chối yêu cầu từ Dashboard",
                        },
                    )
            except httpx.HTTPError:
                pass
    return RedirectResponse("/dashboard", status_code=302)


@app.post("/children/{child_id}/delete-data")
def delete_data(child_id: int, request: Request, csrf_token: str = Form("")):
    user = get_current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=302)
    verify_form_csrf(request, csrf_token)

    try:
<<<<<<< HEAD
        with httpx.Client(base_url=SERVER_URL, timeout=5.0) as client:
            r_dev = client.get("/devices", params={"parent_email": user["email"]})
            if r_dev.status_code == 200:
                for d in r_dev.json():
                    if int(d.get("child_id", -1)) == int(child_id):
                        QUOTA_BY_DEVICE.pop(d.get("device_id", ""), None)
            client.delete(
                f"/children/{child_id}/data",
=======
        with httpx.Client(base_url=SERVER_URL, headers=server_headers(), timeout=5.0) as client:
            client.delete(
                f"/children/{child_id}/data",
                headers=server_headers(request, user["email"]),
>>>>>>> them-enroll-code-and-fix-agent
                params={"parent_email": user["email"], "client_ip": get_client_ip(request)},
            )
    except httpx.HTTPError:
        pass
    return RedirectResponse("/dashboard", status_code=302)


@app.post("/api/enroll-code")
def create_enroll_code_for_user(request: Request):
    user = get_current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=302)

    user_email = user["email"]
    child_id: int | None = None

<<<<<<< HEAD
    with httpx.Client(base_url=SERVER_URL, timeout=5.0) as client:
=======
    with httpx.Client(base_url=SERVER_URL, headers=server_headers(), timeout=5.0) as client:
>>>>>>> them-enroll-code-and-fix-agent
        try:
            r_children = client.get("/children", params={"parent_email": user_email})
            if r_children.status_code == 200:
                children = r_children.json()
                if children:
                    preferred_id = USERS.get(user_email, {}).get("child_id")
<<<<<<< HEAD
=======
                    selected = SELECTED_DEVICE.get(user_email)
                    r_dev = client.get("/devices", params={"parent_email": user_email})
                    if selected and r_dev.status_code == 200:
                        preferred_id = next(
                            (d.get("child_id") for d in r_dev.json() if d.get("device_id") == selected),
                            preferred_id,
                        )
>>>>>>> them-enroll-code-and-fix-agent
                    matched = next(
                        (c for c in children if preferred_id and int(c.get("child_id", -1)) == int(preferred_id)),
                        children[0],
                    )
                    child_id = int(matched["child_id"])
        except httpx.HTTPError:
            child_id = None

<<<<<<< HEAD
        if child_id is None and USERS.get(user_email, {}).get("child_id"):
            child_id = int(USERS[user_email]["child_id"])
=======
        if child_id is None:
            # Server chưa có hồ sơ (ví dụ vừa xóa database): đăng ký lại
            info = USERS.get(user_email, {})
            try:
                r_reg = client.post(
                    "/auth/register-parent",
                    headers=server_headers(request, user_email),
                    json={"email": user_email, "password_hash": info.get("password_hash", ""), "child_name": info.get("child_name") or "Bé"},
                )
                if r_reg.status_code in (200, 201):
                    child_id = int(r_reg.json()["child_id"])
            except httpx.HTTPError:
                child_id = None
>>>>>>> them-enroll-code-and-fix-agent

        if child_id is None:
            return {"error": "Không tìm thấy hồ sơ trẻ thuộc tài khoản này trên Server."}

<<<<<<< HEAD
        r_code = client.post("/enroll-codes", json={"child_id": child_id})
=======
        r_code = client.post("/enroll-codes", json={"child_id": child_id}, headers=server_headers(request, user_email))
>>>>>>> them-enroll-code-and-fix-agent
        if r_code.status_code in (200, 201):
            return r_code.json()

    return {"error": "Không thể tạo mã ghép đôi lúc này."}


def _serialize_child_view_payload(
    *,
    child: dict[str, Any],
    total_minutes: int,
    used_seconds: int,
    remaining_seconds: int,
    bonus_remaining_seconds: int,
    blocked_count: int,
    is_online: bool,
    is_paused: bool,
    events: list[dict[str, Any]],
    logs: list[dict[str, Any]],
    stats: dict[str, Any],
) -> dict[str, Any]:
    quota = get_active_quota(child)
    return {
        "child_name": child.get("name") or "Bé",
        "device_id": child.get("device_id") or "",
        "total_minutes": int(total_minutes),
        "used_seconds": int(used_seconds),
        "remaining_seconds": int(remaining_seconds),
        "remaining_minutes": max(0, int(remaining_seconds) // 60),
        "bonus_remaining_seconds": int(bonus_remaining_seconds),
        "active_quota": int(quota),
        "blocked_count": int(blocked_count),
        "is_online": bool(is_online),
        "is_paused": bool(is_paused),
        "stats": stats,
        "events": [
            {
                "type": ev.get("type") or "event",
                "subject": ev.get("subject") or "-",
                "reason": ev.get("reason") or "",
                "duration_sec": int(ev.get("duration_sec") or 0),
                "ts": ev["ts"].isoformat() if hasattr(ev.get("ts"), "isoformat") else ev.get("ts"),
            }
            for ev in events
        ],
        "logs": [
            {
                "created_at": (
                    log["created_at"].isoformat()
                    if hasattr(log.get("created_at"), "isoformat")
                    else str(log.get("created_at") or "")
                ),
                "actor": log.get("actor") or "",
<<<<<<< HEAD
                "field_changed": log.get("field_changed") or "",
=======
                "ip_address": log.get("ip_address") or "-",
                "field_changed": log.get("field_changed") or "",
                "old_value": log.get("old_value") or "-",
>>>>>>> them-enroll-code-and-fix-agent
                "new_value": log.get("new_value") or "",
            }
            for log in logs
        ],
    }


@app.get("/api/child-view")
def api_child_view(request: Request, device_id: str | None = None):
    user = get_current_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="Unauthorized")
    data = fetch_dashboard_data(user["email"], requested_device_id=device_id)
    return _serialize_child_view_payload(
        child=data["child"],
        total_minutes=data["total_minutes"],
        used_seconds=data["used_seconds"],
        remaining_seconds=data["remaining_seconds"],
        bonus_remaining_seconds=data["bonus_remaining_seconds"],
        blocked_count=data["blocked_count"],
        is_online=data["is_online"],
        is_paused=data["is_paused"],
        events=data["events"],
        logs=data["logs"],
        stats=data["stats"],
    )


@app.get("/api/child-view/{device_id}")
<<<<<<< HEAD
def api_child_view_by_device(device_id: str):
    raw_events: list[dict[str, Any]] = []
    raw_logs: list[dict[str, Any]] = []
=======
def api_child_view_by_device(device_id: str, request: Request):
    user = get_current_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="Unauthorized")
    if not user_owns_device(user["email"], device_id):
        raise HTTPException(status_code=403, detail="Bạn không quản lý thiết bị này.")
    raw_events: list[dict[str, Any]] = []
    logs_view: list[dict[str, Any]] = []
>>>>>>> them-enroll-code-and-fix-agent
    policy_data: dict[str, Any] | None = None
    device_info: dict[str, Any] | None = None
    stats_data: dict[str, Any] | None = None

<<<<<<< HEAD
    with httpx.Client(base_url=SERVER_URL, timeout=5.0) as client:
=======
    with httpx.Client(base_url=SERVER_URL, headers=server_headers(), timeout=5.0) as client:
>>>>>>> them-enroll-code-and-fix-agent
        try:
            r_dev = client.get("/devices")
            if r_dev.status_code == 200:
                device_info = next((d for d in r_dev.json() if d.get("device_id") == device_id), None)
            r_pol = client.get(f"/policy/{device_id}")
            if r_pol.status_code == 200:
                policy_data = r_pol.json()
            r_ev = client.get("/events", params={"device_id": device_id, "limit": 200})
            if r_ev.status_code == 200:
                raw_events = r_ev.json()
            r_st = client.get(f"/stats/{device_id}", params={"days": 7})
            if r_st.status_code == 200:
                stats_data = r_st.json()
<<<<<<< HEAD
            r_log = client.get("/audit-logs", params={"limit": 50})
            if r_log.status_code == 200:
                child_target = f"child:{device_info.get('child_id')}" if device_info else ""
                raw_logs = [x for x in r_log.json() if x.get("target") in (device_id, child_target)]
=======
            logs_view = build_logs_view(client, device_info.get("child_id") if device_info else None)
>>>>>>> them-enroll-code-and-fix-agent
        except httpx.HTTPError:
            pass

    if not device_info:
        raise HTTPException(status_code=404, detail="Không tìm thấy thiết bị")

    total_sec = max(0, int(device_info.get("uptime_sec") or 0))
    daily_limit = int(policy_data.get("daily_limit_minutes") or 120) if policy_data else 120
    dom_reasons = (policy_data.get("domain_reasons") or {}) if policy_data and isinstance(policy_data.get("domain_reasons"), dict) else {}
    app_reasons = (policy_data.get("app_reasons") or {}) if policy_data and isinstance(policy_data.get("app_reasons"), dict) else {}

    blocked_count = 0
    events = []
    for e in raw_events:
        ev_type = (e.get("event_type") or "event").strip()
        if "block" in ev_type:
            blocked_count += 1
        subj = e.get("target") or "-"
        events.append(
            {
                "ts": parse_dt(e.get("occurred_at") or e.get("ts")),
                "type": ev_type,
                "subject": subj,
                "reason": _lookup_event_reason(ev_type, subj, dom_reasons, app_reasons),
                "duration_sec": int((e.get("detail") or {}).get("duration_sec") or 0),
            }
        )

<<<<<<< HEAD
    ACTION_LABELS = {
        "update_policy": "Cập nhật quy tắc & hạn mức",
        "ws_cmd_lock_now": "Khóa máy từ xa",
        "ws_cmd_unlock_now": "Mở khóa & thêm giờ",
        "ws_cmd_add_15m": "Thêm thời gian sử dụng",
        "ws_cmd_sync_policy": "Đồng bộ quy tắc",
        "ws_cmd_wipe": "Xóa dữ liệu thiết bị từ xa",
        "request_approved": "Duyệt yêu cầu của bé",
        "request_rejected": "Từ chối yêu cầu của bé",
        "delete_child_data": "Xóa lịch sử hoạt động",
    }

    logs_view = []
    for item in raw_logs:
        detail = item.get("detail") or {}
        action = item.get("action") or "update"
        logs_view.append(
            {
                "created_at": parse_dt(item.get("created_at")),
                "actor": item.get("actor") or "parent1",
                "field_changed": ACTION_LABELS.get(action, action),
                "new_value": detail.get("new_value") or json.dumps(detail, ensure_ascii=False),
            }
        )

=======
>>>>>>> them-enroll-code-and-fix-agent
    now_utc = datetime.now(timezone.utc)
    last_seen_dt = parse_dt(device_info.get("last_seen")) if device_info.get("last_seen") else None
    if last_seen_dt and last_seen_dt.tzinfo is None:
        last_seen_dt = last_seen_dt.replace(tzinfo=timezone.utc)
    is_fresh = bool(last_seen_dt and (now_utc - last_seen_dt).total_seconds() <= 15)
    agent_status = device_info.get("agent_status") or ""

    child = {
        "id": device_info.get("child_id", 1),
        "device_id": device_id,
<<<<<<< HEAD
        "name": device_info.get("hostname") or "Thiết bị của em",
=======
        "name": device_info.get("hostname") or "Thiết bị của em", "category_block_enabled": policy_data.get("category_block_enabled", True) if policy_data else True,
>>>>>>> them-enroll-code-and-fix-agent
        "daily_quota_weekday_min": daily_limit,
        "daily_quota_weekend_min": daily_limit,
    }
    return _serialize_child_view_payload(
        child=child,
        total_minutes=total_sec // 60,
        used_seconds=total_sec,
        remaining_seconds=max(0, daily_limit * 60 - total_sec),
        bonus_remaining_seconds=0,
        blocked_count=blocked_count,
        is_online=bool(is_fresh and agent_status in ("online", "running", "paused")),
        is_paused=bool(is_fresh and agent_status == "paused"),
        events=events,
        logs=logs_view,
        stats=stats_data or {
            "daily_series": [],
            "weekly_series": [],
            "top_apps": [],
            "top_domains": [],
            "blocked_summary": {"total": blocked_count, "apps": 0, "domains": 0},
        },
    )


@app.get("/child-view", response_class=HTMLResponse)
def child_view(request: Request):
    user = get_current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=302)
    data = fetch_dashboard_data(user["email"])
    return render_page(
        request,
        "child_view.html",
        {
            "user": user,
            "child": data["child"],
            "active_quota": get_active_quota(data["child"]),
            "total_minutes": data["total_minutes"],
            "used_seconds": data["used_seconds"],
            "remaining_seconds": data["remaining_seconds"],
            "bonus_remaining_seconds": data["bonus_remaining_seconds"],
            "blocked_count": data["blocked_count"],
            "is_online": data["is_online"],
            "is_paused": data["is_paused"],
            "events": data["events"],
            "logs": data["logs"],
            "stats": data["stats"],
        },
    )


@app.get("/child-view/{device_id}", response_class=HTMLResponse)
def child_view_by_device(device_id: str, request: Request):
<<<<<<< HEAD
    raw_events: list[dict[str, Any]] = []
    raw_logs: list[dict[str, Any]] = []
=======
    user = get_current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=302)
    if not user_owns_device(user["email"], device_id):
        raise HTTPException(status_code=403, detail="Bạn không quản lý thiết bị này.")
    raw_events: list[dict[str, Any]] = []
    logs_view: list[dict[str, Any]] = []
>>>>>>> them-enroll-code-and-fix-agent
    policy_data: dict[str, Any] | None = None
    device_info: dict[str, Any] | None = None
    stats_data: dict[str, Any] | None = None

<<<<<<< HEAD
    with httpx.Client(base_url=SERVER_URL, timeout=5.0) as client:
=======
    with httpx.Client(base_url=SERVER_URL, headers=server_headers(), timeout=5.0) as client:
>>>>>>> them-enroll-code-and-fix-agent
        try:
            r_dev = client.get("/devices")
            if r_dev.status_code == 200:
                device_info = next((d for d in r_dev.json() if d.get("device_id") == device_id), None)
            r_pol = client.get(f"/policy/{device_id}")
            if r_pol.status_code == 200:
                policy_data = r_pol.json()
            r_ev = client.get("/events", params={"device_id": device_id, "limit": 200})
            if r_ev.status_code == 200:
                raw_events = r_ev.json()
            r_st = client.get(f"/stats/{device_id}", params={"days": 7})
            if r_st.status_code == 200:
                stats_data = r_st.json()
<<<<<<< HEAD
            r_log = client.get("/audit-logs", params={"limit": 50})
            if r_log.status_code == 200:
                child_target = f"child:{device_info.get('child_id')}" if device_info else ""
                raw_logs = [x for x in r_log.json() if x.get("target") in (device_id, child_target)]
=======
            logs_view = build_logs_view(client, device_info.get("child_id") if device_info else None)
>>>>>>> them-enroll-code-and-fix-agent
        except httpx.HTTPError:
            pass

    if not device_info:
        raise HTTPException(status_code=404, detail="Không tìm thấy thiết bị")

    total_sec = max(0, int(device_info.get("uptime_sec") or 0))
    daily_limit = int(policy_data.get("daily_limit_minutes") or 120) if policy_data else 120
    dom_reasons = (policy_data.get("domain_reasons") or {}) if policy_data and isinstance(policy_data.get("domain_reasons"), dict) else {}
    app_reasons = (policy_data.get("app_reasons") or {}) if policy_data and isinstance(policy_data.get("app_reasons"), dict) else {}

    blocked_count = 0
    events = []
    for e in raw_events:
        ev_type = (e.get("event_type") or "event").strip()
        if "block" in ev_type:
            blocked_count += 1
        subj = e.get("target") or "-"
        events.append(
            {
                "type": ev_type,
                "subject": subj,
                "reason": _lookup_event_reason(ev_type, subj, dom_reasons, app_reasons),
                "duration_sec": int((e.get("detail") or {}).get("duration_sec") or 0),
            }
        )

<<<<<<< HEAD
    ACTION_LABELS = {
        "update_policy": "Cập nhật quy tắc & hạn mức",
        "ws_cmd_lock_now": "Khóa máy từ xa",
        "ws_cmd_unlock_now": "Mở khóa & thêm giờ",
        "ws_cmd_add_15m": "Thêm thời gian sử dụng",
        "ws_cmd_sync_policy": "Đồng bộ quy tắc",
        "ws_cmd_wipe": "Xóa dữ liệu thiết bị từ xa",
        "request_approved": "Duyệt yêu cầu của bé",
        "request_rejected": "Từ chối yêu cầu của bé",
        "delete_child_data": "Xóa lịch sử hoạt động",
    }

    logs_view = []
    for item in raw_logs:
        detail = item.get("detail") or {}
        action = item.get("action") or "update"
        logs_view.append(
            {
                "created_at": parse_dt(item.get("created_at")),
                "actor": item.get("actor") or "parent1",
                "ip_address": detail.get("ip") or "-",
                "field_changed": ACTION_LABELS.get(action, action),
                "old_value": detail.get("old_value") or "-",
                "new_value": detail.get("new_value") or json.dumps(detail, ensure_ascii=False),
            }
        )

    child = {
        "id": device_info.get("child_id", 1),
        "device_id": device_id,
        "name": device_info.get("hostname") or "Thiết bị của em",
=======
    child = {
        "id": device_info.get("child_id", 1),
        "device_id": device_id,
        "name": device_info.get("hostname") or "Thiết bị của em", "category_block_enabled": policy_data.get("category_block_enabled", True) if policy_data else True,
>>>>>>> them-enroll-code-and-fix-agent
        "daily_quota_weekday_min": daily_limit,
        "daily_quota_weekend_min": daily_limit,
    }
    return render_page(
        request,
        "child_view.html",
        {
            "user": None,
            "child": child,
            "active_quota": daily_limit,
            "total_minutes": total_sec // 60,
            "used_seconds": total_sec,
            "remaining_seconds": max(0, daily_limit * 60 - total_sec),
            "blocked_count": blocked_count,
            "events": events,
            "logs": logs_view,
            "stats": stats_data or {
                "daily_series": [],
                "weekly_series": [],
                "top_apps": [],
                "top_domains": [],
                "blocked_summary": {"total": blocked_count, "apps": 0, "domains": 0},
            },
        },
    )