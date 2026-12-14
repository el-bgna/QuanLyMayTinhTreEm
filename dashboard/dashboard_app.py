from datetime import datetime, timezone
import os
from pathlib import Path
import secrets
from typing import Any

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
import httpx
from passlib.context import CryptContext

BASE_DIR = Path(__file__).resolve().parent
SERVER_URL = os.getenv("OGK_SERVER_URL", "http://127.0.0.1:8000")

app = FastAPI(title="Đồng hành cùng con — Dashboard")
app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")
templates = Jinja2Templates(directory=BASE_DIR / "templates")

pwd_context = CryptContext(schemes=["argon2"], deprecated="auto")

USERS: dict[str, dict[str, Any]] = {
    "parent@example.com": {
        "id": 1,
        "email": "parent@example.com",
        "password_hash": pwd_context.hash("MatKhauAnToan123!"),
        "role": "parent",
    }
}
SESSIONS: dict[str, str] = {}
SELECTED_DEVICE: dict[str, str] = {}
QUOTA_BY_DEVICE: dict[str, dict[str, int]] = {}


def get_current_user(request: Request) -> dict[str, Any] | None:
    token = request.cookies.get("ogk_dash_session")
    if not token or token not in SESSIONS:
        return None
    return USERS.get(SESSIONS[token])


def parse_csv_list(raw: str) -> list[str]:
    return [item.strip() for item in raw.split(",") if item.strip()]


def parse_dt(val: str | None) -> datetime:
    if not val:
        return datetime.now(timezone.utc)
    try:
        return datetime.fromisoformat(val.replace("Z", "+00:00"))
    except ValueError:
        return datetime.now(timezone.utc)


def get_active_quota(child_data: dict[str, Any]) -> int:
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

def fetch_dashboard_data(user_email: str) -> dict[str, Any]:
    devices: list[dict[str, Any]] = []
    raw_events: list[dict[str, Any]] = []
    raw_requests: list[dict[str, Any]] = []
    raw_logs: list[dict[str, Any]] = []
    policy_data: dict[str, Any] | None = None

    with httpx.Client(base_url=SERVER_URL, timeout=5.0) as client:
        try:
            r_dev = client.get("/devices")
            if r_dev.status_code == 200:
                devices = r_dev.json()
        except httpx.HTTPError:
            devices = []

        selected_id = SELECTED_DEVICE.get(user_email)
        device_ids = [d["device_id"] for d in devices if d.get("device_id")]
        active_device_id = (
            selected_id
            if selected_id in device_ids
            else (device_ids[0] if device_ids else None)
        )
        if active_device_id:
            SELECTED_DEVICE[user_email] = active_device_id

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
                raw_requests = [
                    x
                    for x in all_req
                    if not active_device_id or x.get("device_id") == active_device_id
                ]
        except httpx.HTTPError:
            raw_requests = []

        try:
            r_log = client.get("/audit-logs", params={"limit": 50})
            if r_log.status_code == 200:
                raw_logs = r_log.json()
        except httpx.HTTPError:
            raw_logs = []

        if active_device_id:
            try:
                r_pol = client.get(f"/policy/{active_device_id}")
                if r_pol.status_code == 200:
                    policy_data = r_pol.json()
            except httpx.HTTPError:
                policy_data = None

    active_device = next(
        (d for d in devices if d.get("device_id") == active_device_id), None
    )
    server_daily_limit = (
        int(policy_data["daily_limit_minutes"])
        if policy_data and policy_data.get("daily_limit_minutes") is not None
        else 120
    )
    saved_quota = QUOTA_BY_DEVICE.get(active_device_id or "", {})
    is_weekend_now = datetime.now().weekday() >= 5

    if policy_data and policy_data.get("daily_limit_minutes") is not None:
        if not saved_quota:
            weekday_limit = server_daily_limit
            weekend_limit = server_daily_limit
        else:
            prev_effective = (
                int(saved_quota.get("weekend", server_daily_limit))
                if is_weekend_now
                else int(saved_quota.get("weekday", server_daily_limit))
            )
            delta = server_daily_limit - prev_effective
            weekday_limit = max(0, int(saved_quota.get("weekday", server_daily_limit)) + delta)
            weekend_limit = max(0, int(saved_quota.get("weekend", server_daily_limit)) + delta)
        if active_device_id:
            QUOTA_BY_DEVICE[active_device_id] = {
                "weekday": weekday_limit,
                "weekend": weekend_limit,
            }
    else:
        weekday_limit = int(saved_quota.get("weekday", server_daily_limit))
        weekend_limit = int(saved_quota.get("weekend", server_daily_limit))

    effective_daily_limit = weekend_limit if is_weekend_now else weekday_limit

    blocked_domains_list = policy_data.get("blocked_domains", []) if policy_data else []
    blocked_apps_list = policy_data.get("blocked_apps", []) if policy_data else []

    important_types = {
        "app_blocked",
        "domain_blocked",
        "daily_limit_reached",
        "clock_tamper_detected",
    }

    events = []
    blocked_count = 0
    for e in raw_events:
        detail = e.get("detail") or {}
        dur = int(detail.get("duration_sec") or 0)
        ev_type = (e.get("event_type") or "event").strip()
        if "block" in ev_type:
            blocked_count += 1
        if ev_type != "active_session" or ev_type in important_types:
            events.append(
                {
                    "ts": parse_dt(e.get("occurred_at")),
                    "type": ev_type,
                    "subject": e.get("target") or detail.get("subject") or "-",
                    "duration_sec": dur,
                }
            )

    total_sec = max(0, int(active_device.get("uptime_sec") or 0)) if active_device else 0
    limit_seconds = effective_daily_limit * 60
    remaining_seconds = max(0, limit_seconds - total_sec)

    now_utc = datetime.now(timezone.utc)
    last_seen_dt = (
        parse_dt(active_device.get("last_seen"))
        if active_device and active_device.get("last_seen")
        else None
    )
    if last_seen_dt is not None and last_seen_dt.tzinfo is None:
        last_seen_dt = last_seen_dt.replace(tzinfo=timezone.utc)
    is_fresh = bool(last_seen_dt and (now_utc - last_seen_dt).total_seconds() <= 6)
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

    logs_view = []
    for item in raw_logs:
        dt = parse_dt(item.get("created_at"))
        detail = item.get("detail") or {}
        action = item.get("action") or "update"
        new_val = (
            f"limit={detail.get('daily_limit_minutes')}m (v{detail.get('policy_version')})"
            if "daily_limit_minutes" in detail
            else f"+{detail.get('extra_minutes', 0)}m ({detail.get('note') or ''})"
        )
        logs_view.append(
            {
                "created_at": dt,
                "actor": item.get("actor") or "parent1",
                "ip_address": item.get("target") or "-",
                "field_changed": action,
                "old_value": "-",
                "new_value": new_val,
            }
        )

    child = {
        "id": active_device.get("child_id", 1) if active_device else 1,
        "device_id": active_device_id,
        "name": (
            f"Thiết bị {active_device['hostname']}"
            if active_device
            else "Chưa ghép đôi thiết bị"
        ),
        "policy_version": policy_data.get("policy_version", 1) if policy_data else 1,
        "daily_quota_weekday_min": weekday_limit,
        "daily_quota_weekend_min": weekend_limit,
        "blocked_domains": ", ".join(blocked_domains_list),
        "blocked_apps": ", ".join(blocked_apps_list),
    }

    return {
        "child": child,
        "devices": devices,
        "total_minutes": total_sec // 60,
        "used_seconds": total_sec,
        "remaining_seconds": remaining_seconds,
        "is_online": is_online,
        "is_paused": is_paused,
        "blocked_count": blocked_count,
        "events": events,
        "requests": requests_view,
        "logs": logs_view,
    }


@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    if not get_current_user(request):
        return RedirectResponse("/login", status_code=302)
    return RedirectResponse("/dashboard", status_code=302)


@app.get("/signup", response_class=HTMLResponse)
def signup_page(request: Request):
    return templates.TemplateResponse(
        request=request, name="signup.html", context={"user": None, "error": None}
    )


@app.post("/signup")
def signup(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    confirm_password: str = Form(...),
    child_name: str = Form(...),
):
    clean_email = email.strip().lower()
    if clean_email in USERS:
        return templates.TemplateResponse(
            request=request,
            name="signup.html",
            context={"user": None, "error": "Email này đã được đăng ký."},
            status_code=400,
        )
    if len(password) < 10:
        return templates.TemplateResponse(
            request=request,
            name="signup.html",
            context={"user": None, "error": "Mật khẩu phải có ít nhất 10 ký tự."},
            status_code=400,
        )
    if password != confirm_password:
        return templates.TemplateResponse(
            request=request,
            name="signup.html",
            context={"user": None, "error": "Mật khẩu nhập lại không khớp."},
            status_code=400,
        )
    if not child_name.strip():
        return templates.TemplateResponse(
            request=request,
            name="signup.html",
            context={"user": None, "error": "Vui lòng nhập tên của bé."},
            status_code=400,
        )

    USERS[clean_email] = {
        "id": len(USERS) + 1,
        "email": clean_email,
        "password_hash": pwd_context.hash(password),
        "role": "parent",
    }
    token = secrets.token_urlsafe(24)
    SESSIONS[token] = clean_email
    resp = RedirectResponse("/dashboard", status_code=302)
    resp.set_cookie(
        "ogk_dash_session", token, httponly=True, samesite="lax", max_age=12 * 3600
    )
    return resp


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return templates.TemplateResponse(
        request=request, name="login.html", context={"user": None, "error": None}
    )


@app.post("/login")
def login(request: Request, email: str = Form(...), password: str = Form(...)):
    clean_email = email.strip().lower()
    user = USERS.get(clean_email)
    if not user or not pwd_context.verify(password, user["password_hash"]):
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={"user": None, "error": "Email hoặc mật khẩu không đúng."},
            status_code=401,
        )
    token = secrets.token_urlsafe(24)
    SESSIONS[token] = clean_email
    resp = RedirectResponse("/dashboard", status_code=302)
    resp.set_cookie(
        "ogk_dash_session", token, httponly=True, samesite="lax", max_age=12 * 3600
    )
    return resp


@app.post("/logout")
def logout(request: Request):
    token = request.cookies.get("ogk_dash_session")
    if token:
        SESSIONS.pop(token, None)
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
        "requests": data["requests"],
        "events": [
            {
                "ts": ev["ts"].strftime("%d/%m %H:%M"),
                "type": ev["type"],
                "subject": ev["subject"],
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
    }


@app.get("/dashboard", response_class=HTMLResponse)
def parent_dashboard(request: Request):
    user = get_current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=302)
    data = fetch_dashboard_data(user["email"])
    return templates.TemplateResponse(
        request=request,
        name="parent_dashboard.html",
        context={"user": user, **data},
    )


@app.post("/children/{child_id}/policy")
def update_policy(
    child_id: int,
    request: Request,
    quota_weekday: int = Form(...),
    quota_weekend: int = Form(...),
    blocked_domains: str = Form(""),
    blocked_apps: str = Form(""),
):
    user = get_current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=302)
    device_id = SELECTED_DEVICE.get(user["email"])
    if device_id:
        QUOTA_BY_DEVICE[device_id] = {
            "weekday": max(0, int(quota_weekday)),
            "weekend": max(0, int(quota_weekend)),
        }
        effective_limit = (
            QUOTA_BY_DEVICE[device_id]["weekend"]
            if datetime.now().weekday() >= 5
            else QUOTA_BY_DEVICE[device_id]["weekday"]
        )
        with httpx.Client(base_url=SERVER_URL, timeout=5.0) as client:
            client.put(
                f"/policy/{device_id}",
                json={
                    "daily_limit_minutes": effective_limit,
                    "schedule_7x48": {},
                    "blocked_domains": parse_csv_list(blocked_domains),
                    "blocked_apps": parse_csv_list(blocked_apps),
                    "safesearch_enabled": True,
                },
            )
    return RedirectResponse("/dashboard", status_code=302)


@app.post("/requests/{req_id}/decide")
def decide_request(req_id: int, request: Request, decision: str = Form(...)):
    user = get_current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=302)
    if decision in {"approved", "rejected"}:
        extra_min = 15
        if decision == "approved":
            try:
                with httpx.Client(base_url=SERVER_URL, timeout=5.0) as client:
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
                        json={
                            "decision": decision,
                            "extra_minutes": extra_min,
                            "note": f"Duyệt thêm {_format_minutes_label(extra_min)} từ Dashboard",
                        },
                    )
            except httpx.HTTPError:
                pass
        else:
            try:
                with httpx.Client(base_url=SERVER_URL, timeout=5.0) as client:
                    client.post(
                        f"/requests/{req_id}/decision",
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
def delete_data(child_id: int, request: Request):
    user = get_current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=302)
    return RedirectResponse("/dashboard", status_code=302)


@app.get("/child-view", response_class=HTMLResponse)
def child_view(request: Request):
    user = get_current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=302)
    data = fetch_dashboard_data(user["email"])
    return templates.TemplateResponse(
        request=request,
        name="child_view.html",
        context={
            "user": user,
            "child": data["child"],
            "total_minutes": data["total_minutes"],
            "used_seconds": data["used_seconds"],
            "remaining_seconds": data["remaining_seconds"],
            "is_online": data["is_online"],
            "is_paused": data["is_paused"],
            "events": data["events"],
            "logs": data["logs"],
        },
    )