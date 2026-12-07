from datetime import datetime, timedelta, timezone
import secrets
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from passlib.context import CryptContext

BASE_DIR = Path(__file__).resolve().parent

app = FastAPI(title="OGK Dashboard Preview")
app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")
templates = Jinja2Templates(directory=BASE_DIR / "templates")

pwd_context = CryptContext(schemes=["argon2"], deprecated="auto")

# Lưu tạm trong bộ nhớ cho bản preview dashboard (khi ghép với server của Partner 2 sẽ gọi API DB)
USERS: dict[str, dict[str, Any]] = {
    "parent@example.com": {
        "id": 1,
        "email": "parent@example.com",
        "password_hash": pwd_context.hash("MatKhauAnToan123!"),
        "role": "parent",
    }
}
SESSIONS: dict[str, str] = {}  # session_token -> user_email


def make_default_child_state(user_id: int, child_name: str, actor_email: str) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    return {
        "child": {
            "id": user_id,
            "name": child_name,
            "policy_version": 1,
            "daily_quota_weekday_min": 90,
            "daily_quota_weekend_min": 120,
            "blocked_domains": "example-game.test, short-video.test",
            "blocked_apps": "game.exe",
        },
        "events": [
            {"ts": now - timedelta(hours=2), "type": "app_stop", "subject": "onenote.exe", "duration_sec": 1800},
            {"ts": now - timedelta(hours=1), "type": "blocked_domain", "subject": "example-game.test", "duration_sec": 0},
        ],
        "requests": [
            {"id": 1, "req_type": "extra_time", "detail": "Xin thêm 15 phút làm bài tập.", "status": "pending"},
        ],
        "logs": [
            {
                "created_at": now,
                "actor": actor_email,
                "ip_address": "127.0.0.1",
                "field_changed": "init_policy",
                "old_value": "-",
                "new_value": "90 phút/ngày",
            }
        ],
    }


USER_STATES: dict[str, dict[str, Any]] = {
    "parent@example.com": make_default_child_state(1, "Minh Anh", "parent@example.com")
}


def get_current_user(request: Request) -> dict[str, Any] | None:
    token = request.cookies.get("ogk_dash_session")
    if not token or token not in SESSIONS:
        return None
    email = SESSIONS[token]
    return USERS.get(email)


@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    if not get_current_user(request):
        return RedirectResponse("/login", status_code=302)
    return RedirectResponse("/dashboard", status_code=302)


@app.get("/signup", response_class=HTMLResponse)
def signup_page(request: Request):
    return templates.TemplateResponse(request=request, name="signup.html", context={"user": None, "error": None})


@app.post("/signup")
def signup(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    confirm_password: str = Form(...),
    child_name: str = Form(...),
):
    clean_email = email.strip().lower()
    clean_child = child_name.strip()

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
    if not clean_child:
        return templates.TemplateResponse(
            request=request,
            name="signup.html",
            context={"user": None, "error": "Vui lòng nhập tên của bé."},
            status_code=400,
        )

    new_id = len(USERS) + 1
    USERS[clean_email] = {
        "id": new_id,
        "email": clean_email,
        "password_hash": pwd_context.hash(password),
        "role": "parent",
    }
    USER_STATES[clean_email] = make_default_child_state(new_id, clean_child, clean_email)

    token = secrets.token_urlsafe(24)
    SESSIONS[token] = clean_email
    resp = RedirectResponse("/dashboard", status_code=302)
    resp.set_cookie("ogk_dash_session", token, httponly=True, samesite="lax", max_age=12 * 3600)
    return resp


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return templates.TemplateResponse(request=request, name="login.html", context={"user": None, "error": None})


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
    resp.set_cookie("ogk_dash_session", token, httponly=True, samesite="lax", max_age=12 * 3600)
    return resp


@app.post("/logout")
def logout(request: Request):
    token = request.cookies.get("ogk_dash_session")
    if token:
        SESSIONS.pop(token, None)
    resp = RedirectResponse("/login", status_code=302)
    resp.delete_cookie("ogk_dash_session")
    return resp


@app.get("/dashboard", response_class=HTMLResponse)
def parent_dashboard(request: Request):
    user = get_current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=302)
    state = USER_STATES[user["email"]]
    events = state["events"]
    total_minutes = sum(e["duration_sec"] for e in events) // 60
    blocked_count = sum(1 for e in events if e["type"].startswith("blocked_"))
    return templates.TemplateResponse(
        request=request,
        name="parent_dashboard.html",
        context={
            "user": user,
            "child": state["child"],
            "total_minutes": total_minutes,
            "blocked_count": blocked_count,
            "events": events,
            "requests": state["requests"],
            "logs": state["logs"],
        },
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
    state = USER_STATES[user["email"]]
    child = state["child"]
    ip = request.client.host if request.client else "127.0.0.1"
    now = datetime.now(timezone.utc)
    if child["daily_quota_weekday_min"] != quota_weekday:
        state["logs"].insert(0, {
            "created_at": now,
            "actor": user["email"],
            "ip_address": ip,
            "field_changed": "daily_quota_weekday_min",
            "old_value": str(child["daily_quota_weekday_min"]),
            "new_value": str(quota_weekday),
        })
        child["daily_quota_weekday_min"] = quota_weekday
    if child["daily_quota_weekend_min"] != quota_weekend:
        state["logs"].insert(0, {
            "created_at": now,
            "actor": user["email"],
            "ip_address": ip,
            "field_changed": "daily_quota_weekend_min",
            "old_value": str(child["daily_quota_weekend_min"]),
            "new_value": str(quota_weekend),
        })
        child["daily_quota_weekend_min"] = quota_weekend
    child["blocked_domains"] = blocked_domains.strip()
    child["blocked_apps"] = blocked_apps.strip()
    child["policy_version"] += 1
    return RedirectResponse("/dashboard", status_code=302)


@app.post("/requests/{req_id}/decide")
def decide_request(req_id: int, request: Request, decision: str = Form(...)):
    user = get_current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=302)
    state = USER_STATES[user["email"]]
    for req_item in state["requests"]:
        if req_item["id"] == req_id and decision in {"approved", "rejected"}:
            req_item["status"] = decision
            if decision == "approved" and req_item["req_type"] == "extra_time":
                state["child"]["daily_quota_weekday_min"] += 15
                state["child"]["policy_version"] += 1
            break
    return RedirectResponse("/dashboard", status_code=302)


@app.post("/children/{child_id}/delete-data")
def delete_data(child_id: int, request: Request):
    user = get_current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=302)
    state = USER_STATES[user["email"]]
    state["events"] = []
    state["child"]["policy_version"] += 1
    return RedirectResponse("/dashboard", status_code=302)


@app.get("/child-view", response_class=HTMLResponse)
def child_view(request: Request):
    user = get_current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=302)
    state = USER_STATES[user["email"]]
    events = state["events"]
    total_minutes = sum(e["duration_sec"] for e in events) // 60
    return templates.TemplateResponse(
        request=request,
        name="child_view.html",
        context={
            "user": user,
            "child": state["child"],
            "total_minutes": total_minutes,
            "events": events,
            "logs": state["logs"],
        },
    )