from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
import re
import secrets
import string
import threading
import time
from urllib.parse import urlparse
import uuid

from fastapi import Depends, FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel
from sqlalchemy import inspect, text
from sqlalchemy.orm import Session

<<<<<<< HEAD
from server import models
=======
from server import audit, models
>>>>>>> them-enroll-code-and-fix-agent
from server.database import Base, SessionLocal, engine

Base.metadata.create_all(bind=engine)


def _ensure_sqlite_columns() -> None:
    inspector = inspect(engine)
    if "devices" in inspector.get_table_names():
        existing = {col["name"] for col in inspector.get_columns("devices")}
        migrations = {
            "wipe_pending_nonce": "ALTER TABLE devices ADD COLUMN wipe_pending_nonce VARCHAR(64)",
            "force_locked": "ALTER TABLE devices ADD COLUMN force_locked BOOLEAN DEFAULT 0 NOT NULL",
            "bonus_until": "ALTER TABLE devices ADD COLUMN bonus_until DATETIME",
        }
        with engine.begin() as conn:
            for col_name, ddl in migrations.items():
                if col_name not in existing:
                    conn.execute(text(ddl))

<<<<<<< HEAD

_ensure_sqlite_columns()
=======
    if "policies" in inspector.get_table_names():
        if "category_block_enabled" not in {c["name"] for c in inspector.get_columns("policies")}:
            with engine.begin() as conn:
                conn.execute(text("ALTER TABLE policies ADD COLUMN category_block_enabled BOOLEAN DEFAULT 1 NOT NULL"))


_ensure_sqlite_columns()
audit.install_audit_guards(engine)
>>>>>>> them-enroll-code-and-fix-agent

app = FastAPI(
    title="OGK-Server API",
    description="Hệ thống hỗ trợ quản lý sử dụng máy tính của trẻ em - Minh bạch & Đồng hành",
    version="0.3.1",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

<<<<<<< HEAD
POLICY_HMAC_SECRET = os.getenv("OGK_HMAC_SECRET", "ogk_dev_secret_key_change_in_prod")
=======
from agent.categorizer import CATEGORY_LABELS, UNCLASSIFIED, DomainCategorizer

categorizer = DomainCategorizer()
POLICY_HMAC_SECRET = os.getenv("OGK_HMAC_SECRET") or uuid.uuid4().hex + uuid.uuid4().hex
>>>>>>> them-enroll-code-and-fix-agent
RETENTION_DAYS = 90
ONLINE_TTL_SEC = 25
bearer_scheme = HTTPBearer(auto_error=False)

ALLOWED_COMMAND_ACTIONS = {"lock_now", "unlock_now", "add_15m", "sync_policy", "wipe"}

ALLOWED_EVENT_TYPES = {
    "app_start",
    "app_stop",
    "domain_query",
    "blocked_app",
    "blocked_domain",
    "quota_warning",
    "locked",
    "unlock_request",
    "override_granted",
    "policy_tamper_rejected",
    "policy_rollback_rejected",
    "command_acked",
}
EVENT_TYPE_ALIAS = {
    "app_blocked": "blocked_app",
    "daily_limit_reached": "locked",
    "active_session": "app_start",
}
MULTI_PART_TLDS = {"co.uk", "com.vn", "edu.vn", "gov.vn", "net.vn", "org.vn", "com.au"}

NOISE_EXACT = {
    "example.com",
    "localhost",
    "msn.com",
    "bing.com",
    "microsoft.com",
    "msftstatic.com",
    "msedge.net",
    "akamaized.net",
    "scorecardresearch.com",
    "doubleclick.net",
    "googlesyndication.com",
    "gstatic.com",
    "windowsupdate.com",
    "digicert.com",
    "ocsp.digicert.com",
}

NOISE_PATTERNS = re.compile(
    r"(^|\.)("
    r"arpa|local|lan|home|"
    r"doubleclick|googlesyndication|googleadservices|googletagmanager|google-analytics|"
    r"criteo|adnxs|taboola|outbrain|mgid|popads|adtimaserver|adtima|"
    r"clarity\.ms|hotjar|scorecardresearch|sentry|datadog|newrelic|"
    r"msedge\.net|trafficmanager\.net|akamaized\.net|akamai\.net|edgekey\.net|edgesuite\.net|"
    r"cloudfront\.net|fastly\.net|cloudflare-dns\.com|"
    r"zadn\.vn|zdn\.vn|bmcdn\.me|fbcdn\.net|cdninstagram\.com|ytimg\.com|ggpht\.com|googleusercontent\.com"
    r")(\.|$)",
    re.IGNORECASE,
)

NOISE_SUBSTRINGS = (
    "cdn.",
    "static.",
    "assets.",
    "media.",
    "img.",
    "thumb.",
    "ads.",
    "adservice",
    "adserver",
    "analytics",
    "telemetry",
    "metrics",
    "tracking",
    "tracker",
    "pixel",
    "beacon",
    "log.",
    "logs.",
)

BONUS_EPOCH_BY_DEVICE: dict[str, int] = {}
BONUS_EPOCH_LOCK = threading.Lock()


def _next_bonus_epoch(device_id: str) -> int:
    with BONUS_EPOCH_LOCK:
        val = BONUS_EPOCH_BY_DEVICE.get(device_id, 0) + 1
        BONUS_EPOCH_BY_DEVICE[device_id] = val
        return val


def _current_bonus_epoch(device_id: str) -> int:
    with BONUS_EPOCH_LOCK:
        return BONUS_EPOCH_BY_DEVICE.get(device_id, 0)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def is_device_recently_seen(device: models.Device, now: datetime | None = None, ttl_sec: int = ONLINE_TTL_SEC) -> bool:
    if not device.last_seen:
        return False
    ref = now or utcnow()
    last = device.last_seen
    if last.tzinfo is None:
        last = last.replace(tzinfo=timezone.utc)
    return (ref - last).total_seconds() <= ttl_sec


def _extract_client_ip(request: Request, forwarded_ip: str | None = None) -> str:
    if forwarded_ip and forwarded_ip.strip() and forwarded_ip.strip() != "unknown":
        return forwarded_ip.strip()
    xff = request.headers.get("x-forwarded-for")
    if xff:
        return xff.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def verify_device_token_str(db: Session, device_id: str, token: str | None) -> models.Device:
    device = db.query(models.Device).filter(models.Device.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    clean = (token or "").strip()
    if not clean or not hmac.compare_digest(device.device_token or "", clean):
        raise HTTPException(status_code=401, detail="Invalid device token")
    return device


def verify_device_token(
    db: Session,
    device_id: str,
    credentials: HTTPAuthorizationCredentials | None,
) -> models.Device:
    token = credentials.credentials if (credentials and credentials.scheme.lower() == "bearer") else None
    return verify_device_token_str(db, device_id, token)


<<<<<<< HEAD
=======
def require_dashboard(request: Request) -> None:
    """Chỉ dashboard (có khóa bí mật) được gọi các API của phụ huynh."""
    if not audit.is_dashboard_request(request):
        raise HTTPException(status_code=403, detail="Forbidden")


def find_parent(db: Session, email: str) -> models.Parent | None:
    return db.query(models.Parent).filter(models.Parent.email == email.strip().lower()).first()


def create_parent(db: Session, email: str, password_hash: str) -> models.Parent:
    base_username = email.split("@")[0][:40] or "parent"
    candidate_username, suffix = base_username, 1
    while db.query(models.Parent).filter(models.Parent.username == candidate_username).first():
        suffix += 1
        candidate_username = f"{base_username[:35]}_{suffix}"
    parent = models.Parent(username=candidate_username, email=email, password_hash=password_hash)
    db.add(parent)
    db.commit()
    db.refresh(parent)
    return parent


def accessible_child_ids(db: Session, parent: models.Parent) -> list[int]:
    """Con của chính mình + con được phụ huynh chính đồng ý chia sẻ."""
    owned = db.query(models.Child.id).filter(models.Child.parent_id == parent.id).all()
    shared = (
        db.query(models.ChildGuardian.child_id)
        .filter(models.ChildGuardian.parent_id == parent.id, models.ChildGuardian.status == "approved")
        .all()
    )
    return sorted({row[0] for row in owned} | {row[0] for row in shared})


>>>>>>> them-enroll-code-and-fix-agent
def generate_enroll_code(length: int = 8) -> str:
    alphabet = string.ascii_uppercase + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


def sign_policy_payload(device_id: str, version: int, daily_limit: int, blocked_domains: list[str]) -> str:
<<<<<<< HEAD
    raw = f"{device_id}:{version}:{daily_limit}:{','.join(sorted(blocked_domains))}".encode("utf-8")
    return hmac.new(POLICY_HMAC_SECRET.encode("utf-8"), raw, hashlib.sha256).hexdigest()


=======
    raw = f"{device_id}:{version}:{daily_limit}:{','.join(sorted(set(blocked_domains)))}".encode("utf-8")
    return hmac.new(POLICY_HMAC_SECRET.encode("utf-8"), raw, hashlib.sha256).hexdigest()


def apply_daily_quota(policy: models.Policy) -> bool:
    """Sang ngày mới thì đưa hạn mức về đúng mức ngày thường/cuối tuần (bỏ giờ cộng thêm hôm trước)."""
    sched = json.loads(policy.schedule_7x48_json or "{}")
    quota = sched.get("_quota")
    now_local = datetime.now()
    today = now_local.strftime("%Y-%m-%d")
    if not quota or quota.get("date") == today:
        return False
    base = int(quota.get("weekend" if now_local.weekday() >= 5 else "weekday", policy.daily_limit_minutes))
    quota["date"] = today
    policy.schedule_7x48_json = json.dumps(sched, ensure_ascii=False)
    if base == policy.daily_limit_minutes:
        return False
    policy.daily_limit_minutes = base
    policy.policy_version = int(policy.policy_version) + 1
    domains = json.loads(policy.blocked_domains_json or "[]")
    policy.signature = sign_policy_payload(policy.device_id, policy.policy_version, base, domains)
    return True


def remember_base_quota(policy: models.Policy) -> None:
    """Gọi trước khi cộng giờ, để hôm sau còn biết hạn mức gốc."""
    apply_daily_quota(policy)
    sched = json.loads(policy.schedule_7x48_json or "{}")
    if not sched.get("_quota"):
        limit = int(policy.daily_limit_minutes)
        sched["_quota"] = {"weekday": limit, "weekend": limit, "date": datetime.now().strftime("%Y-%m-%d")}
        policy.schedule_7x48_json = json.dumps(sched, ensure_ascii=False)


>>>>>>> them-enroll-code-and-fix-agent
class AgentWSManager:
    def __init__(self) -> None:
        self._sockets: dict[str, WebSocket] = {}
        self._pending_cmds: dict[str, list[dict]] = {}
        self._acks: dict[str, dict] = {}
        self._lock = threading.Lock()

    async def connect(self, device_id: str, ws: WebSocket) -> None:
        await ws.accept()
        with self._lock:
            self._sockets[device_id] = ws
            queued = list(self._pending_cmds.get(device_id, []))
            self._pending_cmds[device_id] = []
        for cmd in queued:
            try:
                wire = {k: v for k, v in cmd.items() if not k.startswith("_")}
                await ws.send_text(json.dumps(wire, ensure_ascii=False))
            except Exception:
                break

    def disconnect(self, device_id: str, ws: WebSocket | None = None) -> None:
        with self._lock:
            cur = self._sockets.get(device_id)
            if ws is None or cur is ws:
                self._sockets.pop(device_id, None)

    def record_ack(self, device_id: str, cmd_id: str, action: str, status: str, latency_ms: float | None = None) -> None:
        with self._lock:
            self._acks[cmd_id] = {
                "device_id": device_id,
                "cmd_id": cmd_id,
                "action": action,
                "status": status,
                "latency_ms": latency_ms,
                "acked_at": utcnow().isoformat(),
            }

    def get_ack(self, cmd_id: str) -> dict | None:
        with self._lock:
            return self._acks.get(cmd_id)

    async def push_command(self, device_id: str, action: str, payload: dict | None = None) -> dict:
        cmd_id = f"cmd_{uuid.uuid4().hex[:12]}"
        sent_at = time.monotonic()
        msg = {
            "type": "cmd",
            "cmd_id": cmd_id,
            "device_id": device_id,
            "action": action,
            "payload": payload or {},
            "sent_at_utc": utcnow().isoformat(),
            "_sent_mono": sent_at,
        }
        with self._lock:
            ws = self._sockets.get(device_id)
            if ws is None:
                self._pending_cmds.setdefault(device_id, []).append(msg)
                return {"cmd_id": cmd_id, "delivered": "queued_offline"}
        try:
            wire = {k: v for k, v in msg.items() if not k.startswith("_")}
            await ws.send_text(json.dumps(wire, ensure_ascii=False))
            return {"cmd_id": cmd_id, "delivered": "ws_pushed"}
        except Exception:
            with self._lock:
                self._pending_cmds.setdefault(device_id, []).append(msg)
            return {"cmd_id": cmd_id, "delivered": "queued_retry"}


ws_manager = AgentWSManager()


def to_registrable_domain(raw: str) -> str:
    s = (raw or "").strip().lower()
    if "://" in s:
        s = urlparse(s).netloc or s
    s = s.split("/")[0].split("?")[0].split("#")[0].split(":")[0].strip(".")
    if s.startswith("www."):
        s = s[4:]
    parts = [p for p in s.split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    tail2 = ".".join(parts[-2:])
    if tail2 in MULTI_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return tail2


def is_noise_domain(domain: str) -> bool:
    d = (domain or "").strip().lower().rstrip(".")
    if not d or "." not in d:
        return True
    if d in NOISE_EXACT:
        return True
    if NOISE_PATTERNS.search(d):
        return True
    reg = to_registrable_domain(d)
    if reg in NOISE_EXACT or NOISE_PATTERNS.search(reg):
        return True
    if any(tok in d for tok in NOISE_SUBSTRINGS):
        return True
    return False


def sanitize_event(raw_type: str, raw_target: str | None) -> tuple[str, str]:
    ev_type = EVENT_TYPE_ALIAS.get((raw_type or "").strip(), (raw_type or "").strip())
    if ev_type not in ALLOWED_EVENT_TYPES:
        ev_type = "domain_query" if "." in (raw_target or "") else "app_start"

    subj = (raw_target or "").split("|", 1)[0].strip()
    if ev_type in {"domain_query", "blocked_domain"}:
        subj = to_registrable_domain(subj)[:120]
    elif ev_type in {"app_start", "app_stop", "blocked_app"}:
        base = re.split(r"[\\/]", subj)[-1].lower()
        subj = re.sub(r"[^a-z0-9._-]", "", base)[:120] or "unknown.exe"
    else:
        subj = re.sub(r"[\r\n\t]+", " ", subj)[:120]
    return ev_type, subj


def purge_expired_events(db: Session) -> int:
    cutoff = utcnow() - timedelta(days=RETENTION_DAYS)
    deleted = (
        db.query(models.EventLog)
        .filter(models.EventLog.occurred_at < cutoff)
        .delete(synchronize_session=False)
    )
    if deleted:
<<<<<<< HEAD
        db.add(
            models.AuditLog(
                actor="system_retention",
                action="purge_events_90d",
                target="event_logs",
                detail_json=json.dumps({"deleted_count": deleted, "retention_days": RETENTION_DAYS}),
            )
=======
        audit.write_audit(
            db, audit.SYSTEM_ACTOR, "purge_events_90d", "event_logs", audit.SYSTEM_IP,
            f"{deleted} sự kiện quá {RETENTION_DAYS} ngày", "Đã xóa",
            {"deleted_count": deleted},
>>>>>>> them-enroll-code-and-fix-agent
        )
        db.commit()
    return deleted


def _retention_worker():
    while True:
        time.sleep(3600)
        db = SessionLocal()
        try:
            purge_expired_events(db)
        finally:
            db.close()


@app.on_event("startup")
def seed_initial_data():
    db = SessionLocal()
    try:
        parent = db.query(models.Parent).filter(models.Parent.username == "parent1").first()
        if not parent:
            parent = models.Parent(username="parent1", password_hash="dev_hash_change_me")
            db.add(parent)
            db.commit()
            db.refresh(parent)

<<<<<<< HEAD
=======
        # Gắn hồ sơ mẫu với tài khoản mặc định của Dashboard, nếu không sẽ không thấy thiết bị
        default_email = "parent@example.com"
        if not parent.email and not db.query(models.Parent).filter(models.Parent.email == default_email).first():
            parent.email = default_email
            db.commit()

>>>>>>> them-enroll-code-and-fix-agent
        child = db.query(models.Child).filter(models.Child.parent_id == parent.id).first()
        if not child:
            child = models.Child(parent_id=parent.id, name="Bé Minh")
            db.add(child)
            db.commit()
            db.refresh(child)

        purge_expired_events(db)
    finally:
        db.close()
    threading.Thread(target=_retention_worker, daemon=True).start()


class CreateEnrollCodeRequest(BaseModel):
    child_id: int = 1


class EnrollRequest(BaseModel):
    enroll_code: str
    hostname: str
    os_version: str | None = None
    agent_version: str | None = None


class HeartbeatRequest(BaseModel):
    device_id: str
    policy_version: int = 1
    uptime_sec: int = 0
    agent_status: str = "running"
    is_idle: bool = False


class WipeAckRequest(BaseModel):
    wipe_nonce: str


class EventItem(BaseModel):
    idempotency_key: str
    event_type: str
    target: str | None = None
    occurred_at: datetime
    detail: dict = {}


class EventsBatchRequest(BaseModel):
    device_id: str
    events: list[EventItem]


class AccessRequestCreate(BaseModel):
    device_id: str
    request_type: str
    target: str
    reason: str | None = None


class PolicyUpdateRequest(BaseModel):
    daily_limit_minutes: int = 120
    schedule_7x48: dict = {}
    blocked_domains: list[str] = []
    blocked_apps: list[str] = []
    domain_reasons: dict[str, str] = {}
    app_reasons: dict[str, str] = {}
    safesearch_enabled: bool = True
    actor: str | None = None
    client_ip: str | None = None
<<<<<<< HEAD
=======
    quota_weekday: int | None = None
    quota_weekend: int | None = None


class BlockListRequest(BaseModel):
    blocked_domains: list[str] = []
    blocked_apps: list[str] = []
    domain_reasons: dict[str, str] = {}
    app_reasons: dict[str, str] = {}


class CategoryBlockRequest(BaseModel):
    enabled: bool
>>>>>>> them-enroll-code-and-fix-agent


class RequestDecisionBody(BaseModel):
    decision: str
    extra_minutes: int = 0
    note: str | None = None
    actor: str | None = None
    client_ip: str | None = None


class RegisterParentRequest(BaseModel):
    email: str
    password_hash: str
    child_name: str


<<<<<<< HEAD
=======
class DeviceLinkCreate(BaseModel):
    parent_email: str
    device_id: str
    password_hash: str | None = None


class DeviceLinkDecision(BaseModel):
    parent_email: str
    decision: str  # approved | rejected | revoked


>>>>>>> them-enroll-code-and-fix-agent
class CommandDispatchRequest(BaseModel):
    action: str
    payload: dict = {}
    actor: str | None = None
    client_ip: str | None = None


def _build_device_stats(db: Session, device: models.Device, days: int = 7) -> dict:
    days = max(1, min(int(days), 30))
    now = utcnow()
    since_28d = now - timedelta(days=28)
    rows = (
        db.query(models.EventLog)
        .filter(
            models.EventLog.device_id == device.id,
            models.EventLog.occurred_at >= since_28d,
        )
        .order_by(models.EventLog.occurred_at.asc())
        .all()
    )

    daily_map: dict[str, int] = {}
    daily_keys: list[str] = []
    for i in range(days - 1, -1, -1):
        d_str = (now - timedelta(days=i)).strftime("%Y-%m-%d")
        daily_keys.append(d_str)
        daily_map[d_str] = 0

    weekly_labels = ["3 tuần trước", "2 tuần trước", "Tuần trước", "Tuần này"]
    weekly_sec = [0, 0, 0, 0]

    since_days = now - timedelta(days=days)
    hostname_lower = (device.hostname or "").strip().lower()
    app_stats: dict[str, dict] = {}
    domain_stats: dict[str, dict] = {}
    blocked_apps_cnt = 0
    blocked_domains_cnt = 0
<<<<<<< HEAD
=======
    category_stats: dict[str, dict] = {}
>>>>>>> them-enroll-code-and-fix-agent

    for ev in rows:
        occ = ev.occurred_at
        if occ is None:
            continue
        if occ.tzinfo is None:
            occ = occ.replace(tzinfo=timezone.utc)

        detail = json.loads(ev.detail_json or "{}")
        dur = max(0, int(detail.get("duration_sec", 0) or 0))
        ev_type = (ev.event_type or "").strip()
        target = (ev.target or "").strip()

        if dur > 0:
            day_key = occ.strftime("%Y-%m-%d")
            if day_key in daily_map:
                daily_map[day_key] += dur
            age_days = max(0, (now.date() - occ.date()).days)
            week_idx = 3 - min(3, age_days // 7)
            weekly_sec[week_idx] += dur

        if occ < since_days:
            continue

        if ev_type in {"app_start", "app_stop", "blocked_app"} and target:
            target_lower = target.lower()
            if target_lower == hostname_lower or not target_lower.endswith(".exe"):
                continue
            entry = app_stats.setdefault(
                target_lower, {"name": target_lower, "duration_sec": 0, "blocked_count": 0}
            )
            entry["duration_sec"] += dur
            if ev_type == "blocked_app":
                entry["blocked_count"] += 1
                blocked_apps_cnt += 1
        elif ev_type in {"domain_query", "blocked_domain"} and target:
            dom_lower = to_registrable_domain(target)
            if not dom_lower:
                continue
            if ev_type != "blocked_domain" and is_noise_domain(target):
                continue
            entry = domain_stats.setdefault(
                dom_lower, {"domain": dom_lower, "query_count": 0, "blocked_count": 0}
            )
<<<<<<< HEAD
=======
            category = detail.get("category")
            if category not in CATEGORY_LABELS:
                category = categorizer.classify(target)
            if entry.get("category", UNCLASSIFIED) == UNCLASSIFIED:
                entry["category"] = category
                entry["category_label"] = CATEGORY_LABELS[category]
            cat = category_stats.setdefault(
                category, {"category": category, "label": CATEGORY_LABELS[category], "query_count": 0, "blocked_count": 0}
            )
            cat["query_count"] += 1
            cat["blocked_count"] += int(ev_type == "blocked_domain")
>>>>>>> them-enroll-code-and-fix-agent
            entry["query_count"] += 1
            if ev_type == "blocked_domain":
                entry["blocked_count"] += 1
                blocked_domains_cnt += 1

    today_key = now.strftime("%Y-%m-%d")
    uptime_now = max(0, int(device.uptime_sec or 0))
    if today_key in daily_map and daily_map[today_key] == 0 and uptime_now > 0:
        daily_map[today_key] = uptime_now
        weekly_sec[3] += uptime_now

    daily_series = [
        {"date": k, "label": f"{k[8:10]}/{k[5:7]}", "minutes": round(daily_map[k] / 60, 1)}
        for k in daily_keys
    ]
    weekly_series = [
        {"label": weekly_labels[i], "minutes": round(weekly_sec[i] / 60, 1)}
        for i in range(4)
    ]

    top_apps = sorted(
        app_stats.values(),
        key=lambda x: (x["duration_sec"], x["blocked_count"]),
        reverse=True,
    )[:10]
    top_domains = sorted(
        domain_stats.values(),
        key=lambda x: (x["query_count"], x["blocked_count"]),
        reverse=True,
    )[:10]

    return {
        "device_id": device.id,
        "days": days,
        "daily_series": daily_series,
        "weekly_series": weekly_series,
        "top_apps": top_apps,
        "top_domains": top_domains,
<<<<<<< HEAD
=======
        "category_summary": sorted(category_stats.values(), key=lambda x: x["query_count"], reverse=True),
>>>>>>> them-enroll-code-and-fix-agent
        "blocked_summary": {
            "total": blocked_apps_cnt + blocked_domains_cnt,
            "apps": blocked_apps_cnt,
            "domains": blocked_domains_cnt,
        },
    }


@app.get("/child-summary/{device_id}")
def get_child_summary(
    device_id: str,
    token: str | None = None,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
):
    bearer = credentials.credentials if (credentials and credentials.scheme.lower() == "bearer") else None
    device = verify_device_token_str(db, device_id, bearer or token)
    child = db.query(models.Child).filter(models.Child.id == device.child_id).first()
    policy = db.query(models.Policy).filter(models.Policy.device_id == device.id).first()

    stats = _build_device_stats(db, device, days=1)

    ev_rows = (
        db.query(models.EventLog)
        .filter(models.EventLog.device_id == device.id)
        .order_by(models.EventLog.id.desc())
        .limit(80)
        .all()
    )
    raw_sched = json.loads(policy.schedule_7x48_json or "{}") if policy else {}
    reasons = raw_sched.get("_reasons", {}) if isinstance(raw_sched, dict) else {}
    dom_reasons = reasons.get("domains", {}) if isinstance(reasons, dict) else {}
    app_reasons = reasons.get("apps", {}) if isinstance(reasons, dict) else {}

    blocked_events = []
    for e in ev_rows:
        ev_type = (e.event_type or "").strip()
        if "block" in ev_type or ev_type == "locked":
            subj = e.target or "-"
            subj_low = subj.lower()
            reason_txt = app_reasons.get(subj_low) or dom_reasons.get(to_registrable_domain(subj_low)) or ""
            blocked_events.append({
                "type": ev_type,
                "subject": subj,
                "reason": reason_txt,
                "ts": e.occurred_at.isoformat() if e.occurred_at else None,
            })

<<<<<<< HEAD
    log_rows = (
        db.query(models.AuditLog)
        .filter(models.AuditLog.target == device.id)
        .order_by(models.AuditLog.id.desc())
        .limit(20)
        .all()
    )
    parent_changes = []
    for log in log_rows:
        detail = json.loads(log.detail_json or "{}")
        parent_changes.append({
            "created_at": log.created_at.isoformat() if getattr(log, "created_at", None) else None,
            "action": log.action,
            "new_value": detail.get("new_value") or log.action,
        })
=======
    parent_changes = [audit.serialize_log(log) for log in audit.child_audit_rows(db, device.child_id, 50)]
>>>>>>> them-enroll-code-and-fix-agent

    limit_min = int(policy.daily_limit_minutes) if policy else 120
    used_sec = max(0, int(device.uptime_sec or 0))
    rem_sec = max(0, limit_min * 60 - used_sec)
    recent_online = is_device_recently_seen(device)

    return {
        "device_id": device.id,
        "child_name": child.name if child else "Bé",
        "hostname": device.hostname or "win11-client",
        "policy_version": policy.policy_version if policy else 1,
        "daily_limit_minutes": limit_min,
        "used_seconds": used_sec,
        "remaining_seconds": rem_sec,
        "used_minutes": used_sec // 60,
        "remaining_minutes": rem_sec // 60,
        "agent_status": device.agent_status if recent_online else "offline",
        "is_online": recent_online,
        "is_paused": recent_online and device.agent_status == "paused",
        "stats": stats,
        "blocked_events": blocked_events[:20],
        "parent_changes": parent_changes,
        "synced_at_utc": utcnow().isoformat(),
    }


@app.websocket("/ws/agent/{device_id}")
async def ws_agent_endpoint(websocket: WebSocket, device_id: str):
    token = websocket.query_params.get("token", "")
    db = SessionLocal()
    try:
        device = verify_device_token_str(db, device_id, token)
        device.last_seen = utcnow()
        device.agent_status = "online"
        db.commit()
    except HTTPException:
        await websocket.close(code=4401)
        return
    finally:
        db.close()

    await ws_manager.connect(device_id, websocket)
    try:
        while True:
            raw = await websocket.receive_text()
            try:
                data = json.loads(raw)
            except Exception:
                continue
            if data.get("type") == "ack":
                cmd_id = str(data.get("cmd_id") or "")
                action = str(data.get("action") or "")
                status = str(data.get("status") or "ok")
                sent_utc = data.get("sent_at_utc")
                latency_ms = None
                if sent_utc:
                    try:
                        dt_sent = datetime.fromisoformat(str(sent_utc).replace("Z", "+00:00"))
                        latency_ms = round((utcnow() - dt_sent).total_seconds() * 1000.0, 1)
                    except Exception:
                        pass
                ws_manager.record_ack(device_id, cmd_id, action, status, latency_ms)
    except WebSocketDisconnect:
        ws_manager.disconnect(device_id, websocket)
        db_disc = SessionLocal()
        try:
            dev = db_disc.query(models.Device).filter(models.Device.id == device_id).first()
            if dev and not is_device_recently_seen(dev, ttl_sec=10):
                dev.agent_status = "offline"
                db_disc.commit()
        finally:
            db_disc.close()


<<<<<<< HEAD
@app.post("/commands/{device_id}")
=======
@app.post("/commands/{device_id}", dependencies=[Depends(require_dashboard)])
>>>>>>> them-enroll-code-and-fix-agent
async def dispatch_command(
    device_id: str,
    payload: CommandDispatchRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    device = db.query(models.Device).filter(models.Device.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    if payload.action not in ALLOWED_COMMAND_ACTIONS:
        raise HTTPException(status_code=400, detail="Unsupported command action")

    now = utcnow()
    extra = dict(payload.payload or {})
<<<<<<< HEAD
    client_ip = _extract_client_ip(request, payload.client_ip)
    actor_name = (payload.actor or "parent_dashboard").strip()
    audit_detail: dict = {"action": payload.action, "ip": client_ip}
=======
    actor_name, client_ip = audit.resolve_identity(request)
    audit_detail: dict = {"action": payload.action}
    lock_before = "Đang khóa" if device.force_locked else "Đang mở"
>>>>>>> them-enroll-code-and-fix-agent
    policy_changed_version: int | None = None

    if payload.action == "wipe":
        nonce = device.wipe_pending_nonce or f"wipe_{uuid.uuid4().hex[:16]}"
        device.wipe_pending_nonce = nonce
        extra["wipe_nonce"] = nonce
        audit_detail["old_value"] = "Dữ liệu thiết bị đang lưu"
        audit_detail["new_value"] = "Yêu cầu xóa dữ liệu từ xa (Wipe)"
    elif payload.action == "lock_now":
        old_lock = "Đang khóa" if device.force_locked else "Đang mở"
        device.force_locked = True
        device.bonus_until = None
        _next_bonus_epoch(device_id)
        extra["force_locked"] = True
        audit_detail["force_locked"] = True
        audit_detail["old_value"] = f"Trạng thái: {old_lock}"
        audit_detail["new_value"] = "Trạng thái: Khóa khẩn cấp ngay"
    elif payload.action in {"unlock_now", "add_15m"}:
        unlock_mins = max(1, min(int(extra.get("minutes", 15) or 15), 120))
        epoch = _next_bonus_epoch(device_id)
        old_lock = "Đang khóa" if device.force_locked else "Đang mở"
        device.force_locked = False
        device.bonus_until = None

        policy = db.query(models.Policy).filter(models.Policy.device_id == device_id).first()
        if policy:
<<<<<<< HEAD
=======
            remember_base_quota(policy)
>>>>>>> them-enroll-code-and-fix-agent
            old_limit = int(policy.daily_limit_minutes)
            domains = json.loads(policy.blocked_domains_json or "[]")
            policy.daily_limit_minutes = max(0, old_limit + unlock_mins)
            policy.policy_version = int(policy.policy_version) + 1
            policy.signature = sign_policy_payload(
                device_id,
                policy.policy_version,
                policy.daily_limit_minutes,
                domains,
            )
            policy.updated_at = now
            policy_changed_version = policy.policy_version
            extra["daily_limit_minutes"] = policy.daily_limit_minutes
            extra["policy_version"] = policy.policy_version
            audit_detail["daily_limit_minutes"] = policy.daily_limit_minutes
            audit_detail["policy_version"] = policy.policy_version
            audit_detail["old_value"] = f"Hạn mức {old_limit} phút ({old_lock})"
            audit_detail["new_value"] = f"Hạn mức {policy.daily_limit_minutes} phút (+{unlock_mins} phút, Mở khóa)"

        extra["minutes"] = unlock_mins
        extra["bonus_epoch"] = epoch
        audit_detail["extra_minutes"] = unlock_mins
        audit_detail["bonus_epoch"] = epoch
    elif payload.action == "sync_policy":
        device.bonus_until = None
        device.force_locked = False
        _next_bonus_epoch(device_id)
        audit_detail["old_value"] = f"Policy v{device.current_policy_version}"
        audit_detail["new_value"] = "Đồng bộ lại quy tắc mới nhất"

    res = await ws_manager.push_command(device_id, payload.action, extra)
<<<<<<< HEAD
    db.add(
        models.AuditLog(
            actor=actor_name,
            action=f"ws_cmd_{payload.action}",
            target=device_id,
            detail_json=json.dumps({**res, **audit_detail}, ensure_ascii=False),
        )
    )
=======
    old_value = audit_detail.get("old_value") or f"Trạng thái: {lock_before}"
    new_value = audit_detail.get("new_value") or f"Trạng thái: {'Đang khóa' if device.force_locked else 'Đang mở'}"
    audit.write_audit(db, actor_name, f"ws_cmd_{payload.action}", device_id, client_ip, old_value, new_value, {**res, **audit_detail})
>>>>>>> them-enroll-code-and-fix-agent
    db.commit()

    if policy_changed_version is not None:
        await ws_manager.push_command(device_id, "sync_policy", {"policy_version": policy_changed_version})

    return {"ok": True, "device_id": device_id, **res}


<<<<<<< HEAD
@app.get("/commands/ack/{cmd_id}")
=======
@app.get("/commands/ack/{cmd_id}", dependencies=[Depends(require_dashboard)])
>>>>>>> them-enroll-code-and-fix-agent
def get_command_ack(cmd_id: str):
    ack = ws_manager.get_ack(cmd_id)
    if not ack:
        return {"acked": False, "cmd_id": cmd_id}
    return {"acked": True, **ack}


@app.get("/health")
def health_check():
    return {
        "status": "ok",
        "service": "OGK-Server",
        "db": "wal",
        "server_time_utc": utcnow().isoformat(),
    }


<<<<<<< HEAD
@app.post("/enroll-codes", status_code=201)
def create_enroll_code(payload: CreateEnrollCodeRequest, db: Session = Depends(get_db)):
=======
@app.post("/enroll-codes", status_code=201, dependencies=[Depends(require_dashboard)])
def create_enroll_code(payload: CreateEnrollCodeRequest, request: Request, db: Session = Depends(get_db)):
>>>>>>> them-enroll-code-and-fix-agent
    child = db.query(models.Child).filter(models.Child.id == payload.child_id).first()
    if not child:
        raise HTTPException(status_code=404, detail="Child not found")

    code = generate_enroll_code(8)
    expires_at = utcnow() + timedelta(minutes=10)
    record = models.EnrollCode(code=code, child_id=child.id, expires_at=expires_at, used=False)
    db.add(record)
<<<<<<< HEAD
=======
    actor_name, client_ip = audit.resolve_identity(request)
    audit.write_audit(db, actor_name, "create_enroll_code", f"child:{child.id}", client_ip, "Chưa có mã", "Mã ghép đôi mới, hạn 10 phút")
>>>>>>> them-enroll-code-and-fix-agent
    db.commit()
    db.refresh(record)

    return {
        "enroll_code": record.code,
        "child_id": child.id,
        "child_name": child.name,
        "expires_at": record.expires_at.isoformat(),
    }


@app.post("/enroll")
<<<<<<< HEAD
def enroll_device(payload: EnrollRequest, db: Session = Depends(get_db)):
=======
def enroll_device(payload: EnrollRequest, request: Request, db: Session = Depends(get_db)):
>>>>>>> them-enroll-code-and-fix-agent
    now = utcnow()
    code_row = (
        db.query(models.EnrollCode)
        .filter(models.EnrollCode.code == payload.enroll_code.strip().upper())
        .first()
    )
    if not code_row or code_row.used:
        raise HTTPException(status_code=400, detail="Invalid or used enroll code")

    expires_at = code_row.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if expires_at < now:
        raise HTTPException(status_code=400, detail="Enroll code expired")

    device_id = f"dev_{uuid.uuid4().hex[:12]}"
    device_token = f"tok_{secrets.token_urlsafe(24)}"
    init_sig = sign_policy_payload(device_id, 1, 120, [])

    device = models.Device(
        id=device_id,
        child_id=code_row.child_id,
        hostname=payload.hostname,
        os_version=payload.os_version,
        agent_version=payload.agent_version,
        device_token=device_token,
        current_policy_version=1,
        agent_status="online",
        last_seen=now,
    )
    policy = models.Policy(
        device_id=device_id,
        policy_version=1,
        daily_limit_minutes=120,
        schedule_7x48_json=json.dumps({}),
        blocked_domains_json=json.dumps([]),
        blocked_apps_json=json.dumps([]),
        safesearch_enabled=True,
        signature=init_sig,
    )
    code_row.used = True

    db.add(device)
    db.add(policy)
<<<<<<< HEAD
=======
    audit.write_audit(db, device_id, "enroll_device", device_id, _extract_client_ip(request), "Chưa ghép đôi", f"Đã ghép đôi máy {payload.hostname}")
>>>>>>> them-enroll-code-and-fix-agent
    db.commit()

    child = db.query(models.Child).filter(models.Child.id == code_row.child_id).first()
    return {
        "device_id": device.id,
        "device_token": device.device_token,
        "child_name": child.name if child else "",
        "policy_version": policy.policy_version,
    }


@app.post("/heartbeat")
def device_heartbeat(
    payload: HeartbeatRequest,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
):
    device = verify_device_token(db, payload.device_id, credentials)
    now = utcnow()
    device.last_seen = now
    device.uptime_sec = payload.uptime_sec
    device.agent_status = "paused" if payload.is_idle else payload.agent_status
    device.current_policy_version = payload.policy_version

    policy = db.query(models.Policy).filter(models.Policy.device_id == device.id).first()
<<<<<<< HEAD
=======
    if policy:
        apply_daily_quota(policy)
>>>>>>> them-enroll-code-and-fix-agent
    latest_policy_version = policy.policy_version if policy else 1
    wipe_nonce = device.wipe_pending_nonce

    bonus_until = device.bonus_until
    if bonus_until and bonus_until.tzinfo is None:
        bonus_until = bonus_until.replace(tzinfo=timezone.utc)
    bonus_active = bool(bonus_until and bonus_until > now and not device.force_locked)
    if not bonus_active and device.bonus_until is not None:
        device.bonus_until = None

    db.commit()
    return {
        "device_id": device.id,
        "server_time_utc": now.isoformat(),
        "latest_policy_version": latest_policy_version,
        "need_sync": payload.policy_version < latest_policy_version,
        "is_idle": payload.is_idle,
        "force_locked": bool(device.force_locked),
        "bonus_active": bonus_active,
        "bonus_until": bonus_until.isoformat() if bonus_active and bonus_until else None,
        "bonus_epoch": _current_bonus_epoch(device.id) if bonus_active else 0,
        "wipe_requested": bool(wipe_nonce),
        "wipe_nonce": wipe_nonce,
        "pending_commands": [],
    }


@app.post("/devices/{device_id}/wipe-ack")
def ack_device_wipe(
    device_id: str,
    payload: WipeAckRequest,
<<<<<<< HEAD
=======
    request: Request,
>>>>>>> them-enroll-code-and-fix-agent
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
):
    device = verify_device_token(db, device_id, credentials)
    if device.wipe_pending_nonce and device.wipe_pending_nonce == payload.wipe_nonce:
        device.wipe_pending_nonce = None
<<<<<<< HEAD
        db.add(
            models.AuditLog(
                actor=device_id,
                action="agent_wipe_acked",
                target=device_id,
                detail_json=json.dumps({"wipe_nonce": payload.wipe_nonce}),
            )
        )
=======
        audit.write_audit(db, device_id, "agent_wipe_acked", device_id, _extract_client_ip(request), "Chờ xóa dữ liệu trên máy", "Đã xóa xong")
>>>>>>> them-enroll-code-and-fix-agent
        db.commit()
    return {"ok": True}


<<<<<<< HEAD
@app.delete("/children/{child_id}/data")
=======
@app.delete("/children/{child_id}/data", dependencies=[Depends(require_dashboard)])
>>>>>>> them-enroll-code-and-fix-agent
def delete_child_data(
    child_id: int,
    request: Request,
    parent_email: str | None = None,
    client_ip: str | None = None,
    db: Session = Depends(get_db),
):
    child = db.query(models.Child).filter(models.Child.id == child_id).first()
    if not child:
        raise HTTPException(status_code=404, detail="Child not found")

    if parent_email:
        parent = db.query(models.Parent).filter(models.Parent.email == parent_email.strip().lower()).first()
        if not parent or child.parent_id != parent.id:
            raise HTTPException(status_code=403, detail="Forbidden")

    devices = db.query(models.Device).filter(models.Device.child_id == child.id).all()
    device_ids = [d.id for d in devices]
    nonce = f"wipe_{uuid.uuid4().hex[:16]}"

    deleted_events = 0
    deleted_requests = 0
    if device_ids:
        deleted_events = (
            db.query(models.EventLog)
            .filter(models.EventLog.device_id.in_(device_ids))
            .delete(synchronize_session=False)
        )
        deleted_requests = (
            db.query(models.AccessRequest)
            .filter(models.AccessRequest.device_id.in_(device_ids))
            .delete(synchronize_session=False)
        )
        for d in devices:
            d.wipe_pending_nonce = nonce
            d.bonus_until = None
            d.force_locked = False
            _next_bonus_epoch(d.id)

<<<<<<< HEAD
    db.add(
        models.AuditLog(
            actor=parent_email or "parent1",
            action="delete_child_data",
            target=f"child:{child.id}",
            detail_json=json.dumps({
                "ip": _extract_client_ip(request, client_ip),
                "deleted_events": deleted_events,
                "deleted_requests": deleted_requests,
                "wipe_nonce": nonce,
                "old_value": f"{deleted_events} sự kiện, {deleted_requests} yêu cầu",
                "new_value": "Đã xóa sạch lịch sử hoạt động (0 bản ghi)",
            }, ensure_ascii=False),
        )
=======
    actor_name, ip_address = audit.resolve_identity(request)
    audit.write_audit(
        db, actor_name, "delete_child_data", f"child:{child.id}", ip_address,
        f"{deleted_events} sự kiện, {deleted_requests} yêu cầu",
        "Đã xóa sạch lịch sử hoạt động (0 bản ghi)",
        {"deleted_events": deleted_events, "deleted_requests": deleted_requests, "wipe_nonce": nonce},
>>>>>>> them-enroll-code-and-fix-agent
    )
    db.commit()
    return {
        "ok": True,
        "child_id": child.id,
        "deleted_events": deleted_events,
        "deleted_requests": deleted_requests,
        "wipe_nonce": nonce,
    }


@app.get("/policy/{device_id}")
<<<<<<< HEAD
def get_policy(device_id: str, db: Session = Depends(get_db)):
=======
def get_policy(
    device_id: str,
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
):
    if not audit.is_dashboard_request(request):
        verify_device_token(db, device_id, credentials)
>>>>>>> them-enroll-code-and-fix-agent
    policy = db.query(models.Policy).filter(models.Policy.device_id == device_id).first()
    if not policy:
        raise HTTPException(status_code=404, detail="Policy not found")
    domains = json.loads(policy.blocked_domains_json or "[]")
    apps = json.loads(policy.blocked_apps_json or "[]")
    raw_sched = json.loads(policy.schedule_7x48_json or "{}")
    reasons = raw_sched.get("_reasons", {}) if isinstance(raw_sched, dict) else {}
<<<<<<< HEAD
    clean_sched = {k: v for k, v in raw_sched.items() if k != "_reasons"} if isinstance(raw_sched, dict) else {}
    sig = policy.signature
    if not sig or sig == "unsigned" or sig.startswith("dev_sig_"):
        sig = sign_policy_payload(policy.device_id, policy.policy_version, policy.daily_limit_minutes, domains)
    return {
        "device_id": policy.device_id,
        "policy_version": policy.policy_version,
        "daily_limit_minutes": policy.daily_limit_minutes,
=======
    clean_sched = {k: v for k, v in raw_sched.items() if k not in ("_reasons", "_quota")} if isinstance(raw_sched, dict) else {}
    body = {
        "device_id": policy.device_id,
        "policy_version": policy.policy_version,
        "daily_limit_minutes": policy.daily_limit_minutes,
        "quota_weekday": raw_sched.get("_quota", {}).get("weekday", policy.daily_limit_minutes),
        "quota_weekend": raw_sched.get("_quota", {}).get("weekend", policy.daily_limit_minutes),
>>>>>>> them-enroll-code-and-fix-agent
        "schedule_7x48": clean_sched,
        "blocked_domains": domains,
        "blocked_apps": apps,
        "domain_reasons": reasons.get("domains", {}) if isinstance(reasons, dict) else {},
        "app_reasons": reasons.get("apps", {}) if isinstance(reasons, dict) else {},
        "safesearch_enabled": policy.safesearch_enabled,
<<<<<<< HEAD
        "signature": sig,
    }
=======
        "category_block_enabled": policy.category_block_enabled,
    }
    # Ký toàn bộ chính sách bằng token riêng của từng thiết bị
    device = db.query(models.Device).filter(models.Device.id == device_id).first()
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    body["signature"] = hmac.new(device.device_token.encode("utf-8"), raw, hashlib.sha256).hexdigest()
    return body
>>>>>>> them-enroll-code-and-fix-agent


@app.post("/events")
def ingest_events(
    payload: EventsBatchRequest,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
):
    verify_device_token(db, payload.device_id, credentials)
    policy = db.query(models.Policy).filter(models.Policy.device_id == payload.device_id).first()
    policy_id = str(policy.policy_version) if policy else "1"
    accepted = 0
    deduplicated = 0
<<<<<<< HEAD
    for item in payload.events:
        exists = db.query(models.EventLog).filter(models.EventLog.idempotency_key == item.idempotency_key).first()
=======
    seen_keys: set[str] = set()
    for item in payload.events:
        exists = item.idempotency_key in seen_keys or db.query(models.EventLog).filter(models.EventLog.idempotency_key == item.idempotency_key).first()
        seen_keys.add(item.idempotency_key)
>>>>>>> them-enroll-code-and-fix-agent
        if exists:
            deduplicated += 1
            continue
        norm_type, norm_subject = sanitize_event(item.event_type, item.target)
        detail = item.detail if isinstance(item.detail, dict) else {}
        safe_detail = {
            "duration_sec": max(0, int(detail.get("duration_sec", 0) or 0)),
            "policy_id": policy_id,
        }
<<<<<<< HEAD
        for k in ("remaining_sec", "threshold_sec", "reason", "cmd_id", "latency_ms", "source"):
=======
        for k in ("remaining_sec", "threshold_sec", "reason", "cmd_id", "latency_ms", "source", "category"):
>>>>>>> them-enroll-code-and-fix-agent
            if k in detail:
                safe_detail[k] = detail[k]
        db.add(models.EventLog(
            device_id=payload.device_id,
            idempotency_key=item.idempotency_key,
            event_type=norm_type,
            target=norm_subject,
            detail_json=json.dumps(safe_detail),
            occurred_at=item.occurred_at,
        ))
        accepted += 1
    db.commit()
    return {"accepted": accepted, "deduplicated": deduplicated}


@app.post("/requests", status_code=201)
def create_access_request(
    payload: AccessRequestCreate,
<<<<<<< HEAD
=======
    request: Request,
>>>>>>> them-enroll-code-and-fix-agent
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
):
    verify_device_token(db, payload.device_id, credentials)
    req = models.AccessRequest(
        device_id=payload.device_id,
        request_type=payload.request_type,
        target=payload.target,
        reason=payload.reason,
        status="pending",
    )
    db.add(req)
<<<<<<< HEAD
=======
    audit.write_audit(db, payload.device_id, "request_created", payload.device_id, _extract_client_ip(request), "Chưa có yêu cầu", f"{payload.request_type}: {payload.target} (lý do: {payload.reason or 'không ghi'})")
>>>>>>> them-enroll-code-and-fix-agent
    db.commit()
    db.refresh(req)
    return {"id": req.id, "status": req.status}


<<<<<<< HEAD
@app.get("/requests")
=======
@app.get("/requests", dependencies=[Depends(require_dashboard)])
>>>>>>> them-enroll-code-and-fix-agent
def list_access_requests(db: Session = Depends(get_db)):
    rows = db.query(models.AccessRequest).order_by(models.AccessRequest.id.desc()).all()
    return [
        {
            "id": r.id,
            "device_id": r.device_id,
            "request_type": r.request_type,
            "target": r.target,
            "reason": r.reason,
            "status": r.status,
            "extra_minutes": r.extra_minutes,
        }
        for r in rows
    ]


<<<<<<< HEAD
@app.get("/devices")
=======
@app.get("/devices", dependencies=[Depends(require_dashboard)])
>>>>>>> them-enroll-code-and-fix-agent
def list_devices(parent_email: str | None = None, db: Session = Depends(get_db)):
    query = db.query(models.Device)
    if parent_email:
        clean_email = parent_email.strip().lower()
        parent = db.query(models.Parent).filter(models.Parent.email == clean_email).first()
        if not parent:
            return []
<<<<<<< HEAD
        child_ids = [c.id for c in db.query(models.Child).filter(models.Child.parent_id == parent.id).all()]
=======
        child_ids = accessible_child_ids(db, parent)
>>>>>>> them-enroll-code-and-fix-agent
        if not child_ids:
            return []
        query = query.filter(models.Device.child_id.in_(child_ids))
    now = utcnow()
    rows = query.order_by(models.Device.last_seen.desc()).all()
    return [
        {
            "device_id": d.id,
            "child_id": d.child_id,
            "hostname": d.hostname,
            "os_version": d.os_version,
            "agent_version": d.agent_version,
            "current_policy_version": d.current_policy_version,
            "agent_status": d.agent_status if is_device_recently_seen(d, now) else "offline",
            "is_online": is_device_recently_seen(d, now),
            "uptime_sec": d.uptime_sec,
            "force_locked": bool(d.force_locked),
            "bonus_until": d.bonus_until.isoformat() if d.bonus_until else None,
            "last_seen": d.last_seen.isoformat() if d.last_seen else None,
        }
        for d in rows
    ]


<<<<<<< HEAD
@app.get("/events")
=======
@app.get("/events", dependencies=[Depends(require_dashboard)])
>>>>>>> them-enroll-code-and-fix-agent
def list_events(device_id: str | None = None, limit: int = 100, db: Session = Depends(get_db)):
    query = db.query(models.EventLog)
    if device_id:
        query = query.filter(models.EventLog.device_id == device_id)
    rows = query.order_by(models.EventLog.id.desc()).limit(limit).all()
    return [
        {
            "id": e.id,
            "device_id": e.device_id,
            "idempotency_key": e.idempotency_key,
            "event_type": e.event_type,
            "target": e.target,
            "detail": json.loads(e.detail_json or "{}"),
            "occurred_at": e.occurred_at.isoformat() if e.occurred_at else None,
        }
        for e in rows
    ]


@app.get("/audit-logs")
<<<<<<< HEAD
def list_audit_logs(target: str | None = None, limit: int = 50, db: Session = Depends(get_db)):
    query = db.query(models.AuditLog)
    if target:
        query = query.filter(models.AuditLog.target == target)
    rows = query.order_by(models.AuditLog.id.desc()).limit(limit).all()
    return [
        {
            "id": log.id,
            "actor": log.actor,
            "action": log.action,
            "target": log.target,
            "detail": json.loads(log.detail_json or "{}"),
            "created_at": log.created_at.isoformat() if getattr(log, "created_at", None) else None,
        }
        for log in rows
    ]


@app.get("/children")
def list_children(parent_email: str | None = None, db: Session = Depends(get_db)):
    query = db.query(models.Child)
    if parent_email:
        clean_email = parent_email.strip().lower()
        parent = db.query(models.Parent).filter(models.Parent.email == clean_email).first()
        if not parent:
            return []
        query = query.filter(models.Child.parent_id == parent.id)
    rows = query.order_by(models.Child.id.asc()).all()
    return [{"child_id": c.id, "parent_id": c.parent_id, "name": c.name} for c in rows]


@app.put("/policy/{device_id}")
=======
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


@app.get("/children", dependencies=[Depends(require_dashboard)])
def list_children(parent_email: str | None = None, db: Session = Depends(get_db)):
    query = db.query(models.Child)
    parent = None
    if parent_email:
        parent = find_parent(db, parent_email)
        if not parent:
            return []
        query = query.filter(models.Child.id.in_(accessible_child_ids(db, parent)))
    rows = query.order_by(models.Child.id.asc()).all()
    return [
        {"child_id": c.id, "parent_id": c.parent_id, "name": c.name, "is_owner": bool(parent and c.parent_id == parent.id)}
        for c in rows
    ]


@app.put("/policy/{device_id}", dependencies=[Depends(require_dashboard)])
>>>>>>> them-enroll-code-and-fix-agent
async def update_policy(device_id: str, payload: PolicyUpdateRequest, request: Request, db: Session = Depends(get_db)):
    policy = db.query(models.Policy).filter(models.Policy.device_id == device_id).first()
    if not policy:
        raise HTTPException(status_code=404, detail="Policy not found")
<<<<<<< HEAD
    old_limit = int(policy.daily_limit_minutes)
    old_domains = json.loads(policy.blocked_domains_json or "[]")
    old_apps = json.loads(policy.blocked_apps_json or "[]")

    next_version = policy.policy_version + 1
    clean_domains = [to_registrable_domain(d) for d in payload.blocked_domains if d and d.strip()]
    clean_domains = [d for d in clean_domains if d]
=======
    before = audit.policy_snapshot(policy)
    old_schedule = json.loads(policy.schedule_7x48_json or "{}")
    old_quota = old_schedule.get("_quota", {})

    next_version = policy.policy_version + 1
    clean_domains = [to_registrable_domain(d) for d in payload.blocked_domains if d and d.strip()]
    clean_domains = list(dict.fromkeys(d for d in clean_domains if d))
>>>>>>> them-enroll-code-and-fix-agent
    clean_apps = [a.strip().lower() for a in payload.blocked_apps if a and a.strip()]

    norm_dom_reasons = {
        to_registrable_domain(k): (v or "").strip()
        for k, v in (payload.domain_reasons or {}).items()
        if to_registrable_domain(k)
    }
    norm_app_reasons = {
        k.strip().lower(): (v or "").strip()
        for k, v in (payload.app_reasons or {}).items()
        if k and k.strip()
    }
    missing_domains = [d for d in clean_domains if not norm_dom_reasons.get(d)]
    missing_apps = [a for a in clean_apps if not norm_app_reasons.get(a)]
    if missing_domains or missing_apps:
        raise HTTPException(
            status_code=400,
            detail={
                "message": "Vui long nhap ly do cho tat ca ten mien/ung dung bi chan",
                "missing_domains": missing_domains,
                "missing_apps": missing_apps,
            },
        )

    domain_reasons = {d: norm_dom_reasons[d] for d in clean_domains}
    app_reasons = {a: norm_app_reasons[a] for a in clean_apps}

    new_limit = max(0, int(payload.daily_limit_minutes))
    sig = sign_policy_payload(device_id, next_version, new_limit, clean_domains)

    sched_to_save = dict(payload.schedule_7x48 or {})
    sched_to_save["_reasons"] = {"domains": domain_reasons, "apps": app_reasons}
<<<<<<< HEAD
=======
    sched_to_save["_quota"] = {
        "weekday": payload.quota_weekday if payload.quota_weekday is not None else old_quota.get("weekday", new_limit),
        "weekend": payload.quota_weekend if payload.quota_weekend is not None else old_quota.get("weekend", new_limit),
        "date": datetime.now().strftime("%Y-%m-%d"),
    }
>>>>>>> them-enroll-code-and-fix-agent

    policy.policy_version = next_version
    policy.daily_limit_minutes = new_limit
    policy.schedule_7x48_json = json.dumps(sched_to_save, ensure_ascii=False)
    policy.blocked_domains_json = json.dumps(clean_domains)
    policy.blocked_apps_json = json.dumps(clean_apps)
    policy.safesearch_enabled = payload.safesearch_enabled
    policy.signature = sig
    policy.updated_at = utcnow()

    device = db.query(models.Device).filter(models.Device.id == device_id).first()
    if device:
        device.bonus_until = None
        device.force_locked = False
    _next_bonus_epoch(device_id)

<<<<<<< HEAD
    db.add(models.AuditLog(
        actor=(payload.actor or "parent1").strip(),
        action="update_policy",
        target=device_id,
        detail_json=json.dumps({
            "ip": _extract_client_ip(request, payload.client_ip),
            "policy_version": next_version,
            "daily_limit_minutes": new_limit,
            "old_value": f"Hạn mức: {old_limit} phút | Web: {', '.join(old_domains) or 'Trống'} | App: {', '.join(old_apps) or 'Trống'}",
            "new_value": f"Hạn mức: {new_limit} phút | Web: {', '.join(clean_domains) or 'Trống'} | App: {', '.join(clean_apps) or 'Trống'}",
        }, ensure_ascii=False),
    ))
=======
    old_value, new_value = audit.diff_snapshots(before, audit.policy_snapshot(policy))
    actor_name, client_ip = audit.resolve_identity(request)
    audit.write_audit(db, actor_name, "update_policy", device_id, client_ip, old_value, new_value, {"policy_version": next_version, "daily_limit_minutes": new_limit})
>>>>>>> them-enroll-code-and-fix-agent
    db.commit()
    db.refresh(policy)
    await ws_manager.push_command(device_id, "sync_policy", {"policy_version": next_version})
    return {
        "device_id": policy.device_id,
        "policy_version": policy.policy_version,
        "daily_limit_minutes": policy.daily_limit_minutes,
        "schedule_7x48": sched_to_save,
        "blocked_domains": clean_domains,
        "blocked_apps": clean_apps,
        "domain_reasons": domain_reasons,
        "app_reasons": app_reasons,
        "safesearch_enabled": policy.safesearch_enabled,
        "signature": policy.signature,
    }


<<<<<<< HEAD
@app.post("/requests/{request_id}/decision")
=======
@app.put("/policy/{device_id}/block-list", dependencies=[Depends(require_dashboard)])
async def set_block_list(device_id: str, payload: BlockListRequest, request: Request, db: Session = Depends(get_db)):
    """Chỉ lưu danh sách chặn; giữ nguyên hạn mức, lịch, giờ cộng thêm và trạng thái khóa."""
    if not audit.is_dashboard_request(request):
        raise HTTPException(status_code=403, detail="Forbidden")
    policy = db.query(models.Policy).filter(models.Policy.device_id == device_id).first()
    if not policy:
        raise HTTPException(status_code=404, detail="Policy not found")
    before = audit.policy_snapshot(policy)

    domains = list(dict.fromkeys(d for d in (to_registrable_domain(x) for x in payload.blocked_domains) if d))
    apps = list(dict.fromkeys(a.strip().lower() for a in payload.blocked_apps if a.strip()))
    dom_reasons = {to_registrable_domain(k): v.strip() for k, v in payload.domain_reasons.items()}
    app_reasons = {k.strip().lower(): v.strip() for k, v in payload.app_reasons.items()}
    missing = [x for x in domains if not dom_reasons.get(x)] + [x for x in apps if not app_reasons.get(x)]
    if missing:
        raise HTTPException(status_code=400, detail="Thiếu lí do chặn: " + ", ".join(missing))

    sched = json.loads(policy.schedule_7x48_json or "{}")
    sched["_reasons"] = {
        "domains": {d: dom_reasons[d] for d in domains},
        "apps": {a: app_reasons[a] for a in apps},
    }
    policy.schedule_7x48_json = json.dumps(sched, ensure_ascii=False)
    policy.blocked_domains_json = json.dumps(domains)
    policy.blocked_apps_json = json.dumps(apps)
    policy.policy_version = policy.policy_version + 1
    policy.signature = sign_policy_payload(device_id, policy.policy_version, policy.daily_limit_minutes, domains)
    policy.updated_at = utcnow()

    old_value, new_value = audit.diff_snapshots(before, audit.policy_snapshot(policy))
    actor_name, client_ip = audit.resolve_identity(request)
    audit.write_audit(db, actor_name, "update_policy", device_id, client_ip, old_value, new_value, {"policy_version": policy.policy_version})
    db.commit()
    await ws_manager.push_command(device_id, "sync_policy", {"policy_version": policy.policy_version})
    return {"policy_version": policy.policy_version, "blocked_domains": domains, "blocked_apps": apps}


@app.put("/policy/{device_id}/category-block", dependencies=[Depends(require_dashboard)])
async def set_category_block(device_id: str, payload: CategoryBlockRequest, request: Request, db: Session = Depends(get_db)):
    policy = db.query(models.Policy).filter(models.Policy.device_id == device_id).first()
    if not policy:
        raise HTTPException(status_code=404, detail="Policy not found")
    before = audit.policy_snapshot(policy)
    policy.category_block_enabled = payload.enabled
    policy.policy_version = policy.policy_version + 1
    domains = json.loads(policy.blocked_domains_json or "[]")
    policy.signature = sign_policy_payload(device_id, policy.policy_version, policy.daily_limit_minutes, domains)
    policy.updated_at = utcnow()
    old_value, new_value = audit.diff_snapshots(before, audit.policy_snapshot(policy))
    actor_name, client_ip = audit.resolve_identity(request)
    audit.write_audit(db, actor_name, "update_policy", device_id, client_ip, old_value, new_value, {"policy_version": policy.policy_version})
    db.commit()
    await ws_manager.push_command(device_id, "sync_policy", {"policy_version": policy.policy_version})
    return {"category_block_enabled": policy.category_block_enabled, "policy_version": policy.policy_version}


@app.post("/requests/{request_id}/decision", dependencies=[Depends(require_dashboard)])
>>>>>>> them-enroll-code-and-fix-agent
async def decide_access_request(request_id: int, payload: RequestDecisionBody, request: Request, db: Session = Depends(get_db)):
    if payload.decision not in ("approved", "rejected"):
        raise HTTPException(status_code=400, detail="Decision must be 'approved' or 'rejected'")
    req = db.query(models.AccessRequest).filter(models.AccessRequest.id == request_id).first()
    if not req:
        raise HTTPException(status_code=404, detail="Request not found")

    now = utcnow()
    old_val_str = f"Yêu cầu #{req.id} ({req.target}): {req.status}"
    new_val_str = f"Từ chối yêu cầu ({payload.note or 'Không ghi chú'})"
    req.status = payload.decision
    req.extra_minutes = payload.extra_minutes if (payload.decision == "approved" and req.request_type == "extend_time") else 0
    req.decision_note = payload.note
    req.decided_at = now

    policy_changed_version = None
    if payload.decision == "approved":
        policy = db.query(models.Policy).filter(models.Policy.device_id == req.device_id).first()
        if policy:
            domains = json.loads(policy.blocked_domains_json or "[]")
            apps = json.loads(policy.blocked_apps_json or "[]")
            changed = False
            if req.request_type == "extend_time" and payload.extra_minutes > 0:
<<<<<<< HEAD
=======
                remember_base_quota(policy)
>>>>>>> them-enroll-code-and-fix-agent
                old_lim = int(policy.daily_limit_minutes)
                policy.daily_limit_minutes = max(0, old_lim + int(payload.extra_minutes))
                old_val_str = f"Hạn mức {old_lim} phút (Chờ duyệt +{payload.extra_minutes}m)"
                new_val_str = f"Duyệt +{payload.extra_minutes}m -> Hạn mức {policy.daily_limit_minutes} phút"
                device = db.query(models.Device).filter(models.Device.id == req.device_id).first()
                if device:
                    device.bonus_until = None
                    device.force_locked = False
                _next_bonus_epoch(req.device_id)
                changed = True
            elif req.request_type == "unblock_target" and req.target:
                old_val_str = f"Đang chặn: {req.target}"
                new_val_str = f"Duyệt bỏ chặn: {req.target}"
                target_clean = to_registrable_domain(req.target)
                new_domains = [d for d in domains if to_registrable_domain(d) != target_clean]
                new_apps = [a for a in apps if a.strip().lower() not in (req.target.strip().lower(), f"{req.target.strip().lower()}.exe")]
                if len(new_domains) != len(domains) or len(new_apps) != len(apps):
                    domains, apps = new_domains, new_apps
                    policy.blocked_domains_json = json.dumps(domains)
                    policy.blocked_apps_json = json.dumps(apps)
                    changed = True
            if changed:
                next_version = policy.policy_version + 1
                policy.policy_version = next_version
                policy.signature = sign_policy_payload(req.device_id, next_version, policy.daily_limit_minutes, domains)
                policy.updated_at = now
                policy_changed_version = next_version

<<<<<<< HEAD
    db.add(models.AuditLog(
        actor=(payload.actor or "parent1").strip(),
        action=f"request_{payload.decision}",
        target=req.device_id,
        detail_json=json.dumps({
            "ip": _extract_client_ip(request, payload.client_ip),
            "request_id": req.id,
            "device_id": req.device_id,
            "request_type": req.request_type,
            "target": req.target,
            "extra_minutes": req.extra_minutes,
            "note": payload.note,
            "old_value": old_val_str,
            "new_value": new_val_str,
        }, ensure_ascii=False),
    ))
=======
    actor_name, client_ip = audit.resolve_identity(request)
    audit.write_audit(
        db, actor_name, f"request_{payload.decision}", req.device_id, client_ip, old_val_str, new_val_str,
        {"request_id": req.id, "request_type": req.request_type, "target": req.target, "extra_minutes": req.extra_minutes, "note": payload.note},
    )
>>>>>>> them-enroll-code-and-fix-agent
    db.commit()
    db.refresh(req)
    if policy_changed_version is not None:
        await ws_manager.push_command(req.device_id, "sync_policy", {"policy_version": policy_changed_version})
    return {"id": req.id, "status": req.status, "extra_minutes": req.extra_minutes, "decision_note": req.decision_note}


<<<<<<< HEAD
@app.post("/auth/register-parent", status_code=201)
def register_parent_and_child(payload: RegisterParentRequest, db: Session = Depends(get_db)):
=======
@app.post("/auth/register-parent", status_code=201, dependencies=[Depends(require_dashboard)])
def register_parent_and_child(payload: RegisterParentRequest, request: Request, db: Session = Depends(get_db)):
>>>>>>> them-enroll-code-and-fix-agent
    clean_email = payload.email.strip().lower()
    clean_child_name = payload.child_name.strip()
    if not clean_email or not clean_child_name:
        raise HTTPException(status_code=400, detail="Email and child_name are required")
<<<<<<< HEAD
    parent = db.query(models.Parent).filter(models.Parent.email == clean_email).first()
    if not parent:
        base_username = clean_email.split("@")[0][:40] or "parent"
        candidate_username, suffix = base_username, 1
        while db.query(models.Parent).filter(models.Parent.username == candidate_username).first():
            suffix += 1
            candidate_username = f"{base_username[:35]}_{suffix}"
        parent = models.Parent(username=candidate_username, email=clean_email, password_hash=payload.password_hash)
        db.add(parent)
        db.commit()
        db.refresh(parent)
=======
    parent = find_parent(db, clean_email) or create_parent(db, clean_email, payload.password_hash)
>>>>>>> them-enroll-code-and-fix-agent
    child = db.query(models.Child).filter(models.Child.parent_id == parent.id).first()
    if not child:
        child = models.Child(parent_id=parent.id, name=clean_child_name)
        db.add(child)
        db.commit()
        db.refresh(child)
<<<<<<< HEAD
    return {"parent_id": parent.id, "email": parent.email, "child_id": child.id, "child_name": child.name}


@app.get("/stats/{device_id}")
=======
        actor_name, client_ip = audit.resolve_identity(request)
        audit.write_audit(db, actor_name, "register_parent", f"child:{child.id}", client_ip, "Chưa có hồ sơ", f"Hồ sơ bé {child.name}")
        db.commit()
    return {"parent_id": parent.id, "email": parent.email, "child_id": child.id, "child_name": child.name}


@app.post("/device-links", status_code=201)
def create_device_link(payload: DeviceLinkCreate, request: Request, db: Session = Depends(get_db)):
    if not audit.is_dashboard_request(request):
        raise HTTPException(status_code=403, detail="Forbidden")
    email = payload.parent_email.strip().lower()
    device = db.query(models.Device).filter(models.Device.id == payload.device_id.strip().lower()).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    parent = find_parent(db, email)
    if not parent:
        if not email or not payload.password_hash:
            raise HTTPException(status_code=400, detail="Parent account required")
        parent = create_parent(db, email, payload.password_hash)
    if device.child_id in accessible_child_ids(db, parent):
        raise HTTPException(status_code=409, detail="Already linked")
    link = db.query(models.ChildGuardian).filter_by(child_id=device.child_id, parent_id=parent.id).first()
    if not link:
        link = models.ChildGuardian(child_id=device.child_id, parent_id=parent.id, status="pending")
        db.add(link)
        actor_name, client_ip = audit.resolve_identity(request)
        audit.write_audit(db, actor_name, "link_request", f"child:{device.child_id}", client_ip, "Chưa liên kết", f"{email} chờ duyệt")
        db.commit()
        db.refresh(link)
    return {"id": link.id, "status": link.status}


@app.get("/device-links")
def list_device_links(parent_email: str, request: Request, db: Session = Depends(get_db)):
    if not audit.is_dashboard_request(request):
        raise HTTPException(status_code=403, detail="Forbidden")
    result = {"managed": [], "waiting": []}
    parent = find_parent(db, parent_email)
    if not parent:
        return result
    rows = (
        db.query(models.ChildGuardian, models.Child, models.Parent)
        .join(models.Child, models.Child.id == models.ChildGuardian.child_id)
        .join(models.Parent, models.Parent.id == models.ChildGuardian.parent_id)
        .order_by(models.ChildGuardian.id.asc())
        .all()
    )
    for link, child, guardian in rows:
        if child.parent_id == parent.id:
            result["managed"].append({"id": link.id, "email": guardian.email, "child_name": child.name, "status": link.status})
        elif link.parent_id == parent.id and link.status == "pending":
            # Chưa được duyệt thì không tiết lộ tên bé
            result["waiting"].append({"id": link.id})
    return result


@app.post("/device-links/{link_id}/decision")
def decide_device_link(link_id: int, payload: DeviceLinkDecision, request: Request, db: Session = Depends(get_db)):
    if not audit.is_dashboard_request(request):
        raise HTTPException(status_code=403, detail="Forbidden")
    if payload.decision not in ("approved", "rejected", "revoked"):
        raise HTTPException(status_code=400, detail="Invalid decision")
    link = db.query(models.ChildGuardian).filter(models.ChildGuardian.id == link_id).first()
    if not link:
        raise HTTPException(status_code=404, detail="Link not found")
    child = db.query(models.Child).filter(models.Child.id == link.child_id).first()
    parent = find_parent(db, payload.parent_email)
    if not parent or not child or child.parent_id != parent.id:
        raise HTTPException(status_code=403, detail="Only the primary parent can decide")
    guardian = db.query(models.Parent).filter(models.Parent.id == link.parent_id).first()
    old_value = f"{guardian.email}: {link.status}"
    if payload.decision == "approved":
        link.status = "approved"
    else:
        db.delete(link)
    actor_name, client_ip = audit.resolve_identity(request)
    audit.write_audit(db, actor_name, f"link_{payload.decision}", f"child:{child.id}", client_ip, old_value, f"{guardian.email}: {payload.decision}")
    db.commit()
    return {"ok": True}


@app.get("/stats/{device_id}", dependencies=[Depends(require_dashboard)])
>>>>>>> them-enroll-code-and-fix-agent
def get_device_stats(device_id: str, days: int = 7, db: Session = Depends(get_db)):
    device = db.query(models.Device).filter(models.Device.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    return _build_device_stats(db, device, days=days)