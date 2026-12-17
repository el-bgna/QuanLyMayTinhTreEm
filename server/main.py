import asyncio
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import secrets
import string
import uuid

from fastapi import Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel
from sqlalchemy.orm import Session

from server import models
from server.database import Base, SessionLocal, engine

# Khởi tạo file database khi server chạy
Base.metadata.create_all(bind=engine)

app = FastAPI(
    title="OGK-Server API",
    description="Hệ thống hỗ trợ quản lý sử dụng máy tính của trẻ em - Minh bạch & Đồng hành",
    version="0.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

POLICY_HMAC_SECRET = "ogk_dev_secret_key_change_in_prod"
bearer_scheme = HTTPBearer(auto_error=False)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def verify_device_token(
    db: Session,
    device_id: str,
    credentials: HTTPAuthorizationCredentials | None,
) -> models.Device:
    device = db.query(models.Device).filter(models.Device.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    if not credentials or credentials.scheme.lower() != "bearer" or not credentials.credentials:
        raise HTTPException(status_code=401, detail="Missing or invalid Authorization header")
    token = credentials.credentials.strip()
    if not hmac.compare_digest(device.device_token or "", token):
        raise HTTPException(status_code=401, detail="Invalid device token")
    return device


def generate_enroll_code(length: int = 8) -> str:
    alphabet = string.ascii_uppercase + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


def sign_policy_payload(device_id: str, version: int, daily_limit: int, blocked_domains: list[str]) -> str:
    raw = f"{device_id}:{version}:{daily_limit}:{','.join(sorted(blocked_domains))}".encode("utf-8")
    return hmac.new(POLICY_HMAC_SECRET.encode("utf-8"), raw, hashlib.sha256).hexdigest()


async def monitor_agent_heartbeat():
    """Quét mỗi 5 giây: nếu quá 20 giây không nhận heartbeat mà trước đó đang online/paused -> nghi ngờ bị tắt lén."""
    while True:
        await asyncio.sleep(5)
        db = SessionLocal()
        try:
            now = utcnow()
            active_devices = (
                db.query(models.Device)
                .filter(models.Device.agent_status.in_(["online", "running", "paused"]))
                .all()
            )
            for dev in active_devices:
                if not dev.last_seen:
                    continue
                last_seen = dev.last_seen
                if last_seen.tzinfo is None:
                    last_seen = last_seen.replace(tzinfo=timezone.utc)

                if (now - last_seen).total_seconds() > 20:
                    dev.agent_status = "unexpected_offline"
                    alert_event = models.EventLog(
                        device_id=dev.id,
                        idempotency_key=f"tamper_{dev.id}_{int(now.timestamp())}",
                        event_type="agent_unexpected_offline",
                        target=dev.hostname,
                        detail_json=json.dumps({
                            "reason": "Mất tín hiệu đột ngột (nghi ngờ trẻ tắt Agent trong Task Manager)",
                            "last_seen_utc": last_seen.isoformat(),
                        }),
                        occurred_at=now,
                    )
                    db.add(alert_event)
            db.commit()
        except Exception as e:
            print(f"[Heartbeat Monitor Error] {e}")
        finally:
            db.close()


@app.on_event("startup")
async def on_startup():
    db = SessionLocal()
    try:
        parent = db.query(models.Parent).filter(models.Parent.username == "parent1").first()
        if not parent:
            parent = models.Parent(username="parent1", password_hash="dev_hash_change_me")
            db.add(parent)
            db.commit()
            db.refresh(parent)

        child = db.query(models.Child).filter(models.Child.parent_id == parent.id).first()
        if not child:
            child = models.Child(parent_id=parent.id, name="Bé Minh")
            db.add(child)
            db.commit()
            db.refresh(child)
    finally:
        db.close()

    asyncio.create_task(monitor_agent_heartbeat())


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


class ShutdownRequest(BaseModel):
    device_id: str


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
    safesearch_enabled: bool = True


class RequestDecisionBody(BaseModel):
    decision: str  # "approved" | "rejected"
    extra_minutes: int = 0
    note: str | None = None


@app.get("/health")
def health_check():
    return {
        "status": "ok",
        "service": "OGK-Server",
        "db": "wal",
        "server_time_utc": utcnow().isoformat(),
    }


@app.post("/enroll-codes", status_code=201)
def create_enroll_code(payload: CreateEnrollCodeRequest, db: Session = Depends(get_db)):
    child = db.query(models.Child).filter(models.Child.id == payload.child_id).first()
    if not child:
        raise HTTPException(status_code=404, detail="Child not found")

    code = generate_enroll_code(8)
    expires_at = utcnow() + timedelta(minutes=10)
    record = models.EnrollCode(code=code, child_id=child.id, expires_at=expires_at, used=False)
    db.add(record)
    db.commit()
    db.refresh(record)

    return {
        "enroll_code": record.code,
        "child_id": child.id,
        "child_name": child.name,
        "expires_at": record.expires_at.isoformat(),
    }


@app.post("/enroll")
def enroll_device(payload: EnrollRequest, db: Session = Depends(get_db)):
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
        signature="dev_sig_v1",
    )
    code_row.used = True

    db.add(device)
    db.add(policy)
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
    latest_policy_version = policy.policy_version if policy else 1

    db.commit()
    return {
        "device_id": device.id,
        "server_time_utc": now.isoformat(),
        "latest_policy_version": latest_policy_version,
        "need_sync": payload.policy_version < latest_policy_version,
        "is_idle": payload.is_idle,
        "pending_commands": [],
    }


@app.post("/agent/shutdown")
def agent_graceful_shutdown(
    payload: ShutdownRequest,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
):
    device = verify_device_token(db, payload.device_id, credentials)
    now = utcnow()
    device.agent_status = "offline"
    device.last_seen = now

    row = models.EventLog(
        device_id=device.id,
        idempotency_key=f"shutdown_{device.id}_{int(now.timestamp())}",
        event_type="agent_graceful_shutdown",
        target=device.hostname,
        detail_json=json.dumps({"reason": "Tắt máy hoặc dừng hệ thống bình thường"}),
        occurred_at=now,
    )
    db.add(row)
    db.commit()
    return {"status": "ok", "agent_status": "offline"}


@app.get("/policy/{device_id}")
def get_policy(device_id: str, db: Session = Depends(get_db)):
    policy = db.query(models.Policy).filter(models.Policy.device_id == device_id).first()
    if not policy:
        raise HTTPException(status_code=404, detail="Policy not found")

    return {
        "device_id": policy.device_id,
        "policy_version": policy.policy_version,
        "daily_limit_minutes": policy.daily_limit_minutes,
        "schedule_7x48": json.loads(policy.schedule_7x48_json or "{}"),
        "blocked_domains": json.loads(policy.blocked_domains_json or "[]"),
        "blocked_apps": json.loads(policy.blocked_apps_json or "[]"),
        "safesearch_enabled": policy.safesearch_enabled,
        "signature": policy.signature,
    }


@app.post("/events")
def ingest_events(
    payload: EventsBatchRequest,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
):
    verify_device_token(db, payload.device_id, credentials)

    accepted = 0
    deduplicated = 0

    for item in payload.events:
        exists = (
            db.query(models.EventLog)
            .filter(models.EventLog.idempotency_key == item.idempotency_key)
            .first()
        )
        if exists:
            deduplicated += 1
            continue

        row = models.EventLog(
            device_id=payload.device_id,
            idempotency_key=item.idempotency_key,
            event_type=item.event_type,
            target=item.target,
            detail_json=json.dumps(item.detail),
            occurred_at=item.occurred_at,
        )
        db.add(row)
        accepted += 1

    db.commit()
    return {"accepted": accepted, "deduplicated": deduplicated}


@app.post("/requests", status_code=201)
def create_access_request(
    payload: AccessRequestCreate,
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
    db.commit()
    db.refresh(req)
    return {"id": req.id, "status": req.status}


@app.get("/requests")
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


@app.get("/devices")
def list_devices(parent_email: str | None = None, db: Session = Depends(get_db)):
    query = db.query(models.Device)
    if parent_email:
        clean_email = parent_email.strip().lower()
        parent = db.query(models.Parent).filter(models.Parent.email == clean_email).first()
        if not parent:
            return []
        child_ids = [
            c.id for c in db.query(models.Child).filter(models.Child.parent_id == parent.id).all()
        ]
        if not child_ids:
            return []
        query = query.filter(models.Device.child_id.in_(child_ids))

    rows = query.order_by(models.Device.last_seen.desc()).all()
    return [
        {
            "device_id": d.id,
            "child_id": d.child_id,
            "hostname": d.hostname,
            "os_version": d.os_version,
            "agent_version": d.agent_version,
            "current_policy_version": d.current_policy_version,
            "agent_status": d.agent_status,
            "uptime_sec": d.uptime_sec,
            "last_seen": d.last_seen.isoformat() if d.last_seen else None,
        }
        for d in rows
    ]


@app.get("/events")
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
    return [
        {
            "child_id": c.id,
            "parent_id": c.parent_id,
            "name": c.name,
        }
        for c in rows
    ]


@app.put("/policy/{device_id}")
def update_policy(device_id: str, payload: PolicyUpdateRequest, db: Session = Depends(get_db)):
    policy = db.query(models.Policy).filter(models.Policy.device_id == device_id).first()
    if not policy:
        raise HTTPException(status_code=404, detail="Policy not found")

    next_version = policy.policy_version + 1
    clean_domains = [d.strip().lower() for d in payload.blocked_domains if d.strip()]
    clean_apps = [a.strip() for a in payload.blocked_apps if a.strip()]

    policy.policy_version = next_version
    policy.daily_limit_minutes = payload.daily_limit_minutes
    policy.schedule_7x48_json = json.dumps(payload.schedule_7x48)
    policy.blocked_domains_json = json.dumps(clean_domains)
    policy.blocked_apps_json = json.dumps(clean_apps)
    policy.safesearch_enabled = payload.safesearch_enabled
    policy.signature = sign_policy_payload(device_id, next_version, payload.daily_limit_minutes, clean_domains)
    policy.updated_at = utcnow()

    audit = models.AuditLog(
        actor="parent1",
        action="update_policy",
        target=device_id,
        detail_json=json.dumps({"policy_version": next_version, "daily_limit_minutes": payload.daily_limit_minutes}),
    )
    db.add(audit)
    db.commit()
    db.refresh(policy)

    return {
        "device_id": policy.device_id,
        "policy_version": policy.policy_version,
        "daily_limit_minutes": policy.daily_limit_minutes,
        "schedule_7x48": json.loads(policy.schedule_7x48_json or "{}"),
        "blocked_domains": json.loads(policy.blocked_domains_json or "[]"),
        "blocked_apps": json.loads(policy.blocked_apps_json or "[]"),
        "safesearch_enabled": policy.safesearch_enabled,
        "signature": policy.signature,
    }


@app.post("/requests/{request_id}/decision")
def decide_access_request(request_id: int, payload: RequestDecisionBody, db: Session = Depends(get_db)):
    if payload.decision not in ("approved", "rejected"):
        raise HTTPException(status_code=400, detail="Decision must be 'approved' or 'rejected'")

    req = db.query(models.AccessRequest).filter(models.AccessRequest.id == request_id).first()
    if not req:
        raise HTTPException(status_code=404, detail="Request not found")

    now = utcnow()
    req.status = payload.decision
    req.extra_minutes = payload.extra_minutes if (payload.decision == "approved" and req.request_type == "extend_time") else 0
    req.decision_note = payload.note
    req.decided_at = now

    if payload.decision == "approved":
        policy = db.query(models.Policy).filter(models.Policy.device_id == req.device_id).first()
        if policy:
            domains = json.loads(policy.blocked_domains_json or "[]")
            apps = json.loads(policy.blocked_apps_json or "[]")
            changed = False

            if req.request_type == "extend_time" and payload.extra_minutes > 0:
                policy.daily_limit_minutes += payload.extra_minutes
                changed = True
            elif req.request_type == "unblock_target" and req.target:
                target_clean = req.target.strip().lower()
                target_no_www = target_clean[4:] if target_clean.startswith("www.") else target_clean
                new_domains = [
                    d for d in domains
                    if d.strip().lower() not in (target_clean, target_no_www, f"www.{target_no_www}")
                ]
                new_apps = [
                    a for a in apps
                    if a.strip().lower() not in (target_clean, f"{target_clean}.exe")
                ]
                if len(new_domains) != len(domains) or len(new_apps) != len(apps):
                    domains = new_domains
                    apps = new_apps
                    policy.blocked_domains_json = json.dumps(domains)
                    policy.blocked_apps_json = json.dumps(apps)
                    changed = True

            if changed:
                next_version = policy.policy_version + 1
                policy.policy_version = next_version
                policy.signature = sign_policy_payload(req.device_id, next_version, policy.daily_limit_minutes, domains)
                policy.updated_at = now

    audit = models.AuditLog(
        actor="parent1",
        action=f"request_{payload.decision}",
        target=str(request_id),
        detail_json=json.dumps({
            "device_id": req.device_id,
            "request_type": req.request_type,
            "target": req.target,
            "extra_minutes": req.extra_minutes,
            "note": payload.note,
        }),
    )
    db.add(audit)
    db.commit()
    db.refresh(req)

    return {
        "id": req.id,
        "status": req.status,
        "extra_minutes": req.extra_minutes,
        "decision_note": req.decision_note,
    }


class RegisterParentRequest(BaseModel):
    email: str
    password_hash: str
    child_name: str


@app.post("/auth/register-parent", status_code=201)
def register_parent_and_child(payload: RegisterParentRequest, db: Session = Depends(get_db)):
    clean_email = payload.email.strip().lower()
    clean_child_name = payload.child_name.strip()
    if not clean_email or not clean_child_name:
        raise HTTPException(status_code=400, detail="Email and child_name are required")

    parent = db.query(models.Parent).filter(models.Parent.email == clean_email).first()
    if not parent:
        base_username = clean_email.split("@")[0][:40] or "parent"
        candidate_username = base_username
        suffix = 1
        while db.query(models.Parent).filter(models.Parent.username == candidate_username).first():
            suffix += 1
            candidate_username = f"{base_username[:35]}_{suffix}"

        parent = models.Parent(
            username=candidate_username,
            email=clean_email,
            password_hash=payload.password_hash,
        )
        db.add(parent)
        db.commit()
        db.refresh(parent)

    child = models.Child(parent_id=parent.id, name=clean_child_name)
    db.add(child)
    db.commit()
    db.refresh(child)

    return {
        "parent_id": parent.id,
        "email": parent.email,
        "child_id": child.id,
        "child_name": child.name,
    }