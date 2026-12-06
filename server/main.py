from datetime import datetime, timedelta, timezone
import json
import secrets
import string
import uuid

from fastapi import Depends, FastAPI, HTTPException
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


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def generate_enroll_code(length: int = 8) -> str:
    alphabet = string.ascii_uppercase + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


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

        child = db.query(models.Child).filter(models.Child.parent_id == parent.id).first()
        if not child:
            child = models.Child(parent_id=parent.id, name="Bé Minh")
            db.add(child)
            db.commit()
            db.refresh(child)
    finally:
        db.close()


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
def device_heartbeat(payload: HeartbeatRequest, db: Session = Depends(get_db)):
    device = db.query(models.Device).filter(models.Device.id == payload.device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")

    now = utcnow()
    device.last_seen = now
    device.uptime_sec = payload.uptime_sec
    device.agent_status = payload.agent_status
    device.current_policy_version = payload.policy_version

    policy = db.query(models.Policy).filter(models.Policy.device_id == device.id).first()
    latest_policy_version = policy.policy_version if policy else 1

    db.commit()
    return {
        "device_id": device.id,
        "server_time_utc": now.isoformat(),
        "latest_policy_version": latest_policy_version,
        "need_sync": payload.policy_version < latest_policy_version,
        "pending_commands": [],
    }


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
def ingest_events(payload: EventsBatchRequest, db: Session = Depends(get_db)):
    device = db.query(models.Device).filter(models.Device.id == payload.device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")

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
def create_access_request(payload: AccessRequestCreate, db: Session = Depends(get_db)):
    device = db.query(models.Device).filter(models.Device.id == payload.device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")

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