import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException
from sqlalchemy.orm import Session

from server import models

ACCESS_SEC = 15 * 60
REFRESH_SEC = 30 * 24 * 3600


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def matches(stored: str | None, token: str) -> bool:
    return bool(stored) and hmac.compare_digest(stored, hash_token(token))


def issue_pair(device: models.Device) -> dict:
    now = datetime.now(timezone.utc)
    access = "atk_" + secrets.token_urlsafe(32)
    refresh = "rtk_" + secrets.token_urlsafe(48)
    device.device_token = hash_token(access)
    device.access_expires_at = now + timedelta(seconds=ACCESS_SEC)
    device.refresh_hash = hash_token(refresh)
    device.refresh_expires_at = now + timedelta(seconds=REFRESH_SEC)
    return {"access_token": access, "refresh_token": refresh, "expires_in": ACCESS_SEC}


def verify_access(db: Session, device_id: str, token: str | None) -> models.Device:
    device = db.query(models.Device).filter(models.Device.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    clean = (token or "").strip()
    valid: bool = (
        bool(clean)
        and device.revoked_at is None
        and device.access_expires_at is not None
        and as_utc(device.access_expires_at) > datetime.now(timezone.utc)
        and matches(device.device_token, clean)
    )
    if not valid:
        raise HTTPException(status_code=401, detail="Invalid device token")
    return device


def rotate(db: Session, device_id: str, refresh_token: str) -> dict:
    device = db.query(models.Device).filter(models.Device.id == device_id).first()
    usable: bool = (
        device is not None
        and device.revoked_at is None
        and device.refresh_expires_at is not None
        and as_utc(device.refresh_expires_at) > datetime.now(timezone.utc)
    )
    if not usable:
        raise HTTPException(status_code=401, detail="Invalid refresh token")
    is_current: bool = matches(device.refresh_hash, refresh_token)
    is_previous: bool = matches(device.prev_refresh_hash, refresh_token)
    if not (is_current or is_previous):
        raise HTTPException(status_code=401, detail="Invalid refresh token")
    device.prev_refresh_hash = hash_token(refresh_token)
    pair = issue_pair(device)
    db.commit()
    return pair
