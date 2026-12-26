from datetime import datetime, timezone
from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import relationship
from server.crypto import Encrypted
from server.database import Base


def utcnow():
    return datetime.now(timezone.utc)


class Parent(Base):
    __tablename__ = "parents"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(64), unique=True, nullable=False)
    email = Column(String(128), unique=True, index=True, nullable=True)
    password_hash = Column(String(255), nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow)

    children = relationship("Child", back_populates="parent")


class Child(Base):
    __tablename__ = "children"

    id = Column(Integer, primary_key=True, index=True)
    parent_id = Column(Integer, ForeignKey("parents.id"), nullable=False)
    name = Column(Encrypted("children.name"), nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow)

    parent = relationship("Parent", back_populates="children")
    devices = relationship("Device", back_populates="child")


class ChildGuardian(Base):
    """Phụ huynh được liên kết thêm. Phụ huynh chính vẫn là Child.parent_id."""

    __tablename__ = "child_guardians"
    __table_args__ = (UniqueConstraint("child_id", "parent_id"),)

    id = Column(Integer, primary_key=True, index=True)
    child_id = Column(Integer, ForeignKey("children.id"), nullable=False)
    parent_id = Column(Integer, ForeignKey("parents.id"), nullable=False)
    status = Column(String(20), default="pending", nullable=False)  # pending | approved
    created_at = Column(DateTime(timezone=True), default=utcnow)


class EnrollCode(Base):
    __tablename__ = "enroll_codes"

    id = Column(Integer, primary_key=True, index=True)
    code = Column(String(8), unique=True, index=True, nullable=False)
    child_id = Column(Integer, ForeignKey("children.id"), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    used = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), default=utcnow)


class Device(Base):
    __tablename__ = "devices"

    id = Column(String(36), primary_key=True, index=True)
    child_id = Column(Integer, ForeignKey("children.id"), nullable=False)
    hostname = Column(Encrypted("devices.hostname"), nullable=False)
    os_version = Column(String(128), nullable=True)
    agent_version = Column(String(32), nullable=True)
    device_token = Column(String(128), unique=True, nullable=False)
    wipe_pending_nonce = Column(String(64), nullable=True)
    access_expires_at = Column(DateTime(timezone=True), nullable=True)
    refresh_hash = Column(String(64), nullable=True)
    prev_refresh_hash = Column(String(64), nullable=True)
    refresh_expires_at = Column(DateTime(timezone=True), nullable=True)
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    policy_key = Column(Encrypted("devices.policy_key"), nullable=True)
    child_is_admin = Column(Boolean, nullable=True)
    fingerprint = Column(String(64), nullable=True)
    current_policy_version = Column(Integer, default=0)
    agent_status = Column(String(32), default="offline")
    uptime_sec = Column(Integer, default=0)
    last_seen = Column(DateTime(timezone=True), default=utcnow)
    created_at = Column(DateTime(timezone=True), default=utcnow)

    child = relationship("Child", back_populates="devices")
    policy = relationship("Policy", back_populates="device", uselist=False)

    force_locked = Column(Boolean, default=False, nullable=False)
    bonus_until = Column(DateTime(timezone=True), nullable=True)


class Policy(Base):
    __tablename__ = "policies"

    id = Column(Integer, primary_key=True, index=True)
    device_id = Column(String(36), ForeignKey("devices.id"), unique=True, nullable=False)
    policy_version = Column(Integer, default=1, nullable=False)
    daily_limit_minutes = Column(Integer, default=120, nullable=False)
    schedule_7x48_json = Column(Encrypted("policies.schedule_7x48_json"), default="{}", nullable=False)
    blocked_domains_json = Column(Text, default="[]", nullable=False)
    blocked_apps_json = Column(Text, default="[]", nullable=False)
    safesearch_enabled = Column(Boolean, default=True, nullable=False)
    category_block_enabled = Column(Boolean, default=True, nullable=False)
    signature = Column(String(128), default="unsigned", nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    device = relationship("Device", back_populates="policy")


class EventLog(Base):
    __tablename__ = "event_logs"

    id = Column(Integer, primary_key=True, index=True)
    idempotency_key = Column(String(128), unique=True, index=True, nullable=False)
    occurred_at = Column("ts", DateTime(timezone=True), nullable=False)
    device_id = Column(String(36), ForeignKey("devices.id"), index=True, nullable=False)
    child_id = Column(Integer, ForeignKey("children.id"), nullable=False)
    event_type = Column("type", String(32), nullable=False)
    target = Column("subject", Encrypted("event_logs.target"), nullable=True)
    duration_sec = Column(Integer, default=0, nullable=False)
    policy_id = Column(String(16), default="1", nullable=False)


class AccessRequest(Base):
    __tablename__ = "access_requests"

    id = Column(Integer, primary_key=True, index=True)
    device_id = Column(String(36), ForeignKey("devices.id"), index=True, nullable=False)
    request_type = Column(String(32), nullable=False)
    target = Column(Encrypted("access_requests.target"), nullable=False)
    reason = Column(Encrypted("access_requests.reason"), nullable=True)
    status = Column(String(20), default="pending", nullable=False)
    extra_minutes = Column(Integer, default=0)
    decision_note = Column(Encrypted("access_requests.decision_note"), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow)
    decided_at = Column(DateTime(timezone=True), nullable=True)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    actor = Column(String(64), nullable=False)
    action = Column(String(64), nullable=False)
    target = Column(String(128), nullable=True)
    detail_json = Column(Encrypted("audit_logs.detail_json"), default="{}", nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow)