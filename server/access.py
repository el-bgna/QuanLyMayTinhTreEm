from fastapi import HTTPException, Request
from sqlalchemy.orm import Session

from server import audit, models


def require_actor(request: Request, email: str) -> None:
    trusted: bool = audit.is_dashboard_request(request)
    if not trusted:
        raise HTTPException(status_code=403, detail="Forbidden")
    actor, _ = audit.resolve_identity(request)
    same_person: bool = actor.strip().lower() == email.strip().lower()
    if not same_person:
        raise HTTPException(status_code=403, detail="Forbidden")


def current_parent(request: Request, db: Session) -> models.Parent:
    trusted: bool = audit.is_dashboard_request(request)
    if not trusted:
        raise HTTPException(status_code=403, detail="Forbidden")
    email, _ = audit.resolve_identity(request)
    parent = db.query(models.Parent).filter(models.Parent.email == email.strip().lower()).first()
    if not parent:
        raise HTTPException(status_code=403, detail="Forbidden")
    return parent


def accessible_child_ids(db: Session, parent: models.Parent) -> list[int]:
    owned = db.query(models.Child.id).filter(models.Child.parent_id == parent.id).all()
    shared = (
        db.query(models.ChildGuardian.child_id)
        .filter(models.ChildGuardian.parent_id == parent.id, models.ChildGuardian.status == "approved")
        .all()
    )
    return sorted({row[0] for row in owned} | {row[0] for row in shared})


def owned_devices_query(db: Session, parent: models.Parent):
    return db.query(models.Device).filter(
        models.Device.child_id.in_(accessible_child_ids(db, parent)), models.Device.revoked_at.is_(None)
    )


def owned_device_ids(db: Session, parent: models.Parent) -> list[str]:
    return [device.id for device in owned_devices_query(db, parent).all()]


def owned_device(db: Session, parent: models.Parent, device_id: str) -> models.Device:
    device = owned_devices_query(db, parent).filter(models.Device.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    return device


def owned_child(db: Session, parent: models.Parent, child_id: int) -> models.Child:
    child = db.query(models.Child).filter(models.Child.id == child_id).first()
    allowed: bool = bool(child) and child.id in accessible_child_ids(db, parent)
    if not allowed:
        raise HTTPException(status_code=404, detail="Child not found")
    return child


def primary_child(db: Session, parent: models.Parent, child_id: int) -> models.Child:
    child = owned_child(db, parent, child_id)
    is_primary: bool = child.parent_id == parent.id
    if not is_primary:
        raise HTTPException(status_code=403, detail="Only the primary parent can do this")
    return child
