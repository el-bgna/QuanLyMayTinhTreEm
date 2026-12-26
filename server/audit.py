from datetime import datetime, timezone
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
    "clock_tamper_detected": "Phát hiện chỉnh đồng hồ",
    "policy_tamper_rejected": "Từ chối chính sách bị sửa",
    "policy_rollback_rejected": "Từ chối chính sách phiên bản cũ",
    "command_acked": "Máy đã nhận lệnh",
    "request_created": "Bé gửi yêu cầu",
    "request_approved": "Duyệt yêu cầu của bé",
    "request_rejected": "Từ chối yêu cầu của bé",
    "delete_child_data": "Xóa lịch sử hoạt động",
    "agent_wipe_acked": "Máy của bé đã xóa dữ liệu",
    "create_enroll_code": "Tạo mã ghép đôi",
    "enroll_device": "Ghép đôi thiết bị mới",
    "revoke_device": "Gỡ thiết bị (thu hồi token)",
    "admin_account": "Admin thay đổi tài khoản",
    "register_parent": "Đăng ký tài khoản phụ huynh",
    "link_request": "Phụ huynh khác xin liên kết",
    "link_approved": "Đồng ý liên kết phụ huynh",
    "link_rejected": "Từ chối liên kết phụ huynh",
    "link_revoked": "Gỡ phụ huynh liên kết",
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
        "App được phép": ", ".join(saved.get("_allowed_apps", [])) or "trống",
        "Lý do chặn web": "; ".join(f"{k}: {v}" for k, v in sorted(reasons.get("domains", {}).items())) or "trống",
        "Lý do chặn app": "; ".join(f"{k}: {v}" for k, v in sorted(reasons.get("apps", {}).items())) or "trống",
        "SafeSearch": "bật" if policy.safesearch_enabled else "tắt",
        "Chặn theo phân loại (6-11)": "bật" if policy.category_block_enabled else "tắt",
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
