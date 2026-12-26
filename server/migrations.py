import json

from sqlalchemy import inspect, text

from server import crypto

SPEC_EVENT_TYPES = (
    "app_start", "app_stop", "domain_query", "blocked_app", "blocked_domain",
    "quota_warning", "locked", "unlock_request", "override_granted",
)

CREATE_EVENT_LOGS = """
CREATE TABLE event_logs_new (
    id INTEGER NOT NULL PRIMARY KEY,
    idempotency_key VARCHAR(128) NOT NULL,
    ts DATETIME NOT NULL,
    device_id VARCHAR(36) NOT NULL REFERENCES devices (id),
    child_id INTEGER NOT NULL REFERENCES children (id),
    type VARCHAR(32) NOT NULL,
    subject TEXT,
    duration_sec INTEGER NOT NULL DEFAULT 0,
    policy_id VARCHAR(16) NOT NULL DEFAULT '1'
)
"""


def _old_detail(value: str | None) -> dict:
    if not value:
        return {}
    detail = json.loads(crypto.decrypt(value, "event_logs.detail_json") or "{}")
    return detail if isinstance(detail, dict) else {}


def migrate_event_logs(engine) -> int:
    inspector = inspect(engine)
    if "event_logs" not in inspector.get_table_names():
        return 0
    columns: set[str] = {column["name"] for column in inspector.get_columns("event_logs")}
    old_schema: bool = "event_type" in columns
    if not old_schema:
        return 0
    moved: int = 0
    with engine.begin() as connection:
        connection.execute(text("DROP TABLE IF EXISTS event_logs_new"))
        connection.execute(text(CREATE_EVENT_LOGS))
        rows = connection.execute(text(
            "SELECT e.id, e.idempotency_key, e.occurred_at, e.device_id, d.child_id, e.event_type, e.target, e.detail_json "
            "FROM event_logs e JOIN devices d ON d.id = e.device_id"
        )).fetchall()
        for row in rows:
            if row.event_type not in SPEC_EVENT_TYPES:
                continue
            detail: dict = _old_detail(row.detail_json)
            connection.execute(
                text(
                    "INSERT INTO event_logs_new (id, idempotency_key, ts, device_id, child_id, type, subject, duration_sec, policy_id) "
                    "VALUES (:id, :key, :ts, :device_id, :child_id, :type, :subject, :duration_sec, :policy_id)"
                ),
                {
                    "id": row.id, "key": row.idempotency_key, "ts": row.occurred_at, "device_id": row.device_id,
                    "child_id": row.child_id, "type": row.event_type, "subject": row.target,
                    "duration_sec": int(detail.get("duration_sec", 0) or 0),
                    "policy_id": str(detail.get("policy_id", "1")),
                },
            )
            moved += 1
        connection.execute(text("DROP TABLE event_logs"))
        connection.execute(text("ALTER TABLE event_logs_new RENAME TO event_logs"))
        connection.execute(text("CREATE UNIQUE INDEX ix_event_logs_idempotency_key ON event_logs (idempotency_key)"))
        connection.execute(text("CREATE INDEX ix_event_logs_device_id ON event_logs (device_id)"))
        connection.execute(text("CREATE INDEX ix_event_logs_id ON event_logs (id)"))
    return moved
