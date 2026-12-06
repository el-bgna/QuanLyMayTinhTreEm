from fastapi import FastAPI
from datetime import datetime, timezone
from server.database import engine, Base
import json
from pathlib import Path
from pydantic import BaseModel


# Khởi tạo file database khi server chạy
Base.metadata.create_all(bind=engine)

app = FastAPI(
    title="OGK-Server API",
    description="Hệ thống hỗ trợ quản lý sử dụng máy tính của trẻ em - Minh bạch & Đồng hành",
    version="0.1.0",
)

CURRENT_POLICY_VERSION = 2
DEFAULT_BLOCKED_DOMAINS = [
    "roblox.com",
    "example.com",
]
DEFAULT_BLOCKED_PROCESSES: list[str] = []
DEFAULT_TIME_POLICY = {
    "daily_limit_minutes": 120,
    "warning_minutes": 10,
    "allowed_start": "07:00",
    "allowed_end": "21:30",
    "blocked_start": None,
    "blocked_end": None,
}


@app.get("/health")
def health_check():
    return {
        "status": "ok",
        "service": "OGK-Server",
        "server_time_utc": datetime.now(timezone.utc).isoformat(),
    }


@app.post("/heartbeat")
def device_heartbeat(device_id: str, policy_version: int = 1):
    # Mô phỏng nhịp tim 60s giữa Agent và Server (Mục 4.3)
    latest_policy_version = CURRENT_POLICY_VERSION
    return {
        "device_id": device_id,
        "server_time_utc": datetime.now(timezone.utc).isoformat(),
        "latest_policy_version": latest_policy_version,
        "need_sync": policy_version < latest_policy_version,
        "pending_commands": [],
    }


@app.get("/policy")
def get_policy(device_id: str | None = None):
    return {
        "device_id": device_id,
        "policy_version": CURRENT_POLICY_VERSION,
        "blocked_domains": _normalize_str_list(DEFAULT_BLOCKED_DOMAINS),
        "blocked_processes": _normalize_str_list(DEFAULT_BLOCKED_PROCESSES),
        "time_policy": DEFAULT_TIME_POLICY,
        "server_time_utc": datetime.now(timezone.utc).isoformat(),
    }

RUNTIME_POLICY_PATH = Path(__file__).resolve().parent / "runtime_policy.json"


class PolicyUpdatePayload(BaseModel):
    blocked_processes: list[str] | None = None
    blocked_domains: list[str] | None = None
    time_policy: dict | None = None
    bump_version: bool = True


def _normalize_str_list(items: list[str] | None) -> list[str]:
    if not items:
        return []
    result: list[str] = []
    seen: set[str] = set()
    for raw in items:
        val = str(raw or "").strip().lower()
        if val and val not in seen:
            seen.add(val)
            result.append(val)
    return result


def _save_runtime_policy() -> None:
    payload = {
        "policy_version": CURRENT_POLICY_VERSION,
        "blocked_domains": DEFAULT_BLOCKED_DOMAINS,
        "blocked_processes": DEFAULT_BLOCKED_PROCESSES,
        "time_policy": DEFAULT_TIME_POLICY,
    }
    RUNTIME_POLICY_PATH.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


def _load_runtime_policy_on_startup() -> None:
    global CURRENT_POLICY_VERSION, DEFAULT_BLOCKED_DOMAINS, DEFAULT_BLOCKED_PROCESSES, DEFAULT_TIME_POLICY
    if not RUNTIME_POLICY_PATH.exists():
        return
    try:
        data = json.loads(RUNTIME_POLICY_PATH.read_text(encoding="utf-8"))
    except Exception:
        return

    if not isinstance(data, dict):
        return
    if isinstance(data.get("policy_version"), int):
        CURRENT_POLICY_VERSION = data["policy_version"]
    if "blocked_domains" in data:
        DEFAULT_BLOCKED_DOMAINS = _normalize_str_list(data.get("blocked_domains"))
    if "blocked_processes" in data:
        DEFAULT_BLOCKED_PROCESSES = _normalize_str_list(data.get("blocked_processes"))
    if isinstance(data.get("time_policy"), dict):
        DEFAULT_TIME_POLICY = {**DEFAULT_TIME_POLICY, **data["time_policy"]}


_load_runtime_policy_on_startup()


@app.post("/policy")
def update_policy_endpoint(payload: PolicyUpdatePayload):
    global CURRENT_POLICY_VERSION, DEFAULT_BLOCKED_DOMAINS, DEFAULT_BLOCKED_PROCESSES, DEFAULT_TIME_POLICY

    changed = False

    if payload.blocked_processes is not None:
        new_procs = _normalize_str_list(payload.blocked_processes)
        if new_procs != _normalize_str_list(DEFAULT_BLOCKED_PROCESSES):
            DEFAULT_BLOCKED_PROCESSES = new_procs
            changed = True

    if payload.blocked_domains is not None:
        new_domains = _normalize_str_list(payload.blocked_domains)
        if new_domains != _normalize_str_list(DEFAULT_BLOCKED_DOMAINS):
            DEFAULT_BLOCKED_DOMAINS = new_domains
            changed = True

    if isinstance(payload.time_policy, dict):
        merged_time = {**DEFAULT_TIME_POLICY, **payload.time_policy}
        if merged_time != DEFAULT_TIME_POLICY:
            DEFAULT_TIME_POLICY = merged_time
            changed = True

    if payload.bump_version and changed:
        CURRENT_POLICY_VERSION += 1

    _save_runtime_policy()
    return get_policy()