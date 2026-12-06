from fastapi import FastAPI
from datetime import datetime, timezone
from server.database import engine, Base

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
        "blocked_domains": DEFAULT_BLOCKED_DOMAINS,
        "server_time_utc": datetime.now(timezone.utc).isoformat(),
    }