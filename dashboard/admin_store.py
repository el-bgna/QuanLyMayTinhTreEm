"""Tài khoản admin, lưu riêng (đã mã hóa). Admin chỉ quản lý tài khoản, không xem dữ liệu của trẻ."""
import json
import os
from pathlib import Path

from server import crypto

ADMIN_STORE_PATH = Path(os.getenv("OGK_ADMIN_STORE") or Path(__file__).resolve().parent / "admin_store.json")


def load_admins() -> dict[str, str]:
    if not ADMIN_STORE_PATH.exists():
        return {}
    return json.loads(crypto.decrypt(ADMIN_STORE_PATH.read_text(encoding="utf-8"), "admin_store"))


def save_admin(email: str, password_hash: str) -> None:
    admins = load_admins()
    admins[email] = password_hash
    ADMIN_STORE_PATH.write_text(crypto.encrypt(json.dumps(admins), "admin_store"), encoding="utf-8")
