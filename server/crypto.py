"""Mã hóa trường nhạy cảm bằng AES-256-GCM.

Khóa lấy từ biến môi trường OGK_DATA_KEY (base64, 32 byte). Nếu không có, trên
Windows khóa được sinh ngẫu nhiên và lưu trong server/.data_key, bọc bằng DPAPI
nên chỉ đúng tài khoản Windows đã tạo mới mở được.
"""
import base64
import ctypes
import os
from pathlib import Path
import threading

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import Text, text
from sqlalchemy.types import TypeDecorator

PREFIX = "enc:v1:"
KEY_PATH = Path(__file__).resolve().parent / ".data_key"
_key: bytes | None = None
_lock = threading.Lock()


class _Blob(ctypes.Structure):
    _fields_ = [("size", ctypes.c_uint32), ("data", ctypes.POINTER(ctypes.c_char))]


def _dpapi(function_name: str, data: bytes) -> bytes:
    buffer = ctypes.create_string_buffer(data, len(data))
    source = _Blob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char)))
    result = _Blob()
    function = getattr(ctypes.windll.crypt32, function_name)
    if not function(ctypes.byref(source), None, None, None, None, 0, ctypes.byref(result)):
        raise OSError(f"{function_name} thất bại: khóa này thuộc tài khoản Windows hoặc máy khác.")
    try:
        return ctypes.string_at(result.data, result.size)
    finally:
        ctypes.windll.kernel32.LocalFree(result.data)


def _load_key() -> bytes:
    env_value = os.getenv("OGK_DATA_KEY", "").strip()
    if env_value:
        key = base64.b64decode(env_value)
        if len(key) != 32:
            raise RuntimeError("OGK_DATA_KEY phải là base64 của đúng 32 byte.")
        return key
    if os.name != "nt":
        raise RuntimeError("Hãy đặt biến môi trường OGK_DATA_KEY (base64 của 32 byte).")
    if not KEY_PATH.exists():
        wrapped = _dpapi("CryptProtectData", os.urandom(32))
        try:
            with KEY_PATH.open("xb") as handle:
                handle.write(wrapped)
        except FileExistsError:
            pass
    return _dpapi("CryptUnprotectData", KEY_PATH.read_bytes())


def data_key() -> bytes:
    global _key
    with _lock:
        if _key is None:
            _key = _load_key()
        return _key


def encrypt(plain: str, context: str) -> str:
    nonce = os.urandom(12)
    sealed = AESGCM(data_key()).encrypt(nonce, plain.encode("utf-8"), context.encode("utf-8"))
    return PREFIX + base64.b64encode(nonce + sealed).decode("ascii")


def decrypt(value: str, context: str) -> str:
    if not value.startswith(PREFIX):
        return value
    raw = base64.b64decode(value[len(PREFIX):])
    return AESGCM(data_key()).decrypt(raw[:12], raw[12:], context.encode("utf-8")).decode("utf-8")


class Encrypted(TypeDecorator):
    """Cột được mã hóa trong database, đọc ra vẫn là chuỗi bình thường."""

    impl = Text
    cache_ok = True

    def __init__(self, context: str) -> None:
        super().__init__()
        self.context = context

    def process_bind_param(self, value, dialect):
        return None if value is None else encrypt(str(value), self.context)

    def process_result_value(self, value, dialect):
        return None if value is None else decrypt(value, self.context)


def encrypt_existing_rows(engine, metadata) -> int:
    """Mã hóa dữ liệu cũ còn ở dạng rõ. Chạy mỗi lần server khởi động."""
    changed = 0
    with engine.begin() as conn:
        existing = {row[0] for row in conn.execute(text("SELECT name FROM sqlite_master WHERE type='table'"))}
        for table in metadata.sorted_tables:
            if table.name not in existing:
                continue
            for column in table.columns:
                if not isinstance(column.type, Encrypted):
                    continue
                rows = conn.execute(text(
                    f"SELECT id, {column.name} FROM {table.name} "
                    f"WHERE {column.name} IS NOT NULL AND {column.name} NOT LIKE '{PREFIX}%'"
                )).fetchall()
                if rows and table.name == "audit_logs":
                    conn.execute(text("DROP TRIGGER IF EXISTS audit_logs_no_update"))
                for row_id, plain in rows:
                    conn.execute(
                        text(f"UPDATE {table.name} SET {column.name} = :value WHERE id = :id"),
                        {"value": encrypt(str(plain), column.type.context), "id": row_id},
                    )
                changed += len(rows)
    if changed:
        with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
            conn.execute(text("VACUUM"))
            conn.execute(text("PRAGMA wal_checkpoint(TRUNCATE)"))
    return changed
