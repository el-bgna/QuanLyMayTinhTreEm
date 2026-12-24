<<<<<<< HEAD
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker, declarative_base

SQLALCHEMY_DATABASE_URL = "sqlite:///./server/ogk_server.db"
=======
import os
from pathlib import Path

from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker, declarative_base

# Đường dẫn tuyệt đối: chạy từ thư mục nào cũng dùng đúng một database
SQLALCHEMY_DATABASE_URL = os.getenv("OGK_DB_URL") or f"sqlite:///{(Path(__file__).resolve().parent / 'ogk_server.db').as_posix()}"
>>>>>>> them-enroll-code-and-fix-agent

engine = create_engine(
    SQLALCHEMY_DATABASE_URL,
    connect_args={"check_same_thread": False},
)

# Bật chế độ WAL theo đúng yêu cầu kiến trúc server trong đồ án
@event.listens_for(engine, "connect")
def set_sqlite_pragma(dbapi_connection, connection_record):
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA journal_mode=WAL;")
    cursor.execute("PRAGMA synchronous=NORMAL;")
    cursor.close()

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()