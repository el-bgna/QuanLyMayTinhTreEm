from dashboard import dashboard_app
from server import main as server_main
from server import models
from server.database import SessionLocal

DEMO_EMAIL = "demo@ogk.test"
DEMO_PASSWORD = "PhuHuynhDemo#2026"
DEMO_CHILD = "Demo"


def ensure_demo_child(password_hash: str) -> int:
    db = SessionLocal()
    try:
        parent = server_main.find_parent(db, DEMO_EMAIL) or server_main.create_parent(db, DEMO_EMAIL, password_hash)
        child = db.query(models.Child).filter(models.Child.parent_id == parent.id).first()
        if not child:
            child = models.Child(parent_id=parent.id, name=DEMO_CHILD)
            db.add(child)
            db.commit()
            db.refresh(child)
        if child.name == "Bé Demo":
            child.name = DEMO_CHILD
            db.commit()
        return child.id
    finally:
        db.close()


def create_demo_account() -> None:
    password_hash = dashboard_app.hash_password(DEMO_PASSWORD)
    existing = dashboard_app.USERS.get(DEMO_EMAIL)
    if existing:
        account_id = existing["id"]
    else:
        account_id = max((int(user.get("id", 0)) for user in dashboard_app.USERS.values()), default=0) + 1
    dashboard_app.USERS[DEMO_EMAIL] = {
        "id": account_id,
        "email": DEMO_EMAIL,
        "password_hash": password_hash,
        "role": "parent",
        "child_name": DEMO_CHILD,
        "child_id": ensure_demo_child(password_hash),
    }
    dashboard_app.save_auth_store(dashboard_app.USERS, dashboard_app.SESSIONS)


def main() -> None:
    create_demo_account()
    print(f"Tài khoản demo: {DEMO_EMAIL} / {DEMO_PASSWORD}")


if __name__ == "__main__":
    main()
