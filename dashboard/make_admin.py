"""Tạo hoặc đổi mật khẩu tài khoản admin:  python -m dashboard.make_admin"""
from getpass import getpass

from dashboard import dashboard_app
from dashboard.admin_store import save_admin


def main() -> None:
    email = input("Email admin: ").strip().lower()
    if "@" not in email or email in dashboard_app.USERS:
        raise SystemExit("Email không hợp lệ hoặc đang là tài khoản phụ huynh.")
    password = getpass("Mật khẩu (gõ sẽ không hiện): ")
    error = dashboard_app.validate_password_strength(password)
    if error:
        raise SystemExit(error)
    if getpass("Nhập lại mật khẩu: ") != password:
        raise SystemExit("Mật khẩu nhập lại không khớp.")
    save_admin(email, dashboard_app.hash_password(password))
    print("Đã tạo admin. Đăng nhập ở trang /login.")


if __name__ == "__main__":
    main()
