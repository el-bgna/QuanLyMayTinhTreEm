"""Mo tray_ui.py trong phien dang dang nhap va mo lai khi tray bi tat/crash."""
import os
from pathlib import Path
import subprocess
import sys
import threading
import time

BASE_DIR = Path(__file__).resolve().parent
TRAY_SCRIPT = BASE_DIR / "tray_ui.py"
<<<<<<< HEAD
=======
MAX_FAILED_LAUNCHES = 5  # khoảng 5 phút mở lại liên tục mà biểu tượng không hiện
>>>>>>> final_final


def find_pythonw() -> str:
    # Khi chay dang service, sys.executable la pythonservice.exe nen phai tu tim pythonw.exe
    for root in (Path(sys.exec_prefix), Path(sys.exec_prefix) / "Scripts",
                 Path(sys.base_prefix), Path(sys.executable).parent):
        exe = root / "pythonw.exe"
        if exe.exists():
            return str(exe)
    raise FileNotFoundError("Khong tim thay pythonw.exe")


def launch_tray(service_mode: bool, session_id: int | None) -> None:
    exe = find_pythonw()
    if not service_mode:
        subprocess.Popen([exe, str(TRAY_SCRIPT)], cwd=str(BASE_DIR))
        return

    # Service chay o Session 0 (khong co man hinh): phai tao tien trinh bang token cua nguoi dung
    import win32con
    import win32process
    import win32profile
    import win32ts

    token = win32ts.WTSQueryUserToken(session_id)
    env = win32profile.CreateEnvironmentBlock(token, False)
    startup = win32process.STARTUPINFO()
    startup.lpDesktop = "winsta0\\default"
    win32process.CreateProcessAsUser(
        token, exe, f'"{exe}" "{TRAY_SCRIPT}"', None, None, False,
        win32con.CREATE_UNICODE_ENVIRONMENT, env, str(BASE_DIR), startup,
    )


def start_tray_watchdog(state_ref: dict, stop_event: threading.Event, service_mode: bool,
<<<<<<< HEAD
                        get_session_id, has_user, log, stale_sec: float = 10) -> None:
    """Tray gui /user-activity moi 3 giay; khong thay tin hieu thi mo tray."""
=======
                        get_session_id, has_user, log, stale_sec: float = 10, on_unavailable=None) -> None:
    """Tray bao /user-activity moi 3 giay; khong thay bieu tuong thi mo tray.

    Mo MAX_FAILED_LAUNCHES lan lien tiep ma bieu tuong van khong hien thi goi on_unavailable.
    """
>>>>>>> final_final
    if os.name != "nt":
        return

    def _worker() -> None:
        delay = 10.0
<<<<<<< HEAD
=======
        failed = 0
>>>>>>> final_final
        stop_event.wait(8)  # cho tray dang chay (neu co) kip bao ve
        while not stop_event.is_set():
            try:
                session_id = get_session_id() if service_mode else None
<<<<<<< HEAD
                report = state_ref.get("tray_idle")
                alive = bool(
                    report
                    and time.monotonic() - report[2] <= stale_sec
                    and (session_id is None or report[1] == session_id)
                )
                if alive:
                    delay = 10.0
                elif not service_mode or has_user():
=======
                report = state_ref.get("tray_icon")
                alive = bool(
                    report
                    and time.monotonic() - report[1] <= stale_sec
                    and (session_id is None or report[0] == session_id)
                )
                if alive:
                    delay = 10.0
                    failed = 0
                elif not service_mode or has_user():
                    if failed >= MAX_FAILED_LAUNCHES and on_unavailable is not None:
                        on_unavailable()
                        return
                    failed += 1
>>>>>>> final_final
                    log("[agent] Tray chua chay, dang mo tray_ui.py")
                    launch_tray(service_mode, session_id)
                    stop_event.wait(delay)
                    delay = min(delay * 2, 300.0)  # tray crash lien tuc thi gian dan
                    continue
            except Exception as exc:
                log(f"[agent] Khong mo duoc tray: {exc}")
<<<<<<< HEAD
=======
                if failed >= MAX_FAILED_LAUNCHES and on_unavailable is not None:
                    on_unavailable()
                    return
>>>>>>> final_final
                stop_event.wait(delay)
                delay = min(delay * 2, 300.0)
                continue
            stop_event.wait(5)

    threading.Thread(target=_worker, daemon=True).start()
