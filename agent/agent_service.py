"""Chay agent duoi dang Windows Service (tai khoan LocalSystem).

Cai dat: chay install_service.bat. Log nam o agent.log cung thu muc.
"""
import sys
import threading
import traceback
from pathlib import Path

import servicemanager
import win32service
import win32serviceutil

BASE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE_DIR))
LOG_PATH = BASE_DIR / "agent.log"


class OGKAgentService(win32serviceutil.ServiceFramework):
    _svc_name_ = "OGKAgent"
    _svc_display_name_ = "OGK Parental Control Agent"
    _svc_description_ = "Thuc thi chinh sach cua phu huynh tren may nay."

    def __init__(self, args):
        super().__init__(args)
        self.stop_event = threading.Event()

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING, waitHint=30000)
        self.stop_event.set()

    SvcShutdown = SvcStop  # tat may: van khoi phuc DNS

    def SvcDoRun(self):
        if LOG_PATH.exists() and LOG_PATH.stat().st_size > 5_000_000:
            LOG_PATH.replace(LOG_PATH.with_suffix(".old.log"))
        log = open(LOG_PATH, "a", encoding="utf-8", buffering=1)
        sys.stdout = sys.stderr = log
        try:
            import agent

            if not agent.load_config().get("refresh_token"):
                raise RuntimeError("Chua ghep doi: chay install_service.bat de tao config.json")
            agent.SERVICE_MODE = True
            agent.main(["--interval", "3", "--capture-dns", "--no-popup"], self.stop_event)
        except BaseException:
            traceback.print_exc()
            servicemanager.LogErrorMsg(traceback.format_exc())
            raise


if __name__ == "__main__":
    win32serviceutil.HandleCommandLine(OGKAgentService)
