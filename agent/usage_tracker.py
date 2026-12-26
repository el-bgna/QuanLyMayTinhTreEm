IGNORED_APPS = {
    "lockapp.exe", "logonui.exe", "searchhost.exe", "shellexperiencehost.exe",
    "startmenuexperiencehost.exe",
}
FLUSH_SEC = 60


class UsageTracker:
    def __init__(self, emit, flush_sec: int = FLUSH_SEC):
        self.emit = emit
        self.flush_sec = flush_sec
        self.current: str = ""
        self.pending: int = 0

    def update(self, app: str, elapsed: int) -> None:
        name: str = (app or "").strip().lower()
        if name in IGNORED_APPS:
            name = ""
        same_app: bool = name == self.current
        if same_app:
            if not name:
                return
            self.pending += elapsed
            if self.pending >= self.flush_sec:
                self.flush()
            return
        self.flush()
        self.current = name
        if name:
            self.emit("app_start", name, 0)

    def flush(self) -> None:
        if self.current and self.pending > 0:
            self.emit("app_stop", self.current, self.pending)
        self.pending = 0
