import json
import os
from pathlib import Path
import subprocess
import threading
import time
import traceback
import tkinter as tk
from tkinter import messagebox
import urllib.request
import uuid
import webbrowser

try:
    from PIL import Image, ImageDraw
    import pystray
except ImportError:
    # pythonw khong co console: ghi lai de biet thieu thu vien nao
    _log_dir = Path(os.getenv("LOCALAPPDATA") or Path.home()) / "OGK"
    _log_dir.mkdir(parents=True, exist_ok=True)
    with open(_log_dir / "tray.log", "a", encoding="utf-8") as _f:
        _f.write(f"--- {time.ctime()} ---\n{traceback.format_exc()}\n")
    raise

LOCAL_AGENT_API = "http://127.0.0.1:8765"
TRAY_INSTANCE = uuid.uuid4().hex


def local_token() -> str:
    """Doc moi lan goi vi service tao token moi khi khoi dong lai."""
    try:
        return (Path(__file__).resolve().parent / "local_token").read_text(encoding="ascii").strip()
    except OSError:
        return ""


def format_hms(sec: int) -> str:
    s = max(0, int(sec))
    h = s // 3600
    m = (s % 3600) // 60
    r = s % 60
    return f"{h:02d}:{m:02d}:{r:02d}"


def process_name(pid: int) -> str:
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    handle = kernel32.OpenProcess(0x1000, False, pid)
    if not handle:
        return ""
    try:
        buffer = ctypes.create_unicode_buffer(32768)
        size = wintypes.DWORD(len(buffer))
        found = kernel32.QueryFullProcessImageNameW(handle, 0, buffer, ctypes.byref(size))
        return os.path.basename(buffer.value).lower() if found else ""
    finally:
        kernel32.CloseHandle(handle)


def foreground_app() -> str:
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    user32.GetForegroundWindow.restype = wintypes.HWND
    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    callback_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    user32.EnumChildWindows.argtypes = [wintypes.HWND, callback_type, wintypes.LPARAM]
    window = user32.GetForegroundWindow()
    if not window:
        return ""
    pid = wintypes.DWORD()
    user32.GetWindowThreadProcessId(window, ctypes.byref(pid))
    name = process_name(pid.value)
    if name != "applicationframehost.exe":
        return name
    hosted: list[str] = []

    def collect_child(child, _param) -> bool:
        child_pid = wintypes.DWORD()
        user32.GetWindowThreadProcessId(child, ctypes.byref(child_pid))
        child_name = process_name(child_pid.value) if child_pid.value != pid.value else ""
        if child_name:
            hosted.append(child_name)
        return True

    user32.EnumChildWindows(window, callback_type(collect_child), 0)
    return hosted[0] if hosted else name


def report_activity_loop(icon_is_visible):
    """Gui thoi gian khong thao tac cho agent (service khong tu do duoc)."""
    import ctypes

    class LASTINPUTINFO(ctypes.Structure):
        _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint)]

    sid = ctypes.c_uint()
    ctypes.windll.kernel32.ProcessIdToSessionId(ctypes.windll.kernel32.GetCurrentProcessId(), ctypes.byref(sid))
    while True:
        try:
            info = LASTINPUTINFO(ctypes.sizeof(LASTINPUTINFO), 0)
            ctypes.windll.user32.GetLastInputInfo(ctypes.byref(info))
            idle = ((ctypes.windll.kernel32.GetTickCount() - info.dwTime) & 0xFFFFFFFF) / 1000.0
            req = urllib.request.Request(
                f"{LOCAL_AGENT_API}/user-activity",
                data=json.dumps({"idle_sec": idle, "session_id": sid.value, "icon_visible": icon_is_visible(), "app": foreground_app()}).encode("utf-8"),
                headers={"Content-Type": "application/json", "X-OGK-Token": local_token()},
            )
            urllib.request.urlopen(req, timeout=2).close()
        except Exception:
            pass
        time.sleep(3)


class ChildTrayApp:
    def __init__(self):
        self.data_lock = threading.Lock()
        self.device_id = ""
        self.status_data = {
            "remaining_seconds": 0,
            "used_seconds": 0,
            "remaining_minutes": 0,
            "used_minutes": 0,
            "daily_limit_minutes": 120,
            "is_online": False,
            "is_paused": False,
            "recent_usage": [],
        }
        self.seen_notification_ids: set[str] = set()
        self.open_popups: set[tuple[str, str]] = set()
        self.has_initial_sync = False
        self.running = True
        self.icon = None
        self.root = tk.Tk()
        self.root.withdraw()

        self.active_countdown_lbl = None
        self.active_sub_lbl = None
        self.active_win = None
        self.device_id_var = tk.StringVar(master=self.root, value="Đang chờ agent...")

    def copy_device_id(self):
        if not self.device_id:
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(self.device_id)
<<<<<<< HEAD
=======

    def icon_is_visible(self) -> bool:
        return bool(self.icon is not None and self.icon.visible)
>>>>>>> final_final

    def create_icon_image(self, color="#22c55e"):
        img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
        draw = ImageDraw.Draw(img)
        draw.ellipse((4, 4, 60, 60), fill=color, outline="#ffffff", width=3)
        draw.ellipse((20, 22, 26, 28), fill="#ffffff")
        draw.ellipse((38, 22, 44, 28), fill="#ffffff")
        draw.arc((20, 28, 44, 46), start=20, end=160, fill="#ffffff", width=3)
        return img

    def show_parent_notification(self, title: str, message: str):
        try:
            if self.icon and hasattr(self.icon, "notify"):
                self.icon.notify(message, title)
        except Exception:
            pass

        if os.name == "nt":
            self.show_topmost_popup(title, message)
        else:
            messagebox.showinfo(title, message)

    def show_topmost_popup(self, title: str, message: str):
        key: tuple[str, str] = (title, message)
        already_open: bool = key in self.open_popups
        if already_open:
            return
        self.open_popups.add(key)
        threading.Thread(target=self.run_popup, args=(title, message), daemon=True).start()

    def run_popup(self, title: str, message: str):
        import ctypes

        flags: int = 0x00000040 | 0x00001000 | 0x00010000 | 0x00040000
        try:
            ctypes.windll.user32.MessageBoxW(None, message, title, flags)
        finally:
            self.open_popups.discard((title, message))

    def fetch_local_status(self):
        while self.running:
            try:
                req = urllib.request.Request(f"{LOCAL_AGENT_API}/local-status", headers={"X-OGK-Tray": "1", "X-OGK-Token": local_token(), "X-OGK-Tray-Instance": TRAY_INSTANCE}, method="GET")
                with urllib.request.urlopen(req, timeout=2) as resp:
                    if resp.status == 200:
                        data = json.loads(resp.read().decode("utf-8"))
                        if "remaining_seconds" in data:
                            server_rem = int(data["remaining_seconds"])
                        elif "remaining_minutes" in data:
                            server_rem = int(data["remaining_minutes"]) * 60
                        else:
                            server_rem = None

                        if "used_seconds" in data:
                            server_used = int(data["used_seconds"])
                        elif "used_minutes" in data:
                            server_used = int(data["used_minutes"]) * 60
                        else:
                            server_used = None

                        new_id = str(data.get("device_id") or "")
                        if new_id and new_id != self.device_id:
                            self.device_id = new_id
                            if self.icon:
                                self.icon.update_menu()

                        with self.data_lock:
                            prev_limit = int(self.status_data.get("daily_limit_minutes", 120))
                            new_limit = int(data.get("daily_limit_minutes", prev_limit))
                            limit_changed = new_limit != prev_limit

                            if server_rem is not None:
                                cur_rem = int(self.status_data.get("remaining_seconds", 0))
                                if (
                                    not self.has_initial_sync
                                    or limit_changed
                                    or server_rem > cur_rem
                                    or abs(server_rem - cur_rem) > 3
                                ):
                                    self.status_data["remaining_seconds"] = max(0, server_rem)

                            if server_used is not None:
                                cur_used = int(self.status_data.get("used_seconds", 0))
                                if not self.has_initial_sync or abs(server_used - cur_used) > 3:
                                    self.status_data["used_seconds"] = max(0, server_used)

                            self.status_data["daily_limit_minutes"] = new_limit
                            self.status_data["remaining_minutes"] = self.status_data["remaining_seconds"] // 60
                            self.status_data["used_minutes"] = self.status_data["used_seconds"] // 60
                            self.status_data["is_online"] = bool(data.get("is_online", False))
                            self.status_data["is_paused"] = bool(data.get("is_paused", False))
                            self.status_data["recent_usage"] = data.get("recent_usage", [])
                            self.has_initial_sync = True

                        notifs: list[dict] = []
                        if isinstance(data.get("notifications"), list):
                            notifs.extend([n for n in data["notifications"] if isinstance(n, dict)])
                        if isinstance(data.get("notification"), dict):
                            notifs.append(data["notification"])

                        for notif in notifs:
                            msg = str(notif.get("message") or "").strip()
                            if not msg:
                                continue
                            nid = notif.get("id")
                            if nid is not None and str(nid) in self.seen_notification_ids:
                                continue
                            if nid is not None:
                                self.seen_notification_ids.add(str(nid))
                            title = str(notif.get("title") or "Phản hồi từ bố/mẹ")
                            self.root.after(
                                0,
                                lambda t=title, m=msg: self.show_parent_notification(t, m),
                            )
            except Exception:
                with self.data_lock:
                    self.status_data["is_online"] = False

            self.root.after(0, self.refresh_open_window_labels)
            self.update_tray_visuals()
            time.sleep(2)

    def tick_second(self):
        if not self.running:
            return

        with self.data_lock:
            online = bool(self.status_data.get("is_online", False))
            paused = bool(self.status_data.get("is_paused", False))
            rem_sec = int(self.status_data.get("remaining_seconds", 0))
            used_sec = int(self.status_data.get("used_seconds", 0))

            if online and not paused and rem_sec > 0:
                rem_sec -= 1
                used_sec += 1
                self.status_data["remaining_seconds"] = rem_sec
                self.status_data["used_seconds"] = used_sec
                self.status_data["remaining_minutes"] = rem_sec // 60
                self.status_data["used_minutes"] = used_sec // 60

        self.refresh_open_window_labels()
        self.root.after(1000, self.tick_second)

    def _snapshot_status(self) -> dict:
        with self.data_lock:
            return {
                "remaining_seconds": int(self.status_data.get("remaining_seconds", 0)),
                "used_seconds": int(self.status_data.get("used_seconds", 0)),
                "remaining_minutes": int(self.status_data.get("remaining_minutes", 0)),
                "used_minutes": int(self.status_data.get("used_minutes", 0)),
                "daily_limit_minutes": int(self.status_data.get("daily_limit_minutes", 120)),
                "is_online": bool(self.status_data.get("is_online", False)),
                "is_paused": bool(self.status_data.get("is_paused", False)),
                "recent_usage": list(self.status_data.get("recent_usage", [])),
            }

    def refresh_open_window_labels(self):
        if not self.active_win or not self.active_win.winfo_exists():
            return

        snap = self._snapshot_status()
        rem_sec = snap["remaining_seconds"]
        used_sec = snap["used_seconds"]
        limit_min = snap["daily_limit_minutes"]
        online = snap["is_online"]
        paused = snap["is_paused"]

        if self.active_countdown_lbl:
            if not online:
                self.active_countdown_lbl.config(
                    text=f"Còn lại: {format_hms(rem_sec)} (ngoại tuyến)",
                    fg="#64748b",
                )
            elif paused:
                self.active_countdown_lbl.config(
                    text=f"Còn lại: {format_hms(rem_sec)} (tạm ngưng)",
                    fg="#d97706",
                )
            elif rem_sec > 0:
                self.active_countdown_lbl.config(
                    text=f"Còn lại: {format_hms(rem_sec)}",
                    fg="#dc2626" if rem_sec <= 300 else "#0369a1",
                )
            else:
                self.active_countdown_lbl.config(
                    text="Hết giờ (00:00:00)",
                    fg="#dc2626",
                )

        if self.device_id and self.device_id_var.get() != self.device_id:
            self.device_id_var.set(self.device_id)

        if self.active_sub_lbl:
            self.active_sub_lbl.config(
                text=f"(Đã dùng {used_sec // 60} phút / Hạn mức {limit_min} phút mỗi ngày)"
            )

    def update_tray_visuals(self):
        if not self.icon:
            return
        snap = self._snapshot_status()
        rem_sec = snap["remaining_seconds"]
        hms = format_hms(rem_sec)
        online = snap["is_online"]
        paused = snap["is_paused"]

        if not online:
            color = "#94a3b8"
            title = f"Đồng hành cùng em — Còn {hms} (Ngoại tuyến)"
        elif paused:
            color = "#38bdf8"
            title = f"Đồng hành cùng em — Còn {hms} (Đang tạm ngưng)"
        elif rem_sec <= 600:
            color = "#f59e0b"
            title = f"Đồng hành cùng em — Sắp hết giờ! Còn {hms}"
        else:
            color = "#22c55e"
            title = f"Đồng hành cùng em — Còn {hms} hôm nay"

        self.icon.icon = self.create_icon_image(color)
        self.icon.title = title

    def send_child_request(self, req_type, subject, reason, extra_minutes=15):
        payload = json.dumps({
            "type": req_type,
            "subject": subject,
            "reason": reason,
            "requested_minutes": int(extra_minutes),
        }).encode("utf-8")
        try:
            req = urllib.request.Request(
                f"{LOCAL_AGENT_API}/child-request",
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=3) as resp:
                if resp.status == 200:
                    if not json.loads(resp.read().decode("utf-8")).get("sent_request"):
                        messagebox.showerror("Chưa gửi được", "Máy chủ chưa nhận được yêu cầu. Em thử lại sau nhé!")
                        return
                    messagebox.showinfo(
                        "Đã gửi yêu cầu",
                        "Yêu cầu của em đã được gửi tới bố/mẹ. Hãy chờ phản hồi nhé!",
                    )
                    return
        except Exception as e:
            messagebox.showerror("Chưa gửi được", f"Không kết nối được với dịch vụ hỗ trợ: {e}")

    def open_main_window(self):
        if self.active_win and self.active_win.winfo_exists():
            self.active_win.lift()
            return

        snap = self._snapshot_status()
        win = tk.Toplevel(self.root)
        win.title("Người bạn đồng hành trên máy tính")
        win.geometry("460x480")
        win.configure(bg="#f8fafc")
        win.resizable(False, False)
        self.active_win = win

        tk.Label(
            win,
            text="Chào em! Đây là thời gian dùng máy hôm nay",
            font=("Segoe UI", 13, "bold"),
            bg="#f8fafc",
            fg="#0f172a",
        ).pack(pady=(16, 6))

        frame_time = tk.Frame(win, bg="#e0f2fe", bd=1, relief="solid")
        frame_time.pack(padx=20, pady=8, fill="x")

        self.active_countdown_lbl = tk.Label(
            frame_time,
            text=f"Còn lại: {format_hms(snap['remaining_seconds'])}",
            font=("Segoe UI", 16, "bold"),
            bg="#e0f2fe",
            fg="#0369a1",
        )
        self.active_countdown_lbl.pack(pady=(10, 2))

        self.active_sub_lbl = tk.Label(
            frame_time,
            text=f"(Đã dùng {snap['used_seconds'] // 60} phút / Hạn mức {snap['daily_limit_minutes']} phút mỗi ngày)",
            font=("Segoe UI", 10),
            bg="#e0f2fe",
            fg="#334155",
        )
        self.active_sub_lbl.pack(pady=(0, 10))

        id_frame = tk.Frame(win, bg="#f8fafc")
        id_frame.pack(padx=20, pady=(0, 6), fill="x")
        tk.Label(id_frame, text="Mã thiết bị (device_id):", font=("Segoe UI", 9, "bold"),
                 bg="#f8fafc", fg="#334155").pack(anchor="w")
        tk.Entry(id_frame, textvariable=self.device_id_var, state="readonly",
                 font=("Consolas", 9), width=40).pack(side="left", fill="x", expand=True)
        tk.Button(id_frame, text="Sao chép", font=("Segoe UI", 9), cursor="hand2",
                  command=self.copy_device_id).pack(side="left", padx=(6, 0))
        self.refresh_open_window_labels()

        btn_style = {"font": ("Segoe UI", 10, "bold"), "width": 38, "pady": 6, "cursor": "hand2"}

        tk.Button(
            win,
            text="🙋 Xin bố/mẹ thêm giờ sử dụng",
            bg="#2563eb",
            fg="white",
            command=self.prompt_extra_time,
            **btn_style,
        ).pack(pady=5)

        tk.Button(
            win,
            text="🌐 Em nghĩ trang web/ứng dụng bị chặn nhầm",
            bg="#0d9488",
            fg="white",
            command=self.prompt_unblock,
            **btn_style,
        ).pack(pady=5)

        tk.Button(
            win,
            text="📊 Hôm nay em đã dùng gì?",
            bg="#475569",
            fg="white",
            command=self.open_usage_window,
            **btn_style,
        ).pack(pady=5)

        tk.Button(
            win,
            text="🔍 Ứng dụng này ghi nhận gì về em?",
            bg="#64748b",
            fg="white",
            command=self.open_privacy_window,
            **btn_style,
        ).pack(pady=5)

        tk.Label(
            win,
            text="💡 Mẹo bảo vệ mắt: Cứ 20 phút nhìn màn hình, hãy nhìn xa 20 giây nhé!",
            font=("Segoe UI", 9, "italic"),
            bg="#f8fafc",
            fg="#475569",
        ).pack(side="bottom", pady=12)

    def prompt_extra_time(self):
        parent_win = (
            self.active_win
            if (self.active_win and self.active_win.winfo_exists())
            else self.root
        )

        dlg = tk.Toplevel(parent_win)
        dlg.title("Xin thêm giờ")
        dlg.geometry("390x270")
        dlg.configure(bg="#ffffff")
        dlg.resizable(False, False)
        dlg.transient(parent_win)
        dlg.lift()
        dlg.focus_force()

        tk.Label(
            dlg,
            text="Em muốn xin thêm bao nhiêu thời gian?",
            font=("Segoe UI", 11, "bold"),
            bg="#ffffff",
            fg="#0f172a",
        ).pack(pady=(14, 8))

        selected_min = tk.IntVar(master=dlg, value=15)
        options = [
            ("15 phút", 15),
            ("30 phút", 30),
            ("1 tiếng", 60),
            ("2 tiếng", 120),
        ]

        grid_frame = tk.Frame(dlg, bg="#ffffff")
        grid_frame.pack(pady=4)
        for idx, (label, mins) in enumerate(options):
            tk.Radiobutton(
                grid_frame,
                text=label,
                variable=selected_min,
                value=mins,
                font=("Segoe UI", 10, "bold"),
                bg="#ffffff",
                fg="#1e293b",
                selectcolor="#e0f2fe",
                padx=10,
                pady=4,
            ).grid(row=idx // 2, column=idx % 2, sticky="w", padx=8, pady=2)

        tk.Label(
            dlg,
            text="Lý do xin thêm giờ:",
            font=("Segoe UI", 10),
            bg="#ffffff",
            fg="#334155",
        ).pack(anchor="w", padx=24, pady=(8, 2))

        reason_var = tk.StringVar(master=dlg)
        entry = tk.Entry(dlg, textvariable=reason_var, font=("Segoe UI", 10), width=42)
        entry.pack(padx=24, pady=4)
        entry.focus_set()

        def on_submit(event=None):
            reason_txt = reason_var.get().strip()
            if not reason_txt:
                messagebox.showwarning(
                    "Thiếu lý do",
                    "Em hãy nhập lý do xin thêm giờ nhé!",
                    parent=dlg,
                )
                return
            mins_val = int(selected_min.get())
            dlg.destroy()
            self.send_child_request(
                "unlock_request",
                f"extra_time_{mins_val}m",
                reason_txt,
                extra_minutes=mins_val,
            )

        entry.bind("<Return>", on_submit)

        btn_row = tk.Frame(dlg, bg="#ffffff")
        btn_row.pack(pady=14)
        tk.Button(
            btn_row,
            text="Gửi yêu cầu",
            bg="#2563eb",
            fg="white",
            font=("Segoe UI", 10, "bold"),
            padx=14,
            pady=5,
            command=on_submit,
        ).pack(side="left", padx=6)
        tk.Button(
            btn_row,
            text="Hủy",
            bg="#e2e8f0",
            fg="#0f172a",
            font=("Segoe UI", 10),
            padx=12,
            pady=5,
            command=dlg.destroy,
        ).pack(side="left", padx=6)

        dlg.grab_set()
        self.root.wait_window(dlg)

    def prompt_unblock(self):
        parent_win = (
            self.active_win
            if (self.active_win and self.active_win.winfo_exists())
            else self.root
        )

        dlg = tk.Toplevel(parent_win)
        dlg.title("Báo chặn nhầm")
        dlg.geometry("410x240")
        dlg.configure(bg="#ffffff")
        dlg.resizable(False, False)
        dlg.transient(parent_win)
        dlg.attributes("-topmost", True)
        dlg.lift()
        dlg.focus_force()
        dlg.after(150, lambda: dlg.winfo_exists() and dlg.attributes("-topmost", False))

        tk.Label(
            dlg,
            text="Tên trang web hoặc ứng dụng em muốn mở:",
            font=("Segoe UI", 10, "bold"),
            bg="#ffffff",
            fg="#0f172a",
        ).pack(anchor="w", padx=22, pady=(14, 2))

        tk.Label(
            dlg,
            text="Ví dụ: violympic.vn hoặc scratch.mit.edu",
            font=("Segoe UI", 9, "italic"),
            bg="#ffffff",
            fg="#64748b",
        ).pack(anchor="w", padx=22)

        subject_var = tk.StringVar(master=dlg)
        subject_entry = tk.Entry(dlg, textvariable=subject_var, font=("Segoe UI", 10), width=45)
        subject_entry.pack(padx=22, pady=(4, 10))
        subject_entry.focus_set()

        tk.Label(
            dlg,
            text="Mục đích / lý do em dùng trang hoặc ứng dụng này:",
            font=("Segoe UI", 10, "bold"),
            bg="#ffffff",
            fg="#0f172a",
        ).pack(anchor="w", padx=22, pady=(2, 2))

        reason_var = tk.StringVar(master=dlg)
        reason_entry = tk.Entry(dlg, textvariable=reason_var, font=("Segoe UI", 10), width=45)
        reason_entry.pack(padx=22, pady=4)

        def on_submit(event=None):
            subj_txt = subject_var.get().strip()
            reason_txt = reason_var.get().strip()
            if not subj_txt:
                messagebox.showwarning(
                    "Thiếu tên trang/ứng dụng",
                    "Em hãy nhập tên trang web hoặc ứng dụng bị chặn nhầm nhé!",
                    parent=dlg,
                )
                subject_entry.focus_set()
                return
            if not reason_txt:
                messagebox.showwarning(
                    "Thiếu mục đích sử dụng",
                    f"Em hãy ghi rõ mục đích dùng '{subj_txt}' nhé!",
                    parent=dlg,
                )
                reason_entry.focus_set()
                return
            dlg.destroy()
            self.send_child_request("unlock_request", subj_txt, reason_txt)

        subject_entry.bind("<Return>", lambda _e: reason_entry.focus_set())
        reason_entry.bind("<Return>", on_submit)

        btn_row = tk.Frame(dlg, bg="#ffffff")
        btn_row.pack(pady=14)
        tk.Button(
            btn_row,
            text="Gửi yêu cầu",
            bg="#0d9488",
            fg="white",
            font=("Segoe UI", 10, "bold"),
            padx=14,
            pady=5,
            command=on_submit,
        ).pack(side="left", padx=6)
        tk.Button(
            btn_row,
            text="Hủy",
            bg="#e2e8f0",
            fg="#0f172a",
            font=("Segoe UI", 10),
            padx=12,
            pady=5,
            command=dlg.destroy,
        ).pack(side="left", padx=6)

        dlg.grab_set()
        self.root.wait_window(dlg)

    def open_usage_window(self):
        url = f"{LOCAL_AGENT_API}/child-view"
        for exe in (
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        ):
            if Path(exe).exists():
                try:
                    subprocess.Popen([exe, f"--app={url}"])
                    return
                except Exception:
                    pass
        webbrowser.open(url)

    def open_privacy_window(self):
        win = tk.Toplevel(self.root)
        win.title("Ứng dụng này ghi nhận gì về em?")
        win.geometry("480x380")
        win.configure(bg="#ffffff")

        info_text = (
            "CHÀO EM! ĐÂY LÀ NHỮNG GÌ ỨNG DỤNG NÀY LÀM:\n\n"
            "✅ NHỮNG GÌ ĐƯỢC GHI NHẬN:\n"
            "  1. Tên ứng dụng em mở (ví dụ: Chrome, Word, Scratch).\n"
            "  2. Tên trang web chính (ví dụ: youtube.com, khanacademy.org).\n"
            "  3. Thời gian em sử dụng máy tính trong ngày.\n"
            "  4. Các lần trang web hoặc ứng dụng bị chặn theo quy định của bố mẹ.\n\n"
            "❌ NHỮNG GÌ TUYỆT ĐỐI KHÔNG BAO GIỜ THU THẬP:\n"
            "  • KHÔNG đọc nội dung tin nhắn, chat hay email của em.\n"
            "  • KHÔNG lưu mật khẩu hay những gì em gõ trên bàn phím.\n"
            "  • KHÔNG chụp ảnh màn hình hay quay lén camera.\n"
            "  • KHÔNG gửi thông tin của em cho người lạ hay công ty quảng cáo.\n\n"
            "🛡️ QUYỀN CỦA EM:\n"
            "  • Các trang học tập của trường và Tổng đài bảo vệ trẻ em 111\n"
            "    luôn được mở và không bao giờ bị chặn."
        )
        lbl = tk.Label(
            win,
            text=info_text,
            justify="left",
            font=("Segoe UI", 10),
            bg="#ffffff",
            fg="#1e293b",
        )
        lbl.pack(padx=18, pady=15)

    def run(self):
        t = threading.Thread(target=self.fetch_local_status, daemon=True)
        t.start()
        threading.Thread(target=report_activity_loop, args=(self.icon_is_visible,), daemon=True).start()

        menu = pystray.Menu(
            pystray.MenuItem(
                lambda _item: f"ID: {self.device_id or 'đang chờ agent...'} (bấm để sao chép)",
                lambda: self.root.after(0, self.copy_device_id),
            ),
            pystray.MenuItem("Mở bảng theo dõi của em", lambda: self.root.after(0, self.open_main_window), default=True),
            pystray.MenuItem("Xin thêm giờ", lambda: self.root.after(0, self.prompt_extra_time)),
            pystray.MenuItem("Hôm nay em đã dùng gì?", lambda: self.root.after(0, self.open_usage_window)),
            pystray.MenuItem("Ứng dụng ghi nhận gì về em?", lambda: self.root.after(0, self.open_privacy_window)),
        )

        self.icon = pystray.Icon("OGK_Child_Companion", self.create_icon_image(), "Đồng hành cùng em", menu)

        threading.Thread(target=self.icon.run, daemon=True).start()
        self.root.after(1000, self.tick_second)
        self.root.mainloop()


def acquire_single_instance() -> bool:
    """Moi phien Windows chi mot tray (khoa Run va agent co the cung mo)."""
    if os.name != "nt":
        return True
    import ctypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    global _INSTANCE_MUTEX
    _INSTANCE_MUTEX = kernel32.CreateMutexW(None, False, "Local\\OGK_Tray_UI")
    return ctypes.get_last_error() != 183  # ERROR_ALREADY_EXISTS


def log_crash() -> None:
    """pythonw khong co console: ghi loi ra %LOCALAPPDATA%\\OGK\\tray.log."""
    try:
        log_dir = Path(os.getenv("LOCALAPPDATA") or Path.home()) / "OGK"
        log_dir.mkdir(parents=True, exist_ok=True)
        with open(log_dir / "tray.log", "a", encoding="utf-8") as f:
            f.write(f"--- {time.ctime()} ---\n{traceback.format_exc()}\n")
    except Exception:
        pass


if __name__ == "__main__":
    try:
        if acquire_single_instance():
            ChildTrayApp().run()
    except Exception:
        log_crash()
        raise