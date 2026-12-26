import os
from pathlib import Path
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "agent"))

import app_blocker
from usage_tracker import UsageTracker


def check(name: str, ok: bool) -> None:
    print(("PASS " if ok else "FAIL ") + name)
    if not ok:
        raise SystemExit(1)


events: list[tuple[str, str, int]] = []


def emit(kind: str, app: str, duration: int) -> None:
    events.append((kind, app, duration))


tracker = UsageTracker(emit, flush_sec=60)
tracker.update("chrome.exe", 0)
for _ in range(25):
    tracker.update("chrome.exe", 3)
check("dang dung lau thi gui thoi luong moi phut", events == [("app_start", "chrome.exe", 0), ("app_stop", "chrome.exe", 60)])
tracker.update("word.exe", 3)
check("doi ung dung thi chot ung dung cu", events[-2:] == [("app_stop", "chrome.exe", 15), ("app_start", "word.exe", 0)])
tracker.update("word.exe", 3)
tracker.update("", 3)
check("roi may thi khong tinh gio", events[-1] == ("app_stop", "word.exe", 3))
count: int = len(events)
tracker.update("lockapp.exe", 3)
check("man hinh khoa khong phai ung dung", len(events) == count)

work = Path(tempfile.mkdtemp())
original = work / "notepad.exe"
original.write_bytes(b"noi dung notepad")
renamed = work / "game.exe"
shutil.copy(original, renamed)
other = work / "other.exe"
other.write_bytes(b"ung dung khac")


def known(exe: str) -> list[str]:
    return [str(work / exe)]


def fake_processes(need_path: bool = False) -> list[tuple[int, str, str]]:
    return [(100, "game.exe", str(renamed)), (101, "other.exe", str(other))]


def fake_kill(pid: int) -> bool:
    return True


app_blocker._known_paths = known
blocker = app_blocker.AppBlocker(blocked_names=["notepad.exe"])
blocker._list_processes = fake_processes
blocker._kill_pid = fake_kill
results = blocker.enforce_once()
check("doi ten notepad thanh game van bi chan", [r.decision.process_name for r in results] == ["game.exe"])
check("biet ten goc cua tep", results[0].decision.original_name == "notepad.exe" and results[0].decision.matched_by == "learned_sha256")
saved: dict = blocker.learned_as_lists()
original.unlink()
reloaded = app_blocker.AppBlocker(blocked_names=["notepad.exe"], learned_map=saved)
reloaded._list_processes = fake_processes
reloaded._kill_pid = fake_kill
check("ma bam duoc nho sau khi khoi dong lai", [r.decision.process_name for r in reloaded.enforce_once()] == ["game.exe"])
reloaded.update_policy([], [], {}, [])
check("bo chan thi quen ma bam", reloaded.enforce_once() == [] and reloaded.learned_as_lists() == {})
