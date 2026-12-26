import json
import sys
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "agent"))
import agent  # noqa: E402
from app_blocker import AppBlocker  # noqa: E402

BASE = "http://127.0.0.1:8765"


def call(path, headers, data=None):
    req = urllib.request.Request(BASE + path, data=data, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=3) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as exc:
        return exc.code, b""


class AgentFixesTest(unittest.TestCase):
    def test_local_token_and_startup_notice(self):
        state = {"pending_notifications": []}
        server = agent.start_local_tray_bridge({}, state, threading.Lock(), None, None, "", "d1", "t")
        path = agent.BASE_DIR / agent.LOCAL_TOKEN_NAME
        try:
            token = path.read_text()
            body = json.dumps({"idle_sec": 9999, "session_id": 1}).encode()
            self.assertEqual(call("/user-activity", {}, body)[0], 403)
            self.assertNotIn("tray_idle", state)
            self.assertEqual(call("/user-activity", {"X-OGK-Token": token}, body)[0], 204)
            fake = {"X-OGK-Tray": "1", "X-OGK-Tray-Instance": "a"}
            self.assertEqual(json.loads(call("/local-status", fake)[1])["notifications"], [])
            real = {**fake, "X-OGK-Token": token}
            self.assertEqual(len(json.loads(call("/local-status", real)[1])["notifications"]), 1)
            self.assertEqual(json.loads(call("/local-status", real)[1])["notifications"], [])
            real["X-OGK-Tray-Instance"] = "b"  # dang nhap lai: tray moi
            self.assertEqual(len(json.loads(call("/local-status", real)[1])["notifications"]), 1)
        finally:
            server.shutdown()
            server.server_close()
            path.unlink(missing_ok=True)

    def test_allow_list(self):
        blocker = AppBlocker(blocked_names=["game.exe", "notepad.exe"], allowed_names=["Notepad.exe"])
        self.assertEqual(blocker.blocked_names, {"game.exe"})
        self.assertEqual(agent.apps_to_close(["chrome.exe", "notepad.exe"], ["notepad"]), ["chrome.exe"])


if __name__ == "__main__":
    unittest.main()
