import json
import ssl
import threading
import time
import urllib.request
from pathlib import Path

CERT_PATH = Path(__file__).resolve().parent / "server_cert.pem"
REFRESH_MARGIN_SEC = 60


def require_https(url: str) -> None:
    secure: bool = url.lower().startswith("https://")
    if not secure:
        raise ValueError("Chi chap nhan dia chi server dang https://")


def ssl_context() -> ssl.SSLContext:
    if not CERT_PATH.exists():
        raise FileNotFoundError("Thieu " + str(CERT_PATH) + " (chep tu may chay server)")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = False
    context.load_verify_locations(str(CERT_PATH))
    return context


def open_url(request: urllib.request.Request, timeout: float):
    require_https(request.full_url)
    return urllib.request.urlopen(request, timeout=timeout, context=ssl_context())


class DeviceSession:
    def __init__(self, server_url: str, device_id: str, cfg: dict, save_fn):
        self.server_url = server_url.rstrip("/")
        self.device_id = device_id
        self.cfg = cfg
        self.save_fn = save_fn
        self.lock = threading.Lock()

    def access(self) -> str:
        expires_at = float(self.cfg.get("access_expires_at") or 0)
        stale: bool = time.time() >= expires_at - REFRESH_MARGIN_SEC
        if stale:
            self.refresh(str(self.cfg.get("access_token") or ""))
        return str(self.cfg.get("access_token") or "")

    def refresh(self, used_token: str) -> None:
        with self.lock:
            already_done: bool = used_token != str(self.cfg.get("access_token") or "")
            if already_done:
                return
            body = {"device_id": self.device_id, "refresh_token": self.cfg.get("refresh_token", "")}
            request = urllib.request.Request(
                self.server_url + "/token/refresh",
                data=json.dumps(body).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with open_url(request, 8.0) as response:
                pair = json.loads(response.read().decode("utf-8"))
            self.cfg["access_token"] = pair["access_token"]
            self.cfg["refresh_token"] = pair["refresh_token"]
            self.cfg["access_expires_at"] = time.time() + float(pair["expires_in"])
            self.save_fn(dict(self.cfg))
