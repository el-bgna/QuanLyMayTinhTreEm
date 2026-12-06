import argparse
import json
import os
import platform
import socket
import time
import urllib.error
import urllib.parse
import urllib.request


def default_device_id() -> str:
    host = socket.gethostname().strip() or "win11-test"
    node = platform.node().strip() or "unknown"
    return f"{host}-{node}"


def send_heartbeat(server_url: str, device_id: str, policy_version: int, timeout: float = 5.0) -> dict:
    base_url = server_url.rstrip("/")
    query = urllib.parse.urlencode({
        "device_id": device_id,
        "policy_version": policy_version,
    })
    url = f"{base_url}/heartbeat?{query}"
    req = urllib.request.Request(url, data=b"", method="POST")
    req.add_header("Accept", "application/json")

    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8")
        return json.loads(raw) if raw else {}


def main() -> None:
    parser = argparse.ArgumentParser(description="Probe /heartbeat endpoint from Win11-test VM to Server")
    parser.add_argument(
        "--server",
        default=os.getenv("OGK_SERVER_URL", "http://10.0.2.2:8000"),
        help="Base URL của Server (mặc định đọc từ OGK_SERVER_URL hoặc http://10.0.2.2:8000)",
    )
    parser.add_argument(
        "--device-id",
        default=os.getenv("OGK_DEVICE_ID", default_device_id()),
        help="Mã định danh thiết bị thử nghiệm",
    )
    parser.add_argument(
        "--policy-version",
        type=int,
        default=int(os.getenv("OGK_POLICY_VERSION", "1")),
        help="Phiên bản policy hiện tại trên thiết bị",
    )
    parser.add_argument(
        "--interval",
        type=int,
        default=int(os.getenv("OGK_HEARTBEAT_INTERVAL", "60")),
        help="Chu kỳ gửi heartbeat tính bằng giây (mặc định 60s)",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Chỉ gửi 1 lần rồi thoát (tiện để test nhanh)",
    )
    args = parser.parse_args()

    print(f"[probe] server={args.server} | device_id={args.device_id} | policy_version={args.policy_version}")

    while True:
        try:
            payload = send_heartbeat(
                server_url=args.server,
                device_id=args.device_id,
                policy_version=args.policy_version,
            )
            print("[probe] OK:", json.dumps(payload, ensure_ascii=False))
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            print(f"[probe] HTTP {exc.code}: {body}")
        except urllib.error.URLError as exc:
            print(f"[probe] Kết nối thất bại: {exc.reason}")
        except Exception as exc:
            print(f"[probe] Lỗi không mong đợi: {exc}")

        if args.once:
            break
        time.sleep(max(1, args.interval))


if __name__ == "__main__":
    main()