import argparse
import json
import os
from pathlib import Path
import platform
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from agent.process_guard import ProcessGuard
from agent.time_guard import (
    TimePolicy,
    UsageTimeGuard,
    guard_worker,
    parse_time_policy,
)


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


def fetch_policy(server_url: str, timeout: float = 5.0) -> dict | None:
    base_url = server_url.rstrip("/")
    url = f"{base_url}/policy"
    req = urllib.request.Request(url, method="GET")
    req.add_header("Accept", "application/json")

    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8")
        data = json.loads(raw) if raw else {}
        return data if isinstance(data, dict) else None


def load_initial_time_policy(cache_path: Path) -> TimePolicy:
    if not cache_path.exists():
        return TimePolicy()
    try:
        cached = json.loads(cache_path.read_text(encoding="utf-8"))
        return parse_time_policy(cached)
    except Exception:
        return TimePolicy()


def load_initial_blocked_processes(cache_path: Path) -> list[str]:
    if not cache_path.exists():
        return []
    try:
        cached = json.loads(cache_path.read_text(encoding="utf-8"))
        if isinstance(cached, dict) and isinstance(cached.get("blocked_processes"), list):
            return [str(x) for x in cached["blocked_processes"]]
    except Exception:
        pass
    return []


def sync_policies(
    server_url: str,
    guard: UsageTimeGuard,
    proc_guard: ProcessGuard,
    cache_path: Path,
    timeout: float = 5.0,
) -> int | None:
    data = fetch_policy(server_url, timeout=timeout)
    if not data:
        return None

    try:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        cache_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    except OSError as exc:
        print(f"[probe] Cache write warning: {exc}")

    guard.update_policy(parse_time_policy(data))
    updated_procs = proc_guard.update_policy(data)

    container = data.get("data") if isinstance(data.get("data"), dict) else data
    ver = container.get("policy_version") if isinstance(container, dict) else None
    try:
        parsed_ver = int(ver) if ver is not None else None
    except (ValueError, TypeError):
        parsed_ver = None

    print(
        f"[probe] Updated policy from server "
        f"(version={parsed_ver}, blocked_processes={updated_procs})"
    )
    return parsed_ver


def _extract_server_version(heartbeat_resp: dict) -> int | None:
    if not isinstance(heartbeat_resp, dict):
        return None
    for key in ("latest_policy_version", "policy_version", "version"):
        if key in heartbeat_resp and heartbeat_resp[key] is not None:
            try:
                return int(heartbeat_resp[key])
            except (ValueError, TypeError):
                pass
    data = heartbeat_resp.get("data")
    if isinstance(data, dict):
        for key in ("latest_policy_version", "policy_version", "version"):
            if key in data and data[key] is not None:
                try:
                    return int(data[key])
                except (ValueError, TypeError):
                    pass
    return None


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
        default=int(os.getenv("OGK_POLICY_VERSION", "0")),
        help="Phiên bản policy hiện tại trên thiết bị",
    )
    parser.add_argument(
        "--interval",
        type=int,
        default=int(os.getenv("OGK_HEARTBEAT_INTERVAL", "60")),
        help="Chu kỳ gửi heartbeat tính bằng giây (mặc định 60s)",
    )
    parser.add_argument(
        "--guard-tick",
        type=float,
        default=float(os.getenv("OGK_GUARD_TICK", "5.0")),
        help="Chu kỳ cập nhật bộ đếm thời gian sử dụng (giây)",
    )
    parser.add_argument(
        "--state-file",
        default=os.getenv("OGK_USAGE_STATE_FILE", "agent/usage_state.json"),
        help="File lưu trạng thái thời gian sử dụng trong ngày",
    )
    parser.add_argument(
        "--cache-file",
        default=os.getenv("OGK_POLICY_CACHE_FILE", "agent/policy_cache.json"),
        help="File cache policy cục bộ để đọc/ghi cấu hình",
    )
    parser.add_argument(
        "--process-dry-run",
        action="store_true",
        help="Chỉ ghi nhận tiến trình khớp danh sách cấm mà không tắt tiến trình thật",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Chỉ chạy 1 vòng rồi thoát (tiện để test nhanh)",
    )
    args = parser.parse_args()

    cache_path = Path(args.cache_file)
    initial_policy = load_initial_time_policy(cache_path)
    initial_procs = load_initial_blocked_processes(cache_path)

    guard = UsageTimeGuard(state_file=Path(args.state_file), policy=initial_policy)
    proc_guard = ProcessGuard(
        blocked_processes=initial_procs,
        dry_run=args.process_dry_run,
    )

    current_version = args.policy_version
    synced_once = False

    stop_event = threading.Event()
    worker_thread = threading.Thread(
        target=guard_worker,
        args=(guard, max(0.5, args.guard_tick), stop_event),
        daemon=True,
    )
    worker_thread.start()

    print(
        f"[probe] server={args.server} | device_id={args.device_id} | "
        f"policy_version={current_version} | state_file={args.state_file} | "
        f"process_dry_run={args.process_dry_run}"
    )

    try:
        while True:
            try:
                payload = send_heartbeat(
                    server_url=args.server,
                    device_id=args.device_id,
                    policy_version=current_version,
                )
                print("[probe] OK:", json.dumps(payload, ensure_ascii=False))

                server_ver = _extract_server_version(payload)
                should_sync = (not synced_once) or (
                    server_ver is not None and server_ver != current_version
                )
                if should_sync:
                    new_ver = sync_policies(args.server, guard, proc_guard, cache_path)
                    synced_once = True
                    if new_ver is not None:
                        current_version = new_ver
                    elif server_ver is not None:
                        current_version = server_ver
            except urllib.error.HTTPError as exc:
                body = exc.read().decode("utf-8", errors="replace")
                print(f"[probe] HTTP {exc.code}: {body}")
            except urllib.error.URLError as exc:
                print(f"[probe] Kết nối thất bại: {exc.reason}")
            except Exception as exc:
                print(f"[probe] Lỗi không mong đợi: {exc}")

            proc_guard.scan_and_enforce()
            print("[probe] process_guard:", json.dumps(proc_guard.to_telemetry_dict(), ensure_ascii=False))

            usage_info = guard.to_telemetry_dict()
            print("[probe] usage_time:", json.dumps(usage_info, ensure_ascii=False))

            if args.once:
                break
            time.sleep(max(1, args.interval))
    finally:
        stop_event.set()
        worker_thread.join(timeout=2.0)


if __name__ == "__main__":
    main()