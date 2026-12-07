from __future__ import annotations

import argparse
import json
import os
import platform
import socket
import threading
import time
import urllib.error
from pathlib import Path
from typing import Any

from agent.process_guard import ProcessGuard
from agent.server_client import (
    DEFAULT_AUTH_FILE,
    DEFAULT_CACHE_FILE,
    ServerClient,
)
from agent.time_guard import (
    TimePolicy,
    UsageTimeGuard,
    guard_worker,
    parse_time_policy,
)

DEFAULT_VM_SERVER_URL = os.getenv("OGK_SERVER_URL", "http://10.0.2.2:8000")


def default_device_id() -> str:
    host = socket.gethostname().strip() or "win11-vm"
    node = platform.node().strip() or host
    return f"{host}-{node}"


def _load_cache_dict(cache_file: Path) -> dict[str, Any]:
    if not cache_file.exists():
        return {}
    try:
        data = json.loads(cache_file.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _extract_blocked_apps(policy_data: dict[str, Any]) -> list[str]:
    apps = policy_data.get("blocked_apps")
    if isinstance(apps, list) and apps:
        return [str(x).strip() for x in apps if str(x).strip()]
    procs = policy_data.get("blocked_processes")
    if isinstance(procs, list):
        return [str(x).strip() for x in procs if str(x).strip()]
    return []


def _apply_policy(
    policy_data: dict[str, Any],
    guard: UsageTimeGuard,
    proc_guard: ProcessGuard,
) -> list[str]:
    guard.update_policy(parse_time_policy(policy_data))
    blocked_apps = _extract_blocked_apps(policy_data)
    updated = proc_guard.update_policy(blocked_apps)
    return [str(x) for x in updated] if isinstance(updated, (list, set, tuple)) else blocked_apps


def main() -> None:
    parser = argparse.ArgumentParser(description="Probe /heartbeat endpoint from Win11-test VM to Server")
    parser.add_argument(
        "--server",
        default=os.getenv("OGK_SERVER_URL", "http://10.0.2.2:8000"),
        help="Server base URL (default: OGK_SERVER_URL or http://10.0.2.2:8000)",
    )
    parser.add_argument(
        "--token",
        default=os.getenv("OGK_DEVICE_TOKEN", ""),
        help="Device bearer token (default: OGK_DEVICE_TOKEN or auth-file)",
    )
    parser.add_argument(
        "--device-id",
        default=os.getenv("OGK_DEVICE_ID", default_device_id()),
        help="Mã định danh thiết bị thử nghiệm",
    )
    parser.add_argument(
        "--enroll-code",
        default=os.getenv("OGK_ENROLL_CODE", ""),
        help="Mã enroll nếu thiết bị chưa có device_token trong auth-file",
    )
    parser.add_argument(
        "--auth-file",
        default=str(DEFAULT_AUTH_FILE),
        help="File lưu device_id, device_token và policy_version",
    )
    parser.add_argument(
        "--cache-file",
        default=os.getenv("OGK_POLICY_CACHE_FILE", str(DEFAULT_CACHE_FILE)),
        help="File lưu cache policy cục bộ",
    )
    parser.add_argument(
        "--state-file",
        default=os.getenv("OGK_USAGE_STATE_FILE", "agent/usage_state.json"),
        help="File lưu trạng thái thời gian sử dụng",
    )
    parser.add_argument(
        "--policy-version",
        type=int,
        default=int(os.getenv("OGK_POLICY_VERSION", "0")),
        help="Phiên bản policy hiện tại trên thiết bị (nếu chưa có trong auth-file)",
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
        help="Chu kỳ cập nhật bộ đếm thực/ghi cấu hình",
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
    client = ServerClient(
        base_url=args.server,
        auth_file=Path(args.auth_file),
        cache_file=cache_path,
    )

    if args.enroll_code.strip():
        enr = client.enroll(args.enroll_code.strip())
        print("[probe] Enrolled:", json.dumps(enr, ensure_ascii=False))
    elif args.device_id.strip() and not client.device_id:
        client.state["device_id"] = args.device_id.strip()
        client._save_auth_state()

    explicit_token = args.token.strip()
    if explicit_token:
        client.state["device_token"] = explicit_token
        if args.device_id.strip():
            client.state["device_id"] = args.device_id.strip()
        client._save_auth_state()

    if "policy_version" not in client.state and args.policy_version > 0:
        client.set_policy_version(args.policy_version)

    effective_device_id = client.device_id or args.device_id
    cached_data = _load_cache_dict(cache_path)

    initial_policy = parse_time_policy(cached_data) if cached_data else TimePolicy()
    initial_procs = _extract_blocked_apps(cached_data)

    guard = UsageTimeGuard(state_file=Path(args.state_file), policy=initial_policy)
    proc_guard = ProcessGuard(
        blocked_processes=initial_procs,
        dry_run=args.process_dry_run,
    )

    stop_event = threading.Event()
    worker_thread = threading.Thread(
        target=guard_worker,
        args=(guard, max(0.5, args.guard_tick), stop_event),
        daemon=True,
    )
    worker_thread.start()

    start_mono = time.monotonic()
    print(
        f"[probe] server={client.base_url} | device_id={effective_device_id} | "
        f"has_token={bool(client.device_token)} | policy_version={client.policy_version} | "
        f"state_file={args.state_file} | process_dry_run={args.process_dry_run}"
    )

    try:
        while not stop_event.is_set():
            uptime_sec = int(time.monotonic() - start_mono)
            try:
                if not client.device_token:
                    raise RuntimeError(
                        "Thiếu token; hãy truyền --token, đặt OGK_DEVICE_TOKEN, hoặc enroll bằng --enroll-code"
                    )
                sync_res = client.heartbeat_and_sync(
                    uptime_sec=uptime_sec,
                    agent_status="running",
                )
                print("[probe] OK:", json.dumps(sync_res["heartbeat"], ensure_ascii=False))

                if sync_res["need_sync"] and isinstance(sync_res.get("policy"), dict):
                    pol = sync_res["policy"]
                    active_apps = _apply_policy(pol, guard, proc_guard)
                    print(
                        "[probe] Policy synced:",
                        json.dumps(
                            {
                                "policy_version": pol.get("policy_version"),
                                "daily_limit_minutes": pol.get("daily_limit_minutes"),
                                "blocked_domains": pol.get("blocked_domains"),
                                "blocked_apps": active_apps,
                                "safesearch_enabled": pol.get("safesearch_enabled"),
                            },
                            ensure_ascii=False,
                        ),
                    )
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
            if stop_event.wait(max(1.0, float(args.interval))):
                break
    except KeyboardInterrupt:
        print("\n[probe] Stopping probe...")
    finally:
        stop_event.set()
        worker_thread.join(timeout=3.0)


if __name__ == "__main__":
    main()

