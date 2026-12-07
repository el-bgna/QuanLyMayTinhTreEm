from __future__ import annotations

import argparse
import json
import logging
import os
from pathlib import Path
import threading
import time
import urllib.error

from agent.dns_proxy import (
    PolicyStore,
    build_policy_url,
    fetch_policy_once,
    normalize_domain,
    serve_dns,
)
from agent.heartbeat_probe import (
    _extract_server_version,
    default_device_id,
    load_initial_blocked_processes,
    load_initial_time_policy,
    send_heartbeat,
)
from agent.process_guard import ProcessGuard
from agent.time_guard import UsageTimeGuard, guard_worker, parse_time_policy

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [%(threadName)s] %(message)s",
)
logger = logging.getLogger("agent.main")


def _parse_int_version(ver: object) -> int | None:
    if ver is None or isinstance(ver, bool):
        return None
    try:
        return int(str(ver).strip())
    except (ValueError, TypeError):
        return None


def _fetch_full_policy_payload(policy_endpoint: str, timeout: float = 5.0) -> dict:
    import urllib.request

    with urllib.request.urlopen(policy_endpoint, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        return data if isinstance(data, dict) else {}


def sync_all_policies_from_server(
    server_url: str,
    device_id: str,
    policy_store: PolicyStore,
    time_guard: UsageTimeGuard,
    proc_guard: ProcessGuard,
    cache_path: Path,
    timeout: float = 5.0,
) -> int | None:
    policy_endpoint = build_policy_url(f"{server_url.rstrip('/')}/policy", device_id)
    domains, ver_str = fetch_policy_once(policy_endpoint, timeout=timeout)

    full_payload: dict = {}
    try:
        full_payload = _fetch_full_policy_payload(policy_endpoint, timeout=timeout)
    except Exception:
        full_payload = {}

    blocked_procs = full_payload.get("blocked_processes")
    time_policy_raw = full_payload.get("time_policy")

    # Cập nhật DNS blocklist và ghi cache đầy đủ qua PolicyStore
    policy_store.update_from_server(domains, ver_str, persist=False)
    policy_store._persist_cache(
        snapshot_list=sorted(policy_store.get_snapshot()),
        ver_to_save=ver_str,
        blocked_processes=blocked_procs if isinstance(blocked_procs, list) else None,
        time_policy=time_policy_raw if isinstance(time_policy_raw, dict) else None,
    )

    # Đọc lại dict đầy đủ từ cache_file để đồng bộ time_policy & blocked_processes
    raw_dict: dict = {}
    if cache_path.exists():
        try:
            loaded = json.loads(cache_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                raw_dict = loaded
        except (OSError, json.JSONDecodeError):
            raw_dict = {}

    if not raw_dict:
        raw_dict = {
            "blocked_domains": sorted(policy_store.get_snapshot()),
            "policy_version": ver_str,
        }
        if isinstance(blocked_procs, list):
            raw_dict["blocked_processes"] = blocked_procs
        if isinstance(time_policy_raw, dict):
            raw_dict["time_policy"] = time_policy_raw

    time_guard.update_policy(parse_time_policy(raw_dict))
    updated_procs = proc_guard.update_policy(raw_dict)
    parsed_ver = _parse_int_version(ver_str)

    logger.info(
        "Đã đồng bộ policy (version=%s, domains=%d, blocked_processes=%s)",
        parsed_ver if parsed_ver is not None else ver_str,
        len(policy_store.get_snapshot()),
        updated_procs,
    )
    return parsed_ver

def heartbeat_sync_worker(
    server_url: str,
    device_id: str,
    initial_version: int,
    interval: float,
    policy_store: PolicyStore,
    time_guard: UsageTimeGuard,
    proc_guard: ProcessGuard,
    cache_path: Path,
    stop_event: threading.Event,
) -> None:
    current_version = initial_version
    synced_once = False

    while not stop_event.is_set():
        try:
            hb_resp = send_heartbeat(
                server_url=server_url,
                device_id=device_id,
                policy_version=current_version,
            )
            logger.info("Heartbeat OK: %s", json.dumps(hb_resp, ensure_ascii=False))

            server_ver = _extract_server_version(hb_resp)
            should_sync = (not synced_once) or (
                server_ver is not None and server_ver != current_version
            )
            if should_sync:
                new_ver = sync_all_policies_from_server(
                    server_url=server_url,
                    device_id=device_id,
                    policy_store=policy_store,
                    time_guard=time_guard,
                    proc_guard=proc_guard,
                    cache_path=cache_path,
                )
                synced_once = True
                if new_ver is not None:
                    current_version = new_ver
                elif server_ver is not None:
                    current_version = server_ver
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            logger.warning("Heartbeat HTTP %s: %s", exc.code, body)
        except urllib.error.URLError as exc:
            logger.warning("Không kết nối được Server (%s); giữ policy hiện tại", exc.reason)
        except Exception as exc:
            logger.exception("Lỗi trong luồng heartbeat-sync: %s", exc)

        if stop_event.wait(timeout=max(1.0, interval)):
            break

    logger.info("Luồng heartbeat-sync đã dừng.")


def process_guard_worker(
    proc_guard: ProcessGuard,
    interval: float,
    stop_event: threading.Event,
) -> None:
    while not stop_event.is_set():
        try:
            status = proc_guard.scan_and_enforce()
            if status.matched_count > 0:
                logger.info(
                    "ProcessGuard matched=%d killed=%d dry_run=%s",
                    status.matched_count,
                    status.killed_count,
                    status.dry_run,
                )
        except Exception as exc:
            logger.exception("Lỗi trong luồng process-guard: %s", exc)

        if stop_event.wait(timeout=max(0.5, interval)):
            break

    logger.info("Luồng process-guard đã dừng.")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Unified background runner for OGK Agent")
    parser.add_argument(
        "--server",
        default=os.getenv("OGK_SERVER_URL", "http://127.0.0.1:8000"),
        help="Base URL của Server (mặc định http://127.0.0.1:8000)",
    )
    parser.add_argument(
        "--device-id",
        default=os.getenv("OGK_DEVICE_ID", default_device_id()),
        help="Mã định danh thiết bị",
    )
    parser.add_argument(
        "--policy-version",
        type=int,
        default=int(os.getenv("OGK_POLICY_VERSION", "0")),
        help="Phiên bản policy khởi đầu",
    )
    parser.add_argument(
        "--heartbeat-interval",
        type=float,
        default=float(os.getenv("OGK_HEARTBEAT_INTERVAL", "15.0")),
        help="Chu kỳ heartbeat & sync policy (giây)",
    )
    parser.add_argument(
        "--guard-tick",
        type=float,
        default=float(os.getenv("OGK_GUARD_TICK", "5.0")),
        help="Chu kỳ cập nhật thời gian sử dụng (giây)",
    )
    parser.add_argument(
        "--process-interval",
        type=float,
        default=float(os.getenv("OGK_PROCESS_INTERVAL", "3.0")),
        help="Chu kỳ quét tiến trình bị cấm (giây)",
    )
    parser.add_argument(
        "--state-file",
        default=os.getenv("OGK_USAGE_STATE_FILE", "agent/usage_state.json"),
        help="File lưu trạng thái thời gian sử dụng",
    )
    parser.add_argument(
        "--cache-file",
        default=os.getenv("OGK_POLICY_CACHE_FILE", "agent/policy_cache.json"),
        help="File cache policy cục bộ",
    )
    parser.add_argument(
        "--process-dry-run",
        action="store_true",
        help="Chỉ ghi nhận tiến trình khớp danh sách cấm mà không tắt tiến trình thật",
    )
    parser.add_argument(
        "--dns-host",
        default=os.getenv("OGK_DNS_HOST", "127.0.0.1"),
        help="Địa chỉ lắng nghe UDP của DNS proxy",
    )
    parser.add_argument(
        "--dns-port",
        type=int,
        default=int(os.getenv("OGK_DNS_PORT", "15353")),
        help="Cổng UDP của DNS proxy (test dùng 15353, chạy thật dùng 53)",
    )
    parser.add_argument(
        "--upstream-ip",
        default=os.getenv("OGK_DNS_UPSTREAM_IP", "8.8.8.8"),
        help="IP DNS upstream",
    )
    parser.add_argument(
        "--upstream-port",
        type=int,
        default=int(os.getenv("OGK_DNS_UPSTREAM_PORT", "53")),
        help="Cổng DNS upstream",
    )
    parser.add_argument(
        "--block-domain",
        nargs="*",
        default=[],
        help="Danh sách domain chặn dự phòng ban đầu",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    cache_path = Path(args.cache_file)
    state_path = Path(args.state_file)

    initial_domains = {normalize_domain(d) for d in args.block_domain if normalize_domain(d)}
    policy_store = PolicyStore(initial_domains=initial_domains, cache_file=cache_path)
    policy_store.load_cache()

    time_guard = UsageTimeGuard(
        state_file=state_path,
        policy=load_initial_time_policy(cache_path),
    )
    proc_guard = ProcessGuard(
        blocked_processes=load_initial_blocked_processes(cache_path),
        dry_run=args.process_dry_run,
    )

    stop_event = threading.Event()

    threads = [
        threading.Thread(
            target=heartbeat_sync_worker,
            name="heartbeat-sync",
            args=(
                args.server,
                args.device_id,
                args.policy_version,
                args.heartbeat_interval,
                policy_store,
                time_guard,
                proc_guard,
                cache_path,
                stop_event,
            ),
            daemon=False,
        ),
        threading.Thread(
            target=guard_worker,
            name="time-guard",
            args=(time_guard, max(0.5, args.guard_tick), stop_event),
            daemon=False,
        ),
        threading.Thread(
            target=process_guard_worker,
            name="process-guard",
            args=(proc_guard, max(0.5, args.process_interval), stop_event),
            daemon=False,
        ),
        threading.Thread(
            target=serve_dns,
            name="dns-proxy",
            args=(
                args.dns_host,
                args.dns_port,
                args.upstream_ip,
                args.upstream_port,
                policy_store,
                stop_event,
            ),
            daemon=False,
        ),
    ]

    for t in threads:
        t.start()

    logger.info(
        "Agent khởi động hoàn tất (server=%s, device_id=%s, dns=%s:%d). Nhấn Ctrl+C để dừng.",
        args.server,
        args.device_id,
        args.dns_host,
        args.dns_port,
    )

    try:
        while not stop_event.is_set():
            time.sleep(0.5)
    except KeyboardInterrupt:
        logger.info("Nhận Ctrl+C, đang dừng toàn bộ luồng của Agent...")
        stop_event.set()
    finally:
        stop_event.set()
        for t in threads:
            t.join(timeout=5.0)
            if t.is_alive():
                logger.warning("Luồng %s chưa thoát kịp sau 5s", t.name)
        logger.info("Agent đã dừng hoàn toàn.")


if __name__ == "__main__":
    main()