import argparse
import json
import socket
import struct
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any


def normalize_domain(raw: str) -> str:
    domain = raw.strip().lower().rstrip(".")
    if domain.startswith("*."):
        domain = domain[2:]
    if "://" in domain:
        domain = domain.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0]
    return domain


def extract_policy_payload(data: Any) -> tuple[list[str], str | None]:
    if not isinstance(data, dict):
        return [], None

    container = data.get("data") if isinstance(data.get("data"), dict) else data
    if not isinstance(container, dict):
        container = data

    raw_domains: list[str] = []
    for key in ("blocked_domains", "domains", "blocklist", "blacklist"):
        val = container.get(key)
        if isinstance(val, list):
            raw_domains = [str(item) for item in val if item is not None]
            break

    if not raw_domains and isinstance(container.get("rules"), list):
        for rule in container["rules"]:
            if isinstance(rule, dict):
                dom = rule.get("domain") or rule.get("pattern") or rule.get("value")
                if dom:
                    raw_domains.append(str(dom))
            elif isinstance(rule, str) and rule.strip():
                raw_domains.append(rule.strip())

    version: str | None = None
    for v_key in ("policy_version", "version", "latest_policy_version"):
        v_val = container.get(v_key)
        if v_val is None and isinstance(data, dict):
            v_val = data.get(v_key)
        if v_val is not None:
            version = str(v_val)
            break

    return raw_domains, version


class PolicyStore:
    def __init__(self, initial_domains: set[str], cache_file: Path) -> None:
        self._lock = threading.Lock()
        self._blocked: frozenset[str] = frozenset(
            d for d in (normalize_domain(x) for x in initial_domains) if d
        )
        self._version: str | None = None
        self._cache_file = cache_file

    def get_snapshot(self) -> frozenset[str]:
        with self._lock:
            return self._blocked

    def get_version(self) -> str | None:
        with self._lock:
            return self._version

    def _persist_cache(self, snapshot_list: list[str], ver_to_save: str | None) -> None:
        try:
            self._cache_file.parent.mkdir(parents=True, exist_ok=True)
            merged: dict[str, Any] = {}
            if self._cache_file.exists():
                try:
                    existing = json.loads(self._cache_file.read_text(encoding="utf-8"))
                    if isinstance(existing, dict):
                        merged.update(existing)
                except (OSError, json.JSONDecodeError):
                    pass

            merged["blocked_domains"] = snapshot_list
            if ver_to_save is not None:
                merged["policy_version"] = ver_to_save

            self._cache_file.write_text(
                json.dumps(merged, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
        except OSError as exc:
            print(f"[policy] Cache write warning: {exc}")

    def load_cache(self) -> None:
        if not self._cache_file.exists():
            return
        try:
            payload = json.loads(self._cache_file.read_text(encoding="utf-8"))
            if not isinstance(payload, dict):
                return
            domains, ver = extract_policy_payload(payload)
            cleaned = frozenset(d for d in (normalize_domain(x) for x in domains) if d)
            with self._lock:
                if "blocked_domains" in payload or cleaned:
                    self._blocked = cleaned
                if ver is not None:
                    self._version = str(ver)
            print(
                f"[policy] Loaded cache from {self._cache_file} "
                f"(version={self._version}, count={len(self._blocked)})"
            )
        except (OSError, json.JSONDecodeError) as exc:
            print(f"[policy] Cache read warning: {exc}")

    def update_from_server(self, domains: list[str], version: str | None, persist: bool = True) -> bool:
        cleaned = frozenset(d for d in (normalize_domain(str(x)) for x in domains) if d)
        with self._lock:
            changed = (cleaned != self._blocked) or (version is not None and version != self._version)
            self._blocked = cleaned
            if version is not None:
                self._version = str(version)
            snapshot_list = sorted(self._blocked)
            ver_to_save = self._version

        if persist:
            self._persist_cache(snapshot_list, ver_to_save)
        return changed

    def apply_policy_dict(self, payload: Any, persist: bool = False) -> bool:
        domains, version = extract_policy_payload(payload)
        return self.update_from_server(domains, version, persist=persist)


def build_policy_url(base_url: str, device_id: str | None) -> str:
    url = base_url.strip()
    if "{device_id}" in url and device_id:
        return url.format(device_id=urllib.parse.quote(device_id))
    if device_id:
        parsed = urllib.parse.urlparse(url)
        query = dict(urllib.parse.parse_qsl(parsed.query))
        if "device_id" not in query:
            query["device_id"] = device_id
            new_query = urllib.parse.urlencode(query)
            return urllib.parse.urlunparse(parsed._replace(query=new_query))
    return url


def fetch_policy_once(policy_url: str, timeout: float = 4.0) -> tuple[list[str], str | None]:
    req = urllib.request.Request(
        policy_url,
        headers={
            "Accept": "application/json",
            "User-Agent": "OGK-Agent-DNS-Proxy/1.0",
        },
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        status = getattr(resp, "status", 200)
        if status < 200 or status >= 300:
            raise RuntimeError(f"HTTP {status}")
        body = resp.read().decode("utf-8")
        parsed = json.loads(body)
        return extract_policy_payload(parsed)


def policy_sync_worker(
    store: PolicyStore,
    policy_url: str,
    interval: float,
    stop_event: threading.Event,
) -> None:
    while not stop_event.is_set():
        try:
            domains, version = fetch_policy_once(policy_url)
            changed = store.update_from_server(domains, version, persist=True)
            if changed:
                print(
                    f"[policy] Synced from server (version={version}, "
                    f"blocked={sorted(store.get_snapshot())})"
                )
        except urllib.error.URLError as exc:
            print(f"[policy] Sync unreachable ({exc.reason}); keeping current policy")
        except (TimeoutError, json.JSONDecodeError, RuntimeError, OSError) as exc:
            print(f"[policy] Sync error ({exc}); keeping current policy")

        if stop_event.wait(interval):
            break


def parse_qname(packet: bytes, offset: int = 12) -> tuple[str, int]:
    labels: list[str] = []
    pos = offset
    while pos < len(packet):
        length = packet[pos]
        if length == 0:
            pos += 1
            break
        if length & 0xC0 == 0xC0:
            if pos + 1 >= len(packet):
                break
            pointer = ((length & 0x3F) << 8) | packet[pos + 1]
            part, _ = parse_qname(packet, pointer)
            if part:
                labels.append(part)
            pos += 2
            return ".".join(labels).lower(), pos
        pos += 1
        if pos + length > len(packet):
            break
        labels.append(packet[pos : pos + length].decode("utf-8", errors="replace"))
        pos += length
    return ".".join(labels).lower(), pos


def build_nxdomain_response(query: bytes, qname_end: int) -> bytes:
    if len(query) < 12:
        return b""
    txid = query[:2]
    flags = struct.pack("!H", 0x8183)
    qdcount = query[4:6]
    zeros = struct.pack("!HHH", 0, 0, 0)
    question = query[12:qname_end]
    return txid + flags + qdcount + zeros + question


def forward_to_upstream(
    query: bytes,
    upstream_ip: str,
    upstream_port: int,
    timeout: float = 3.0,
) -> bytes:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as up_sock:
        up_sock.settimeout(timeout)
        up_sock.sendto(query, (upstream_ip, upstream_port))
        data, _ = up_sock.recvfrom(4096)
        return data


def is_blocked_domain(domain: str, blocked: frozenset[str]) -> bool:
    norm = normalize_domain(domain)
    if not norm or not blocked:
        return False
    if norm in blocked:
        return True
    parts = norm.split(".")
    for i in range(1, len(parts)):
        parent = ".".join(parts[i:])
        if parent in blocked:
            return True
    return False


def serve_dns(
    listen_host: str,
    listen_port: int,
    upstream_ip: str,
    upstream_port: int,
    policy_store: PolicyStore,
    stop_event: threading.Event,
) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((listen_host, listen_port))
        sock.settimeout(1.0)
        print(
            f"[dns-proxy] Listening UDP {listen_host}:{listen_port} -> "
            f"upstream {upstream_ip}:{upstream_port} | blocked={sorted(policy_store.get_snapshot())}"
        )
        while not stop_event.is_set():
            try:
                data, addr = sock.recvfrom(4096)
            except TimeoutError:
                continue
            except OSError as exc:
                if stop_event.is_set():
                    break
                print(f"[dns-proxy] SOCKET ERR: {exc}")
                time.sleep(0.2)
                continue

            if len(data) < 12:
                continue

            domain, pos = parse_qname(data, 12)
            qtype = struct.unpack("!H", data[pos : pos + 2])[0] if pos + 2 <= len(data) else 0
            blocked_snapshot = policy_store.get_snapshot()

            if is_blocked_domain(domain, blocked_snapshot):
                resp = build_nxdomain_response(data, pos + 4 if pos + 4 <= len(data) else len(data))
                if resp:
                    sock.sendto(resp, addr)
                print(f"[dns-proxy] BLOCK (NXDOMAIN) qtype={qtype} domain={domain} from={addr[0]}:{addr[1]}")
            else:
                try:
                    resp = forward_to_upstream(data, upstream_ip, upstream_port)
                    sock.sendto(resp, addr)
                    print(f"[dns-proxy] ALLOW (FORWARD)  qtype={qtype} domain={domain} from={addr[0]}:{addr[1]}")
                except TimeoutError:
                    print(f"[dns-proxy] TIMEOUT upstream for domain={domain}")
                except OSError as exc:
                    print(f"[dns-proxy] UPSTREAM ERR domain={domain}: {exc}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Local DNS proxy with dynamic policy sync for OGK-Project")
    parser.add_argument("--host", default="127.0.0.1", help="Địa chỉ lắng nghe UDP (mặc định 127.0.0.1)")
    parser.add_argument("--port", type=int, default=15353, help="Cổng UDP (test dùng 15353, chạy thật dùng 53)")
    parser.add_argument("--upstream-ip", default="8.8.8.8", help="IP DNS upstream (mặc định 8.8.8.8)")
    parser.add_argument("--upstream-port", type=int, default=53, help="Cổng DNS upstream (mặc định 53)")
    parser.add_argument(
        "--block",
        nargs="*",
        default=[],
        help="Danh sách domain chặn ban đầu / dự phòng",
    )
    parser.add_argument(
        "--policy-url",
        default="",
        help="URL endpoint lấy policy từ Backend FastAPI (vd: http://127.0.0.1:8000/policy)",
    )
    parser.add_argument("--device-id", default="", help="Mã định danh thiết bị gửi kèm khi lấy policy")
    parser.add_argument(
        "--sync-interval",
        type=float,
        default=15.0,
        help="Chu kỳ đồng bộ policy từ Server tính bằng giây (mặc định 15s)",
    )
    parser.add_argument(
        "--cache-file",
        default="agent/policy_cache.json",
        help="Đường dẫn file lưu cache policy cục bộ",
    )
    args = parser.parse_args()

    initial_domains = {normalize_domain(d) for d in args.block if normalize_domain(d)}
    store = PolicyStore(initial_domains=initial_domains, cache_file=Path(args.cache_file))
    store.load_cache()

    stop_event = threading.Event()
    sync_thread: threading.Thread | None = None

    resolved_url = build_policy_url(args.policy_url, args.device_id.strip() or None) if args.policy_url.strip() else ""
    if resolved_url:
        try:
            domains, version = fetch_policy_once(resolved_url)
            store.update_from_server(domains, version, persist=True)
            print(
                f"[policy] Initial sync OK from {resolved_url} "
                f"(version={version}, blocked={sorted(store.get_snapshot())})"
            )
        except Exception as exc:
            print(f"[policy] Initial sync failed ({exc}); using fallback/cache")

        sync_thread = threading.Thread(
            target=policy_sync_worker,
            args=(store, resolved_url, max(2.0, args.sync_interval), stop_event),
            daemon=True,
            name="policy-sync-thread",
        )
        sync_thread.start()

    try:
        serve_dns(
            listen_host=args.host,
            listen_port=args.port,
            upstream_ip=args.upstream_ip,
            upstream_port=args.upstream_port,
            policy_store=store,
            stop_event=stop_event,
        )
    except KeyboardInterrupt:
        print("\n[dns-proxy] Stopping...")
    finally:
        stop_event.set()
        if sync_thread is not None:
            sync_thread.join(timeout=2.0)


if __name__ == "__main__":
    main()