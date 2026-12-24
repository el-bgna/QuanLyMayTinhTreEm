from concurrent.futures import ThreadPoolExecutor
import socket
import struct
import threading
import time
from typing import Callable, Iterable

<<<<<<< HEAD
=======
from categorizer import DomainCategorizer

>>>>>>> them-enroll-code-and-fix-agent
ALWAYS_ALLOW_SUFFIXES = (
    ".edu.vn",
    ".gov.vn",
    "tongdai111.vn",
    "111.gov.vn",
)

SAFESEARCH_TARGET_MAP = {
    "google.com": "forcesafesearch.google.com",
    "www.google.com": "forcesafesearch.google.com",
    "google.com.vn": "forcesafesearch.google.com",
    "www.google.com.vn": "forcesafesearch.google.com",
    "bing.com": "strict.bing.com",
    "www.bing.com": "strict.bing.com",
    "youtube.com": "restrict.youtube.com",
    "www.youtube.com": "restrict.youtube.com",
    "m.youtube.com": "restrict.youtube.com",
}

DEFAULT_UPSTREAMS = (("1.1.1.1", 53), ("8.8.8.8", 53), ("9.9.9.9", 53))


def _normalize_domain(name: str) -> str:
    return name.strip().lower().rstrip(".")


def _parse_qname(data: bytes, offset: int) -> tuple[str, int]:
    labels = []
    jumped = False
    orig_offset = offset
    while offset < len(data):
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(data):
                break
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                orig_offset = offset + 2
                jumped = True
            offset = pointer
            continue
        offset += 1
        labels.append(data[offset : offset + length].decode("ascii", errors="ignore"))
        offset += length
    return ".".join(labels).lower(), (orig_offset if jumped else offset)


def _parse_qtype(data: bytes, qend: int) -> int:
    if qend + 2 > len(data):
        return 1
    return struct.unpack("!H", data[qend : qend + 2])[0]


def _build_servfail(query: bytes, qend: int) -> bytes:
    tx_id = query[:2]
    flags = struct.pack("!H", 0x8182)
    qdcount = struct.unpack("!H", query[4:6])[0]
    counts = struct.pack("!HHHH", qdcount, 0, 0, 0)
    return tx_id + flags + counts + query[12:qend]


def _build_nxdomain(query: bytes, qend: int) -> bytes:
    tx_id = query[:2]
    flags = struct.pack("!H", 0x8583)
    qdcount = struct.unpack("!H", query[4:6])[0]
    counts = struct.pack("!HHHH", qdcount, 0, 0, 0)
    return tx_id + flags + counts + query[12:qend]


def _resolve_ipv4_list(hostname: str) -> list[str]:
    ips: list[str] = []
    try:
        infos = socket.getaddrinfo(hostname, None, family=socket.AF_INET, type=socket.SOCK_DGRAM)
        for info in infos:
            ip = info[4][0]
            if ip not in ips:
                ips.append(ip)
    except OSError:
        pass
    return ips


def _build_a_response(query: bytes, qend: int, ipv4_list: list[str], ttl: int = 300) -> bytes:
    tx_id = query[:2]
    flags = struct.pack("!H", 0x8180)
    qdcount = struct.unpack("!H", query[4:6])[0]
    question = query[12 : qend + 4] if qend + 4 <= len(query) else query[12:qend]
    answers = b""
    ancount = 0
    for ip in ipv4_list:
        try:
            packed_ip = socket.inet_aton(ip)
        except OSError:
            continue
        answers += struct.pack("!HHHIH", 0xC00C, 1, 1, ttl, 4) + packed_ip
        ancount += 1
    counts = struct.pack("!HHHH", qdcount, ancount, 0, 0)
    return tx_id + flags + counts + question + answers


class LocalDNSProxy:
    def __init__(
        self,
        listen_host: str = "127.0.0.1",
        listen_port: int = 53,
        upstream_dns: tuple[str, int] | Iterable[tuple[str, int]] = DEFAULT_UPSTREAMS,
        on_event: Callable[[str, str], None] | None = None,
        log_cooldown_sec: float = 5.0,
        max_workers: int = 16,
    ):
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.on_event = on_event
        self.log_cooldown_sec = log_cooldown_sec
        self._max_workers = max(4, int(max_workers))
        self._blocked_domains: set[str] = set()
<<<<<<< HEAD
        self._safesearch_enabled: bool = True
=======
        self._category_block_enabled = True
        self._safesearch_enabled: bool = True
        self.categorizer = DomainCategorizer()
>>>>>>> them-enroll-code-and-fix-agent
        self._last_logged: dict[tuple[str, str], float] = {}
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._pool: ThreadPoolExecutor | None = None
        self.upstream_list: list[tuple[str, int]] = []
        self.upstream_dns: tuple[str, int] = DEFAULT_UPSTREAMS[0]
        self.set_upstreams(
            upstream_dns
            if not (isinstance(upstream_dns, tuple) and len(upstream_dns) == 2 and isinstance(upstream_dns[0], str))
            else [upstream_dns]
        )

    def set_upstreams(self, upstreams: Iterable[tuple[str, int]]) -> None:
        cleaned: list[tuple[str, int]] = []
        for item in upstreams:
            if not item or len(item) != 2:
                continue
            host, port = str(item[0]).strip(), int(item[1])
            if host and host not in ("127.0.0.1", "0.0.0.0", "::1"):
                pair = (host, port)
                if pair not in cleaned:
                    cleaned.append(pair)
        for fb in DEFAULT_UPSTREAMS:
            if fb not in cleaned:
                cleaned.append(fb)
        with self._lock:
            self.upstream_list = cleaned
            self.upstream_dns = cleaned[0]

<<<<<<< HEAD
    def update_policy(self, blocked_domains: Iterable[str], safesearch_enabled: bool = True) -> None:
=======
    def update_policy(self, blocked_domains: Iterable[str], safesearch_enabled: bool = True, category_block_enabled: bool = True) -> None:
>>>>>>> them-enroll-code-and-fix-agent
        cleaned = {_normalize_domain(d) for d in blocked_domains if _normalize_domain(d)}
        with self._lock:
            self._blocked_domains = cleaned
            self._safesearch_enabled = bool(safesearch_enabled)
<<<<<<< HEAD
=======
            self._category_block_enabled = bool(category_block_enabled)
>>>>>>> them-enroll-code-and-fix-agent

    def _emit_event(self, ev_type: str, domain: str) -> None:
        if not self.on_event:
            return
        nd = _normalize_domain(domain)
        if not nd:
            return
        now = time.monotonic()
        key = (ev_type, nd)
        with self._lock:
            if now - self._last_logged.get(key, 0.0) < self.log_cooldown_sec:
                return
            self._last_logged[key] = now
        try:
            self.on_event(ev_type, nd)
        except Exception as exc:
            print(f"[dns_proxy] Loi emit event {nd}: {exc}")

    def _is_always_allowed(self, domain: str) -> bool:
        d = _normalize_domain(domain)
        return any(d == s.lstrip(".") or d.endswith(s) for s in ALWAYS_ALLOW_SUFFIXES)

    def _is_blocked(self, domain: str) -> bool:
        d = _normalize_domain(domain)
        if not d or self._is_always_allowed(d):
            return False
        with self._lock:
<<<<<<< HEAD
            return any(d == r or d.endswith("." + r) for r in self._blocked_domains)
=======
            if any(d == r or d.endswith("." + r) for r in self._blocked_domains):
                return True
        return self.categorizer.is_blocked(d, self._category_block_enabled)
>>>>>>> them-enroll-code-and-fix-agent

    def _get_safesearch_target(self, domain: str) -> str | None:
        with self._lock:
            if not self._safesearch_enabled:
                return None
        return SAFESEARCH_TARGET_MAP.get(_normalize_domain(domain))

    def _forward_upstream(self, query: bytes) -> bytes | None:
        with self._lock:
            targets = list(self.upstream_list[:2])
        for addr in targets:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as up:
                    up.settimeout(0.8)
                    up.sendto(query, addr)
                    resp, _ = up.recvfrom(4096)
                    if resp:
                        return resp
            except Exception:
                continue
        return None

    def _send_safe(self, payload: bytes, addr: tuple[str, int]) -> bool:
        if not self._sock:
            return False
        try:
            self._sock.sendto(payload, addr)
            return True
        except OSError:
            return False

    def _handle_packet(self, data: bytes, addr: tuple[str, int]) -> None:
        if len(data) < 12 or not self._sock:
            return
        try:
            qname, qend = _parse_qname(data, 12)
        except Exception:
            return
        if not qname:
            return

        qtype = _parse_qtype(data, qend)

        if self._is_blocked(qname):
            if self._send_safe(_build_nxdomain(data, qend), addr):
                self._emit_event("blocked_domain", qname)
            return

        ss_target = self._get_safesearch_target(qname)
        if ss_target:
            if qtype == 1:
                ips = _resolve_ipv4_list(ss_target) or (["204.79.197.220"] if "bing" in ss_target else [])
                if ips and self._send_safe(_build_a_response(data, qend, ips), addr):
                    self._emit_event("domain_query", qname)
                    return
            elif qtype == 28:
                tx_id = data[:2]
                flags = struct.pack("!H", 0x8180)
                qdcount = struct.unpack("!H", data[4:6])[0]
                question = data[12 : qend + 4] if qend + 4 <= len(data) else data[12:qend]
                if self._send_safe(tx_id + flags + struct.pack("!HHHH", qdcount, 0, 0, 0) + question, addr):
                    self._emit_event("domain_query", qname)
                    return

        resp = self._forward_upstream(data)
        if resp:
            if self._send_safe(resp, addr) and qtype in (1, 28, 65):
                self._emit_event("domain_query", qname)
        else:
            self._send_safe(_build_servfail(data, qend), addr)

    def _serve(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((self.listen_host, self.listen_port))
        except OSError as exc:
            print(f"[dns_proxy] Khong bind duoc {self.listen_host}:{self.listen_port}: {exc}")
            sock.close()
            return
        sock.settimeout(0.5)
        self._sock = sock
        pool = ThreadPoolExecutor(max_workers=self._max_workers, thread_name_prefix="ogk_dns")
        self._pool = pool
        print(f"[dns_proxy] Dang lang nghe tai {self.listen_host}:{self.listen_port}")
        try:
            while not self._stop_event.is_set():
                try:
                    data, addr = sock.recvfrom(4096)
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    pool.submit(self._handle_packet, data, addr)
                except RuntimeError:
                    break
        finally:
            pool.shutdown(wait=False)
            self._pool = None
            try:
                sock.close()
            except OSError:
                pass

    def start(self) -> bool:
        if self._thread and self._thread.is_alive():
            return True
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        return True

    def stop(self) -> None:
        self._stop_event.set()
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass