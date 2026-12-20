import socket
import struct
import threading
from typing import Callable, Iterable

# Danh sách miễn chặn vĩnh viễn (NT6)
ALWAYS_ALLOW_SUFFIXES = (
    ".edu.vn",
    ".gov.vn",
    "tongdai111.vn",
    "111.gov.vn",
)

# Ánh xạ SafeSearch -> tên miền đích an toàn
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


NOISE_DOMAIN_SUFFIXES = (
    ".in-addr.arpa",
    ".ip6.arpa",
    "in-addr.arpa",
    "ip6.arpa",
    "windowsupdate.com",
    "update.microsoft.com",
    "ntp.msn.com",
    "msn.com",
    "bing.com",
    "akamaized.net",
    "scorecardresearch.com",
    "events.data.microsoft.com",
    "data.msn.com",
)

def _is_noise_domain(domain: str) -> bool:
    d = (domain or "").strip().lower().rstrip(".")
    if not d or "." not in d:
        return True
    return any(d == s or d.endswith("." + s) for s in NOISE_DOMAIN_SUFFIXES)


class LocalDNSProxy:
    def __init__(
        self,
        listen_host: str = "127.0.0.1",
        listen_port: int = 53,
        upstream_dns: tuple[str, int] = ("8.8.8.8", 53),
        on_event: Callable[[str, str], None] | None = None,
    ):
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.upstream_dns = upstream_dns
        self.on_event = on_event
        self._blocked_domains: set[str] = set()
        self._safesearch_enabled: bool = True
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None

    def update_policy(self, blocked_domains: Iterable[str], safesearch_enabled: bool = True) -> None:
        cleaned = set()
        for d in blocked_domains:
            nd = _normalize_domain(d)
            if nd:
                cleaned.add(nd)
        with self._lock:
            self._blocked_domains = cleaned
            self._safesearch_enabled = bool(safesearch_enabled)

    def _is_always_allowed(self, domain: str) -> bool:
        d = _normalize_domain(domain)
        return any(d == s.lstrip(".") or d.endswith(s) for s in ALWAYS_ALLOW_SUFFIXES)

    def _is_blocked(self, domain: str) -> bool:
        d = _normalize_domain(domain)
        if not d or self._is_always_allowed(d):
            return False
        with self._lock:
            for rule in self._blocked_domains:
                if d == rule or d.endswith("." + rule):
                    return True
        return False

    def _get_safesearch_target(self, domain: str) -> str | None:
        with self._lock:
            if not self._safesearch_enabled:
                return None
        return SAFESEARCH_TARGET_MAP.get(_normalize_domain(domain))

    def _forward_upstream(self, query: bytes) -> bytes | None:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as up:
                up.settimeout(2.5)
                up.sendto(query, self.upstream_dns)
                resp, _ = up.recvfrom(4096)
                return resp
        except Exception:
            return None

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
            resp = _build_nxdomain(data, qend)
            self._sock.sendto(resp, addr)
            if self.on_event and not _is_noise_domain(qname):
                self.on_event("blocked_domain", qname)
            return

        ss_target = self._get_safesearch_target(qname)
        if ss_target:
            if qtype == 1:  # A (IPv4)
                ips = _resolve_ipv4_list(ss_target)
                # Fallback dự phòng cho Bing strict VIP nếu getaddrinfo gặp sự cố tạm thời
                if not ips and "bing" in ss_target:
                    ips = ["204.79.197.220"]
                if ips:
                    resp = _build_a_response(data, qend, ips)
                    self._sock.sendto(resp, addr)
                    if self.on_event and not _is_noise_domain(qname):
                        self.on_event("domain_query", qname)
                    return
            elif qtype == 28:  # AAAA (IPv6) -> trả phản hồi rỗng để ép client dùng IPv4 SafeSearch
                tx_id = data[:2]
                flags = struct.pack("!H", 0x8180)
                qdcount = struct.unpack("!H", data[4:6])[0]
                question = data[12 : qend + 4] if qend + 4 <= len(data) else data[12:qend]
                resp = tx_id + flags + struct.pack("!HHHH", qdcount, 0, 0, 0) + question
                self._sock.sendto(resp, addr)
                if self.on_event and not _is_noise_domain(qname):
                    self.on_event("domain_query", qname)
                return

    def _serve(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.listen_host, self.listen_port))
        sock.settimeout(0.5)
        self._sock = sock
        print(f"[dns_proxy] Dang lang nghe tai {self.listen_host}:{self.listen_port}")
        while not self._stop_event.is_set():
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_packet, args=(data, addr), daemon=True).start()
        sock.close()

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