from concurrent.futures import ThreadPoolExecutor
import ipaddress
import os
import socket
import struct
import threading
import time
from typing import Callable, Iterable

from categorizer import DomainCategorizer, is_always_allowed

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
    return tx_id + flags + counts + query[12:qend + 4]


def _build_nxdomain(query: bytes, qend: int) -> bytes:
    tx_id = query[:2]
    flags = struct.pack("!H", 0x8583)
    qdcount = struct.unpack("!H", query[4:6])[0]
    counts = struct.pack("!HHHH", qdcount, 0, 0, 0)
    return tx_id + flags + counts + query[12:qend + 4]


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


def _build_query(tx_id: bytes, host: str, qtype: int) -> bytes:
    header: bytes = tx_id + struct.pack("!HHHHH", 0x0100, 1, 0, 0, 0)
    labels: list[str] = _normalize_domain(host).split(".")
    qname: bytes = b"".join(bytes([len(label)]) + label.encode("ascii") for label in labels if label)
    return header + qname + b"\x00" + struct.pack("!HH", qtype, 1)


def _parse_answer_ips(response: bytes) -> list[str]:
    ips: list[str] = []
    if len(response) < 12:
        return ips
    qdcount, ancount = struct.unpack("!HH", response[4:8])
    offset: int = 12
    for _ in range(qdcount):
        offset = _parse_qname(response, offset)[1] + 4
    for _ in range(ancount):
        offset = _parse_qname(response, offset)[1]
        if offset + 10 > len(response):
            break
        rtype, _rclass, _ttl, length = struct.unpack("!HHIH", response[offset : offset + 10])
        offset += 10
        data: bytes = response[offset : offset + length]
        offset += length
        is_address: bool = (rtype == 1 and len(data) == 4) or (rtype == 28 and len(data) == 16)
        if is_address:
            ips.append(str(ipaddress.ip_address(data)))
    return ips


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
        self._category_block_enabled = True
        self._safesearch_enabled: bool = True
        self.categorizer = DomainCategorizer()
        self._last_logged: dict[tuple[str, str], float] = {}
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._socks: list[socket.socket] = []
        self._threads: list[threading.Thread] = []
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

    def update_policy(self, blocked_domains: Iterable[str], safesearch_enabled: bool = True, category_block_enabled: bool = True) -> None:
        cleaned = {_normalize_domain(d) for d in blocked_domains if _normalize_domain(d)}
        with self._lock:
            self._blocked_domains = cleaned
            self._safesearch_enabled = bool(safesearch_enabled)
            self._category_block_enabled = bool(category_block_enabled)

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
        return is_always_allowed(_normalize_domain(domain))

    def _is_blocked(self, domain: str) -> bool:
        d = _normalize_domain(domain)
        if not d or self._is_always_allowed(d):
            return False
        with self._lock:
            if any(d == r or d.endswith("." + r) for r in self._blocked_domains):
                return True
        return self.categorizer.is_blocked(d, self._category_block_enabled)

    def _get_safesearch_target(self, domain: str) -> str | None:
        with self._lock:
            if not self._safesearch_enabled:
                return None
        return SAFESEARCH_TARGET_MAP.get(_normalize_domain(domain))

    def _prefer_upstream(self, addr: tuple[str, int]) -> None:
        """Dua may chu vua tra loi len dau, de lan sau khong phai cho may chu chet."""
        with self._lock:
            if addr in self.upstream_list and self.upstream_list[0] != addr:
                self.upstream_list.remove(addr)
                self.upstream_list.insert(0, addr)

    def _forward_upstream(self, query: bytes) -> bytes | None:
        with self._lock:
            targets = list(self.upstream_list)
        for addr in targets:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as up:
                    up.settimeout(0.8)
                    up.sendto(query, addr)
                    resp, _ = up.recvfrom(4096)
                    if resp:
                        self._prefer_upstream(addr)
                        return resp
            except Exception:
                continue
        return None

    def resolve_upstream_ips(self, host: str) -> list[str] | None:
        ips: list[str] = []
        answered: bool = False
        for qtype in (1, 28):
            tx_id: bytes = os.urandom(2)
            try:
                response: bytes | None = self._forward_upstream(_build_query(tx_id, host, qtype))
            except (UnicodeError, ValueError):
                return []
            is_reply: bool = response is not None and len(response) >= 12 and response[:2] == tx_id and (response[3] & 0x0F) in (0, 3)
            if is_reply:
                answered = True
                ips.extend(_parse_answer_ips(response))
        return ips if answered else None

    def _send_safe(self, payload: bytes, addr: tuple, sock: socket.socket) -> bool:
        try:
            sock.sendto(payload, addr)
            return True
        except OSError:
            return False

    def _handle_packet(self, data: bytes, addr: tuple, sock: socket.socket) -> None:
        if len(data) < 12:
            return
        try:
            qname, qend = _parse_qname(data, 12)
        except Exception:
            return
        if not qname:
            return

        qtype = _parse_qtype(data, qend)

        if self._is_blocked(qname):
            if self._send_safe(_build_nxdomain(data, qend), addr, sock):
                self._emit_event("blocked_domain", qname)
            return

        ss_target = self._get_safesearch_target(qname)
        if ss_target:
            if qtype == 1:
                ips = _resolve_ipv4_list(ss_target) or (["204.79.197.220"] if "bing" in ss_target else [])
                if ips and self._send_safe(_build_a_response(data, qend, ips), addr, sock):
                    self._emit_event("domain_query", qname)
                    return
            elif qtype == 28:
                tx_id = data[:2]
                flags = struct.pack("!H", 0x8180)
                qdcount = struct.unpack("!H", data[4:6])[0]
                question = data[12 : qend + 4] if qend + 4 <= len(data) else data[12:qend]
                if self._send_safe(tx_id + flags + struct.pack("!HHHH", qdcount, 0, 0, 0) + question, addr, sock):
                    self._emit_event("domain_query", qname)
                    return

        resp = self._forward_upstream(data)
        if resp:
            if self._send_safe(resp, addr, sock) and qtype in (1, 28, 65):
                self._emit_event("domain_query", qname)
        else:
            self._send_safe(_build_servfail(data, qend), addr, sock)

    def _serve(self, host: str) -> None:
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        try:
            sock = socket.socket(family, socket.SOCK_DGRAM)
        except OSError as exc:
            print(f"[dns_proxy] May khong ho tro {host}: {exc}")
            return
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((host, self.listen_port))
        except OSError as exc:
            print(f"[dns_proxy] Khong bind duoc {host}:{self.listen_port}: {exc}")
            sock.close()
            return
        sock.settimeout(0.5)
        self._socks.append(sock)
        print(f"[dns_proxy] Dang lang nghe tai {host}:{self.listen_port}")
        try:
            while not self._stop_event.is_set():
                try:
                    data, addr = sock.recvfrom(4096)
                except socket.timeout:
                    continue
                except ConnectionResetError:
                    # Windows: ben hoi da dong cong truoc khi nhan tra loi; socket van dung duoc
                    continue
                except OSError as exc:
                    if self._stop_event.is_set():
                        break
                    print(f"[dns_proxy] Loi nhan goi: {exc}")
                    self._stop_event.wait(0.5)
                    continue
                try:
                    self._pool.submit(self._handle_packet, data, addr, sock)
                except (RuntimeError, AttributeError):
                    break
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def start(self) -> bool:
        if any(t.is_alive() for t in self._threads):
            return True
        self._stop_event.clear()
        self._pool = ThreadPoolExecutor(max_workers=self._max_workers, thread_name_prefix="ogk_dns")
        # Windows duoc tro ca DNS IPv6 ve ::1 nen phai nghe ca hai
        hosts = [self.listen_host] + (["::1"] if self.listen_host == "127.0.0.1" else [])
        self._threads = [threading.Thread(target=self._serve, args=(host,), daemon=True) for host in hosts]
        for thread in self._threads:
            thread.start()
        return True

    def stop(self) -> None:
        self._stop_event.set()
        for sock in self._socks:
            try:
                sock.close()
            except OSError:
                pass
        self._socks = []
        if self._pool:
            self._pool.shutdown(wait=False)
            self._pool = None
