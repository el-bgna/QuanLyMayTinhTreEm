import socket
import threading
import time

DEFAULT_REASON = "Trang web này đang tạm khóa theo quy định của ba mẹ."
NOTICE_COOLDOWN_SEC = 60.0
EXTENSION_WINDOW_SEC = 30.0


def clean_host(host: str) -> str:
    value: str = (host or "").strip().lower().rstrip(".")
    if value.startswith("www."):
        value = value[4:]
    return value


def match_rule(host: str, rules: list[str]) -> str:
    target: str = clean_host(host)
    for raw in rules:
        rule: str = clean_host(raw)
        matched: bool = bool(rule) and (target == rule or target.endswith("." + rule))
        if matched:
            return rule
    return ""


class BlockNotifier:
    def __init__(self, get_rules, get_reasons, push_notice):
        self.get_rules = get_rules
        self.get_reasons = get_reasons
        self.push_notice = push_notice
        self.lock = threading.Lock()
        self.last_notice: dict[str, float] = {}
        self.extension_seen: dict[str, float] = {}

    def mark_extension(self, host: str) -> None:
        rule: str = match_rule(host, self.get_rules())
        if rule:
            with self.lock:
                self.extension_seen[rule] = time.monotonic()

    def notify(self, host: str) -> bool:
        rule: str = match_rule(host, self.get_rules())
        if not rule:
            return False
        now: float = time.monotonic()
        with self.lock:
            by_extension: bool = rule in self.extension_seen and now - self.extension_seen[rule] < EXTENSION_WINDOW_SEC
            too_soon: bool = rule in self.last_notice and now - self.last_notice[rule] < NOTICE_COOLDOWN_SEC
            if by_extension or too_soon:
                return False
            self.last_notice[rule] = now
        reasons: dict = self.get_reasons()
        reason: str = str(reasons.get(rule) or reasons.get("www." + rule) or "").strip() or DEFAULT_REASON
        self.push_notice({
            "id": f"web-{rule}-{int(time.time() * 1000)}",
            "title": "Trang web tạm khóa theo luật gia đình",
            "message": f"Trang web: {rule}\nLý do: {reason}",
            "reason": reason,
        })
        return True


def parse_sni(data: bytes) -> str:
    try:
        is_hello: bool = data[0] == 0x16 and data[5] == 0x01
        if not is_hello:
            return ""
        pos: int = 43
        pos += 1 + data[pos]
        pos += 2 + int.from_bytes(data[pos:pos + 2], "big")
        pos += 1 + data[pos]
        end: int = pos + 2 + int.from_bytes(data[pos:pos + 2], "big")
        pos += 2
        while pos + 4 <= min(end, len(data)):
            kind: int = int.from_bytes(data[pos:pos + 2], "big")
            size: int = int.from_bytes(data[pos + 2:pos + 4], "big")
            pos += 4
            if kind == 0:
                name_len: int = int.from_bytes(data[pos + 3:pos + 5], "big")
                return data[pos + 5:pos + 5 + name_len].decode("ascii", "ignore")
            pos += size
    except IndexError:
        return ""
    return ""


def parse_http_host(data: bytes) -> str:
    lines: list[str] = data.decode("latin-1").split("\r\n")
    for line in lines[1:]:
        if line.lower().startswith("host:"):
            return line[5:].strip().split(":")[0]
    return ""


def read_request(conn: socket.socket) -> bytes:
    data: bytes = b""
    while len(data) < 20000:
        chunk: bytes = conn.recv(4096)
        if not chunk:
            break
        data += chunk
        is_tls: bool = data[0] == 0x16
        if is_tls:
            complete: bool = len(data) >= 5 and len(data) >= 5 + int.from_bytes(data[3:5], "big")
        else:
            complete = b"\r\n\r\n" in data
        if complete:
            break
    return data


def serve_connection(conn: socket.socket, on_host) -> None:
    try:
        with conn:
            conn.settimeout(3.0)
            data: bytes = read_request(conn)
            if not data:
                return
            host: str = parse_sni(data) if data[0] == 0x16 else parse_http_host(data)
            if host:
                on_host(host)
    except OSError:
        pass


def accept_loop(server: socket.socket, on_host) -> None:
    while True:
        try:
            conn, _ = server.accept()
        except OSError:
            return
        threading.Thread(target=serve_connection, args=(conn, on_host), daemon=True).start()


def start_sinkhole(on_host, log, ports: tuple[int, ...] = (80, 443)) -> list[socket.socket]:
    servers: list[socket.socket] = []
    for family, address in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
        for port in ports:
            try:
                server: socket.socket = socket.socket(family, socket.SOCK_STREAM)
                server.bind((address, port))
                server.listen(16)
            except OSError as exc:
                log(f"[agent] Khong nghe duoc {address} cong {port} (thong bao web bi chan co the thieu): {exc}")
                continue
            servers.append(server)
            threading.Thread(target=accept_loop, args=(server, on_host), daemon=True).start()
    return servers
