import argparse
import socket
import struct
import time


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


def forward_to_upstream(query: bytes, upstream_ip: str, upstream_port: int, timeout: float = 3.0) -> bytes:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as up_sock:
        up_sock.settimeout(timeout)
        up_sock.sendto(query, (upstream_ip, upstream_port))
        data, _ = up_sock.recvfrom(4096)
        return data


def is_blocked_domain(domain: str, blocked: set[str]) -> bool:
    if not domain:
        return False
    if domain in blocked:
        return True
    parts = domain.split(".")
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
    blocked_domains: set[str],
) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((listen_host, listen_port))
        print(
            f"[dns-proxy] Listening UDP {listen_host}:{listen_port} -> "
            f"upstream {upstream_ip}:{upstream_port} | blocked={sorted(blocked_domains)}"
        )
        while True:
            try:
                data, addr = sock.recvfrom(4096)
                if len(data) < 12:
                    continue
                domain, pos = parse_qname(data, 12)
                qtype = struct.unpack("!H", data[pos : pos + 2])[0] if pos + 2 <= len(data) else 0

                if is_blocked_domain(domain, blocked_domains):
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
            except OSError as exc:
                print(f"[dns-proxy] SOCKET ERR: {exc}")
                time.sleep(0.2)


def main() -> None:
    parser = argparse.ArgumentParser(description="Local DNS proxy skeleton for OGK-Project agent")
    parser.add_argument("--host", default="127.0.0.1", help="Địa chỉ lắng nghe UDP (mặc định 127.0.0.1)")
    parser.add_argument("--port", type=int, default=5353, help="Cổng UDP (test dùng 5353, chạy thật dùng 53)")
    parser.add_argument("--upstream-ip", default="8.8.8.8", help="IP DNS upstream (mặc định 8.8.8.8)")
    parser.add_argument("--upstream-port", type=int, default=53, help="Cổng DNS upstream (mặc định 53)")
    parser.add_argument(
        "--block",
        nargs="*",
        default=["example-blocked.test"],
        help="Danh sách domain chặn tạm thời để test",
    )
    args = parser.parse_args()

    blocked = {d.strip().lower().rstrip(".") for d in args.block if d.strip()}
    serve_dns(
        listen_host=args.host,
        listen_port=args.port,
        upstream_ip=args.upstream_ip,
        upstream_port=args.upstream_port,
        blocked_domains=blocked,
    )


if __name__ == "__main__":
    main()