import os
import socket
import ssl
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "agent"))

from block_notice import BlockNotifier, match_rule, start_sinkhole


def check(name: str, ok: bool) -> None:
    print(("PASS " if ok else "FAIL ") + name)
    if not ok:
        raise SystemExit(1)


notices: list[dict] = []
notifier = BlockNotifier(lambda: ["facebook.com", "youtube.com"], lambda: {"facebook.com": "khoi choi"}, notices.append)
check("khop ten mien con", match_rule("m.facebook.com", ["facebook.com"]) == "facebook.com")
check("khong khop ten mien giong duoi", match_rule("notfacebook.com", ["facebook.com"]) == "")

hosts: list[str] = []
PORTS: tuple[int, ...] = (18080, 18443)


def on_host(host: str) -> None:
    hosts.append(host)
    notifier.notify(host)


start_sinkhole(on_host, print, PORTS)

context = ssl.create_default_context()
try:
    with socket.create_connection(("127.0.0.1", 18443), timeout=3) as raw:
        with context.wrap_socket(raw, server_hostname="www.facebook.com"):
            pass
except OSError:
    pass
with socket.create_connection(("127.0.0.1", 18080), timeout=3) as raw:
    raw.sendall(b"GET / HTTP/1.1\r\nHost: youtube.com\r\n\r\n")
    time.sleep(0.3)
time.sleep(0.5)

check("doc duoc ten mien tu HTTPS va HTTP", sorted(hosts) == ["www.facebook.com", "youtube.com"])
check("thong bao co ly do cua phu huynh", any("khoi choi" in n["message"] for n in notices))
count: int = len(notices)
check("khong lap lai thong bao ngay", not notifier.notify("facebook.com") and len(notices) == count)
notifier.last_notice.clear()
notifier.mark_extension("facebook.com")
check("extension da bao thi agent im lang", not notifier.notify("facebook.com"))
check("ten mien khong bi chan thi bo qua", not notifier.notify("wikipedia.org"))
