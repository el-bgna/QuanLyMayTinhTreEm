import csv
import sys
from pathlib import Path

AGENT = Path(__file__).resolve().parents[1] / "agent"
sys.path.insert(0, str(AGENT))

from categorizer import DomainCategorizer  # noqa: E402
from dns_proxy import LocalDNSProxy  # noqa: E402

with open(AGENT / "categories.csv", encoding="utf-8") as f:
    ROWS = list(csv.DictReader(f))


def test_table_size_and_groups():
    assert len({r["domain"] for r in ROWS}) >= 200
    assert len({r["category"] for r in ROWS}) == 5


def test_default_policy():
    c = DomainCategorizer()
    assert c.is_blocked("www.facebook.com")
    assert c.is_blocked("roblox.com.")
    assert not c.is_blocked("vi.wikipedia.org")
    assert c.classify("example.org") == "chua_phan_loai"
    assert not c.is_blocked("notfacebook.com")


def test_proxy_blocks_by_category_and_parent_list():
    p = LocalDNSProxy()
    p.update_policy(["example.net"])
    p.categorizer.table["vidu-khong-phu-hop.test"] = "khong_phu_hop"
    assert p._is_blocked("vidu-khong-phu-hop.test")
    assert p._is_blocked("a.example.net")
    assert not p._is_blocked("hocmai.vn")
