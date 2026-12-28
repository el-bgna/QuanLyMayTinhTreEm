import csv
import sys
import unittest
from pathlib import Path

AGENT = Path(__file__).resolve().parents[1] / "agent"
sys.path.insert(0, str(AGENT))

from categorizer import DomainCategorizer  # noqa: E402
from dns_proxy import LocalDNSProxy  # noqa: E402

with open(AGENT / "categories.csv", encoding="utf-8") as f:
    ROWS = list(csv.DictReader(f))


class CategoryTest(unittest.TestCase):
    def test_table_size_and_groups(self):
        self.assertGreaterEqual(len({r["domain"] for r in ROWS}), 200)
        self.assertEqual(len({r["category"] for r in ROWS}), 5)

    def test_default_policy(self):
        c = DomainCategorizer()
        self.assertTrue(c.is_blocked("www.facebook.com"))
        self.assertTrue(c.is_blocked("roblox.com."))
        self.assertFalse(c.is_blocked("vi.wikipedia.org"))
        self.assertEqual(c.classify("example.org"), "chua_phan_loai")
        self.assertFalse(c.is_blocked("notfacebook.com"))

    def test_proxy_blocks_by_category_and_parent_list(self):
        p = LocalDNSProxy()
        p.update_policy(["example.net"])
        p.categorizer.table["vidu-khong-phu-hop.test"] = "khong_phu_hop"
        self.assertTrue(p._is_blocked("vidu-khong-phu-hop.test"))
        self.assertTrue(p._is_blocked("a.example.net"))
        self.assertFalse(p._is_blocked("hocmai.vn"))


if __name__ == "__main__":
    unittest.main()
