import csv
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / "agent"))
from categorizer import DomainCategorizer  # noqa: E402


class F2NT6Test(unittest.TestCase):
    def test_50_block_20_education(self):
        with open(ROOT / "f2_domains.csv", encoding="utf-8") as f:
            rows = list(csv.DictReader(f))
        self.assertEqual([r["expect"] for r in rows].count("block"), 50)
        self.assertEqual([r["expect"] for r in rows].count("allow"), 20)
        cat = DomainCategorizer()
        for r in rows:
            with self.subTest(r["domain"]):
                self.assertEqual(cat.is_blocked(r["domain"]), r["expect"] == "block")

    def test_exempt(self):
        cat = DomainCategorizer()
        cat.table["gov.vn"] = "khong_phu_hop"
        self.assertFalse(cat.is_blocked("abc.gov.vn"))


if __name__ == "__main__":
    unittest.main()
