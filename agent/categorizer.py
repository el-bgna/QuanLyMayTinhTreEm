"""Phan loai ten mien theo 6 nhom va ap chinh sach mac dinh cho tre 6-11 tuoi."""
import csv
import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
UNCLASSIFIED = "chua_phan_loai"
DEFAULT_POLICY = {
    "giao_duc": "allow",
    "giai_tri": "allow",
    "mang_xa_hoi": "block",
    "tro_choi": "block",
    "khong_phu_hop": "block",
    UNCLASSIFIED: "allow",
}
CATEGORY_LABELS = {
    "giao_duc": "Giáo dục",
    "giai_tri": "Giải trí",
    "mang_xa_hoi": "Mạng xã hội",
    "tro_choi": "Trò chơi",
    "khong_phu_hop": "Không phù hợp",
    UNCLASSIFIED: "Chưa phân loại",
}
# Nhom luon bi chan, ke ca khi phu huynh tat chan theo phan loai
ALWAYS_BLOCKED = {"khong_phu_hop"}


# NT6: ten mien khong bao gio bi chan (DNS, file hosts, extension dung chung)
ALWAYS_ALLOW_SUFFIXES = (".edu.vn", ".gov.vn", "tongdai111.vn", "111.gov.vn")


def is_always_allowed(domain: str) -> bool:
    d = str(domain or "").strip().lower().rstrip(".")
    d = d.split("://")[-1].split("/")[0]
    return any(d == s.lstrip(".") or d.endswith("." + s.lstrip(".")) for s in ALWAYS_ALLOW_SUFFIXES)


class DomainCategorizer:
    def __init__(self, table_path=BASE_DIR / "categories.csv", policy_path=BASE_DIR / "category_policy.json"):
        self.table: dict[str, str] = {}
        self.policy = dict(DEFAULT_POLICY)
        try:
            with open(table_path, encoding="utf-8-sig", newline="") as f:
                for row in csv.DictReader(f):
                    domain = (row.get("domain") or "").strip().lower().rstrip(".")
                    category = (row.get("category") or "").strip()
                    if domain and category in DEFAULT_POLICY:
                        self.table[domain] = category
        except OSError as exc:
            print(f"[categorizer] Khong doc duoc bang phan loai: {exc}")
        try:
            with open(policy_path, encoding="utf-8-sig") as f:
                custom = json.load(f).get("policy", {})
            self.policy.update({k: v for k, v in custom.items() if k in DEFAULT_POLICY and v in ("allow", "block")})
        except (OSError, ValueError, AttributeError) as exc:
            print(f"[categorizer] Dung chinh sach mac dinh: {exc}")

    def classify(self, domain: str) -> str:
        """Khop ten mien cu the nhat truoc, roi toi ten mien cha (a.b.com -> b.com)."""
        labels = domain.strip().lower().rstrip(".").split(".")
        for i in range(len(labels) - 1):
            category = self.table.get(".".join(labels[i:]))
            if category:
                return category
        return UNCLASSIFIED

    def is_blocked(self, domain: str, enabled: bool = True) -> bool:
        if is_always_allowed(domain):
            return False
        category = self.classify(domain)
        if not enabled and category not in ALWAYS_BLOCKED:
            return False
        return self.policy[category] == "block"
