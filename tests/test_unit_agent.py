import struct
import sys
import unittest
from datetime import datetime
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "agent"))

import agent  # noqa: E402
import block_notice  # noqa: E402
import dns_proxy  # noqa: E402
from categorizer import DomainCategorizer  # noqa: E402
from trusted_clock import TrustedClock  # noqa: E402


def schedule_with_closed_slot(weekday: int, slot: int) -> dict[str, list[int]]:
    slots: list[int] = [1] * 48
    slots[slot] = 0
    return {str(weekday): slots}


class FakeTime:
    def __init__(self) -> None:
        self.wall_value: float = 1_800_000_000.0
        self.mono_value: float = 100.0

    def wall(self) -> float:
        return self.wall_value

    def mono(self) -> float:
        return self.mono_value


class ScheduleTest(unittest.TestCase):
    def test_closed_half_hour_is_not_allowed(self):
        moment = datetime(2026, 12, 28, 20, 45)
        schedule = schedule_with_closed_slot(moment.weekday(), 41)
        self.assertFalse(agent.is_allowed_by_schedule(schedule, moment))

    def test_neighbouring_half_hour_is_allowed(self):
        moment = datetime(2026, 12, 28, 20, 15)
        schedule = schedule_with_closed_slot(moment.weekday(), 41)
        self.assertTrue(agent.is_allowed_by_schedule(schedule, moment))

    def test_empty_schedule_allows_everything(self):
        self.assertTrue(agent.is_allowed_by_schedule({}, datetime(2026, 12, 28, 3, 0)))


class CategorizerTest(unittest.TestCase):
    def test_subdomain_inherits_parent_category(self):
        categorizer = DomainCategorizer()
        self.assertEqual(categorizer.classify("a.b.facebook.com"), categorizer.classify("facebook.com"))

    def test_age_restricted_stays_blocked_when_category_block_is_off(self):
        categorizer = DomainCategorizer()
        self.assertTrue(categorizer.is_blocked("ruou.vidu.test", False))
        self.assertFalse(categorizer.is_blocked("facebook.com", False))

    def test_government_domain_is_never_blocked(self):
        categorizer = DomainCategorizer()
        categorizer.table["gov.vn"] = "khong_phu_hop"
        self.assertFalse(categorizer.is_blocked("abc.gov.vn"))


class DnsTest(unittest.TestCase):
    def query(self) -> bytes:
        return b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04ruou\x04vidu\x04test\x00\x00\x01\x00\x01"

    def test_query_name_is_parsed(self):
        name, end = dns_proxy._parse_qname(self.query(), 12)
        self.assertEqual(name.rstrip("."), "ruou.vidu.test")
        self.assertGreater(end, 12)

    def test_blocked_answer_is_nxdomain_with_same_id(self):
        name, end = dns_proxy._parse_qname(self.query(), 12)
        answer = dns_proxy._build_nxdomain(self.query(), end)
        self.assertEqual(answer[:2], b"\x12\x34")
        self.assertEqual(struct.unpack("!H", answer[2:4])[0] & 15, 3)

    def test_safesearch_can_be_switched_off(self):
        proxy = dns_proxy.LocalDNSProxy("127.0.0.1", 0)
        proxy.update_policy([], True)
        self.assertIsNotNone(proxy._get_safesearch_target("www.google.com"))
        proxy.update_policy([], False)
        self.assertIsNone(proxy._get_safesearch_target("www.google.com"))


class BlockRuleTest(unittest.TestCase):
    def test_rule_matches_subdomain_only_on_label_boundary(self):
        self.assertEqual(block_notice.match_rule("m.facebook.com", ["facebook.com"]), "facebook.com")
        self.assertFalse(block_notice.match_rule("notfacebook.com", ["facebook.com"]))


class FirewallLookupTest(unittest.TestCase):
    def test_blocked_domain_ips_come_from_upstream_not_hosts_file(self):
        def answer_like_upstream(query: bytes) -> bytes:
            qtype: int = struct.unpack("!H", query[-4:-2])[0]
            address: bytes = bytes([93, 184, 216, 34]) if qtype == 1 else bytes(15) + b"\x01"
            record: bytes = struct.pack("!HHHIH", 0xC00C, qtype, 1, 60, len(address)) + address
            return query[:2] + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0) + query[12:] + record

        proxy = dns_proxy.LocalDNSProxy("127.0.0.1", 0)
        with mock.patch.object(proxy, "_forward_upstream", answer_like_upstream):
            with mock.patch.object(agent, "_IP_RESOLVER", proxy.resolve_upstream_ips):
                self.assertEqual(agent._resolve_domain_ips(["example.org"]), ["93.184.216.34"])
        with mock.patch.object(proxy, "_forward_upstream", return_value=None):
            with mock.patch.object(agent, "_IP_RESOLVER", proxy.resolve_upstream_ips):
                self.assertIsNone(agent._resolve_domain_ips(["example.org"]))


class ClockTest(unittest.TestCase):
    def test_moving_system_clock_back_does_not_move_trusted_time(self):
        fake = FakeTime()
        clock = TrustedClock({}, fake.wall, fake.mono)
        start: float = clock.now_utc()
        fake.wall_value -= 3 * 3600
        fake.mono_value += 60
        self.assertEqual(clock.now_utc(), start + 60)
        self.assertTrue(clock.check())


if __name__ == "__main__":
    unittest.main()
