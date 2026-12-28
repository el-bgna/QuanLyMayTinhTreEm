import base64
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
WORK = Path(tempfile.mkdtemp())
os.environ["OGK_DB_URL"] = f"sqlite:///{(WORK / 'ogk_server.db').as_posix()}"
os.environ["OGK_AUTH_STORE"] = str(WORK / "auth_store.json")
os.environ["OGK_ADMIN_STORE"] = str(WORK / "admin_store.json")
os.environ.setdefault("OGK_DATA_KEY", base64.b64encode(os.urandom(32)).decode())

from dashboard import dashboard_app
from dashboard.security import LoginGuard
from server import crypto, main
from server.rate_limit import RateLimiter


def policy_for(date: str) -> SimpleNamespace:
    quota = {"weekday": 60, "weekend": 180, "date": date}
    return SimpleNamespace(
        schedule_7x48_json=json.dumps({"_quota": quota}),
        daily_limit_minutes=999,
        policy_version=1,
        device_id="may",
        blocked_domains_json="[]",
        signature="",
    )


class SecurityUnitTest(unittest.TestCase):
    def test_password_rules(self):
        self.assertIsNotNone(dashboard_app.validate_password_strength("ngan"))
        self.assertIsNone(dashboard_app.validate_password_strength("MatKhauAnToan#2026"))

    def test_password_is_stored_as_argon2_hash(self):
        stored = dashboard_app.hash_password("MatKhauAnToan#2026")
        self.assertTrue(stored.startswith("$argon2"))
        self.assertTrue(dashboard_app.verify_password("MatKhauAnToan#2026", stored))
        self.assertFalse(dashboard_app.verify_password("sai", stored))

    def test_five_failures_lock_the_account(self):
        guard = LoginGuard()
        for attempt in range(4):
            guard.record_failure("a@example.com")
        self.assertEqual(guard.locked_seconds("a@example.com"), 0)
        guard.record_failure("a@example.com")
        self.assertGreater(guard.locked_seconds("a@example.com"), 0)

    def test_rate_limit_is_per_key(self):
        limiter = RateLimiter(2, 60)
        self.assertEqual([limiter.allow("ip1") for attempt in range(3)], [True, True, False])
        self.assertTrue(limiter.allow("ip2"))

    def test_encrypted_value_is_bound_to_its_column(self):
        sealed = crypto.encrypt("noi dung", "children.name")
        self.assertNotIn("noi dung", sealed)
        self.assertEqual(crypto.decrypt(sealed, "children.name"), "noi dung")
        with self.assertRaises(Exception):
            crypto.decrypt(sealed, "devices.hostname")


class QuotaUnitTest(unittest.TestCase):
    def test_new_day_restores_base_quota_and_signs_again(self):
        yesterday = (datetime.now() - timedelta(days=1)).strftime("%Y-%m-%d")
        policy = policy_for(yesterday)
        self.assertTrue(main.apply_daily_quota(policy))
        self.assertEqual(policy.daily_limit_minutes, 180 if datetime.now().weekday() >= 5 else 60)
        self.assertEqual(policy.policy_version, 2)
        self.assertTrue(policy.signature)

    def test_same_day_keeps_extra_time(self):
        policy = policy_for(datetime.now().strftime("%Y-%m-%d"))
        self.assertFalse(main.apply_daily_quota(policy))
        self.assertEqual(policy.daily_limit_minutes, 999)

    def test_usage_of_an_earlier_day_is_not_counted_today(self):
        now = datetime.now(timezone.utc)
        today = SimpleNamespace(last_seen=now, uptime_sec=300)
        earlier = SimpleNamespace(last_seen=now - timedelta(days=2), uptime_sec=300)
        self.assertEqual(main.used_seconds_today(today), 300)
        self.assertEqual(main.used_seconds_today(earlier), 0)

    def test_signature_changes_with_the_limit(self):
        first = main.sign_policy_payload("may", 1, 60, ["example.com"])
        self.assertNotEqual(first, main.sign_policy_payload("may", 1, 61, ["example.com"]))


if __name__ == "__main__":
    unittest.main()
