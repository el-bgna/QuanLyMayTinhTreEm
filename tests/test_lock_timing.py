import sys
import threading
import time
import unittest
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "agent"))
import agent  # noqa: E402


class LockTimingTest(unittest.TestCase):
    def test_lock_notice_stays_within_five_seconds(self):
        self.assertLess(agent.NOTICE_BEFORE_LOCK_SEC, 5.0)
        self.assertEqual(agent.GRACE_PERIOD_SEC, 60.0)

    def test_seconds_to_next_slot(self):
        self.assertEqual(agent.seconds_to_next_slot(datetime(2026, 1, 5, 20, 29, 59)), 1.0)
        self.assertEqual(agent.seconds_to_next_slot(datetime(2026, 1, 5, 20, 30, 0)), 1800.0)

    def test_tick_is_shortened_before_a_lock_or_a_new_slot(self):
        self.assertAlmostEqual(agent.next_tick_delay(3, None, 900.0), 3.05)
        self.assertAlmostEqual(agent.next_tick_delay(3, 1.0, 900.0), 1.05)
        self.assertAlmostEqual(agent.next_tick_delay(3, None, 0.5), 0.55)

    def test_command_wakes_the_main_loop(self):
        wake = threading.Event()
        threading.Timer(0.2, wake.set).start()
        started = time.monotonic()
        agent.wait_for_next_tick(wake, None, 5.0)
        self.assertLess(time.monotonic() - started, 1.0)
        self.assertFalse(wake.is_set())


if __name__ == "__main__":
    unittest.main()
