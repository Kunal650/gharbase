"""Task 561 merge regression: fuzz seed 561 session_policy case 35.

The harness invariant flagged any future-dated created/seen as a
crash, but SessionPolicy deliberately tolerates bounded clock skew
(merge v43, at most min(86400, absolute_seconds)) and clamps the
times down to now. The invariant now matches that design; beyond
the bound the session still fails closed.
"""
import unittest

from gharbase.rate_limit import SessionPolicy


class TestSessionSkewBound(unittest.TestCase):
    def setUp(self):
        self.policy = SessionPolicy(idle_seconds=100.0,
                                    absolute_seconds=1000.0,
                                    touch_throttle_seconds=10.0)

    def test_small_skew_valid_and_clamped(self):
        d = self.policy.evaluate(created_at=10.0, last_seen_at=10.0,
                                 now=0.0)
        self.assertTrue(d.valid)
        self.assertFalse(d.should_touch)
        self.assertEqual(d.idle_expires_at, 100.0)
        self.assertEqual(d.absolute_expires_at, 1000.0)

    def test_skew_beyond_bound_fails_closed(self):
        d = self.policy.evaluate(created_at=2000.0, last_seen_at=0.0,
                                 now=0.0)
        self.assertFalse(d.valid)


if __name__ == "__main__":
    unittest.main()
