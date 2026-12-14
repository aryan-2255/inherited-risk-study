import unittest

from tests.helpers import ROOT  # noqa: F401  (puts scripts/ on the path)
from stats import share, wilson


class WilsonTest(unittest.TestCase):
    def test_headline_interval(self):
        # 11 of the 18 well scored roots have a weak dependency
        lo, hi = wilson(11, 18)
        self.assertAlmostEqual(lo, 0.386, places=3)
        self.assertAlmostEqual(hi, 0.797, places=3)
        self.assertEqual(share(11, 18), "61% (39% to 80%)")

    def test_stays_inside_zero_and_one(self):
        # a plain normal interval would give 0% to 0% here, which hides the
        # fact that 18 roots cannot rule out a real rate of a few percent
        lo, hi = wilson(0, 18)
        self.assertEqual(lo, 0.0)
        self.assertGreater(hi, 0.15)
        lo, hi = wilson(18, 18)
        self.assertEqual(hi, 1.0)
        self.assertLess(lo, 0.85)

    def test_empty(self):
        self.assertEqual(wilson(0, 0), (0.0, 0.0))
        self.assertEqual(share(0, 0), "n/a")


if __name__ == "__main__":
    unittest.main()
