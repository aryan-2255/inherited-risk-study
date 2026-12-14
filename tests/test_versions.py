import unittest

from tests.helpers import load
from versions import INF, affected, parse

# A real advisory, as OSV returned it: pypa/gh-action-pypi-publish, fixed in 1.14.3
PYPI_PUBLISH = load("data/raw/osv_vulns/GHSA-5xjx-3w67-w9x9.json")
REPO = "pypa/gh-action-pypi-publish"


def record(events, name="tj-actions/changed-files"):
    return {"affected": [{"package": {"ecosystem": "GitHub Actions", "name": name},
                          "ranges": [{"type": "ECOSYSTEM", "events": events}]}]}


class ParseTest(unittest.TestCase):
    def test_full_and_floating(self):
        self.assertEqual(parse("v1.14.2"), ((1, 14, 2), False))
        self.assertEqual(parse("1.14.2"), ((1, 14, 2), False))
        # a floating tag stands for the newest release in that major
        self.assertEqual(parse("v4"), ((4, INF, INF), True))
        self.assertEqual(parse("v4.2"), ((4, 2, INF), True))

    def test_not_a_version(self):
        self.assertIsNone(parse("main"))
        self.assertIsNone(parse("release/v1"))


class AffectedTest(unittest.TestCase):
    def check(self, ver, rec, repo):
        return affected(parse(ver)[0], rec, repo)

    def test_real_advisory(self):
        self.assertTrue(self.check("v1.14.2", PYPI_PUBLISH, REPO))
        self.assertTrue(self.check("v1.0.0", PYPI_PUBLISH, REPO))
        self.assertFalse(self.check("v1.14.3", PYPI_PUBLISH, REPO))
        # v1 points to the newest 1.x release, which has the fix
        self.assertFalse(self.check("v1", PYPI_PUBLISH, REPO))

    def test_other_action_is_ignored(self):
        self.assertFalse(self.check("v1.14.2", PYPI_PUBLISH, "pypa/something-else"))

    def test_range_only_advisory(self):
        # the shape OSV's own version query misses: no version list, only a range
        rec = record([{"introduced": "0"}, {"fixed": "41"}])
        self.assertTrue(self.check("v40.0.0", rec, "tj-actions/changed-files"))
        self.assertTrue(self.check("v35", rec, "tj-actions/changed-files"))
        self.assertFalse(self.check("v41.0.0", rec, "tj-actions/changed-files"))

    def test_last_affected_is_inclusive(self):
        rec = record([{"introduced": "2.0.0"}, {"last_affected": "2.3.0"}])
        self.assertTrue(self.check("v2.3.0", rec, "tj-actions/changed-files"))
        self.assertFalse(self.check("v2.3.1", rec, "tj-actions/changed-files"))
        self.assertFalse(self.check("v1.9.9", rec, "tj-actions/changed-files"))

    def test_open_range(self):
        rec = record([{"introduced": "3.0.0"}])
        self.assertTrue(self.check("v9.9.9", rec, "tj-actions/changed-files"))
        self.assertFalse(self.check("v2.9.9", rec, "tj-actions/changed-files"))


if __name__ == "__main__":
    unittest.main()
