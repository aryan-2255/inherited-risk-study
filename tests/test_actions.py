"""OSV answers for pinned action commits, read from the cache with the network off."""
import unittest

from tests.helpers import cached_answer


class CommitLookupTest(unittest.TestCase):
    def test_affected_pin(self):
        # pypa/gh-action-pypi-publish v1.14.2, one patch below the fix
        self.assertEqual(cached_answer("osv_commit", "dc37677b2e1c63e2034f94d8a5b11f265b73ba33"),
                         ["GHSA-5xjx-3w67-w9x9"])

    def test_annotated_tag_resolves_to_its_commit(self):
        # v7.1.1 is an annotated tag: git ls-remote lists the tag object and,
        # under "^{}", the commit. OSV needs the commit.
        tags = cached_answer("ls_remote", "codecov/codecov-action")
        self.assertEqual(tags["v7.1.1"], "303a32d7a59b442fa8d48b6a1cc6825c09c847a5")

    def test_lightweight_tag(self):
        tags = cached_answer("ls_remote", "pre-commit/action")
        self.assertEqual(tags["v3.0.1"], "2c7b3805fd2a0fd8c1884dcaebf91fc102a13ecd")


if __name__ == "__main__":
    unittest.main()
