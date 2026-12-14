"""The package to repository link, checked against the cached API answers.

Nothing here goes online: the HTTP session is replaced so a cache miss fails.
"""
import unittest

from tests.helpers import load

import collect


class Offline:
    def request(self, *a, **k):
        raise AssertionError("test tried to go online")

    get = request


collect.S = Offline()


class RegistrySpellingTest(unittest.TestCase):
    def test_npm_keeps_case(self):
        # deps.dev says github.com/microsoft/tslib; npm writes Microsoft/tslib,
        # and only that spelling has a current Scorecard result
        self.assertEqual(collect.registry_spellings("npm", "tslib"), ["github.com/Microsoft/tslib"])

    def test_load_registry_case(self):
        collect.REGISTRY_CASE.clear()
        collect.load_registry_case([("npm", "tslib", "github.com/microsoft/tslib")])
        self.assertEqual(collect.REGISTRY_CASE["github.com/microsoft/tslib"], {"github.com/Microsoft/tslib"})

    def test_unrelated_registry_link_is_not_kept(self):
        collect.REGISTRY_CASE.clear()
        # virtualenv's PyPI entry has a Sponsors link next to the real repo;
        # only links that name the same repo become a spelling
        self.assertIn("github.com/sponsors/gaborbernat", collect.registry_spellings("pypi", "virtualenv"))
        collect.load_registry_case([("pypi", "virtualenv", "github.com/pypa/virtualenv")])
        self.assertEqual(collect.REGISTRY_CASE, {"github.com/pypa/virtualenv": {"github.com/pypa/virtualenv"}})


class SourceRepoTest(unittest.TestCase):
    def test_sponsors_link_is_skipped(self):
        # deps.dev lists the Sponsors page before the real repo for both
        self.assertEqual(collect.source_repo("pypi", "virtualenv", "21.17.3"), "github.com/pypa/virtualenv")
        self.assertEqual(collect.source_repo("pypi", "rpds-py", "2026.9.1"), "github.com/crate-py/rpds")


class DatasetTest(unittest.TestCase):
    D = load("data/dataset.json")

    def test_no_sponsors_pages_as_repos(self):
        repos = {d["repo"] for r in self.D["roots"] for d in r["deps"] if d["repo"]}
        self.assertFalse([r for r in repos if r.startswith("github.com/sponsors/")])
        self.assertFalse([r for r in self.D["scorecards"] if r.startswith("github.com/sponsors/")])

    def test_tslib_has_current_result(self):
        s = self.D["scorecards"]["github.com/microsoft/tslib"]
        self.assertEqual(s["date"][:10], "2026-11-30")
        self.assertEqual(s["score"], 8.1)


if __name__ == "__main__":
    unittest.main()
