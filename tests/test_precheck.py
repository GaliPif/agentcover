import unittest
import urllib.error
from datetime import datetime, timezone

from agentcover.precheck import check
from agentcover.precheck_server import handle

NOW = datetime(2026, 12, 26, tzinfo=timezone.utc)


def npm(created="2020-01-01T00:00:00Z", scripts=None):
    return lambda url: {"dist-tags": {"latest": "1.0.0"}, "versions": {"1.0.0": {"scripts": scripts or {}}},
                        "time": {"created": created}, "repository": {"url": "x"}, "maintainers": [1, 2]}


class Precheck(unittest.TestCase):
    def test_clean(self):
        self.assertEqual(check("some-package-name", get=npm(), now=NOW)["flags"], [])

    def test_new_lookalike_with_script(self):
        r = check("lodahs", get=npm("2026-12-20T00:00:00Z", {"postinstall": "x"}), now=NOW)
        self.assertEqual(len(r["flags"]), 3)
        self.assertIn("stop", r["advice"])

    def test_security_placeholder(self):
        data = {"dist-tags": {"latest": "0.0.1-security"}, "versions": {"0.0.1-security": {"x": 1}}}
        self.assertIn("stop", check("whatever-name", get=lambda u: data, now=NOW)["advice"])

    def test_missing(self):
        def gone(url):
            raise urllib.error.HTTPError(url, 404, "no", None, None)
        self.assertIn("stop", check("nope-nope-nope", get=gone, now=NOW)["advice"])

    def test_bad_name_is_error(self):
        r = handle({"id": 1, "method": "tools/call",
                    "params": {"name": "check_package", "arguments": {"name": "../../etc"}}})
        self.assertTrue(r["result"]["isError"])
