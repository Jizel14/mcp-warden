import os
import tempfile
import unittest
from pathlib import Path

import support  # noqa: F401  (puts the project on sys.path)

from mcp_warden import policy, rules
from mcp_warden.framing import OVERSIZE, LineSplitter
from mcp_warden.redact import redact


class PathTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(os.path.realpath(tmp.name))
        self.root = base / "root"
        self.root.mkdir()
        (base / "outside").mkdir()
        (base / "root-sibling").mkdir()
        os.symlink(base / "outside", self.root / "link")
        os.symlink(base / "outside" / "file", self.root / "filelink")

    def test_inside(self):
        for ok in ("a.txt", "x/y/z", "./a", str(self.root / "a"), "."):
            self.assertTrue(rules.resolve_under(ok, self.root).startswith(str(self.root)), ok)

    def test_traversal_and_symlink_escape(self):
        bad = ["..", "../outside/a", "a/../../outside", "/etc/passwd", "link/a", "link", "filelink",
               "link/../a/../..", str(self.root) + "-sibling/a", "", "a\x00b"]
        for value in bad:
            with self.assertRaises(rules.Violation, msg=repr(value)):
                rules.resolve_under(value, self.root)


class UrlTest(unittest.TestCase):
    HOSTS = ("example.com", "*.docs.example.org")

    def test_allowed(self):
        for ok in ("https://example.com/a?b=1", "http://EXAMPLE.com:8080/", "https://example.com./",
                   "https://a.docs.example.org/"):
            rules.check_url(ok, self.HOSTS, ("http", "https"))

    def test_tricks(self):
        bad = [
            "https://example.com@evil.test/", "https://user:pw@example.com/", "https://evil.test@example.com/",
            "https://evilexample.com/", "https://example.com.evil.test/", "https://docs.example.org/",
            "https://evildocs.example.org/", "https://evil.test/?u=https://example.com", "https://evil.test#@example.com",
            "https://evil.test\\@example.com/", "https://example.com\\.evil.test/", "https://exa\tmple.com/",
            "https://еxample.com/", "https://%65xample.com/", "https://example.com:bad/", "//example.com/",
            "file:///etc/passwd", "javascript:alert(1)", "example.com", "https://[::1]/", "https:///example.com",
        ]
        for value in bad:
            with self.assertRaises(rules.Violation, msg=value):
                rules.check_url(value, self.HOSTS, ("http", "https"))


class ArgumentRuleTest(unittest.TestCase):
    def tool(self, **rule):
        return policy.ToolPolicy(action="allow", args={"v": policy._arg_rule(rule, "t", Path("."))})

    def test_regex_enum_length_types(self):
        cases = [
            ({"regex": "[a-z]+"}, "abc", ["abc1", "abc\n", 5, ["abc"]]),
            ({"enum": [1, "a"]}, 1, [True, 1.0, "1", 2, [1]]),
            ({"max_length": 3}, "abc", ["abcd", ["a"], None]),
        ]
        for rule, good, bad in cases:
            tool = self.tool(**rule)
            self.assertEqual(rules.check({"v": good}, tool), {"v": good})
            for value in bad:
                with self.assertRaises(rules.Violation, msg=(rule, value)):
                    rules.check({"v": value}, tool)

    def test_required_and_unlisted(self):
        tool = self.tool(max_length=3, required=True)
        for arguments in ({}, {"v": "a", "bcc": "x"}):
            with self.assertRaises(rules.Violation):
                rules.check(arguments, tool)


class PolicyTest(unittest.TestCase):
    GOOD = '[servers.a]\ncommand = ["x"]\n[servers.a.tools.t]\naction = "allow"\n'

    def load(self, text):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "p.toml"
            path.write_text(text)
            return policy.load(path)

    def test_defaults(self):
        cfg = self.load(self.GOOD)
        self.assertEqual(cfg.servers["a"].tool("unlisted").action, "deny")
        self.assertEqual(cfg.admin_host, "127.0.0.1")

    def test_invalid_policies_are_refused(self):
        bad = [
            "", "not toml [", "[servers.a]\n", '[servers.a__b]\ncommand = ["x"]\n',
            self.GOOD.replace('"allow"', '"yes"'), self.GOOD + "sensitiv = true\n",
            self.GOOD + 'sensitive = "yes"\n', self.GOOD + 'args.v = { regex = "(" }\n',
            self.GOOD + 'args.v = { url_hosts = ["https://x"] }\n', self.GOOD + "args.v = {}\n",
            self.GOOD + "[gateway]\napproval_ttl_seconds = -1\n", self.GOOD + "[extra]\n",
            '[servers.a]\ncommand = "x"\n', '[servers.a]\ncommand = ["x"]\n[servers.a.tools.t]\nsensitive = true\n',
        ]
        for text in bad:
            with self.assertRaises(policy.PolicyError, msg=text):
                self.load(text)

    def test_example_policy_is_valid(self):
        policy.load(support.ROOT / "examples" / "policy.toml")


class SmallTest(unittest.TestCase):
    def test_line_splitter(self):
        splitter = LineSplitter(8)
        self.assertEqual(splitter.feed(b"ab"), [])
        self.assertEqual(splitter.feed(b"c\n123456789"), [b"abc", OVERSIZE])
        self.assertEqual(splitter.feed(b"000\nok\n\n"), [b"ok"])

    def test_redaction(self):
        out = redact({"api_key": "v", "note": "Bearer abcdefgh12345 and sk-" + "a" * 20,
                      "url": "https://u:p4ss@h.test/", "n": 3})
        self.assertEqual(out["api_key"], "[redacted]")
        self.assertNotIn("sk-a", out["note"])
        self.assertNotIn("abcdefgh12345", out["note"])
        self.assertNotIn("p4ss", out["url"])
        self.assertEqual(out["n"], 3)


if __name__ == "__main__":
    unittest.main()
