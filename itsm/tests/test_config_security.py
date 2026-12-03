import os
import re
import tempfile
import unittest

from _helpers import ROOT
from policypulse.config import ConfigError, load_config, parse_yaml_subset
from policypulse.security import mask_email, mask_pii
from policypulse.xlsxio import read_workbook, write_workbook


class Config(unittest.TestCase):
    def test_shipped_config_loads_with_placeholders(self):
        c = load_config(os.path.join(ROOT, "config.yaml"))
        self.assertTrue(c["smax"]["base_url"].endswith(".invalid"))
        self.assertTrue(c["bmc"]["base_url"].endswith(".invalid"))
        self.assertEqual(c["smax"]["tenant_id"], "000000000")
        self.assertEqual(c["bmc"]["change_form"], "CHG:Infrastructure Change")
        self.assertEqual(c["normalizer"]["crq_pad"], 12)

    def test_only_placeholder_hosts_in_module(self):
        """Real portal URLs / tenant IDs stay in the user's local config only."""
        import glob
        ok = (".invalid", "example.com", "schemas.openxmlformats.org", "claude.ai", "claude.com")
        files = glob.glob(os.path.join(ROOT, "policypulse", "*.py")) + \
            [os.path.join(ROOT, n) for n in ("config.yaml", "README.md")]
        for p in files:
            with open(p, encoding="utf-8") as f:
                for host in re.findall(r"https?://([A-Za-z0-9.\-]+)", f.read()):
                    self.assertTrue(host.endswith(ok), "%s: %s" % (os.path.basename(p), host))

    def test_subset(self):
        d = parse_yaml_subset("a:\n  b: 1\n  c: [x, 'y z']\n  d:\n    - p\n    - q # c\nurl: https://h/x#y\n")
        self.assertEqual(d, {"a": {"b": 1, "c": ["x", "y z"], "d": ["p", "q"]}, "url": "https://h/x#y"})

    def test_rejects_unsupported(self):
        self.assertRaises(ConfigError, parse_yaml_subset, "a: &anchor 1\n")
        self.assertRaises(ConfigError, parse_yaml_subset, "a: 1\n   b: 2\n")


class Masking(unittest.TestCase):
    def test_mask_email(self):
        self.assertEqual(mask_email("a.person@bank.example"), "a***@bank.example")
        self.assertEqual(mask_email(""), "")

    def test_mask_pii(self):
        s = mask_pii("owner a.person@bank.example cookie LWSSO_COOKIE_KEY=abc123; AR-JWT eyJxx password=hunter2")
        for bad in ("a.person@", "abc123", "eyJxx", "hunter2"):
            self.assertNotIn(bad, s)


class Writer(unittest.TestCase):
    def test_roundtrip_and_formula_text_safe(self):
        import datetime as dt
        p = os.path.join(tempfile.mkdtemp(), "w.xlsx")
        write_workbook(p, [("S", ["a", "b", "c"], [["=cmd|' /C calc'!A0", dt.date(2026, 12, 31), 5]])])
        rows = dict(read_workbook(p))["S"]
        self.assertEqual(rows[1][0], "=cmd|' /C calc'!A0")       # stored as text
        self.assertEqual(rows[1][1].date(), dt.date(2026, 12, 31))
        self.assertFalse(os.path.exists(p + ".part"))
        import zipfile
        self.assertNotIn(b"<f>", zipfile.ZipFile(p).read("xl/worksheets/sheet1.xml"))


if __name__ == "__main__":
    unittest.main()
