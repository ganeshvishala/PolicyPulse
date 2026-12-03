import os
import shutil
import tempfile
import unittest

from _helpers import ROOT, excel_like_xlsx
from policypulse.algosec_parser import ExportError, read_algosec
from policypulse.config import load_config

SAMPLE = os.path.join(ROOT, "samples", "algosec_export_SIMULATED.csv")


class Parser(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.cfg = load_config()

    def tearDown(self):
        shutil.rmtree(self.d)

    def test_sample_csv(self):
        rules, warns = read_algosec(SAMPLE, self.cfg)
        self.assertEqual(len(rules), 9)
        r = rules[0]
        self.assertEqual((r.device, r.rule_name, r.action, r.hits), ("FW-SIM-01", "Allow_RFC253454567_1", "Allow", 120))
        self.assertEqual(warns, [])

    def test_xlsx_with_title_rows_and_aliases(self):
        p = os.path.join(self.d, "afa.xlsx")
        excel_like_xlsx(p, [("Policy", [["AlgoSec policy export"], [],
                                        ["Firewall", "Rule", "Comments", "Sources", "Destinations",
                                         "Services", "Action", "Hit Count", "Last Used"],
                                        ["FW1", "Allow_CRQ8837_1", "c", "10.0.0.1", "10.0.0.2", "tcp/22",
                                         "Allow", 5, ("DATE", 46300)],
                                        [None, None, None, "10.0.0.3", None, "tcp/23"]])])
        rules, _ = read_algosec(p, self.cfg)
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0].source, "10.0.0.1\n10.0.0.3")      # continuation row
        self.assertEqual(rules[0].service, "tcp/22\ntcp/23")
        self.assertEqual(rules[0].last_hit.year, 2026)

    def test_semicolon_csv_and_missing_columns_warned(self):
        p = os.path.join(self.d, "e.csv")
        with open(p, "w", encoding="utf-8-sig") as f:
            f.write("Rule Name;Action\nRFC253454567_1;Allow\n")
        rules, warns = read_algosec(p, self.cfg)
        self.assertEqual(rules[0].rule_name, "RFC253454567_1")
        self.assertTrue(warns and "device" in warns[0])

    def test_no_rule_column(self):
        p = os.path.join(self.d, "e.csv")
        with open(p, "w") as f:
            f.write("a,b\n1,2\n")
        self.assertRaises(ExportError, read_algosec, p, self.cfg)

    def test_html_xls(self):
        p = os.path.join(self.d, "e.xls")
        with open(p, "w") as f:
            f.write("<html><table><tr><th>Device</th><th>Rule Name</th></tr>"
                    "<tr><td>FW9</td><td>RFC253454567_2</td></tr></table></html>")
        rules, _ = read_algosec(p, self.cfg)
        self.assertEqual((rules[0].device, rules[0].rule_name), ("FW9", "RFC253454567_2"))


if __name__ == "__main__":
    unittest.main()
