"""End-to-end report tests in MOCK mode (no network)."""
import contextlib
import datetime as dt
import io
import os
import shutil
import tempfile
import unittest
from unittest import mock

from _helpers import ROOT
from policypulse import cli as CLI
from policypulse import report as R
from policypulse.algosec_parser import Rule
from policypulse.config import load_config
from policypulse.metadata import TicketDetails
from policypulse.xlsxio import read_workbook

SAMPLE = os.path.join(ROOT, "samples", "algosec_export_SIMULATED.csv")
TICKETS = os.path.join(ROOT, "samples", "tickets_SIMULATED.txt")


def run(*argv):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
        rc = R.main(list(argv))
    return rc, buf.getvalue()


class EndToEnd(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.out = os.path.join(self.d, "out")

    def tearDown(self):
        shutil.rmtree(self.d)

    def sheets(self):
        return dict(read_workbook(os.path.join(self.out, "policypulse_ticket_report.xlsx")))

    def test_full_mock_run(self):
        rc, text = run("--algosec", SAMPLE, "--tickets", TICKETS, "--fetch-missing", "--mock",
                       "--out", self.out, "--today", "2026-12-03", "--drafts")
        self.assertEqual(rc, 0, text)
        self.assertNotIn("@example.com", text)            # console never shows e-mails
        s = self.sheets()
        self.assertEqual(list(s), ["Ticket_Summary", "Rule_Mapping", "Expired_Temporary",
                                   "Expiring_30d", "No_Ticket_Rules", "Ticket_Not_In_AlgoSec", "Run_Info"])
        summ = {r[0]: r for r in s["Ticket_Summary"][1:]}
        self.assertEqual(summ["RFC253454567"][6:10][0], "TEMPORARY")
        self.assertEqual(summ["RFC253454567"][9], "SHEET")
        self.assertEqual(summ["RFC253454567"][10], 3)                       # rule_count
        self.assertEqual(summ["RFC253454568"][6], "PERMANENT")
        self.assertEqual(summ["CRQ000000008838"][9], "TEXT")
        self.assertIn("not 9 digits", summ["RFC2534545671"][13])
        exp = s["Expired_Temporary"][1:]
        self.assertEqual({r[1] for r in exp},
                         {"Allow_RFC253454567_1", "Allow_RFC253454567_2", "RFC253454569_RFC253454567"})
        merged = [r for r in exp if r[1] == "RFC253454569_RFC253454567"][0]
        self.assertEqual(merged[8], "NO")                                  # other ticket not expired
        self.assertEqual([r[2] for r in s["Expiring_30d"][1:]], ["CRQ000000008837"])
        self.assertEqual([r[1] for r in s["No_Ticket_Rules"][1:]], ["Cleanup_any"])
        self.assertEqual(sorted(r[0] for r in s["Ticket_Not_In_AlgoSec"][1:]),
                         ["CRQ000000009999", "RFC253454570"])
        self.assertIn("SIMULATED", str(s["Run_Info"][1][1]))
        drafts = os.listdir(os.path.join(self.out, "drafts"))
        self.assertEqual(len(drafts), 1)
        with open(os.path.join(self.out, "drafts", drafts[0])) as f:
            body = f.read()
        self.assertIn("DRAFT - NOT SENT", body)
        self.assertTrue(os.path.isfile(os.path.join(self.out, "ticket_details.xlsx")))

    def test_days_window(self):
        rc, _ = run("--algosec", SAMPLE, "--fetch-missing", "--mock", "--out", self.out,
                    "--today", "2026-12-03", "--days", "60")
        self.assertEqual(rc, 0)
        s = self.sheets()
        self.assertEqual(sorted(r[2] for r in s["Expiring_60d"][1:]),
                         ["CRQ000000008837", "CRQ000000008838"])

    def test_cache_prevents_second_fetch_and_no_fetch_without_flag(self):
        run("--algosec", SAMPLE, "--fetch-missing", "--mock", "--out", self.out, "--today", "2026-12-03")
        with mock.patch.object(CLI.Context, "connector", side_effect=AssertionError("network used")):
            rc, _ = run("--algosec", SAMPLE, "--fetch-missing", "--mock", "--out", self.out,
                        "--today", "2026-12-03")
            self.assertEqual(rc, 0)
            rc, _ = run("--algosec", SAMPLE, "--mock", "--out", self.out, "--today", "2026-12-03")
            self.assertEqual(rc, 0)
        summ = {r[0]: r for r in self.sheets()["Ticket_Summary"][1:]}
        self.assertEqual(summ["RFC253454567"][3], "Sim Owner One")         # from cache

    def test_stale_cache_refetched(self):
        run("--algosec", SAMPLE, "--fetch-missing", "--mock", "--out", self.out, "--today", "2026-12-03")
        later = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None) + dt.timedelta(hours=25)
        with mock.patch("policypulse.cache._now", return_value=later):
            calls = []
            real = CLI.Context.connector

            def spy(self, portal):
                calls.append(portal)
                return real(self, portal)
            with mock.patch.object(CLI.Context, "connector", spy):
                run("--algosec", SAMPLE, "--fetch-missing", "--mock", "--out", self.out,
                    "--today", "2026-12-03")
        self.assertEqual(sorted(calls), ["BMC", "SMAX"])

    def test_failed_refresh_keeps_cached_data(self):
        run("--algosec", SAMPLE, "--fetch-missing", "--mock", "--out", self.out, "--today", "2026-12-03")
        from policypulse.mock import MockOpener
        with mock.patch("policypulse.cli.MockOpener", lambda: MockOpener(fail={"/ems/Change/": 500})):
            rc, _ = run("--algosec", SAMPLE, "--fetch-missing", "--refresh", "--mock",
                        "--out", self.out, "--today", "2026-12-03")
        self.assertEqual(rc, 0)
        summ = {r[0]: r for r in self.sheets()["Ticket_Summary"][1:]}
        self.assertEqual(summ["RFC253454567"][3], "Sim Owner One")
        self.assertIn("using cached data", summ["RFC253454567"][13])

    def test_login_failure_no_retry(self):
        from policypulse.mock import MockOpener
        made = []

        def mk():
            m = MockOpener(fail={"authenticate/login": 401})
            made.append(m)
            return m
        with mock.patch("policypulse.cli.MockOpener", mk):
            rc, text = run("--algosec", SAMPLE, "--fetch-missing", "--mock", "--out", self.out,
                           "--today", "2026-12-03")
        self.assertEqual(rc, 0)
        smax_logins = sum(1 for m in made for _x, u in m.calls if "authenticate/login" in u)
        self.assertEqual(smax_logins, 1)
        self.assertIn("login failed", text)

    def test_bad_inputs(self):
        self.assertEqual(run("--algosec", os.path.join(self.d, "nope.csv"), "--mock", "--out", self.out)[0], 1)


class BuildReportUnit(unittest.TestCase):
    def test_all_tickets_expired_flag_and_no_ticket(self):
        cfg = load_config()
        today = dt.date(2026, 12, 3)
        rules = [Rule(device="F", rule_name="RFC111111111_RFC222222222"), Rule(device="F", rule_name="x")]
        det = {"RFC111111111": TicketDetails("RFC111111111", "SMAX", description="temporary till 01-11-2026"),
               "RFC222222222": TicketDetails("RFC222222222", "SMAX", description="temporary till 02-11-2026")}
        sheets, stats, _ = R.build_report(rules, det, cfg, today, 30)
        exp = sheets["Expired_Temporary"][1]
        self.assertEqual([(r[2], r[8]) for r in exp], [("RFC111111111", "YES"), ("RFC222222222", "YES")])
        self.assertEqual(stats["no_ticket_rules"], 1)

    def test_unknown_never_in_cleanup(self):
        cfg = load_config()
        rules = [Rule(device="F", rule_name="RFC111111111")]
        det = {"RFC111111111": TicketDetails("RFC111111111", "SMAX", description="some text 01-01-2020")}
        sheets, _, _ = R.build_report(rules, det, cfg, dt.date(2026, 12, 3), 30)
        self.assertEqual(sheets["Expired_Temporary"][1], [])


if __name__ == "__main__":
    unittest.main()


class SmaxFetchShim(unittest.TestCase):
    """smax_fetch.py keeps the old command line the desktop app uses, and
    works next to the app's own policypulse.py."""

    def test_old_command_line_next_to_app(self):
        import subprocess
        import sys
        d = tempfile.mkdtemp()
        try:
            shutil.copy(os.path.join(ROOT, "smax_fetch.py"), d)
            shutil.copytree(os.path.join(ROOT, "policypulse"), os.path.join(d, "itsm", "policypulse"))
            with open(os.path.join(d, "policypulse.py"), "w") as f:
                f.write("raise SystemExit('desktop app module must not be imported')\n")
            out = os.path.join(d, "RFC Port Sheets")
            p = subprocess.run([sys.executable, "smax_fetch.py", "--base-url", "https://smax.example.invalid",
                                "--tenant", "123456789", "--user", "u1", "--out", out, "--stdin-pw",
                                "--mock", "--rfc", "253454567", "CRQ000253454568"],
                               cwd=d, input="pw\n", capture_output=True, text=True, timeout=60)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertEqual(os.listdir(out), ["RFC253454567.xlsx"])
        finally:
            shutil.rmtree(d)
