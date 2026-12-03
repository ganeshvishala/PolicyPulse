"""Daily run: workbook contents, exit codes, lock file, retention, dry run."""
import contextlib
import datetime as dt
import io
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from unittest import mock

from _helpers import ROOT
from policypulse import cli as CLI
from policypulse import daily as DY
from policypulse.mock import MockOpener
from policypulse.xlsxio import read_workbook

SAMPLE = os.path.join(ROOT, "samples", "algosec_export_SIMULATED.csv")


class DailyBase(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.out = os.path.join(self.d, "out")
        self.logs = os.path.join(self.d, "logs")
        self.cfg = os.path.join(self.d, "cfg.yaml")
        with open(self.cfg, "w") as f:
            f.write("daily:\n  log_dir: %s\n  keep_days: 30\n" % self.logs.replace("\\", "/"))
        self.clean = os.path.join(self.d, "clean.txt")
        with open(self.clean, "w") as f:
            f.write("RFC253454567\nRFC253454568\nCRQ000000008837\n")

    def tearDown(self):
        shutil.rmtree(self.d)

    def run_daily(self, *argv):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
            rc = DY.main(["--mock", "--config", self.cfg, "--out", self.out] + list(argv))
        return rc, buf.getvalue()

    def book(self, date="2026-12-03"):
        p = os.path.join(self.out, date, "PolicyPulse_Daily_%s.xlsx" % date)
        return p, dict(read_workbook(p))


class Workbook(DailyBase):
    def test_contents_and_exit_ok(self):
        rc, text = self.run_daily("--tickets", self.clean, "--date", "2026-12-03")
        self.assertEqual(rc, 0, text)
        self.assertNotIn("@example.com", text)
        path, s = self.book()
        self.assertEqual(list(s), ["Daily_Summary", "Expired_Temporary", "Expiring_30d",
                                   "Unknown_Expiry", "Failed", "Run_Info"])
        self.assertEqual(s["Daily_Summary"][0], DY.SUMMARY_COLS)
        rows = {r[0]: r for r in s["Daily_Summary"][1:]}
        r = rows["RFC253454567"]
        self.assertEqual((r[1], r[3], r[4], r[8], r[11], r[12], r[13]),
                         ("SMAX", "Sim Owner One", "owner.one@example.com", "TEMPORARY", "SHEET",
                          "RFC253454567.xlsx", "OK"))
        self.assertEqual(r[9].date(), dt.date(2026, 11, 15))
        self.assertEqual(r[10], -18)
        self.assertEqual(r[6], dt.datetime(2025, 12, 1, 5, 30))      # epoch ms shown in IST
        self.assertEqual([x[0] for x in s["Expired_Temporary"][1:]], ["RFC253454567"])
        self.assertEqual([x[0] for x in s["Expiring_30d"][1:]], ["CRQ000000008837"])
        self.assertEqual(rows["RFC253454568"][8], "PERMANENT")
        self.assertEqual(s["Failed"][1:], [])
        info = {x[0]: x[1] for x in s["Run_Info"][1:]}
        self.assertIn("SIMULATED", info["mode"])
        self.assertTrue(str(info["started"]).endswith("IST"))
        self.assertEqual(info["exit code"], "0 (ok)")
        self.assertNotIn("password", " ".join(str(v) for k, v in info.items() if k != "password source").lower())
        z = zipfile.ZipFile(path)
        sheet1 = z.read("xl/worksheets/sheet1.xml").decode()
        self.assertIn('state="frozen"', sheet1)
        self.assertIn("<autoFilter", sheet1)
        self.assertIn("<cols>", sheet1)
        self.assertIn('formatCode="dd\\-mm\\-yyyy"', z.read("xl/styles.xml").decode())

    def test_warnings_exit_3_and_failed_sheet(self):
        with open(self.clean, "a") as f:
            f.write("RFC999999999\nRFC2534545671\n")
        rc, _ = self.run_daily("--tickets", self.clean, "--date", "2026-12-03")
        self.assertEqual(rc, 3)
        _p, s = self.book()
        failed = {r[0]: r[2] for r in s["Failed"][1:]}
        self.assertIn("not found", failed["RFC999999999"])
        self.assertIn("not 9 digits", failed["RFC2534545671"])
        self.assertIn("RFC999999999", [r[0] for r in s["Unknown_Expiry"][1:]])

    def test_auth_failure_exit_2(self):
        with mock.patch("policypulse.cli.MockOpener", lambda: MockOpener(fail={"authenticate/login": 401})):
            rc, text = self.run_daily("--tickets", self.clean, "--date", "2026-12-03")
        self.assertEqual(rc, 2)
        _p, s = self.book()
        self.assertTrue(all(r[13].startswith("AUTH_FAILED") for r in s["Daily_Summary"][1:]
                            if r[0].startswith("RFC")))

    def test_fatal_exit_1_without_input(self):
        rc, text = self.run_daily("--date", "2026-12-03")
        self.assertEqual(rc, 1)
        self.assertIn("no ticket input", text)

    def test_unexpected_error_is_fatal(self):
        with mock.patch.object(DY, "build_daily", side_effect=RuntimeError("boom")):
            rc, text = self.run_daily("--tickets", self.clean)
        self.assertEqual(rc, 1)
        self.assertIn("FATAL", text)
        self.assertFalse(os.path.exists(os.path.join(self.out, "daily.lock")))   # lock released


class Inputs(DailyBase):
    def test_algosec_export(self):
        rc, text = self.run_daily("--algosec", SAMPLE, "--date", "2026-12-03")
        self.assertEqual(rc, 3)          # sample contains a 10-digit RFC on purpose
        self.assertIn("from --algosec", text)

    def test_inbox_folder_then_latest_export(self):
        inbox = os.path.join(self.d, "inbox")
        os.mkdir(inbox)
        with open(os.path.join(inbox, "a.txt"), "w") as f:
            f.write("RFC253454567\n")
        with open(os.path.join(inbox, "b.csv"), "w") as f:
            f.write("ticket\nCRQ8837\nRFC253454567\n")
        with open(self.cfg, "a") as f:
            f.write("  inbox: %s\n" % inbox.replace("\\", "/"))
        rc, text = self.run_daily("--date", "2026-12-03")
        self.assertIn("inbox folder", text)
        _p, s = self.book()
        self.assertEqual(sorted(r[0] for r in s["Daily_Summary"][1:]), ["CRQ000000008837", "RFC253454567"])

    def test_newest_export_in_algosec_dir(self):
        adir = os.path.join(self.d, "afa")
        os.mkdir(adir)
        old = os.path.join(adir, "old.csv")
        with open(old, "w") as f:
            f.write("Rule Name\nRFC253454568_1\n")
        os.utime(old, (time.time() - 3600, time.time() - 3600))
        with open(os.path.join(adir, "new.csv"), "w") as f:
            f.write("Rule Name\nRFC253454567_1\n")
        with open(self.cfg, "a") as f:
            f.write("  algosec_dir: %s\n" % adir.replace("\\", "/"))
        rc, text = self.run_daily("--date", "2026-12-03")
        self.assertIn("newest AlgoSec export new.csv", text)
        _p, s = self.book()
        self.assertEqual([r[0] for r in s["Daily_Summary"][1:]], ["RFC253454567"])

    def test_cache_used_second_time(self):
        self.run_daily("--tickets", self.clean, "--date", "2026-12-03")
        with mock.patch.object(CLI.Context, "connector", side_effect=AssertionError("network used")):
            rc, _ = self.run_daily("--tickets", self.clean, "--date", "2026-12-03")
        self.assertEqual(rc, 0)
        _p, s = self.book()
        self.assertEqual({r[13] for r in s["Daily_Summary"][1:]}, {"CACHED"})

    def test_dry_run_no_network_no_deletion(self):
        old_dir = os.path.join(self.out, "2026-10-01")
        os.makedirs(old_dir)
        with mock.patch.object(CLI.Context, "connector", side_effect=AssertionError("network used")):
            rc, text = self.run_daily("--tickets", self.clean, "--date", "2026-12-03", "--dry-run")
        self.assertEqual(rc, 0)
        self.assertTrue(os.path.isdir(old_dir))
        _p, s = self.book()
        self.assertEqual({r[13] for r in s["Daily_Summary"][1:]}, {"NOT_FETCHED (dry run)"})
        info = {x[0]: x[1] for x in s["Run_Info"][1:]}
        self.assertIn("DRY RUN", info["mode"])
        self.assertEqual(info["old outputs that would be removed"], 1)


class LockAndRetention(DailyBase):
    def test_lock_blocks_second_run(self):
        lk = DY.DailyLock(os.path.join(self.out, "daily.lock"))
        self.assertTrue(lk.acquire())
        try:
            rc, text = self.run_daily("--tickets", self.clean)
            self.assertEqual(rc, 1)
            self.assertIn("Another daily run is in progress", text)
            self.assertFalse(DY.DailyLock(lk.path).acquire())
        finally:
            lk.release()
        self.assertFalse(os.path.exists(lk.path))
        rc, _ = self.run_daily("--tickets", self.clean, "--date", "2026-12-03")
        self.assertEqual(rc, 0)
        self.assertFalse(os.path.exists(lk.path))

    def test_stale_lock_taken_over(self):
        os.makedirs(self.out)
        p = os.path.join(self.out, "daily.lock")
        with open(p, "w") as f:
            f.write("{}")
        past = time.time() - 7 * 3600
        os.utime(p, (past, past))
        lk = DY.DailyLock(p, stale_hours=6)
        self.assertTrue(lk.acquire())
        self.assertIn("took over", lk.note)
        lk.release()

    def test_retention(self):
        today = dt.date(2026, 12, 3)
        keep = ["2026-11-10", "2026-12-03"]
        drop = ["2026-10-01", "2026-11-02"]
        for n in keep + drop + ["not-a-date", "2026-13-45"]:
            os.makedirs(os.path.join(self.out, n))
        os.makedirs(self.logs)
        for n in ("daily_2026-10-01.log", "daily_2026-12-01.log", "other.log"):
            open(os.path.join(self.logs, n), "w").close()
        open(os.path.join(self.out, "2026-01-01"), "w").close()       # a file, not a folder
        old = DY.old_outputs(self.out, self.logs, 30, today)
        self.assertEqual(sorted(os.path.basename(p) for p in old),
                         ["2026-10-01", "2026-11-02", "daily_2026-10-01.log"])
        DY.remove_paths(old)
        self.assertEqual(sorted(os.listdir(self.out)),
                         sorted(keep + ["not-a-date", "2026-13-45", "2026-01-01"]))
        self.assertEqual(sorted(os.listdir(self.logs)), ["daily_2026-12-01.log", "other.log"])
        self.assertEqual(DY.old_outputs(self.out, self.logs, 0, today), [])

    def test_run_removes_old_outputs(self):
        os.makedirs(os.path.join(self.out, "2026-09-01"))
        self.run_daily("--tickets", self.clean, "--date", "2026-12-03")
        self.assertFalse(os.path.exists(os.path.join(self.out, "2026-09-01")))


class EntryPoint(unittest.TestCase):
    def test_python_m_itsm_from_repo_root(self):
        repo = os.path.dirname(ROOT)
        p = subprocess.run([sys.executable, "-m", "itsm", "--help"], cwd=repo,
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        for c in ("discover", "creds", "daily", "report", "fetch"):
            self.assertIn(c, p.stdout)
        p = subprocess.run([sys.executable, "-m", "itsm", "daily", "--help"], cwd=repo,
                           capture_output=True, text=True, timeout=60)
        self.assertIn("--dry-run", p.stdout)

    def test_bat_file(self):
        with open(os.path.join(ROOT, "run_daily.bat"), "rb") as f:
            bat = f.read()
        self.assertIn(b"\r\n", bat)                                  # Windows line endings
        for needle in (b"-m itsm daily %*", b"2>&1", b"exit /b %RC%", b"daily_%D%.log", b'cd /d "%~dp0.."'):
            self.assertIn(needle, bat)


if __name__ == "__main__":
    unittest.main()
