import datetime as dt
import os
import shutil
import tempfile
import unittest

from _helpers import excel_like_xlsx
from policypulse import expiry as X
from policypulse.xlsxio import OLE2_MAGIC, workbook_bytes

D = dt.date


class Dates(unittest.TestCase):
    def test_formats_day_first(self):
        self.assertEqual(X.find_dates("05-01-2027"), [D(2027, 1, 5)])
        self.assertEqual(X.find_dates("05/01/2027"), [D(2027, 1, 5)])
        self.assertEqual(X.find_dates("05-Jan-2027"), [D(2027, 1, 5)])
        self.assertEqual(X.find_dates("5 Sept 2027"), [D(2027, 9, 5)])
        self.assertEqual(X.find_dates("2027-01-05"), [D(2027, 1, 5)])

    def test_invalid_and_mixed_separators_skipped(self):
        self.assertEqual(X.find_dates("31-02-2026"), [])
        self.assertEqual(X.find_dates("05-01/2027"), [])

    def test_order_preserved(self):
        self.assertEqual(X.find_dates("from 2026-12-01 till 31/12/2026"),
                         [D(2026, 12, 1), D(2026, 12, 31)])

    def test_to_date(self):
        self.assertEqual(X.to_date(1767182400000), D(2025, 12, 31))
        self.assertEqual(X.to_date("2026-12-03T06:00:00.000+0000"), D(2026, 12, 3))
        self.assertEqual(X.to_date("15-01-2027"), D(2027, 1, 15))
        self.assertIsNone(X.to_date("soon"))


class FieldStep(unittest.TestCase):
    def test_permanent(self):
        e = X.resolve_expiry("Permanent", None)
        self.assertEqual((e.expiry_type, e.expiry_source), ("PERMANENT", "FIELD"))

    def test_temporary_with_date(self):
        e = X.resolve_expiry("Temporary", "31-12-2026")
        self.assertEqual((e.expiry_type, e.expiry_date, e.expiry_source),
                         ("TEMPORARY", D(2026, 12, 31), "FIELD"))

    def test_conflict_is_unknown(self):
        self.assertEqual(X.resolve_expiry("Permanent", "31-12-2026").expiry_type, "UNKNOWN")

    def test_field_wins_over_text(self):
        e = X.resolve_expiry("Permanent", None, title="temporary till 01-01-2027")
        self.assertEqual(e.expiry_source, "FIELD")


class TextStep(unittest.TestCase):
    def r(self, title, desc=""):
        return X.resolve_expiry(title=title, description=desc)

    def test_permanent(self):
        e = self.r("Permanent access for reporting")
        self.assertEqual((e.expiry_type, e.expiry_source), ("PERMANENT", "TEXT"))

    def test_temporary_with_date(self):
        for t in ("temporary access till 15-01-2027", "valid upto 15/01/2027",
                  "allow until 15-Jan-2027", "for 30 days up to 2027-01-15"):
            e = self.r("x", t)
            self.assertEqual((e.expiry_type, e.expiry_date, e.expiry_source),
                             ("TEMPORARY", D(2027, 1, 15), "TEXT"), t)

    def test_keyword_without_date_is_not_guessed(self):
        e = self.r("temporary access for vendor")
        self.assertEqual((e.expiry_type, e.expiry_source), ("UNKNOWN", "NONE"))
        self.assertIn("no date", e.note)

    def test_date_without_keyword_ignored(self):
        e = self.r("Implementation on 01-12-2026")
        self.assertEqual(e.expiry_type, "UNKNOWN")

    def test_not_permanent(self):
        self.assertEqual(self.r("non-permanent rule").expiry_type, "UNKNOWN")

    def test_conflict(self):
        e = self.r("Permanent rule", "temporary till 01-01-2027")
        self.assertEqual((e.expiry_type, e.expiry_source), ("UNKNOWN", "TEXT"))

    def test_none(self):
        e = self.r("", "")
        self.assertEqual((e.expiry_type, e.expiry_date, e.expiry_source), ("UNKNOWN", None, "NONE"))


class SheetStep(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.d)

    def p(self, name):
        return os.path.join(self.d, name)

    def test_latest_date_from_excel_date_cells_any_sheet(self):
        excel_like_xlsx(self.p("RFC253454567.xlsx"), [
            ("Cover", [["Change request"], ["Owner", "x"]]),
            ("Rules", [["Title row"], ["S.No", "Source", "Valid Till"],
                       [1, "10.0.0.1", ("DATE", 46326)],      # 31-10-2026
                       [2, "10.0.0.2", ("DATE", 46341)]])])    # 15-11-2026
        e = X.resolve_expiry(sheet_files=X.sheet_paths("RFC253454567", self.d),
                             title="temporary till 01-01-2030")
        self.assertEqual((e.expiry_type, e.expiry_date, e.expiry_source),
                         ("TEMPORARY", D(2026, 11, 15), "SHEET"))

    def test_text_dates_and_header_case(self):
        excel_like_xlsx(self.p("CRQ000000008837.xlsx"),
                        [("S", [["src", "EXPIRY DATE"], ["a", "05-01-2027"], ["b", "20/12/2026"]])])
        e = X.resolve_expiry(sheet_files=X.sheet_paths("CRQ000000008837", self.d))
        self.assertEqual((e.expiry_type, e.expiry_date), ("TEMPORARY", D(2027, 1, 5)))

    def test_permanent_column(self):
        excel_like_xlsx(self.p("RFC111111111.xlsx"),
                        [("S", [["src", "Permanent/Temporary"], ["a", "Permanent"]])])
        e = X.resolve_expiry(sheet_files=X.sheet_paths("RFC111111111", self.d))
        self.assertEqual((e.expiry_type, e.expiry_source), ("PERMANENT", "SHEET"))

    def test_mixed_rows_unknown(self):
        excel_like_xlsx(self.p("RFC222222222.xlsx"),
                        [("S", [["src", "Validity"], ["a", "Permanent"], ["b", "31-12-2026"]])])
        e = X.resolve_expiry(sheet_files=X.sheet_paths("RFC222222222", self.d))
        self.assertEqual((e.expiry_type, e.expiry_source), ("UNKNOWN", "SHEET"))

    def test_numbered_files_and_falls_through_to_text(self):
        for n in (1, 2):
            with open(self.p("RFC333333333_%d.xlsx" % n), "wb") as f:
                f.write(workbook_bytes([("S", ["src", "dst"], [["a", "b"]])]))
        self.assertEqual(len(X.sheet_paths("RFC333333333", self.d)), 2)
        e = X.resolve_expiry(sheet_files=X.sheet_paths("RFC333333333", self.d),
                             description="Permanent")
        self.assertEqual(e.expiry_source, "TEXT")

    def test_legacy_xls_noted_not_crashing(self):
        with open(self.p("RFC444444444.xls"), "wb") as f:
            f.write(OLE2_MAGIC + b"\0" * 100)
        e = X.resolve_expiry(sheet_files=X.sheet_paths("RFC444444444", self.d))
        self.assertEqual(e.expiry_type, "UNKNOWN")
        self.assertIn("legacy binary .xls", e.note)

    def test_sheet_paths_ordering(self):
        for n in ("RFC5_10.xlsx", "RFC5_2.xlsx", "RFC5.xlsx", "RFC5_1.xlsx", "RFC55.xlsx"):
            open(self.p(n), "wb").close()
        self.assertEqual([os.path.basename(x) for x in X.sheet_paths("RFC5", self.d)],
                         ["RFC5.xlsx", "RFC5_1.xlsx", "RFC5_2.xlsx", "RFC5_10.xlsx"])


if __name__ == "__main__":
    unittest.main()
