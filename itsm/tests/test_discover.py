import contextlib
import io
import os
import shutil
import tempfile
import unittest
from unittest import mock

import _helpers  # noqa: F401
from policypulse import discover as D
from policypulse.security import mask_sample


def read(p):
    with open(p, encoding="utf-8") as f:
        return f.read()

SMAX_REC = {
    "Id": "253454567", "DisplayLabel": "Open 443", "Description": "long text",
    "Status": "RequestStatusComplete", "PhaseId": "Close",
    "ScheduledStartTime": 1764547200000, "ScheduledEndTime": 1764633600000,
    "OwnedByPerson.Name": "Asha Rao", "OwnedByPerson.Email": "asha.rao@bank.example",
    "RequestedByPerson.Name": "Ravi Kumar", "RequestedByPerson.Email": "ravi@bank.example",
    "RuleType_c": "Temporary", "AccessValidTill_c": 1794700800000,
    "OwnedByPerson": {"Name": "Asha Rao", "Email": "asha.rao@bank.example"},
}
BMC_REC = {
    "Infrastructure Change ID": "CRQ000000008837", "Description": "VPN access",
    "Detailed Description": "details", "Change Request Status": "Completed",
    "Scheduled Start Date": "2026-10-01T10:00:00.000+0000",
    "Scheduled End Date": "2026-10-01T12:00:00.000+0000",
    "Customer Full Name": "Asha Rao", "Customer Email": "asha@bank.example",
    "Requested By Full Name": "Ravi Kumar", "Expiry Date": "2026-12-31T00:00:00.000+0000",
    "Rule Type": "Permanent", "Submitter": "ravi", "Z1D Action": "",
}


class Suggestions(unittest.TestCase):
    def test_smax_best_mapping(self):
        _per, best = D.suggest("SMAX", SMAX_REC)
        self.assertEqual(best, {
            "title": "DisplayLabel", "description": "Description", "status": "Status",
            "start": "ScheduledStartTime", "end": "ScheduledEndTime",
            "owner_name": "OwnedByPerson.Name", "owner_email": "OwnedByPerson.Email",
            "requested_by": "RequestedByPerson.Name", "expiry_type": "RuleType_c",
            "expiry_date": "AccessValidTill_c"})

    def test_bmc_best_mapping(self):
        _per, best = D.suggest("BMC", BMC_REC)
        self.assertEqual(best["title"], "Description")            # BMC: Description = summary
        self.assertEqual(best["description"], "Detailed Description")
        self.assertEqual(best["status"], "Change Request Status")
        self.assertEqual(best["owner_email"], "Customer Email")
        self.assertEqual(best["owner_name"], "Customer Full Name")
        self.assertEqual(best["requested_by"], "Requested By Full Name")
        self.assertEqual(best["start"], "Scheduled Start Date")
        self.assertEqual(best["end"], "Scheduled End Date")
        self.assertEqual(best["expiry_date"], "Expiry Date")
        self.assertEqual(best["expiry_type"], "Rule Type")

    def test_requester_email_never_owner(self):
        _per, best = D.suggest("SMAX", {"RequestedByPerson.Email": "r@bank.example"})
        self.assertNotIn("owner_email", best)

    def test_expiry_end_is_not_scheduled_end(self):
        sc = D.score_field("BMC", "Validity End Date", "31-12-2026")
        self.assertIn("expiry_date", sc)
        self.assertNotIn("end", sc)

    def test_yaml_lines(self):
        _per, best = D.suggest("SMAX", SMAX_REC)
        y = "\n".join(D.yaml_lines("SMAX", SMAX_REC, best))
        self.assertIn("    scheduled_start: ScheduledStartTime", y)
        self.assertIn("  custom_fields: [AccessValidTill_c, RuleType_c]", y)
        self.assertNotIn("asha.rao@", y)                            # samples masked
        y2 = "\n".join(D.yaml_lines("BMC", {}, {}))
        self.assertIn('    title: ""    # no candidate found - VERIFY', y2)

    def test_yaml_lines_parse_with_config_reader(self):
        from policypulse.config import parse_yaml_subset
        _per, best = D.suggest("BMC", BMC_REC)
        data = parse_yaml_subset("\n".join(D.yaml_lines("BMC", BMC_REC, best)))
        self.assertEqual(data["bmc"]["fields"]["scheduled_end"], "Scheduled End Date")


class Masking(unittest.TestCase):
    def test_masks(self):
        s = mask_sample("mail asha.rao@bank.example, call +91 98765 43210 or 9876543210, "
                        "host 10.20.30.40/24 and fe80::1ff:fe23:4567:890a")
        for bad in ("asha.rao@", "98765", "9876543210", "10.20.30.40", "fe80::"):
            self.assertNotIn(bad, s)
        self.assertIn("a***@bank.example", s)

    def test_keeps_non_pii(self):
        for keep in ("2026-10-01T10:00:00.000+0000", "1764547200000", "CRQ000000008837",
                     "253454567", "RequestStatusComplete"):
            self.assertEqual(mask_sample(keep), keep)

    def test_truncates_and_single_line(self):
        s = mask_sample("a\nb " + "x" * 100)
        self.assertNotIn("\n", s)
        self.assertTrue(s.endswith("...") and len(s) == 60)


class EndToEnd(unittest.TestCase):
    def test_mock_discover_writes_masked_file_and_never_touches_config(self):
        d = tempfile.mkdtemp()
        try:
            cfg = os.path.join(d, "my_config.yaml")
            with open(cfg, "w") as f:
                f.write("workers: 2\n")
            before = read(cfg)
            buf = io.StringIO()
            with mock.patch.object(D, "ITSM_ROOT", d), contextlib.redirect_stdout(buf):
                rc = D.main(["--portal", "smax", "--ticket", "RFC253454567", "--mock",
                             "--config", cfg, "--out", d])
            self.assertEqual(rc, 0)
            out = buf.getvalue()
            self.assertIn("field_name", out)
            self.assertIn("RFC253454567 port sheet.xlsx", out)       # attachment listed
            self.assertNotIn("owner.one@example.com", out)
            text = read(os.path.join(d, "discovered_fields_smax_SIMULATED.txt"))
            self.assertNotIn("owner.one@example.com", text)
            self.assertNotIn("9876543210", text)
            self.assertIn("title: DisplayLabel", text)
            self.assertEqual(read(cfg), before)
            with mock.patch.object(D, "ITSM_ROOT", d), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(D.main(["--portal", "bmc", "--ticket", "CRQ8837", "--mock",
                                         "--config", cfg, "--out", d]), 0)
            self.assertIn("work-info", read(os.path.join(d, "discovered_fields_bmc_SIMULATED.txt")))
        finally:
            shutil.rmtree(d)

    def test_bad_ticket(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(D.main(["--portal", "smax", "--ticket", "RFC12345", "--mock"]), 1)


if __name__ == "__main__":
    unittest.main()
