"""Connector tests over a mocked HTTP opener (no network)."""
import csv
import io
import json
import os
import shutil
import tempfile
import unittest
import urllib.error
import urllib.request

import _helpers  # noqa: F401
from policypulse.bmc import BmcConnector
from policypulse.config import load_config
from policypulse.connector_base import attachment_names
from policypulse.mock import SIM_TOKEN, MockOpener, _Resp, default_fixtures
from policypulse.security import AuditLog
from policypulse.smax import SmaxConnector
from policypulse.transport import AuthError, HttpError, Transport, _SameHostRedirect


def make(portal, opener, d, **tkw):
    cfg = load_config()
    t = Transport(opener=opener, sleep=lambda s: None, **tkw)
    audit = AuditLog(os.path.join(d, "audit.csv"), mode="TEST")
    cls = SmaxConnector if portal == "SMAX" else BmcConnector
    return cls(cfg[portal.lower()], t, audit=audit, mode="TEST")


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.sheets = os.path.join(self.d, "sheets")

    def tearDown(self):
        shutil.rmtree(self.d)

    def audit_rows(self):
        with open(os.path.join(self.d, "audit.csv"), newline="") as f:
            return list(csv.DictReader(f))


class Smax(Base):
    def test_login_keys_and_cookie(self):
        op = MockOpener()
        c = make("SMAX", op, self.d)
        c.login("u1", "secret-pw")
        m, url = op.calls[0]
        self.assertEqual(m, "POST")
        self.assertIn("/auth/authentication-endpoint/authenticate/login?TENANTID=000000000", url)
        c.find_ticket("253454567")
        self.assertIn("/rest/000000000/ems/Change/253454567?layout=", op.calls[1][1])

    def test_login_body_uses_Login_Password(self):
        seen = {}

        class Spy(MockOpener):
            def open(s, req, timeout=None):
                if "authenticate/login" in req.full_url:
                    seen.update(json.loads(req.data.decode()))
                return MockOpener.open(s, req, timeout)
        make("SMAX", Spy(), self.d).login("u1", "pw")
        self.assertEqual(seen, {"Login": "u1", "Password": "pw"})

    def test_details_mapping_and_epoch(self):
        c = make("SMAX", MockOpener(), self.d)
        c.login("u", "p")
        d = c.get_details("RFC253454567", self.sheets)
        self.assertEqual(d.ticket, "RFC253454567")
        self.assertEqual(d.owner_name, "Sim Owner One")
        self.assertEqual(d.owner_email, "owner.one@example.com")
        self.assertEqual(d.requested_by, "Sim Requester")
        self.assertIsNotNone(d.scheduled_start)
        self.assertEqual(d.raw["DisplayLabel"], "SIMULATED: open 443 to app")

    def test_naming_single_and_multiple(self):
        c = make("SMAX", MockOpener(), self.d)
        c.login("u", "p")
        one = c.fetch_sheets("253454567", self.sheets)
        two = c.fetch_sheets("RFC253454569", self.sheets)
        self.assertEqual([os.path.basename(p) for p in one], ["RFC253454567.xlsx"])
        self.assertEqual([os.path.basename(p) for p in two], ["RFC253454569_1.xlsx", "RFC253454569_2.xlsx"])
        self.assertEqual(attachment_names("CRQ000000008837", ["xlsx"]), ["CRQ000000008837.xlsx"])
        # second run: already present, nothing downloaded
        op = MockOpener()
        c2 = make("SMAX", op, self.d)
        c2.login("u", "p")
        c2.fetch_sheets("253454567", self.sheets)
        self.assertFalse(any("frs/file-list" in u for _m, u in op.calls))

    def test_rejects_non_9_digit(self):
        c = make("SMAX", MockOpener(), self.d)
        for bad in ("2534545671", "RFC25345456", "CRQ000253454567", ""):
            self.assertRaises(ValueError, c.canonical, bad)

    def test_html_download_rejected_and_part_removed(self):
        fx = default_fixtures()
        fx["smax"]["253454567"]["attachments"] = [("att-x", "a.xlsx", b"<html>login</html>")]
        c = make("SMAX", MockOpener(fx), self.d)
        c.login("u", "p")
        self.assertEqual(c.fetch_sheets("253454567", self.sheets), [])
        self.assertEqual(os.listdir(self.sheets), [])
        self.assertIn("FAILED", [r["outcome"] for r in self.audit_rows()])

    def test_xls_magic_accepted_and_extension_from_bytes(self):
        fx = default_fixtures()
        ole = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 504
        fx["smax"]["253454567"]["attachments"] = [("att-x", "claims.xlsx", ole)]
        c = make("SMAX", MockOpener(fx), self.d)
        c.login("u", "p")
        self.assertEqual([os.path.basename(p) for p in c.fetch_sheets("253454567", self.sheets)],
                         ["RFC253454567.xls"])

    def test_401_is_not_retried(self):
        op = MockOpener(fail={"/ems/Change/": 401})
        c = make("SMAX", op, self.d, retries=3)
        c.login("u", "p")
        self.assertRaises(AuthError, c.find_ticket, "253454567")
        self.assertEqual(sum(1 for _m, u in op.calls if "/ems/Change/" in u), 1)

    def test_login_401_not_retried(self):
        op = MockOpener(fail={"authenticate/login": 401})
        c = make("SMAX", op, self.d, retries=3)
        self.assertRaises(AuthError, c.login, "u", "p")
        self.assertEqual(len(op.calls), 1)

    def test_503_retried_then_error(self):
        op = MockOpener(fail={"/ems/Change/": 503})
        c = make("SMAX", op, self.d, retries=2)
        c.login("u", "p")
        self.assertRaises(HttpError, c.find_ticket, "253454567")
        self.assertEqual(sum(1 for _m, u in op.calls if "/ems/Change/" in u), 3)

    def test_html_instead_of_json(self):
        class Html(MockOpener):
            def open(s, req, timeout=None):
                if "/ems/" in req.full_url:
                    return _Resp(200, b"<html><body>SSO login</body></html>")
                return MockOpener.open(s, req, timeout)
        c = make("SMAX", Html(), self.d)
        c.login("u", "p")
        with self.assertRaises(HttpError) as cm:
            c.find_ticket("253454567")
        self.assertIn("SSO", str(cm.exception))

    def test_not_found(self):
        c = make("SMAX", MockOpener(), self.d)
        c.login("u", "p")
        d = c.get_details("999999999")
        self.assertFalse(d.found)
        self.assertEqual(d.expiry_type, "UNKNOWN")

    def test_logout_and_requires_login(self):
        c = make("SMAX", MockOpener(), self.d)
        self.assertRaises(AuthError, c.find_ticket, "253454567")
        c.login("u", "p")
        c.logout()
        self.assertFalse(c.logged_in)
        self.assertEqual(self.audit_rows()[-1]["action"], "logout")

    def test_audit_has_no_secrets_or_raw_email(self):
        c = make("SMAX", MockOpener(), self.d)
        c.login("person@bank.example", "secret-pw")
        c.get_details("253454567", self.sheets)
        c.logout()
        with open(os.path.join(self.d, "audit.csv")) as f:
            text = f.read()
        self.assertNotIn("secret-pw", text)
        self.assertNotIn(SIM_TOKEN, text)
        self.assertNotIn("person@bank.example", text)
        self.assertIn("p***@bank.example", text)


class Bmc(Base):
    def test_login_header_query_and_logout(self):
        op = MockOpener()
        c = make("BMC", op, self.d)
        c.login("u", "p")
        d = c.get_details("CRQ8837", self.sheets)
        self.assertEqual(d.ticket, "CRQ000000008837")
        self.assertEqual(d.title, "SIMULATED: vendor VPN access")
        self.assertEqual(d.status, "Completed")
        q = [u for _m, u in op.calls if "Infrastructure%20Change?q=" in u][0]
        self.assertIn("%27Infrastructure%20Change%20ID%27%3D%22CRQ000000008837%22", q)
        self.assertIn("fields=values%28", q)
        c.logout()
        self.assertEqual(op.calls[-1], ("POST", "https://bmc.example.invalid/api/jwt/logout"))

    def test_attachments_and_expiry_from_sheet(self):
        c = make("BMC", MockOpener(), self.d)
        c.login("u", "p")
        saved = c.fetch_sheets("CRQ000000008837", self.sheets)
        self.assertEqual([os.path.basename(p) for p in saved], ["CRQ000000008837.xlsx"])
        d = c.get_details("CRQ000000008837", self.sheets)
        self.assertEqual((d.expiry_type, d.expiry_source, str(d.expiry_date)),
                         ("TEMPORARY", "SHEET", "2026-12-20"))

    def test_expiry_from_text(self):
        c = make("BMC", MockOpener(), self.d)
        c.login("u", "p")
        d = c.get_details("CRQ000000008838", self.sheets)
        self.assertEqual((d.expiry_type, d.expiry_source, str(d.expiry_date)),
                         ("TEMPORARY", "TEXT", "2027-01-15"))

    def test_canonical(self):
        c = make("BMC", MockOpener(), self.d)
        self.assertEqual(c.canonical("crq8837"), "CRQ000000008837")
        self.assertRaises(ValueError, c.canonical, "RFC253454567")


class TransportRules(unittest.TestCase):
    def test_cross_host_redirect_refused(self):
        h = _SameHostRedirect()
        req = urllib.request.Request("https://smax.example.invalid/rest/x")
        with self.assertRaises(HttpError):
            h.redirect_request(req, None, 302, "Found", {}, "https://evil.example/steal")
        ok = h.redirect_request(req, None, 302, "Found", {}, "/rest/y")
        self.assertEqual(ok.full_url, "https://smax.example.invalid/rest/y")

    def test_download_size_limit(self):
        class Big(object):
            def open(self, req, timeout=None):
                return _Resp(200, b"x" * 300000)
        t = Transport(opener=Big())
        with self.assertRaises(HttpError):
            t.request("GET", "https://x.invalid/f", stream_to=io.BytesIO(), max_bytes=100000)

    def test_retried_download_starts_from_zero(self):
        class Flaky(object):
            n = 0

            def open(self, req, timeout=None):
                Flaky.n += 1
                if Flaky.n == 1:
                    class Half(_Resp):
                        def read(s, k=-1):
                            data = _Resp.read(s, k)
                            if not data:
                                raise ConnectionResetError("reset")
                            return data
                    return Half(200, b"PARTIAL")
                return _Resp(200, b"WHOLE")
        f = io.BytesIO()
        Transport(opener=Flaky(), sleep=lambda s: None).request("GET", "https://x.invalid/f", stream_to=f)
        self.assertEqual(f.getvalue(), b"WHOLE")

    def test_insecure_is_loud(self):
        import contextlib
        import ssl
        from policypulse.transport import make_ssl_context
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            ctx = make_ssl_context(insecure=True)
        self.assertEqual(ctx.verify_mode, ssl.CERT_NONE)
        self.assertIn("TLS certificate checks are OFF", err.getvalue())

    def test_verify_on_by_default(self):
        from policypulse.transport import make_ssl_context
        import ssl
        ctx = make_ssl_context()
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ctx.check_hostname)


if __name__ == "__main__":
    unittest.main()
