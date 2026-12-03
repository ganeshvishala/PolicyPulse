"""Credential Manager (ctypes mocked) and the credential lookup order."""
import argparse
import contextlib
import ctypes
import io
import os
import sys
import tempfile
import unittest
from unittest import mock

import _helpers  # noqa: F401
from policypulse import cli as CLI
from policypulse import creds as C
from policypulse import wincred as W
from policypulse.transport import AuthError


class FakeAdvapi(object):
    """Stands in for advapi32: keeps generic credentials in a dict."""

    def __init__(self):
        self.store = {}
        self.err = 0
        self._keep = []

    def CredWriteW(self, pcred, flags):
        c = pcred._obj
        blob = ctypes.string_at(c.CredentialBlob, c.CredentialBlobSize)
        self.store[c.TargetName] = (c.UserName, blob, c.Type, c.Persist)
        return 1

    def CredReadW(self, target, typ, flags, ppcred):
        if target not in self.store:
            self.err = W.ERROR_NOT_FOUND
            return 0
        user, blob, t, persist = self.store[target]
        buf = (ctypes.c_ubyte * len(blob)).from_buffer_copy(blob)
        c = W.CREDENTIAL()
        c.Type, c.TargetName, c.UserName = t, target, user
        c.CredentialBlobSize = len(blob)
        c.CredentialBlob = ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte))
        self._keep.append((buf, c))
        ppcred._obj.contents = c
        return 1

    def CredDeleteW(self, target, typ, flags):
        if self.store.pop(target, None) is None:
            self.err = W.ERROR_NOT_FOUND
            return 0
        return 1

    def CredFree(self, p):
        pass


class WinCredModule(unittest.TestCase):
    def setUp(self):
        self.fake = FakeAdvapi()
        self.p1 = mock.patch.object(W, "_load", lambda: self.fake)
        self.p2 = mock.patch.object(W, "_last_error", lambda: self.fake.err)
        self.p1.start()
        self.p2.start()

    def tearDown(self):
        mock.patch.stopall()

    def test_roundtrip_unicode(self):
        W.write("PolicyPulse/SMAX", "svc_pp", "pässwörd-€1")
        self.assertEqual(W.read("PolicyPulse/SMAX"), ("svc_pp", "pässwörd-€1"))
        user, blob, typ, persist = self.fake.store["PolicyPulse/SMAX"]
        self.assertEqual((typ, persist), (W.CRED_TYPE_GENERIC, W.CRED_PERSIST_LOCAL_MACHINE))
        self.assertEqual(blob, "pässwörd-€1".encode("utf-16-le"))

    def test_missing_and_delete(self):
        self.assertIsNone(W.read("PolicyPulse/BMC"))
        self.assertFalse(W.delete("PolicyPulse/BMC"))
        W.write("PolicyPulse/BMC", "u", "p")
        self.assertTrue(W.delete("PolicyPulse/BMC"))
        self.assertIsNone(W.read("PolicyPulse/BMC"))

    def test_rejects_empty(self):
        self.assertRaises(ValueError, W.write, "PolicyPulse/BMC", "u", "")


class NonWindows(unittest.TestCase):
    def test_clear_error(self):
        with mock.patch.object(sys, "platform", "linux"):
            with self.assertRaises(W.WinCredUnavailable) as cm:
                W._load()
            self.assertIn("only available on Windows", str(cm.exception))
            self.assertFalse(W.available())


@unittest.skipUnless(sys.platform == "win32", "real Credential Manager only on Windows")
class RealWindows(unittest.TestCase):
    def test_real_roundtrip(self):
        t = "PolicyPulse/TEST-%d" % os.getpid()
        try:
            W.write(t, "ci-user", "ci-secret-é")
            self.assertEqual(W.read(t), ("ci-user", "ci-secret-é"))
        finally:
            W.delete(t)
        self.assertIsNone(W.read(t))


def ctx_for(**kw):
    a = argparse.Namespace(config=os.path.join(_helpers.ROOT, "config.yaml"), out=tempfile.mkdtemp(),
                           ca_bundle="", insecure=False, stdin_pw=False, bmc_user="", smax_user="",
                           mock=False)
    for k, v in kw.items():
        setattr(a, k, v)
    return CLI.Context(a)


class LookupOrder(unittest.TestCase):
    def run_creds(self, ctx, stdin="", getpw="typed-pw", user_input="typed-user"):
        err = io.StringIO()
        with mock.patch("sys.stdin", io.StringIO(stdin)), \
                mock.patch("policypulse.cli.getpass.getpass", return_value=getpw) as gp, \
                mock.patch("builtins.input", return_value=user_input), \
                contextlib.redirect_stderr(err):
            res = ctx.credentials("SMAX")
        return res, gp, err.getvalue()

    def test_credential_manager_first(self):
        ctx = ctx_for(stdin_pw=True, smax_user="svc")
        with mock.patch.object(W, "read", return_value=("svc", "stored-pw")) as rd:
            (u, p), gp, _ = self.run_creds(ctx, stdin="stdin-pw\n")
        rd.assert_called_once_with("PolicyPulse/SMAX")
        self.assertEqual((u, p), ("svc", "stored-pw"))
        self.assertEqual(ctx.cred_source["SMAX"], "credential_manager")
        gp.assert_not_called()

    def test_stdin_second(self):
        ctx = ctx_for(stdin_pw=True, smax_user="svc")
        with mock.patch.object(W, "read", return_value=None):
            (u, p), gp, _ = self.run_creds(ctx, stdin="stdin-pw\n")
        self.assertEqual((u, p, ctx.cred_source["SMAX"]), ("svc", "stdin-pw", "stdin"))
        gp.assert_not_called()

    def test_prompt_last(self):
        ctx = ctx_for()
        with mock.patch.object(W, "read", return_value=None):
            (u, p), gp, _ = self.run_creds(ctx)
        self.assertEqual((u, p, ctx.cred_source["SMAX"]), ("typed-user", "typed-pw", "prompt"))
        gp.assert_called_once()

    def test_unavailable_falls_back_with_message(self):
        ctx = ctx_for()
        with mock.patch.object(W, "read", side_effect=W.WinCredUnavailable("Windows only")):
            (u, p), gp, err = self.run_creds(ctx)
        self.assertEqual(p, "typed-pw")
        self.assertIn("Credential Manager not available", err)

    def test_stored_user_mismatch_not_used(self):
        ctx = ctx_for(smax_user="someone_else")
        with mock.patch.object(W, "read", return_value=("svc", "stored-pw")):
            (u, p), gp, err = self.run_creds(ctx)
        self.assertEqual((u, p), ("someone_else", "typed-pw"))
        self.assertIn("different user", err)

    def test_unattended_never_prompts(self):
        ctx = ctx_for()
        ctx.allow_prompt = False
        with mock.patch.object(W, "read", return_value=None):
            with self.assertRaises(AuthError) as cm:
                self.run_creds(ctx)
        self.assertIn("creds set", str(cm.exception))

    def test_disabled_in_config(self):
        ctx = ctx_for()
        ctx.cfg["smax"]["use_credential_manager"] = False
        with mock.patch.object(W, "read") as rd:
            self.run_creds(ctx)
        rd.assert_not_called()


class CredsCommand(unittest.TestCase):
    def setUp(self):
        self.fake = FakeAdvapi()
        mock.patch.object(W, "_load", lambda: self.fake).start()
        mock.patch.object(W, "_last_error", lambda: self.fake.err).start()
        self.d = tempfile.mkdtemp()
        self.common = ["--config", os.path.join(_helpers.ROOT, "config.yaml"), "--out", self.d]

    def tearDown(self):
        mock.patch.stopall()

    def call(self, *argv, pw=("s3cret!", "s3cret!"), user="svc_pp"):
        out = io.StringIO()
        with mock.patch("policypulse.creds.getpass.getpass", side_effect=list(pw)), \
                mock.patch("builtins.input", return_value=user), contextlib.redirect_stdout(out):
            rc = C.main(list(argv) + self.common)
        return rc, out.getvalue()

    def test_set_delete_and_password_never_shown(self):
        rc, out = self.call("set", "--portal", "smax")
        self.assertEqual(rc, 0)
        self.assertEqual(self.fake.store["PolicyPulse/SMAX"][0], "svc_pp")
        self.assertNotIn("s3cret!", out)
        with open(os.path.join(self.d, "audit.csv")) as f:
            self.assertNotIn("s3cret!", f.read())
        self.assertEqual(self.call("delete", "--portal", "smax")[0], 0)
        self.assertNotIn("PolicyPulse/SMAX", self.fake.store)

    def test_set_mismatch(self):
        rc, _ = self.call("set", "--portal", "bmc", pw=("a", "b"))
        self.assertEqual(rc, 1)
        self.assertEqual(self.fake.store, {})

    def test_test_uses_stored_credential(self):
        self.call("set", "--portal", "smax")
        opener_calls = []
        from policypulse.mock import MockOpener

        def mk():
            m = MockOpener()
            opener_calls.append(m)
            return m
        # live code path, but the HTTP opener is the simulator
        with mock.patch("policypulse.cli.MockOpener", mk), \
                mock.patch("policypulse.cli.Transport.__init__", autospec=True,
                           side_effect=lambda self, **kw: _init_transport(self, mk())):
            rc, out = self.call("test", "--portal", "smax")
        self.assertEqual(rc, 0, out)
        self.assertIn("password from: credential_manager", out)
        self.assertNotIn("s3cret!", out)

    def test_test_auth_failure_exit_2(self):
        from policypulse.mock import MockOpener
        with mock.patch("policypulse.cli.Transport.__init__", autospec=True,
                        side_effect=lambda self, **kw: _init_transport(
                            self, MockOpener(fail={"authenticate/login": 401}))):
            self.call("set", "--portal", "smax")
            rc, out = self.call("test", "--portal", "smax")
        self.assertEqual(rc, 2)

    def test_non_windows_set(self):
        with mock.patch.object(W, "_load", side_effect=W.WinCredUnavailable("Windows only")):
            rc, out = self.call("set", "--portal", "smax")
        self.assertEqual(rc, 1)
        self.assertIn("not available", out)


def _init_transport(self, opener):
    import http.cookiejar
    self.timeout, self.retries, self.backoff, self.insecure = 5, 0, 0, False
    self._sleep = lambda s: None
    self.jar = http.cookiejar.CookieJar()
    self.opener = opener


if __name__ == "__main__":
    unittest.main()
