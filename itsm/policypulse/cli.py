"""Shared command-line plumbing: arguments, credentials, connectors and
the parallel fetch used by `report --fetch-missing`, `fetch` and `daily`.

Relative paths in the config (output_dir, sheets_dir, daily.inbox ...) are
relative to the itsm folder, so a scheduled run gives the same result
whatever its working directory. Paths typed on the command line are
relative to the current directory as usual.
"""
from __future__ import annotations

import concurrent.futures as cf
import getpass
import os
import sys
import threading

from . import expiry as _X
from . import wincred
from .bmc import BmcConnector
from .config import load_config
from .mock import MockOpener
from .normalizer import is_valid_smax_rfc, portal_for
from .security import AuditLog, say
from .smax import SmaxConnector
from .transport import AuthError, HttpError, Transport

ITSM_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def add_common_args(ap):
    ap.add_argument("--config", default="",
                    help="config file (default: $POLICYPULSE_ITSM_CONFIG, else itsm/my_config.yaml)")
    ap.add_argument("--out", default="", help="output folder (default from config: output)")
    ap.add_argument("--ca-bundle", default="", help="bank CA bundle (PEM) for TLS verification")
    ap.add_argument("--insecure", action="store_true",
                    help="NOT RECOMMENDED: turn TLS certificate checks off (loud warning)")
    ap.add_argument("--stdin-pw", action="store_true",
                    help="read password(s) from stdin: one line for each portal that needs a login, BMC first")
    ap.add_argument("--bmc-user", default="", help="BMC username (else config / Credential Manager / prompt)")
    ap.add_argument("--smax-user", default="", help="SMAX username (else config / Credential Manager / prompt)")
    ap.add_argument("--mock", action="store_true",
                    help="SIMULATED portals: no network, invented tickets")


def default_config_path():
    """--config not given: $POLICYPULSE_ITSM_CONFIG, else my_config.yaml in
    the itsm folder (your local, uncommitted copy), else built-in defaults."""
    env = os.environ.get("POLICYPULSE_ITSM_CONFIG", "")
    if env:
        return env
    p = os.path.join(ITSM_ROOT, "my_config.yaml")
    return p if os.path.isfile(p) else None


def config_path(p):
    """A path from the config: absolute as is, else relative to itsm/."""
    if not p:
        return ""
    p = os.path.expanduser(os.path.expandvars(str(p)))
    return p if os.path.isabs(p) else os.path.join(ITSM_ROOT, p)


class Context(object):
    """Resolved settings for one run."""

    def __init__(self, args, out_is_sheets=False):
        """out_is_sheets: `fetch` keeps smax_fetch.py's meaning of --out
        (the sheets folder); reports and audit then use config output_dir."""
        self.args = args
        self.config_file = getattr(args, "config", "") or default_config_path() or ""
        self.cfg = load_config(self.config_file or None)
        _X.set_timezone_offset(self.cfg.get("timezone_offset_minutes", 330))
        self.mock = bool(getattr(args, "mock", False))
        self.mode = "SIMULATED" if self.mock else "LIVE"
        for portal, url_attr in (("smax", "base_url"), ("bmc", "bmc_base_url")):
            if getattr(args, url_attr, ""):
                self.cfg[portal]["base_url"] = getattr(args, url_attr)
        if getattr(args, "tenant", ""):
            self.cfg["smax"]["tenant_id"] = str(args.tenant)
        cli_out = getattr(args, "out", "") or ""
        if cli_out and not out_is_sheets:
            out = cli_out
        else:
            out = config_path(self.cfg["output_dir"])
            if self.mock:
                out = out.rstrip("/\\") + "_SIMULATED"
        self.out = out
        sd = config_path(self.cfg.get("sheets_dir") or "")
        self.sheets_dir = os.path.join(out, "sheets") if (self.mock or not sd) else sd
        if out_is_sheets and cli_out:
            self.sheets_dir = cli_out
        audit = config_path(self.cfg.get("audit_csv") or "")
        self.audit = AuditLog(audit if (audit and not self.mock) else os.path.join(out, "audit.csv"),
                              mode=self.mode)
        self.allow_prompt = True          # daily turns this off when unattended
        self.cred_source = {}             # portal -> where the password came from (never the value)

    def connector(self, portal):
        h = self.cfg["http"]
        t = Transport(ca_bundle=getattr(self.args, "ca_bundle", "") or config_path(h.get("ca_bundle")) or "",
                      insecure=getattr(self.args, "insecure", False) and not self.mock,
                      timeout=h["timeout"], retries=h["retries"], backoff=h["backoff_seconds"],
                      opener=MockOpener() if self.mock else None)
        kw = dict(audit=self.audit, mode=self.mode,
                  max_bytes=int(h["max_download_mb"]) * 1024 * 1024,
                  download_timeout=h["download_timeout"])
        if portal == "SMAX":
            return SmaxConnector(self.cfg["smax"], t, **kw)
        return BmcConnector(self.cfg["bmc"], t, crq_pad=self.cfg["normalizer"]["crq_pad"], **kw)

    def credentials(self, portal):
        """(username, password). Lookup order:
        Windows Credential Manager -> --stdin-pw -> getpass prompt.
        The password is never printed, logged or written."""
        if self.mock:
            self.cred_source[portal] = "simulated"
            return "simulated", "simulated"
        pcfg = self.cfg[portal.lower()]
        user = (getattr(self.args, "bmc_user" if portal == "BMC" else "smax_user", "")
                or pcfg.get("username") or "")
        if pcfg.get("use_credential_manager", True):
            target = pcfg.get("credential_target") or "PolicyPulse/%s" % portal
            try:
                found = wincred.read(target)
            except wincred.WinCredUnavailable as e:
                say("%s: Credential Manager not available (%s) - trying other sources" % (portal, e),
                    stream=sys.stderr)
                found = None
            except wincred.WinCredError as e:
                say("%s: Credential Manager read failed (%s) - trying other sources" % (portal, e),
                    stream=sys.stderr)
                found = None
            if found:
                cuser, cpw = found
                if not user or user.lower() == (cuser or "").lower():
                    self.cred_source[portal] = "credential_manager"
                    return cuser or user, cpw
                say("%s: stored credential is for a different user than configured - not used"
                    % portal, stream=sys.stderr)
        if getattr(self.args, "stdin_pw", False):
            pw = sys.stdin.readline().rstrip("\r\n")
            if not user:
                raise AuthError("%s username is required with --stdin-pw (--%s-user or config)"
                                % (portal, portal.lower()))
            if pw:
                self.cred_source[portal] = "stdin"
                return user, pw
        if not self.allow_prompt:
            raise AuthError("%s: no stored credential and no terminal to ask - run "
                            "'python -m itsm creds set --portal %s' as the account that runs the task"
                            % (portal, portal.lower()))
        if not user:
            user = input("%s username: " % portal).strip()
        pw = getpass.getpass("%s password for %s: " % (portal, user))
        if not user or not pw:
            raise AuthError("%s username and password are required" % portal)
        self.cred_source[portal] = "prompt"
        return user, pw


# fetch status values
OK, CACHED, NOT_FOUND, FAILED, AUTH_FAILED, SKIPPED = (
    "OK", "CACHED", "NOT_FOUND", "FAILED", "AUTH_FAILED", "SKIPPED")


def fetch_details(ctx, tickets, cache, refresh=False, download=True, status=None):
    """Fetch details (and missing sheets) for tickets, one login per portal,
    bounded parallelism. Returns {ticket: note} for anything not fetched.
    If `status` (dict) is given it is filled with ticket -> OK / CACHED /
    NOT_FOUND / FAILED / AUTH_FAILED / SKIPPED."""
    st = status if status is not None else {}
    notes = {}
    by_portal = {"BMC": [], "SMAX": []}
    for t in tickets:
        p = portal_for(t)
        if p == "SMAX" and not is_valid_smax_rfc(t):
            notes[t] = "RFC number is not 9 digits - not fetched; check the rule name"
            st[t] = SKIPPED
            continue
        if not p:
            st[t] = SKIPPED
            continue
        if refresh or not cache.is_fresh(t):
            by_portal[p].append(t)
        else:
            d = cache.get(t)
            st[t] = NOT_FOUND if (d is not None and not d.found) else CACHED
    for portal in ("BMC", "SMAX"):
        todo = by_portal[portal]
        if not todo:
            continue
        conn = ctx.connector(portal)
        try:
            user, pw = ctx.credentials(portal)
            say("%s: logging in (%s mode)..." % (portal, ctx.mode))
            conn.login(user, pw)
            pw = None
        except (AuthError, HttpError, EOFError) as e:
            say("%s: login failed: %s - no retry; %d ticket(s) not fetched" % (portal, e, len(todo)))
            auth = isinstance(e, (AuthError, EOFError))
            for t in todo:
                notes[t] = "%s login failed - not fetched%s" % (
                    portal, "; using cached data" if cache.get(t) else "")
                st[t] = AUTH_FAILED if auth else FAILED
            continue
        abort = threading.Event()

        def one(t):
            if abort.is_set():
                return t, None, "skipped after a 401/403", AUTH_FAILED
            try:
                if download:
                    conn.fetch_sheets(t, ctx.sheets_dir)
                return t, conn.get_details(t, ctx.sheets_dir), "", OK
            except AuthError as e:
                abort.set()
                return t, None, "session rejected (%s) - stopped, no retry" % e, AUTH_FAILED
            except (HttpError, OSError, ValueError) as e:
                ctx.audit.write(portal, "get_details", t, "FAILED", getattr(e, "status", "") or "", str(e))
                return t, None, "fetch failed: %s" % e, FAILED

        try:
            workers = max(1, int(ctx.cfg.get("workers") or 1))
            say("%s: fetching %d ticket(s), %d at a time..." % (portal, len(todo), workers))
            with cf.ThreadPoolExecutor(max_workers=workers) as ex:
                for t, d, err, code in ex.map(one, todo):
                    if d is not None:
                        cache.put(d)
                        st[t] = OK if d.found else NOT_FOUND
                    else:
                        notes[t] = err + ("; using cached data" if cache.get(t) else "")
                        st[t] = code
        finally:
            conn.logout()
        cache.save()
    return notes
