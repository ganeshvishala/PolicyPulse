"""Shared command-line plumbing: arguments, credentials, connectors and
the parallel fetch used by `report --fetch-missing` and `fetch`."""
from __future__ import annotations

import concurrent.futures as cf
import getpass
import os
import sys
import threading

from .bmc import BmcConnector
from .config import load_config
from .mock import MockOpener
from .normalizer import is_valid_smax_rfc, portal_for
from .security import AuditLog, say
from .smax import SmaxConnector
from .transport import AuthError, HttpError, Transport


def add_common_args(ap):
    ap.add_argument("--config", default="",
                    help="config file (default: $POLICYPULSE_ITSM_CONFIG, else itsm/my_config.yaml)")
    ap.add_argument("--out", default="", help="output folder (default from config: output)")
    ap.add_argument("--ca-bundle", default="", help="bank CA bundle (PEM) for TLS verification")
    ap.add_argument("--insecure", action="store_true",
                    help="NOT RECOMMENDED: turn TLS certificate checks off (loud warning)")
    ap.add_argument("--stdin-pw", action="store_true",
                    help="read password(s) from stdin: one line for each portal that needs a login, BMC first")
    ap.add_argument("--bmc-user", default="", help="BMC username (else config / prompt)")
    ap.add_argument("--smax-user", default="", help="SMAX username (else config / prompt)")
    ap.add_argument("--mock", action="store_true",
                    help="SIMULATED portals: no network, invented tickets")


def default_config_path():
    """--config not given: $POLICYPULSE_ITSM_CONFIG, else my_config.yaml in
    the itsm folder (your local, uncommitted copy), else built-in defaults."""
    env = os.environ.get("POLICYPULSE_ITSM_CONFIG", "")
    if env:
        return env
    p = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "my_config.yaml")
    return p if os.path.isfile(p) else None


class Context(object):
    """Resolved settings for one run."""

    def __init__(self, args, out_is_sheets=False):
        """out_is_sheets: `fetch` keeps smax_fetch.py's meaning of --out
        (the sheets folder); reports and audit then use config output_dir."""
        self.args = args
        self.cfg = load_config(args.config or default_config_path())
        self.mock = bool(args.mock)
        self.mode = "SIMULATED" if self.mock else "LIVE"
        for portal, url_attr in (("smax", "base_url"), ("bmc", "bmc_base_url")):
            if getattr(args, url_attr, ""):
                self.cfg[portal]["base_url"] = getattr(args, url_attr)
        if getattr(args, "tenant", ""):
            self.cfg["smax"]["tenant_id"] = str(args.tenant)
        out = (args.out if not out_is_sheets else "") or self.cfg["output_dir"]
        if self.mock and not (args.out and not out_is_sheets):
            out = out.rstrip("/\\") + "_SIMULATED"
        self.out = out
        sd = self.cfg.get("sheets_dir") or ""
        self.sheets_dir = os.path.join(out, "sheets") if (self.mock or not sd) else sd
        if out_is_sheets and args.out:
            self.sheets_dir = args.out
        self.audit = AuditLog(self.cfg.get("audit_csv") if (self.cfg.get("audit_csv") and not self.mock)
                              else os.path.join(out, "audit.csv"), mode=self.mode)
        self._pw_lock = threading.Lock()

    def connector(self, portal):
        h = self.cfg["http"]
        t = Transport(ca_bundle=self.args.ca_bundle or h.get("ca_bundle") or "",
                      insecure=self.args.insecure and not self.mock,
                      timeout=h["timeout"], retries=h["retries"], backoff=h["backoff_seconds"],
                      opener=MockOpener() if self.mock else None)
        kw = dict(audit=self.audit, mode=self.mode,
                  max_bytes=int(h["max_download_mb"]) * 1024 * 1024,
                  download_timeout=h["download_timeout"])
        if portal == "SMAX":
            return SmaxConnector(self.cfg["smax"], t, **kw)
        return BmcConnector(self.cfg["bmc"], t, crq_pad=self.cfg["normalizer"]["crq_pad"], **kw)

    def credentials(self, portal):
        if self.mock:
            return "simulated", "simulated"
        pcfg = self.cfg[portal.lower()]
        user = (self.args.bmc_user if portal == "BMC" else self.args.smax_user) or pcfg.get("username") or ""
        if not user:
            user = input("%s username: " % portal).strip()
        if self.args.stdin_pw:
            pw = sys.stdin.readline().rstrip("\r\n")
        else:
            pw = None
            if pcfg.get("use_keyring"):
                try:
                    import keyring          # optional; not installed on the bank laptop
                    pw = keyring.get_password(pcfg.get("keyring_service"), user)
                except Exception:
                    pw = None
            if not pw:
                pw = getpass.getpass("%s password for %s: " % (portal, user))
        if not user or not pw:
            raise AuthError("%s username and password are required" % portal)
        return user, pw


def fetch_details(ctx, tickets, cache, refresh=False, download=True):
    """Fetch details (and missing sheets) for tickets, one login per portal,
    bounded parallelism. Returns {ticket: note} for anything not fetched."""
    notes = {}
    by_portal = {"BMC": [], "SMAX": []}
    for t in tickets:
        p = portal_for(t)
        if p == "SMAX" and not is_valid_smax_rfc(t):
            notes[t] = "RFC number is not 9 digits - not fetched; check the rule name"
            continue
        if p and (refresh or not cache.is_fresh(t)):
            by_portal[p].append(t)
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
            for t in todo:
                notes[t] = "%s login failed - not fetched (cached data kept)" % portal
            continue
        abort = threading.Event()

        def one(t):
            if abort.is_set():
                return t, None, "skipped after a 401/403"
            try:
                if download:
                    conn.fetch_sheets(t, ctx.sheets_dir)
                return t, conn.get_details(t, ctx.sheets_dir), ""
            except AuthError as e:
                abort.set()
                return t, None, "session rejected (%s) - stopped, no retry" % e
            except (HttpError, OSError, ValueError) as e:
                ctx.audit.write(portal, "get_details", t, "FAILED", getattr(e, "status", "") or "", str(e))
                return t, None, "fetch failed: %s" % e

        try:
            workers = max(1, int(ctx.cfg.get("workers") or 1))
            say("%s: fetching %d ticket(s), %d at a time..." % (portal, len(todo), workers))
            with cf.ThreadPoolExecutor(max_workers=workers) as ex:
                for t, d, err in ex.map(one, todo):
                    if d is not None:
                        cache.put(d)
                    else:
                        notes[t] = err + ("; using cached data" if cache.get(t) else "")
        finally:
            conn.logout()
        cache.save()
    return notes
