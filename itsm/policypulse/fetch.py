"""Download ticket Excel sheets (the successor of smax_fetch.py), for SMAX
or BMC, optionally with ticket details.

    python -m policypulse.fetch --portal smax --rfc 253454567 RFC253454568 --out "RFC Port Sheets"
    python -m policypulse.fetch --portal bmc  --ticket-file crqs.txt --out sheets --details

The old smax_fetch.py flags still work (--base-url, --tenant, --user,
--out = sheets folder, --stdin-pw, --rfc, --rfc-file); --portal defaults
to smax, so the desktop app's "Fetch missing RFCs" button keeps working
through the smax_fetch.py shim. Exit codes: 0 done, 1 bad input,
2 login failed, 3 some tickets failed.

Changes from smax_fetch.py: base URL and tenant come from config.yaml;
TLS verified (--ca-bundle; --insecure only as a loud fallback); downloads
go to .part, are checked by magic bytes (.xlsx/.xlsm/.xls) and renamed;
strict 9-digit RFC ids (never taken from CRQ numbers); logout at the end;
every action in audit.csv; no retry on 401/403.
"""
from __future__ import annotations

import argparse
import os
import sys

from .cache import DetailsCache
from .cli import Context, add_common_args
from .config import ConfigError
from .metadata import export_details_xlsx
from .normalizer import normalize_ticket_refs, parse_rfc_ids
from .security import say
from .transport import AuthError, HttpError


def collect(portal, items, ticket_file, crq_pad):
    text = " ".join(str(i) for i in (items or []))
    if ticket_file:
        if not os.path.isfile(ticket_file):
            raise ValueError("ticket file not found: %s" % ticket_file)
        with open(ticket_file, "r", encoding="utf-8-sig", errors="replace") as f:
            text += "\n" + f.read()
    if portal == "SMAX":
        return ["RFC" + n for n in parse_rfc_ids(text)]
    return [t for t in normalize_ticket_refs(text, crq_pad) if t.startswith("CRQ")]


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m policypulse.fetch",
                                 description="Download ticket Excel sheets from SMAX or BMC (read-only).")
    ap.add_argument("--portal", default="smax", choices=["smax", "bmc"])
    ap.add_argument("--rfc", "--ticket", dest="tickets", nargs="*", default=[],
                    help="ticket numbers (SMAX: 9-digit RFC ids; BMC: CRQ numbers)")
    ap.add_argument("--rfc-file", "--ticket-file", dest="ticket_file", default="",
                    help="text file with ticket numbers")
    ap.add_argument("--details", action="store_true",
                    help="also fetch ticket details -> <out>/ticket_details.xlsx and cache.json")
    ap.add_argument("--base-url", default="", help="SMAX base URL (overrides config)")
    ap.add_argument("--bmc-base-url", default="", help="BMC base URL (overrides config)")
    ap.add_argument("--tenant", default="", help="SMAX tenant ID (overrides config)")
    ap.add_argument("--user", default="", help="username for the chosen portal")
    add_common_args(ap)
    for a in ap._actions:                     # --out here = sheets folder, as in smax_fetch.py
        if "--out" in a.option_strings:
            a.help = "folder for the downloaded sheets (default: config sheets_dir)"
    args = ap.parse_args(argv)
    if args.user:
        if args.portal == "smax":
            args.smax_user = args.smax_user or args.user
        else:
            args.bmc_user = args.bmc_user or args.user
    try:
        ctx = Context(args, out_is_sheets=True)
        portal = args.portal.upper()
        tickets = collect(portal, args.tickets, args.ticket_file, ctx.cfg["normalizer"]["crq_pad"])
    except (ConfigError, ValueError) as e:
        say("Error: %s" % e)
        return 1
    if not tickets:
        say("No %s ticket numbers found in the input." %
            ("9-digit RFC" if portal == "SMAX" else "CRQ"))
        return 1
    out = ctx.sheets_dir
    conn = ctx.connector(portal)
    try:
        user, pw = ctx.credentials(portal)
        pcfg = ctx.cfg[portal.lower()]
        say("Authenticating to %s %s (%s mode)..." % (portal, pcfg["base_url"], ctx.mode))
        conn.login(user, pw)
        pw = None
    except (AuthError, HttpError, EOFError) as e:
        say("Login failed: %s (no retry)" % e)
        return 2
    downloaded, failed, details = 0, 0, []
    cache = DetailsCache(os.path.join(ctx.out, "cache.json"), ctx.cfg["cache_hours"])
    try:
        for i, t in enumerate(tickets, 1):
            tag = "[%d/%d] %s" % (i, len(tickets), t)
            try:
                saved = conn.fetch_sheets(t, out)
                if not saved:
                    say("%s: no Excel attachment found" % tag)
                for p in saved:
                    say("%s: %s" % (tag, p))
                downloaded += len(saved)
                if args.details:
                    d = conn.get_details(t, out)
                    cache.put(d)
                    details.append(d)
                    say("%s: details %s, expiry %s (%s)" % (
                        tag, "found" if d.found else "NOT FOUND", d.expiry_type, d.expiry_source))
            except AuthError as e:
                say("%s: %s - stopping, no retry" % (tag, e))
                failed += len(tickets) - i + 1
                break
            except (HttpError, OSError, ValueError) as e:
                say("%s failed: %s" % (tag, e))
                failed += 1
    finally:
        conn.logout()
    if details:
        cache.save()
        p = export_details_xlsx(details, os.path.join(ctx.out, "ticket_details.xlsx"))
        say("Ticket details: %s" % p)
    say("Done (%s): %d file(s) available, %d failed." % (ctx.mode, downloaded, failed))
    return 0 if failed == 0 else 3


if __name__ == "__main__":
    sys.exit(main())
