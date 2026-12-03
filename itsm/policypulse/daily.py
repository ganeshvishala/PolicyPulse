"""python -m itsm daily [--date YYYY-MM-DD] [--tickets list.txt] [--algosec export.xlsx] [--dry-run]

The unattended daily run. For every ticket (CRQ -> BMC, RFC -> SMAX; one
session per portal, bounded parallelism, 24h cache) it downloads a missing
Excel sheet and the ticket details, and writes
    output/<YYYY-MM-DD>/PolicyPulse_Daily_<YYYY-MM-DD>.xlsx

Ticket input, first available:
    --tickets FILE  ->  --algosec FILE  ->  config daily.inbox (folder of
    .txt/.csv lists, or one file)  ->  newest export in config daily.algosec_dir

Exit codes: 0 ok, 3 finished with warnings, 2 authentication failure, 1 fatal.
A lock file stops two runs overlapping; dated output folders and logs older
than daily.keep_days (30) are removed.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import glob
import json
import os
import re
import shutil
import socket
import sys

from . import expiry as X
from .algosec_parser import ExportError, read_algosec
from .cache import DetailsCache
from .cli import (AUTH_FAILED, CACHED, FAILED, NOT_FOUND, OK, SKIPPED, Context,
                  add_common_args, config_path, fetch_details)
from .config import ConfigError
from .connector_base import apply_expiry
from .metadata import TicketDetails
from .normalizer import match_rule, parse_ticket_list, portal_for
from .security import say
from .xlsxio import write_workbook

EXIT_OK, EXIT_FATAL, EXIT_AUTH, EXIT_WARN = 0, 1, 2, 3
_DATE_DIR = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_DATE_LOG = re.compile(r"^daily_(\d{4}-\d{2}-\d{2})\.log$")

SUMMARY_COLS = ["ticket", "portal", "title", "owner_name", "owner_email", "status", "start", "end",
                "expiry_type", "expiry_date", "days_to_expiry", "expiry_source", "sheet_file",
                "fetch_status"]
EXPIRED_COLS = ["ticket", "portal", "title", "owner_name", "owner_email", "expiry_date",
                "days_overdue", "expiry_source", "sheet_file"]
EXPIRING_COLS = ["ticket", "portal", "title", "owner_name", "owner_email", "expiry_date",
                 "days_to_expiry", "expiry_source", "sheet_file"]
UNKNOWN_COLS = ["ticket", "portal", "title", "owner_name", "owner_email", "status",
                "expiry_source", "note", "sheet_file", "fetch_status"]
FAILED_COLS = ["ticket", "portal", "error"]


class InputError(ValueError):
    pass


# ------------------------------------------------------------------ lock
class DailyLock(object):
    """Exclusive lock file. A lock older than stale_hours is taken over
    (a crashed run must not block every later day)."""

    def __init__(self, path, stale_hours=6):
        self.path = path
        self.stale = _dt.timedelta(hours=stale_hours)
        self.owned = False
        self.note = ""

    def acquire(self):
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        for _ in range(2):
            try:
                fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            except FileExistsError:
                try:
                    age = _dt.datetime.now() - _dt.datetime.fromtimestamp(os.path.getmtime(self.path))
                except OSError:
                    continue                      # vanished meanwhile: try again
                if age > self.stale:
                    self.note = "took over a lock left by an earlier run (%.1f h old)" % (
                        age.total_seconds() / 3600)
                    try:
                        os.remove(self.path)
                    except OSError:
                        return False
                    continue
                return False
            with os.fdopen(fd, "w") as f:
                json.dump({"pid": os.getpid(), "host": socket.gethostname(),
                           "started": _dt.datetime.now().isoformat(timespec="seconds")}, f)
            self.owned = True
            return True
        return False

    def release(self):
        if self.owned:
            try:
                os.remove(self.path)
            except OSError:
                pass
            self.owned = False

    def holder(self):
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return {}


# ------------------------------------------------------------- retention
def old_outputs(root, log_dir, keep_days, today):
    """Dated folders <root>/YYYY-MM-DD and logs <log_dir>/daily_YYYY-MM-DD.log
    older than keep_days. Nothing else is ever touched."""
    if not keep_days or keep_days <= 0:
        return []
    out = []
    for base, rx, isdir in ((root, _DATE_DIR, True), (log_dir, _DATE_LOG, False)):
        if not base or not os.path.isdir(base):
            continue
        for name in os.listdir(base):
            m = rx.match(name)
            if not m:
                continue
            p = os.path.join(base, name)
            if os.path.isdir(p) != isdir:
                continue
            try:
                d = _dt.date.fromisoformat(m.group(1) if not isdir else name)
            except ValueError:
                continue
            if (today - d).days > keep_days:
                out.append(p)
    return sorted(out)


def remove_paths(paths):
    for p in paths:
        if os.path.isdir(p):
            shutil.rmtree(p, ignore_errors=True)
        else:
            try:
                os.remove(p)
            except OSError:
                pass


# ----------------------------------------------------------------- input
def _tickets_from_export(path, cfg):
    rules, _w = read_algosec(path, cfg)
    n = cfg["normalizer"]
    out = []
    for r in rules:
        for t in match_rule(r.rule_name, r.comment, n["crq_pad"], n["rfc_pad"]).tickets:
            if t not in out:
                out.append(t)
    return out


def _read_list(path, cfg):
    with open(path, "r", encoding="utf-8-sig", errors="replace") as f:
        return parse_ticket_list(f.read(), cfg["normalizer"]["crq_pad"], cfg["normalizer"]["rfc_pad"])


def collect_tickets(ctx, args):
    """-> (tickets, description of the source)."""
    cfg = ctx.cfg
    if args.tickets:
        if not os.path.isfile(args.tickets):
            raise InputError("tickets file not found: %s" % args.tickets)
        return _read_list(args.tickets, cfg), "--tickets %s" % os.path.basename(args.tickets)
    if args.algosec:
        if not os.path.isfile(args.algosec):
            raise InputError("AlgoSec export not found: %s" % args.algosec)
        return _tickets_from_export(args.algosec, cfg), "--algosec %s" % os.path.basename(args.algosec)
    inbox = config_path(cfg["daily"].get("inbox"))
    if inbox:
        if os.path.isdir(inbox):
            files = sorted(glob.glob(os.path.join(inbox, "*.txt")) + glob.glob(os.path.join(inbox, "*.csv")))
            out = []
            for p in files:
                for t in _read_list(p, cfg):
                    if t not in out:
                        out.append(t)
            return out, "inbox folder %s (%d file(s))" % (inbox, len(files))
        if os.path.isfile(inbox):
            return _read_list(inbox, cfg), "inbox file %s" % inbox
        raise InputError("configured daily.inbox does not exist: %s" % inbox)
    adir = config_path(cfg["daily"].get("algosec_dir"))
    if adir:
        files = [p for p in glob.glob(os.path.join(adir, "*"))
                 if p.lower().endswith((".csv", ".xlsx", ".xls")) and os.path.isfile(p)]
        if not files:
            raise InputError("no AlgoSec export (.csv/.xlsx/.xls) in daily.algosec_dir: %s" % adir)
        newest = max(files, key=os.path.getmtime)
        return _tickets_from_export(newest, cfg), "newest AlgoSec export %s" % os.path.basename(newest)
    raise InputError("no ticket input: give --tickets or --algosec, or set daily.inbox or "
                     "daily.algosec_dir in my_config.yaml")


# --------------------------------------------------------------- workbook
def build_daily(tickets, details, status, notes, cfg, sheets_dir, run_date, days):
    """-> ({sheet: (header, rows)}, counts)."""
    summary, expired, expiring, unknown, failed = [], [], [], [], []
    for t in tickets:
        portal = portal_for(t) or ""
        d = details.get(t) or TicketDetails(ticket=t, portal=portal, found=False)
        fm = cfg.get(portal.lower(), {}).get("fields", {}) if portal else {}
        apply_expiry(d, sheets_dir, fm)
        files = "; ".join(os.path.basename(p) for p in X.sheet_paths(t, sheets_dir))
        st = status.get(t, "")
        note = notes.get(t, "")
        shown = st + (" (cached data used)" if st in (FAILED, AUTH_FAILED) and details.get(t) else "")
        dte = (d.expiry_date - run_date).days if d.expiry_date else None
        summary.append([t, portal, d.title, d.owner_name, d.owner_email, d.status,
                        d.scheduled_start, d.scheduled_end, d.expiry_type, d.expiry_date, dte,
                        d.expiry_source, files, shown])
        if st in (FAILED, AUTH_FAILED, NOT_FOUND, SKIPPED):
            err = note or ("ticket not found on %s" % portal if st == NOT_FOUND else st)
            failed.append([t, portal, err])
        if d.expiry_type == "TEMPORARY" and d.expiry_date is not None:
            if dte < 0:
                expired.append([t, portal, d.title, d.owner_name, d.owner_email, d.expiry_date,
                                -dte, d.expiry_source, files])
            elif dte <= days:
                expiring.append([t, portal, d.title, d.owner_name, d.owner_email, d.expiry_date,
                                 dte, d.expiry_source, files])
        elif d.expiry_type == "UNKNOWN":
            unknown.append([t, portal, d.title, d.owner_name, d.owner_email, d.status,
                            d.expiry_source, "; ".join(x for x in (note, d.expiry_note) if x), files, shown])
    expired.sort(key=lambda r: (-r[6], r[0]))
    expiring.sort(key=lambda r: (r[6], r[0]))
    sheets = [("Daily_Summary", SUMMARY_COLS, summary),
              ("Expired_Temporary", EXPIRED_COLS, expired),
              ("Expiring_%dd" % days, EXPIRING_COLS, expiring),
              ("Unknown_Expiry", UNKNOWN_COLS, unknown),
              ("Failed", FAILED_COLS, failed)]
    counts = {"tickets": len(tickets),
              "fetched now": sum(1 for t in tickets if status.get(t) == OK),
              "from cache": sum(1 for t in tickets if status.get(t) == CACHED),
              "not found": sum(1 for t in tickets if status.get(t) == NOT_FOUND),
              "failed": sum(1 for t in tickets if status.get(t) == FAILED),
              "auth failed": sum(1 for t in tickets if status.get(t) == AUTH_FAILED),
              "skipped (invalid number)": sum(1 for t in tickets if status.get(t) == SKIPPED),
              "expired temporary": len(expired), "expiring": len(expiring),
              "unknown expiry": len(unknown)}
    return sheets, counts


def _fmt(t):
    return t.strftime("%d-%m-%Y %H:%M:%S") + " IST" if X.TZ_OFFSET == _dt.timedelta(minutes=330) \
        else t.strftime("%d-%m-%Y %H:%M:%S") + " (UTC%+.1fh)" % (X.TZ_OFFSET.total_seconds() / 3600)


# -------------------------------------------------------------------- main
def run(argv=None):
    ap = argparse.ArgumentParser(prog="python -m itsm daily",
                                 description="Unattended daily ticket run (read-only).")
    ap.add_argument("--date", default="", help="run date YYYY-MM-DD (default: today, IST)")
    ap.add_argument("--tickets", default="", help="ticket list file")
    ap.add_argument("--algosec", default="", help="AlgoSec export to take tickets from")
    ap.add_argument("--days", type=int, default=None, help="expiring window (default: config, 30)")
    ap.add_argument("--dry-run", action="store_true",
                    help="no portal calls and nothing deleted: check input, config and cache, "
                         "and write the workbook from cached data")
    add_common_args(ap)
    args = ap.parse_args(argv)
    try:
        ctx = Context(args)
    except ConfigError as e:
        say("Config error: %s" % e)
        return EXIT_FATAL
    started = X.now_local()
    try:
        run_date = _dt.date.fromisoformat(args.date) if args.date else started.date()
    except ValueError:
        say("--date must be YYYY-MM-DD")
        return EXIT_FATAL
    cfg = ctx.cfg
    dcfg = cfg["daily"]
    days = args.days if args.days is not None else int(cfg["expiring_days"])
    ctx.allow_prompt = bool(getattr(sys.stdin, "isatty", lambda: False)())
    lock = DailyLock(os.path.join(ctx.out, "daily.lock"), dcfg.get("lock_stale_hours", 6))
    if not lock.acquire():
        h = lock.holder()
        say("Another daily run is in progress (started %s on %s, pid %s) - not starting a second one."
            % (h.get("started", "?"), h.get("host", "?"), h.get("pid", "?")))
        return EXIT_FATAL
    try:
        if lock.note:
            say("Note: %s" % lock.note)
        try:
            tickets, source = collect_tickets(ctx, args)
        except (InputError, ExportError) as e:
            say("Input error: %s" % e)
            return EXIT_FATAL
        say("%s daily run for %s: %d ticket(s) from %s%s" % (
            ctx.mode, run_date.strftime("%d-%m-%Y"), len(tickets), source,
            " (DRY RUN - no portal calls)" if args.dry_run else ""))
        cache = DetailsCache(os.path.join(ctx.out, "cache.json"), cfg["cache_hours"])
        status, notes = {}, {}
        if args.dry_run:
            for t in tickets:
                d = cache.get(t)
                if d is None:
                    status[t] = "NOT_FETCHED (dry run)"
                else:
                    status[t] = (NOT_FOUND if not d.found else CACHED) + \
                        ("" if cache.is_fresh(t) else " (older than %dh)" % cfg["cache_hours"])
        else:
            notes = fetch_details(ctx, tickets, cache, status=status)
        details = {t: cache.get(t) for t in tickets if cache.get(t) is not None}
        sheets, counts = build_daily(tickets, details, status, notes, cfg, ctx.sheets_dir, run_date, days)
        old = old_outputs(ctx.out, config_path(dcfg.get("log_dir")), int(dcfg.get("keep_days") or 0), run_date)
        if not args.dry_run:
            remove_paths(old)
        auth = counts["auth failed"] > 0
        warn = bool(counts["failed"] or counts["not found"] or counts["skipped (invalid number)"]
                    or not tickets)
        code = EXIT_AUTH if auth else (EXIT_WARN if warn else EXIT_OK)
        finished = X.now_local()
        mode = ctx.mode + (" - DRY RUN (no portal calls; cached data only)" if args.dry_run else "")
        if ctx.mock:
            mode += " - invented test data, not real tickets"
        info = [["mode", mode], ["run date", run_date], ["started", _fmt(started)],
                ["finished", _fmt(finished)], ["ticket source", source]]
        info += [[k, v] for k, v in counts.items()]
        info += [["exit code", "%d (%s)" % (code, {0: "ok", 2: "authentication failure",
                                                   3: "finished with warnings"}[code])],
                 ["config file", ctx.config_file or "(built-in defaults)"],
                 ["output folder", ctx.out], ["sheets folder", ctx.sheets_dir],
                 ["SMAX base URL", cfg["smax"]["base_url"]], ["SMAX tenant", cfg["smax"]["tenant_id"]],
                 ["BMC base URL", cfg["bmc"]["base_url"]],
                 ["password source", ", ".join("%s: %s" % kv for kv in sorted(ctx.cred_source.items()))
                  or "(no login needed)"],
                 ["workers per portal", cfg["workers"]], ["cache hours", cfg["cache_hours"]],
                 ["expiring window (days)", days], ["keep days", dcfg.get("keep_days")],
                 ["old outputs %s" % ("that would be removed" if args.dry_run else "removed"), len(old)]]
        if lock.note:
            info.append(["note", lock.note])
        info.append(["note", "Read-only: no ticket or firewall was changed. owner_email is personal "
                             "data - keep this file inside the bank."])
        out_dir = os.path.join(ctx.out, run_date.isoformat())
        path = os.path.join(out_dir, "PolicyPulse_Daily_%s.xlsx" % run_date.isoformat())
        try:
            write_workbook(path, sheets + [("Run_Info", ["item", "value"], info)])
        except PermissionError as e:
            say(str(e))
            return EXIT_FATAL
        ctx.audit.write("LOCAL", "daily", "", {0: "OK", 2: "AUTH_FAILED", 3: "WARNINGS"}[code], "",
                        "tickets=%d dry_run=%s" % (len(tickets), args.dry_run))
        say("Daily workbook: %s" % path)
        for k, v in counts.items():
            say("  %-26s %s" % (k, v))
        say("Exit code %d" % code)
        return code
    finally:
        lock.release()


def main(argv=None):
    try:
        return run(argv)
    except KeyboardInterrupt:
        say("Interrupted.")
        return EXIT_FATAL
    except Exception as e:                       # unattended: always end with a clear code
        say("FATAL: %s: %s" % (type(e).__name__, e))
        return EXIT_FATAL


if __name__ == "__main__":
    sys.exit(main())
