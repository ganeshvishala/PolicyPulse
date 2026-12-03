"""Consolidated ticket report: output/policypulse_ticket_report.xlsx

    python -m policypulse.report --algosec export.xlsx [--tickets list.txt]
                                 [--fetch-missing] [--days 30] [--drafts]

Without --fetch-missing nothing touches the network: details come from
output/cache.json (any age) and expiry from local sheets.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import os
import re
import sys
from collections import OrderedDict

from .algosec_parser import ExportError, read_algosec
from .cache import DetailsCache
from .cli import Context, add_common_args, fetch_details
from .config import ConfigError
from .connector_base import apply_expiry
from .metadata import TicketDetails, export_details_xlsx
from .normalizer import NO_TICKET, match_rule, parse_ticket_list, portal_for
from .security import say
from .xlsxio import write_workbook

SUMMARY_COLS = ["ticket", "portal", "title", "owner_name", "owner_email", "status",
                "expiry_type", "expiry_date", "days_to_expiry", "expiry_source",
                "rule_count", "rule_names", "devices", "note"]
MAPPING_COLS = ["device", "rule_name", "suffix", "tickets", "match_source",
                "other_refs_in_comment", "action", "hits", "last_hit", "export_row"]
EXPIRED_COLS = ["device", "rule_name", "ticket", "owner_name", "owner_email", "expiry_date",
                "days_overdue", "expiry_source", "all_rule_tickets_expired", "other_tickets",
                "action", "hits", "last_hit"]
EXPIRING_COLS = ["device", "rule_name", "ticket", "owner_name", "owner_email", "expiry_date",
                 "days_to_expiry", "expiry_source", "other_tickets"]
NOTICKET_COLS = ["device", "rule_name", "comment", "source", "destination", "service",
                 "action", "hits", "last_hit", "export_row"]
NOTIN_COLS = ["ticket", "portal", "title", "owner_name", "owner_email", "status",
              "expiry_type", "expiry_date", "expiry_source", "note"]


def _join(items, limit=32000):
    s = "; ".join(items)
    if len(s) <= limit:
        return s
    cut = s[:limit].rsplit("; ", 1)[0]
    return "%s ... (+%d more)" % (cut, len(items) - cut.count("; ") - 1)


def build_report(rules, details, cfg, today, days, listed=None, notes=None, sheets_dir=None):
    """Pure function: rules + details -> {sheet: (header, rows)} and stats.
    details: {ticket: TicketDetails}; missing tickets get a stub."""
    npad = cfg["normalizer"]
    notes = dict(notes or {})
    listed = list(listed or [])
    mapping, rule_tickets = [], []
    t_rules = OrderedDict()
    for r in rules:
        m = match_rule(r.rule_name, r.comment, npad["crq_pad"], npad["rfc_pad"])
        rule_tickets.append(m.tickets)
        for t in m.tickets:
            t_rules.setdefault(t, []).append(r)
        mapping.append([r.device, r.rule_name, "; ".join(m.suffixes),
                        "; ".join(m.tickets) if m.tickets else NO_TICKET, m.match_source,
                        "; ".join(m.comment_extra), r.action, r.hits, r.last_hit, r.row])
    universe = list(t_rules) + [t for t in listed if t not in t_rules]
    resolved = {}
    for t in universe:
        d = details.get(t)
        portal = portal_for(t) or ""
        if d is None:
            d = TicketDetails(ticket=t, portal=portal, found=False)
            notes.setdefault(t, "no ticket details yet (run with --fetch-missing)")
        elif not d.found:
            notes.setdefault(t, "ticket not found on %s" % portal)
        fm = cfg.get(portal.lower(), {}).get("fields", {}) if portal else {}
        apply_expiry(d, sheets_dir, fm)          # re-resolved every run (new sheets count)
        resolved[t] = d

    def dte(d):
        return (d.expiry_date - today).days if d.expiry_date else None

    summary = []
    for t in sorted(universe):
        d, rs = resolved[t], t_rules.get(t, [])
        note = "; ".join(x for x in (notes.get(t, ""), d.expiry_note) if x)
        summary.append([t, d.portal, d.title, d.owner_name, d.owner_email, d.status,
                        d.expiry_type, d.expiry_date, dte(d), d.expiry_source, len(rs),
                        _join([r.rule_name for r in rs]),
                        _join(list(OrderedDict.fromkeys(r.device for r in rs if r.device))), note])

    expired, expiring, noticket = [], [], []
    for r, tickets in zip(rules, rule_tickets):
        if not tickets:
            noticket.append([r.device, r.rule_name, r.comment, r.source, r.destination,
                             r.service, r.action, r.hits, r.last_hit, r.row])
            continue
        exp_flags = [resolved[t].expiry_type == "TEMPORARY" and resolved[t].expiry_date is not None
                     and resolved[t].expiry_date < today for t in tickets]
        for t, is_exp in zip(tickets, exp_flags):
            d = resolved[t]
            others = "; ".join(x for x in tickets if x != t)
            if is_exp:
                expired.append([r.device, r.rule_name, t, d.owner_name, d.owner_email, d.expiry_date,
                                -dte(d), d.expiry_source, "YES" if all(exp_flags) else "NO",
                                others, r.action, r.hits, r.last_hit])
            elif (d.expiry_type == "TEMPORARY" and d.expiry_date is not None
                  and 0 <= dte(d) <= days):
                expiring.append([r.device, r.rule_name, t, d.owner_name, d.owner_email,
                                 d.expiry_date, dte(d), d.expiry_source, others])
    expired.sort(key=lambda x: (-x[6], x[2], x[0], x[1]))
    expiring.sort(key=lambda x: (x[6], x[2], x[0], x[1]))
    notin = []
    for t in listed:
        if t not in t_rules:
            d = resolved[t]
            notin.append([t, d.portal, d.title, d.owner_name, d.owner_email, d.status,
                          d.expiry_type, d.expiry_date, d.expiry_source,
                          "; ".join(x for x in (notes.get(t, ""), d.expiry_note) if x)])
    sheets = OrderedDict([
        ("Ticket_Summary", (SUMMARY_COLS, summary)),
        ("Rule_Mapping", (MAPPING_COLS, mapping)),
        ("Expired_Temporary", (EXPIRED_COLS, expired)),
        ("Expiring_%dd" % days, (EXPIRING_COLS, expiring)),
        ("No_Ticket_Rules", (NOTICKET_COLS, noticket)),
        ("Ticket_Not_In_AlgoSec", (NOTIN_COLS, notin)),
    ])
    stats = {"rules": len(rules), "tickets": len(universe), "no_ticket_rules": len(noticket),
             "expired_rows": len(expired), "expiring_rows": len(expiring),
             "tickets_not_in_algosec": len(notin)}
    return sheets, stats, resolved


def write_drafts(expired_rows, out_dir, mode):
    """Per-owner DRAFT e-mail text files. Never sent."""
    os.makedirs(out_dir, exist_ok=True)
    groups = OrderedDict()
    for row in expired_rows:
        key = row[4] or row[3] or "UNKNOWN_OWNER"
        groups.setdefault(key, []).append(row)
    paths = []
    for key, rows in groups.items():
        name = "draft_%s.txt" % re.sub(r"[^A-Za-z0-9._-]+", "_", key)[:80]
        lines = ["*** DRAFT - NOT SENT. Review before sending. ***"]
        if mode != "LIVE":
            lines.append("*** SIMULATED DATA - do not send. ***")
        lines += ["To: %s" % (rows[0][4] or "(owner e-mail unknown - look up %s)" % (rows[0][3] or "owner")),
                  "Subject: Expired temporary firewall access - please confirm removal or renewal",
                  "", "Dear %s," % (rows[0][3] or "rule owner"), "",
                  "The following firewall rules were approved as TEMPORARY and their "
                  "validity has ended. Please confirm whether they can be removed, or "
                  "raise a new change to extend them.", ""]
        for r in rows:
            lines.append("- %s / %s  (ticket %s, expired %s, %d day(s) ago)" % (
                r[0] or "?", r[1], r[2], r[5].strftime("%d-%m-%Y") if r[5] else "?", r[6]))
        lines += ["", "Regards,", "Firewall team", ""]
        p = os.path.join(out_dir, name)
        with open(p, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
        paths.append(p)
    return paths


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m policypulse.report",
                                 description="AlgoSec rules vs BMC/SMAX tickets: expiry and audit-gap report.")
    ap.add_argument("--algosec", required=True, help="AlgoSec AFA policy export (CSV/XLSX)")
    ap.add_argument("--tickets", default="", help="text file of ticket numbers to include")
    ap.add_argument("--fetch-missing", action="store_true",
                    help="fetch details and sheets for tickets not cached in the last 24h")
    ap.add_argument("--refresh", action="store_true", help="with --fetch-missing: ignore cache age")
    ap.add_argument("--days", type=int, default=None, help="expiring window in days (default 30)")
    ap.add_argument("--drafts", action="store_true",
                    help="write per-owner DRAFT e-mails for expired rules to <out>/drafts (never sent)")
    ap.add_argument("--today", default="", help=argparse.SUPPRESS)       # tests: YYYY-MM-DD
    add_common_args(ap)
    args = ap.parse_args(argv)
    try:
        ctx = Context(args)
    except ConfigError as e:
        say("Config error: %s" % e)
        return 1
    cfg = ctx.cfg
    days = args.days if args.days is not None else int(cfg["expiring_days"])
    today = _dt.date.fromisoformat(args.today) if args.today else _dt.date.today()
    try:
        rules, warns = read_algosec(args.algosec, cfg)
    except (ExportError, ValueError) as e:
        say("AlgoSec export: %s" % e)
        return 1
    for w in warns:
        say("Warning: %s" % w)
    listed = []
    if args.tickets:
        if not os.path.isfile(args.tickets):
            say("Tickets file not found: %s" % args.tickets)
            return 1
        with open(args.tickets, "r", encoding="utf-8-sig", errors="replace") as f:
            listed = parse_ticket_list(f.read(), cfg["normalizer"]["crq_pad"], cfg["normalizer"]["rfc_pad"])
    cache = DetailsCache(os.path.join(ctx.out, "cache.json"), cfg["cache_hours"])
    npad = cfg["normalizer"]
    tickets = []
    for r in rules:
        for t in match_rule(r.rule_name, r.comment, npad["crq_pad"], npad["rfc_pad"]).tickets:
            if t not in tickets:
                tickets.append(t)
    for t in listed:
        if t not in tickets:
            tickets.append(t)
    notes = {}
    if args.fetch_missing:
        notes = fetch_details(ctx, tickets, cache, refresh=args.refresh)
    details = {}
    for t in tickets:
        d = cache.get(t)
        if d is not None:
            details[t] = d
            if not cache.is_fresh(t) and t not in notes:
                notes[t] = "cached details older than %dh" % cfg["cache_hours"]
    sheets, stats, resolved = build_report(rules, details, cfg, today, days, listed, notes,
                                           ctx.sheets_dir)
    info = [["mode", ctx.mode + ("  (invented test data - not real tickets)" if ctx.mock else "")],
            ["generated", _dt.datetime.now().strftime("%d-%m-%Y %H:%M")],
            ["today used", today], ["expiring window (days)", days],
            ["AlgoSec export", os.path.basename(args.algosec)],
            ["tickets file", os.path.basename(args.tickets) if args.tickets else "(none - Ticket_Not_In_AlgoSec is empty)"],
            ["fetched from portals", "yes" if args.fetch_missing else "no (cache and local sheets only)"],
            ["sheets folder", ctx.sheets_dir]] + [[k, v] for k, v in stats.items()] + \
           [["warning", w] for w in warns] + \
           [["note", "Expiry: FIELD = ticket field, SHEET = attached sheet, TEXT = title/description, "
                     "NONE = not found (UNKNOWN). Nothing is guessed."],
            ["note", "Read-only: no ticket or firewall was changed. owner_email is personal data - "
                     "keep this file inside the bank."]]
    out_sheets = [(n, h, r) for n, (h, r) in sheets.items()] + [("Run_Info", ["item", "value"], info)]
    report_path = os.path.join(ctx.out, "policypulse_ticket_report.xlsx")
    det_path = os.path.join(ctx.out, "ticket_details.xlsx")
    try:
        write_workbook(report_path, out_sheets)
        export_details_xlsx([resolved[t] for t in sorted(resolved)], det_path)
    except PermissionError as e:
        say(str(e))
        return 1
    ctx.audit.write("LOCAL", "report", "", "OK", "", "rules=%d tickets=%d" % (stats["rules"], stats["tickets"]))
    say("%s report: %s" % (ctx.mode, report_path))
    say("Ticket details: %s" % det_path)
    for k, v in stats.items():
        say("  %-24s %s" % (k, v))
    if args.drafts:
        exp_rows = sheets["Expired_Temporary"][1]
        ps = write_drafts(exp_rows, os.path.join(ctx.out, "drafts"), ctx.mode)
        say("Draft e-mails (NOT sent): %d file(s) in %s" % (len(ps), os.path.join(ctx.out, "drafts")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
