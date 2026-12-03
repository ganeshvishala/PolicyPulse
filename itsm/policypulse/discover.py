"""python -m itsm discover --portal smax|bmc --ticket <number>

One-time setup helper. Fetches ONE ticket with every field, prints
    field_name | sample_value | suggested_mapping
with e-mails, phone numbers and IP addresses masked, lists the ticket's
attachments / work-info entries, writes itsm/discovered_fields_<portal>.txt
(git-ignored) and prints config lines to paste into my_config.yaml.
It never edits your config. Suggestions are guesses from field names and
sample values - review every line before using it.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import os
import re
import sys

from .cli import ITSM_ROOT, Context, add_common_args
from .config import ConfigError
from .security import mask_sample, say
from .transport import AuthError, HttpError

# targets shown in the table -> config key under <portal>.fields
TARGETS = ["title", "description", "status", "owner_name", "owner_email", "requested_by",
           "start", "end", "expiry_date", "expiry_type"]
CONFIG_KEY = {"start": "scheduled_start", "end": "scheduled_end"}

_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$")
_ISO = re.compile(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}")
_DMY = re.compile(r"^\d{1,2}[-/][A-Za-z0-9]{1,9}[-/]\d{4}$")
_PERSON = re.compile(r"^[A-Za-z][A-Za-z.'\-]*(?:\s+[A-Za-z][A-Za-z.'\-]*){1,4}$")


def _norm(name):
    split = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name)      # DisplayLabel -> Display Label
    return re.sub(r"[^a-z0-9]+", " ", split.lower()).strip()


def is_email(v):
    return isinstance(v, str) and bool(_EMAIL.match(v.strip()))


def is_datelike(v):
    if isinstance(v, bool):
        return False
    if isinstance(v, (int, float)):
        return 1e11 < v < 1e13
    s = str(v or "").strip()
    return bool(re.fullmatch(r"\d{12,13}", s) or _ISO.match(s) or _DMY.match(s))


def is_person(v):
    return isinstance(v, str) and bool(_PERSON.match(v.strip())) and not is_email(v)


def score_field(portal, name, value):
    """{target: score} for one field. Higher = more likely. 0 = no."""
    n = _norm(name)
    sc = {}

    def put(t, x):
        if x > sc.get(t, 0):
            sc[t] = x

    expiry_name = re.search(r"expir|valid(ity)? ?(till|until|upto|up to|to|end)|end of validity|"
                            r"access valid|valid till", n)
    if re.fullmatch(r"display ?label|title|summary|short description", n):
        put("title", 10)
    if n == "description":
        put("title" if portal == "BMC" else "description", 9)
    if re.fullmatch(r"detailed description|long description|notes", n):
        put("description", 9)
    if re.fullmatch(r"status|change request status|request status|state", n):
        put("status", 10)
    elif re.search(r"\bstatus\b", n):
        put("status", 5)
    if re.fullmatch(r"phase( id)?", n):
        put("status", 4)
    if not expiry_name:
        if re.search(r"(scheduled|planned) ?start", n):
            put("start", 10 if is_datelike(value) else 6)
        elif re.fullmatch(r"start( date| time)?", n):
            put("start", 6)
        if re.search(r"(scheduled|planned) ?end", n):
            put("end", 10 if is_datelike(value) else 6)
        elif re.fullmatch(r"end( date| time)?", n):
            put("end", 6)
    if expiry_name:
        put("expiry_date", 10 if is_datelike(value) else 6)
    if re.search(r"(rule|expiry|validity|access|duration) ?type|permanent|temporary", n) \
            or str(value or "").strip().lower() in ("permanent", "temporary"):
        put("expiry_type", 10 if str(value or "").strip().lower() in ("permanent", "temporary") else 7)
    owner_name = re.search(r"own(er|ed)|customer|coordinator|manager", n)
    request_name = re.search(r"request(ed)? ?(by|for)|requester|requestor|submitter", n)
    if is_email(value):
        if request_name:
            pass                                  # requester e-mail: not a mapped target
        elif owner_name:
            put("owner_email", 10)
        elif "email" in n or "mail" in n:
            put("owner_email", 4)
    elif "email" not in n and "mail" not in n:
        if owner_name and (re.search(r"name|full", n) or is_person(value)):
            put("owner_name", 10 if is_person(value) else 7)
        if request_name and (re.search(r"name|full|by", n) or is_person(value)):
            put("requested_by", 10 if is_person(value) else 6)
    if n == "submitter":
        put("requested_by", 3)
    return sc


def suggest(portal, record):
    """-> (per_field: {field: (target, score)}, best: {target: field})."""
    per_field, best, best_score = {}, {}, {}
    for name in sorted(record):
        v = record[name]
        if isinstance(v, (dict, list)):
            continue                              # attachment / related object
        sc = score_field(portal, name, v)
        if not sc:
            continue
        t = max(sc, key=lambda k: sc[k])
        per_field[name] = (t, sc[t])
        if sc[t] > best_score.get(t, 0):
            best[t], best_score[t] = name, sc[t]
    return per_field, best


def _yaml_key(name):
    return name if re.fullmatch(r"[A-Za-z0-9_.][A-Za-z0-9_. ]*", name) and not name.endswith(" ") \
        else '"%s"' % name.replace('"', '\\"')


def yaml_lines(portal, record, best):
    p = portal.lower()
    out = ["# Paste under \"%s:\" in itsm/my_config.yaml - review every line first." % p,
           "%s:" % p, "  fields:"]
    for t in TARGETS:
        key = CONFIG_KEY.get(t, t)
        f = best.get(t)
        if f:
            out.append("    %s: %s    # sample: %s" % (key, _yaml_key(f), mask_sample(record.get(f), 40)))
        else:
            out.append('    %s: ""    # no candidate found - VERIFY' % key)
    if portal == "SMAX":
        custom = sorted({f for f in best.values() if f and f.endswith("_c")})
        out.append("  custom_fields: [%s]" % ", ".join(custom))
    return out


def _table(rows, widths):
    line = "  ".join("%-*s" % (w, h) for (h, w) in zip(rows[0], widths))
    out = [line, "  ".join("-" * w for w in widths)]
    for r in rows[1:]:
        out.append("  ".join("%-*s" % (w, str(c)[:w]) for c, w in zip(r, widths)))
    return out


def report_lines(portal, ticket, record, attachments, mode):
    per_field, best = suggest(portal, record)
    chosen = {f: t for t, f in best.items()}
    rows = [("field_name", "sample_value", "suggested_mapping")]
    for name in sorted(record, key=lambda k: k.lower()):
        v = record[name]
        if isinstance(v, dict):
            v = "{%s}" % ", ".join("%s=%s" % (k, mask_sample(x, 20)) for k, x in sorted(v.items()))
        sugg = ""
        if name in per_field:
            t, sc = per_field[name]
            sugg = ("%s  <== best" if chosen.get(name) == t else "%s (possible)") % CONFIG_KEY.get(t, t)
        rows.append((name, mask_sample(v), sugg))
    w0 = min(max(len(r[0]) for r in rows), 40)
    lines = ["PolicyPulse field discovery - %s %s (%s)" % (portal, ticket, mode),
             "Generated %s. Values are masked (e-mails, phone numbers, IPs)." %
             _dt.datetime.now().strftime("%d-%m-%Y %H:%M"),
             "%d fields." % (len(rows) - 1), ""]
    lines += _table(rows, [w0, 60, 28])
    lines += ["", "Attachments / work-info entries:"]
    lines += attachments or ["  (none found)"]
    lines += ["", "Suggested config lines (never applied automatically):", ""]
    lines += yaml_lines(portal, record, best)
    return lines


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m itsm discover",
                                 description="List every field of one ticket and suggest config lines.")
    ap.add_argument("--portal", required=True, choices=["smax", "bmc"])
    ap.add_argument("--ticket", required=True, help="SMAX: RFC + 9 digits; BMC: CRQ number")
    ap.add_argument("--user", default="", help="username (else config / Credential Manager / prompt)")
    add_common_args(ap)
    args = ap.parse_args(argv)
    portal = args.portal.upper()
    if args.user:
        setattr(args, "%s_user" % args.portal, args.user)
    try:
        ctx = Context(args)
    except ConfigError as e:
        say("Config error: %s" % e)
        return 1
    conn = ctx.connector(portal)
    try:
        ticket = conn.canonical(args.ticket)
    except ValueError as e:
        say("Error: %s" % e)
        return 1
    try:
        user, pw = ctx.credentials(portal)
        conn.login(user, pw)
        pw = None
    except (AuthError, EOFError) as e:
        say("Login failed: %s (no retry)" % e)
        return 2
    except HttpError as e:
        say("Could not reach %s: %s" % (portal, e))
        return 1
    try:
        record = conn.discover_record(ticket)
        if record is None:
            say("%s was not found on %s." % (ticket, portal))
            return 1
        att = []
        if portal == "SMAX":
            for a in conn.all_attachments(ticket):
                att.append("  id=%s  file=%s  type=%s%s" % (a["id"], mask_sample(a["file_name"], 50),
                                                            a["ext"] or "?",
                                                            "  size=%s" % a["size"] if a.get("size") else ""))
        else:
            for e in conn.worklog_entries(ticket):
                names = "; ".join("%s=%s" % (f, mask_sample(n, 40)) for f, n, _s in e["attachments"])
                att.append("  work-info %s: %s" % (e["entry_id"], names or "(no attachment)"))
                att.append("      fields: %s" % ", ".join(e["fields"]))
        ctx.audit.write(portal, "discover", ticket, "OK", "", "%d fields" % len(record))
    except AuthError as e:
        say("Session rejected: %s (no retry)" % e)
        return 2
    except HttpError as e:
        say("Discovery failed: %s" % e)
        return 1
    finally:
        conn.logout()
    lines = report_lines(portal, ticket, record, att, ctx.mode)
    for ln in lines:
        say(ln)
    name = "discovered_fields_%s%s.txt" % (args.portal, "_SIMULATED" if ctx.mock else "")
    path = os.path.join(ITSM_ROOT, name)
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    say("")
    say("Saved to %s (git-ignored). Your config was NOT changed." % path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
