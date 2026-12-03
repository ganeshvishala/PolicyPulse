#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
PolicyPulse - AlgoSec Health Checkup (addendum phase 2, 02-Dec-2026).

Read-only. The status of the AlgoSec server, its services and the onboarded firewalls (Analysis / Monitoring /
Log Collection) comes from what the engineer checks today on the AlgoSec CLI / UI, IMPORTED into PolicyPulse:
  * pasted or uploaded CLI / UI text (service list, server facts, device status table) - parsed here;
  * the team's own daily checklist workbook (Sheet1 server + services, Sheet2 devices, Sheet3 issues & RCA);
  * the AlgoSec firewall inventory PolicyPulse already reads over the API (names, host, type, last completed analysis).
Nothing is invented and nothing is executed on AlgoSec:
  * GREEN / YELLOW / RED only from a recognised status word in imported text, or (Analysis only) derived from the
    age of the last completed AlgoSec analysis, labelled 'derived'; anything else is GREY - UNKNOWN / MANUAL CHECK REQUIRED;
  * a checklist or import older than the freshness limit is history, never today's status (shown GREY 'not current');
  * issues, SMAX/TAC numbers and RCA text are entered or imported by people - never generated.

CLI:  python fwaudit_health.py selftest
"""
from __future__ import print_function

import collections
import copy
import csv
import datetime
import importlib.util
import io
import json
import os
import re
import sys

MODULE_VERSION = "1.0.0"
STORE_FILE = "health_store.json"

GREEN, YELLOW, RED, GREY = "GREEN", "YELLOW", "RED", "GREY"
LABEL = {GREEN: "GREEN – Healthy", YELLOW: "YELLOW – Warning", RED: "RED – Failure", GREY: "GREY – Unknown / manual check required"}
FILL = {GREEN: ("C6EFCE", "006100"), YELLOW: ("FFEB9C", "9C5700"), RED: ("FFC7CE", "9C0006"), GREY: ("E7E6E6", "3A3838")}
RANK = {RED: 3, YELLOW: 2, GREY: 1, GREEN: 0}

# Services of the AlgoSec daily checklist (Sheet1), in the team's order and spelling
CHECKLIST_SERVICES = ["crond", "iptables", "chronyd", "httpd", "postgresql", "activemq", "syslog-ng", "AlgoSec microservices",
                      "keycloak", "aff-boot", "logstash", "elasticsearch", "kibana", "HA/DR microservice", "genericdevice",
                      "backup/restore", "batch application", "ABF", "cloudlicensing", "configuration", "device driver AWS",
                      "device driver Azure", "device manager", "initial-plan", "map diagnostics", "ms-metro", "multipush",
                      "policy-optimizations", "traffic-simulation", "trafficlogmanager", "validation", "Vulnerabilities",
                      "watchdog", "Backup"]
SERVER_FIELDS = ["Date", "Server IP", "Host Name", "Device Setup", "Current Hotfix Version", "Latest Hotfix Version",
                 "Firewall usage License", "License Expiration date", "User Expiry (AFRAFFID)", "Password Expiry",
                 "Analysis Issues", "Log Collection Issues", "Monitoring Issues", "Not-Placed"]
_FIELD_ALIASES = [
    ("Date", r"^date$|^check(ed)? (on|date)"),
    ("Server IP", r"server ?ip|^ip( address)?$|management ip"),
    ("Host Name", r"host ?name"),
    ("Device Setup", r"device setup|setup|ha.?dr (mode|status|setup)|cluster mode"),
    ("Current Hotfix Version", r"current (hotfix|version)|installed (hotfix|version)|^version$|asms version|afa version"),
    ("Latest Hotfix Version", r"latest (hotfix|version)|available (hotfix|version)"),
    ("Firewall usage License", r"(firewall )?usage licen[cs]e|licen[cs]e(d)? (usage|devices)|devices licen[cs]ed"),
    ("License Expiration date", r"licen[cs]e expir"),
    ("User Expiry (AFRAFFID)", r"user expir"),
    ("Password Expiry", r"password expir"),
    ("Analysis Issues", r"analysis issues?"),
    ("Log Collection Issues", r"log ?collection issues?"),
    ("Monitoring Issues", r"monitoring issues?"),
    ("Not-Placed", r"not.?placed"),
]
DEVICE_COLUMNS = ["Name", "Host", "Device Type", "Analysis", "Monitoring", "Log Collection", "Remarks - Action Taken"]
ISSUE_COLUMNS = ["Issue description", "SMAX-SR & algosec-TAC No", "Issue from date", "Issue resolved date", "Details & RCA"]
ISSUE_EXTRA = ["Current Issue Status", "Affected Firewall", "Severity", "Owner", "Last Updated", "Action Required"]

_CORE = {"mod": None}


def set_core(mod):
    _CORE["mod"] = mod


def core():
    if _CORE["mod"] is None:
        raise RuntimeError("fwaudit core not set (set_core)")
    return _CORE["mod"]


def _sibling(name):
    p = os.path.join(os.path.dirname(os.path.abspath(__file__)), name + ".py")
    if not os.path.isfile(p):
        return None
    spec = importlib.util.spec_from_file_location(name + "_health", p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def _now():
    return datetime.datetime.now()


def _ts(d=None):
    return (d or _now()).strftime("%Y-%m-%d %H:%M:%S")


def _key(name):
    return re.sub(r"[^a-z0-9]+", "", str(name or "").lower())


# ------------------------------------------------------------------ status words
_RED = re.compile(r"\b(not running|not ok|fail(ed|ure|ing)?|error|errors|down|stopped|dead|inactive|crash(ed)?|unreachable|"
                  r"disconnected|missing|exited|red|critical|no response|not responding|offline)\b", re.I)
_YELLOW = re.compile(r"\b(warn(ing)?|degraded|partial(ly)?|starting|restarting|activating|reloading|pending|delayed|stale|"
                     r"yellow|slow|limited)\b", re.I)
_GREEN = re.compile(r"\b(ok|okay|running|active|up|started|success(ful)?|healthy|green|enabled|connected|online|good|passed?|"
                    r"completed?|working|fine)\b", re.I)


def status_of(text):
    """(status, matched word) from a status text. RED words win over YELLOW over GREEN ('not running' is RED,
    'inactive' is RED although it contains 'active'). No recognised word -> GREY."""
    t = str(text or "").strip()
    if not t or t.lower() in ("-", "n/a", "na", "nil", "?", "unknown", "not checked"):
        return GREY, t
    for st, rx in ((RED, _RED), (YELLOW, _YELLOW), (GREEN, _GREEN)):
        m = rx.search(t)
        if m:
            return st, m.group(0)
    return GREY, t


def worst(statuses):
    s = [x for x in statuses if x]
    if not s:
        return GREY
    return max(s, key=lambda x: RANK.get(x, 1))


def overall_of(statuses):
    """Overall status of a device / server: RED if any part is RED, else YELLOW if any YELLOW, else GREY if any part is
    unknown, else GREEN. An unknown part never lets the whole look healthy."""
    return worst(statuses)


# ------------------------------------------------------------------ parsers (imported CLI / UI text)
def _split_cols(line):
    s = line.strip().strip("|").strip()
    if "\t" in s:
        return [c.strip() for c in s.split("\t")]
    if "|" in s:
        return [c.strip() for c in s.split("|")]
    return [c.strip() for c in re.split(r"\s{2,}", s)]


def parse_services_text(text, known=None):
    """Service status from pasted CLI text. Understands:
       'httpd    OK' / 'httpd: running' / 'httpd | Active' (name + status columns),
       'httpd (pid 1234) is running...' / 'crond is stopped' (SysV service status),
       systemd blocks ('● httpd.service - ...' followed by 'Active: active (running) since ...').
    -> OrderedDict canonical key -> {"name", "status", "word", "line"}; and the list of lines not understood."""
    known = list(known or CHECKLIST_SERVICES)
    by_key = dict((_key(n), n) for n in known)
    out, unparsed = collections.OrderedDict(), []
    unit = None
    for raw in str(text or "").splitlines():
        line = raw.rstrip()
        if not line.strip():
            continue
        m = re.match(r"^\s*[●*•]?\s*([\w@.\-/]+?)\.service\b", line)
        if m:
            unit = m.group(1)
            continue
        m = re.match(r"^\s*Active:\s*(.+)$", line)
        if m and unit:
            st, w = status_of(re.sub(r"\bsince\b.*$", "", m.group(1)))
            nm = by_key.get(_key(unit), unit)
            out[_key(nm)] = {"name": nm, "status": st, "word": w, "line": line.strip()}
            unit = None
            continue
        m = re.match(r"^\s*([A-Za-z][\w .\-/]*?)\s*(?:\(pid[^)]*\))?\s+is\s+(.+?)\.*\s*$", line)
        if m:
            nm = by_key.get(_key(m.group(1)), m.group(1).strip())
            st, w = status_of(m.group(2))
            out[_key(nm)] = {"name": nm, "status": st, "word": w, "line": line.strip()}
            continue
        cols = [c for c in (_split_cols(line) if not re.search(r":\s", line) else [x.strip() for x in line.split(":", 1)]) if c != ""]
        if len(cols) >= 2:
            nm_raw, st_raw = cols[0], cols[-1]
            if _key(nm_raw) in ("services", "service", "name") or re.fullmatch(r"(?i)status", st_raw):
                continue                     # header line
            st, w = status_of(st_raw)
            if _key(nm_raw) in by_key or st != GREY:
                nm = by_key.get(_key(nm_raw), nm_raw.strip())
                out[_key(nm)] = {"name": nm, "status": st, "word": w, "line": line.strip()}
                continue
        unparsed.append(line.strip())
    return out, unparsed


def parse_server_text(text):
    """'Key: value' / 'Key   value' lines -> {checklist field: value}. Only the checklist's own fields (aliases)."""
    out = collections.OrderedDict()
    for raw in str(text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        m = re.match(r"^([^:=]{2,60}?)\s*[:=]\s*(.+)$", line) or re.match(r"^(.{2,60}?)\s{2,}(.+)$", line)
        if not m:
            continue
        k, v = m.group(1).strip(), m.group(2).strip()
        for field, rx in _FIELD_ALIASES:
            if re.search(rx, k, re.I) and field not in out:
                out[field] = v
                break
    return out


def parse_device_table(text):
    """A device status table with a header line naming Analysis (also 'Ananlysis'), Monitoring and Log Collection.
    Tab, '|', ';', ',' or 2+ spaces between columns. -> (devices, problems)."""
    lines = [l for l in str(text or "").splitlines() if l.strip()]
    hdr_i, cols = None, None
    for i, l in enumerate(lines):
        if re.search(r"ana?n?lysis", l, re.I) and re.search(r"monitor", l, re.I) and re.search(r"log", l, re.I):
            hdr_i = i
            break
    if hdr_i is None:
        return [], ["no device table header (Name / Analysis / Monitoring / Log Collection) found"]
    sep = None
    h = lines[hdr_i]
    for cand in ("\t", "|", ";", ","):
        if cand in h:
            sep = cand
            break

    def split(l):
        if sep is None:
            return [c.strip() for c in re.split(r"\s{2,}", l.strip().strip("|"))]
        if sep == ",":
            return [c.strip() for c in next(csv.reader([l]))]
        return [c.strip() for c in l.strip().strip("|").split(sep)]
    names = split(h)
    idx = {}
    for j, n in enumerate(names):
        k = n.lower()
        if re.search(r"ana?n?lysis", k):
            idx["analysis"] = j
        elif "monitor" in k:
            idx["monitoring"] = j
        elif "log" in k:
            idx["log"] = j
        elif "remark" in k or "action" in k:
            idx["remarks"] = j
        elif "type" in k:
            idx["type"] = j
        elif k in ("host", "host ip", "ip", "address", "host name") or k.startswith("host"):
            idx.setdefault("host", j)
        elif k in ("name", "device", "device name", "firewall", "firewall name") or "name" in k:
            idx.setdefault("name", j)
    if "name" not in idx:
        idx["name"] = 0
    devs, problems = [], []
    for l in lines[hdr_i + 1:]:
        c = split(l)
        if not any(c) or set("".join(c)) <= set("-=+ "):
            continue

        def g(k):
            j = idx.get(k)
            return c[j] if j is not None and j < len(c) else ""
        if not g("name"):
            problems.append("row without a device name: %r" % l.strip()[:80])
            continue
        d = {"name": g("name"), "host": g("host"), "type": g("type"), "remarks": g("remarks")}
        for part in ("analysis", "monitoring", "log"):
            d[part], d[part + "_word"] = status_of(g(part))
            d[part + "_raw"] = g(part)
        devs.append(d)
    return devs, problems


def _excel_date(v, C=None):
    """A date cell as YYYY-MM-DD. Real dates and Excel serial numbers (a date cell saved without a date format,
    e.g. 46358 = 2026-12-02) are converted; any other text is kept exactly as written ('25th Jun 2025')."""
    if isinstance(v, (datetime.date, datetime.datetime)):
        return v.strftime("%Y-%m-%d")
    s = str(v or "").strip()
    if re.fullmatch(r"\d{5}(\.0+)?", s) and 20000 <= float(s) <= 80000:
        return (datetime.date(1899, 12, 30) + datetime.timedelta(days=int(float(s)))).strftime("%Y-%m-%d")
    return s


def import_checklist_workbook(path):
    """The team's daily checklist workbook (Sheet1 server facts + services + backup, Sheet2 device table, Sheet3 issues & RCA).
    Values are taken exactly as written (no correction). -> dict."""
    C = core()
    wb = C.XlsxBook(path)
    try:
        names = wb.names()
        s1 = wb.rows(names[0]) if names else []
        s2 = wb.rows(names[1]) if len(names) > 1 else []
        s3 = wb.rows(names[2]) if len(names) > 2 else []
    finally:
        wb.close()
    server, services, extra = collections.OrderedDict(), collections.OrderedDict(), collections.OrderedDict()
    mode = "server"

    def cell(r, i):
        return r[i] if i < len(r) else ""
    for r in s1:
        b, c_ = C.clean(cell(r, 1)).strip(), cell(r, 2)
        d, e = cell(r, 3), cell(r, 4)
        if not b and not C.clean(c_).strip():
            if mode == "backup" and C.clean(c_).strip():
                pass
            continue
        bl = b.lower()
        if bl == "date":
            server["Date"] = _excel_date(c_)
            if C.clean(d).strip().lower().startswith("user expiry"):
                mode = "server_hdr"
            continue
        if bl == "issues":
            mode = "issues"
            continue
        if bl == "services":
            mode = "services"
            continue
        if bl == "backup":
            mode = "backup"
            continue
        if mode == "backup":
            services["backup"] = {"name": "Backup", "raw": C.clean(c_).strip()}
            continue
        if mode == "services":
            services[_key(b)] = {"name": b, "raw": C.clean(c_).strip()}
            continue
        if bl == "server ip":
            server["Server IP"] = C.clean(c_).strip()
            if d not in ("", None):
                server["User Expiry (AFRAFFID)"] = _excel_date(d)
            if e not in ("", None):
                server["Password Expiry"] = _excel_date(e)
            continue
        for field, rx in _FIELD_ALIASES:
            if re.search(rx, b, re.I):
                is_date = field in ("Date", "License Expiration date", "User Expiry (AFRAFFID)", "Password Expiry")
                server[field] = _excel_date(c_) if is_date or isinstance(c_, (datetime.date, datetime.datetime)) else \
                    re.sub(r"^(\d+)\.0$", r"\1", C.clean(c_).strip())
                break
        else:
            extra[b] = C.clean(c_).strip()
    if not any(services.get("backup", {}).get("raw", "") for _ in [0]):
        for r in s1:                                  # 'Backup | Status' then the value on the next row, column C
            pass
    devices = []
    if s2:
        hdr = [C.clean(x).strip() for x in s2[0]]
        for r in s2[1:]:
            vals = [C.clean(x).strip() for x in r]
            if not any(vals):
                continue
            row = dict(zip(hdr, vals))
            d = {"name": row.get("Name", ""), "host": row.get("Host", ""), "type": row.get("Device Type", ""),
                 "remarks": row.get("Remarks - Action Taken", "")}
            for part, col in (("analysis", "Ananlysis" if "Ananlysis" in row else "Analysis"), ("monitoring", "Monitoring"),
                              ("log", "Log Collection")):
                d[part], d[part + "_word"] = status_of(row.get(col, ""))
                d[part + "_raw"] = row.get(col, "")
            devices.append(d)
    issues = []
    if s3:
        hdr = [C.clean(x).strip() for x in s3[0]]
        for r in s3[1:]:
            vals = [r[i] if i < len(r) else "" for i in range(len(hdr))]
            if not any(C.clean(v).strip() for v in vals):
                continue
            row = dict(zip(hdr, vals))
            issues.append(new_issue(C.clean(row.get("Issue description", "")).strip(),
                                    C.clean(row.get("SMAX-SR & algosec-TAC No", "")).strip(),
                                    _excel_date(row.get("Issue from date", "")), _excel_date(row.get("Issue resolved date", "")),
                                    C.clean(row.get("Details & RCA", "")).strip(), source="checklist workbook %s" % os.path.basename(path)))
    return {"server": server, "services": services, "devices": devices, "issues": issues, "extra": extra,
            "date": server.get("Date", ""), "source": "checklist workbook %s" % os.path.basename(path)}


# ------------------------------------------------------------------ issues (Sheet3) - entered by people
def _parse_any_date(s):
    s = str(s or "").strip()
    if not s:
        return None
    for fmt in ("%Y-%m-%d", "%d-%m-%Y", "%d/%m/%Y", "%Y-%m-%d %H:%M:%S", "%d %b %Y", "%d %B %Y", "%d-%b-%Y"):
        try:
            return datetime.datetime.strptime(s[:19] if "%H" in fmt else s, fmt).date()
        except ValueError:
            pass
    m = re.search(r"(\d{1,2})(?:st|nd|rd|th)?\s+([A-Za-z]{3,9})\.?,?\s+(\d{4})", s)
    if m:
        for fmt in ("%d %b %Y", "%d %B %Y"):
            try:
                return datetime.datetime.strptime("%s %s %s" % (m.group(1), m.group(2)[:3] if fmt == "%d %b %Y" else m.group(2),
                                                                m.group(3)), fmt).date()
            except ValueError:
                pass
    return None


def new_issue(desc, ref="", from_date="", resolved="", rca="", affected="", severity="", owner="", action="", source="entered"):
    """Issue record. Status is derived from the dates and the reference only: resolved date -> Resolved; a vendor case
    (Case / TAC / INC number) without a resolved date -> Pending vendor; otherwise Open. Severity is taken only when the
    text states it ('Severity is critical'); RCA text is kept exactly as written."""
    sev = severity
    if not sev:
        m = re.search(r"severity\s+(?:is\s+)?(critical|high|medium|low)", rca or "", re.I)
        sev = m.group(1).title() if m else ""
    if str(resolved or "").strip():
        status = "Resolved"
    elif re.search(r"(case|tac|inc\d|sr)\s*[:#]?\s*\d", str(ref or ""), re.I) or re.search(r"\b(case|inc)\s*[:#]?\s*\d", str(ref or ""), re.I):
        status = "Pending vendor"
    else:
        status = "Open"
    import hashlib
    iid = "ISS-" + hashlib.sha1(("%s|%s|%s" % (desc, ref, from_date)).encode("utf-8")).hexdigest()[:10]
    return {"id": iid, "description": desc, "reference": ref, "from": from_date,
            "resolved": resolved, "rca": rca, "status": status, "affected": affected, "severity": sev, "owner": owner,
            "last_updated": _ts(), "action": action, "source": source}


# ------------------------------------------------------------------ store
class HealthStore(object):
    """health_store.json in the AlgoSec data folder: imported health checks (history) and the issue register."""

    def __init__(self, path):
        self.path = path
        self.data = {"version": 1, "checks": [], "issues": []}
        if path and os.path.isfile(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    d = json.load(f)
                if isinstance(d, dict) and isinstance(d.get("checks"), list):
                    self.data = d
                    self.data.setdefault("issues", [])
            except (OSError, ValueError):
                pass

    def save(self):
        if not self.path:
            return
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.data, f, indent=1, default=str)
        os.replace(tmp, self.path)

    def add_check(self, check):
        check = dict(check)
        check.setdefault("at", _ts())
        self.data["checks"].append(check)
        self.data["checks"] = self.data["checks"][-400:]
        self.save()
        return check

    def latest(self):
        return self.data["checks"][-1] if self.data["checks"] else None

    def merge_issues(self, issues):
        """Add issues not yet in the register (same description + reference + from date = same issue). -> number added."""
        seen = set((i["description"], i["reference"], i["from"]) for i in self.data["issues"])
        n = 0
        for i in issues:
            k = (i["description"], i["reference"], i["from"])
            if k not in seen:
                self.data["issues"].append(i)
                seen.add(k)
                n += 1
        if n:
            self.save()
        return n

    def upsert_issue(self, issue):
        for j, i in enumerate(self.data["issues"]):
            if i["id"] == issue["id"]:
                issue["last_updated"] = _ts()
                self.data["issues"][j] = issue
                self.save()
                return issue
        self.data["issues"].append(issue)
        self.save()
        return issue


# ------------------------------------------------------------------ one health check from imported text
def check_from_text(text, by="", source="CLI output import", at=None):
    """Parse one pasted / uploaded CLI or UI text into a health check record (server facts, services, device table)."""
    svc, unparsed = parse_services_text(text)
    srv = parse_server_text(text)
    devs, dprob = parse_device_table(text)
    dev_names = set(_key(d["name"]) for d in devs)
    # lines that belong to the device table are not 'unparsed service lines'
    unparsed = [u for u in unparsed if not any(_key(u).startswith(k) for k in dev_names if k)]
    for k in list(svc):
        if k in dev_names:
            del svc[k]
    return {"at": _ts(at), "by": by, "source": source, "server": dict(srv), "services": dict(svc),
            "devices": devs, "unparsed": unparsed[:200], "problems": dprob if not devs else []}


def check_from_workbook(wb, by=""):
    svc = collections.OrderedDict()
    for k, v in wb["services"].items():
        st, w = status_of(v["raw"])
        svc[k] = {"name": v["name"], "status": st, "word": w, "line": "%s: %s" % (v["name"], v["raw"])}
    d = _parse_any_date(wb.get("date"))
    at = datetime.datetime.combine(d, datetime.time(9, 0)) if d else None
    return {"at": _ts(at), "by": by, "source": wb["source"], "server": dict(wb["server"]), "services": dict(svc),
            "devices": wb["devices"], "unparsed": [], "problems": [], "recorded_date": wb.get("date", "")}


# ------------------------------------------------------------------ dashboard model
def _age_hours(ts, now):
    try:
        return (now - datetime.datetime.strptime(str(ts)[:19], "%Y-%m-%d %H:%M:%S")).total_seconds() / 3600.0
    except ValueError:
        return None


def _parse_report_time(s):
    s = str(s or "").strip()
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M", "%d/%m/%Y %H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.datetime.strptime(s[:19].replace("Z", ""), fmt)
        except ValueError:
            pass
    if re.fullmatch(r"\d{10}(\d{3})?", s):
        v = int(s)
        return datetime.datetime.fromtimestamp(v / 1000.0 if v > 10 ** 11 else v)
    return None


def expiry_status(value, now, warn_days=30):
    d = _parse_any_date(value)
    if d is None:
        return GREY, "not given" if not str(value or "").strip() else "date not readable: %s" % value
    left = (d - now.date()).days
    if left < 0:
        return RED, "EXPIRED %d day(s) ago (%s)" % (-left, d)
    if left <= warn_days:
        return YELLOW, "expires in %d day(s) (%s)" % (left, d)
    return GREEN, "valid until %s (%d days)" % (d, left)


def build_dashboard(store, inventory=None, now=None, max_age_hours=24, analysis_derive_hours=(26, 72)):
    """The current health picture. inventory: AlgoSec firewall list (connector devices(): display, ip, brand, type,
    last_report). The latest imported check is CURRENT only if it is younger than max_age_hours; otherwise its values are
    shown as history (GREY 'not current'). Analysis may be DERIVED from last_report when not imported."""
    now = now or _now()
    checks = list(store.data.get("checks") or [])
    # each part comes from the most recent import that CONTAINS it (a checklist without device rows must not wipe the
    # device statuses of an earlier CLI import); each part keeps its own time and freshness
    chk_dev = next((c for c in reversed(checks) if c.get("devices")), None)
    chk_srv = next((c for c in reversed(checks) if c.get("services") or c.get("server")), None)

    def fresh(c):
        a = _age_hours(c["at"], now) if c else None
        return c is not None and a is not None and a <= max_age_hours
    chk = chk_dev
    current = fresh(chk_dev)
    src = (chk or {}).get("source", "")
    by_dev = dict((_key(d["name"]), d) for d in ((chk or {}).get("devices") or []))
    rows, seen = [], set()

    def part(d, p):
        if d is None:
            return GREY, "not in the imported health check"
        if not current:
            return GREY, "last recorded %s on %s - not current" % (d.get(p + "_raw") or "-", str(chk["at"])[:10])
        return d[p], "%s (%s)" % (d.get(p + "_raw") or "-", src)
    inv = list(inventory or [])
    for dv in inv:
        k = _key(dv.get("display"))
        seen.add(k)
        imp = by_dev.get(k) or by_dev.get(_key(dv.get("tree")))
        a, a_why = part(imp, "analysis")
        if imp is None or not current:
            lr = _parse_report_time(dv.get("last_report"))
            if lr is not None:
                h = (now - lr).total_seconds() / 3600.0
                a = GREEN if h <= analysis_derive_hours[0] else (YELLOW if h <= analysis_derive_hours[1] else RED)
                a_why = "derived from AlgoSec API: last completed analysis %s (%.0f h ago)" % (lr.strftime("%Y-%m-%d %H:%M"), h)
        m_, m_why = part(imp, "monitoring")
        l_, l_why = part(imp, "log")
        rows.append({"name": dv.get("display"), "host": dv.get("ip") or (imp or {}).get("host", ""), "type": dv.get("brand") or dv.get("type") or (imp or {}).get("type", ""),
                     "analysis": a, "analysis_why": a_why, "monitoring": m_, "monitoring_why": m_why, "log": l_, "log_why": l_why,
                     "remarks": (imp or {}).get("remarks", ""), "overall": overall_of([a, m_, l_]),
                     "last_checked": chk["at"] if chk and imp else "", "in_inventory": True,
                     "source": ("imported: " + src) if imp and current else ("AlgoSec inventory" + ("; " + src + " (not current)" if imp else ""))})
    for k, d in by_dev.items():
        if k in seen:
            continue
        a, aw = part(d, "analysis")
        m_, mw = part(d, "monitoring")
        l_, lw = part(d, "log")
        rows.append({"name": d["name"], "host": d.get("host", ""), "type": d.get("type", ""), "analysis": a, "analysis_why": aw,
                     "monitoring": m_, "monitoring_why": mw, "log": l_, "log_why": lw, "remarks": d.get("remarks", ""),
                     "overall": overall_of([a, m_, l_]), "last_checked": chk["at"], "in_inventory": not inv,
                     "source": "imported: " + src + ("" if not inv else " (NOT in the current AlgoSec firewall inventory)")})
    services = []
    chk = chk_srv
    current = fresh(chk_srv)
    src = (chk or {}).get("source", "")
    imported = dict(((chk or {}).get("services") or {}))
    for name in CHECKLIST_SERVICES + [v["name"] for k, v in imported.items() if k not in set(_key(n) for n in CHECKLIST_SERVICES)]:
        rec = imported.get(_key(name))
        if rec is None:
            services.append({"name": name, "status": GREY, "detail": "MANUAL CHECK REQUIRED - not in the imported output"})
        elif not current:
            services.append({"name": name, "status": GREY, "detail": "last recorded '%s' on %s - not current" % (rec["word"], str(chk["at"])[:10])})
        else:
            services.append({"name": name, "status": rec["status"], "detail": "%s (%s)" % (rec["line"], src)})
    srv = dict((chk or {}).get("server") or {})
    server_rows = []
    for f in SERVER_FIELDS:
        v = srv.get(f, "")
        st, note = (GREY, "not in the imported check") if not v else (GREY if not current else None, "")
        if v and current:
            if f in ("License Expiration date", "User Expiry (AFRAFFID)", "Password Expiry"):
                st, note = expiry_status(v, now)
            elif f in ("Analysis Issues", "Log Collection Issues", "Monitoring Issues", "Not-Placed"):
                n = re.match(r"\s*(\d+)", str(v))
                st, note = (GREY, "not a number") if not n else ((GREEN, "") if int(n.group(1)) == 0 else (RED, "%s device(s)" % n.group(1)))
            elif f == "Latest Hotfix Version":
                cur = srv.get("Current Hotfix Version", "")
                vc = re.findall(r"\d+", cur)
                vl = re.findall(r"\d+", v)
                st, note = (GREY, "compare manually") if not vc or not vl else (
                    (GREEN, "current hotfix is the latest") if vc[:4] == vl[:4] else (YELLOW, "newer hotfix available (current %s)" % cur))
            elif f == "Firewall usage License":
                m = re.match(r"\s*(\d+)\s*\(\s*of\s*(\d+)\s*\)", str(v))
                st, note = (GREY, "") if not m else ((YELLOW, "licence fully used") if int(m.group(1)) >= int(m.group(2)) else (GREEN, ""))
            else:
                st, note = (GREEN if f != "Device Setup" else GREY), ""
                if f in ("Date", "Server IP", "Host Name", "Current Hotfix Version", "Device Setup"):
                    st = None                # facts, no status
        elif v and not current:
            note = "recorded %s - not current" % str(chk["at"])[:10]
        server_rows.append({"field": f, "value": v, "status": st, "note": note})
    srv_status = overall_of([r["status"] for r in server_rows if r["status"]] + [s["status"] for s in services])
    iss = store.data.get("issues") or []
    c = collections.Counter(r["overall"] for r in rows)
    summary = collections.OrderedDict([
        ("Total onboarded firewalls", len(rows)),
        ("Healthy firewalls (all three GREEN)", c[GREEN]),
        ("Firewalls with Analysis issues (RED / YELLOW)", sum(1 for r in rows if r["analysis"] in (RED, YELLOW))),
        ("Firewalls with Monitoring issues (RED / YELLOW)", sum(1 for r in rows if r["monitoring"] in (RED, YELLOW))),
        ("Firewalls with Log Collection issues (RED / YELLOW)", sum(1 for r in rows if r["log"] in (RED, YELLOW))),
        ("Firewalls with unknown status (GREY)", c[GREY]),
        ("Overall server health", srv_status),
        ("AlgoSec services healthy", "%d of %d" % (sum(1 for s in services if s["status"] == GREEN), len(services))),
        ("AlgoSec services failed / unknown", "%d / %d" % (sum(1 for s in services if s["status"] == RED), sum(1 for s in services if s["status"] == GREY))),
        ("Open vendor issues", sum(1 for i in iss if i["status"] in ("Open", "Pending vendor"))),
        ("Resolved issues", sum(1 for i in iss if i["status"] == "Resolved")),
        ("Health data", _data_line(chk_srv, fresh(chk_srv), chk_dev, fresh(chk_dev))),
    ])
    return {"rows": rows, "services": services, "server": server_rows, "server_status": srv_status, "summary": summary,
            "current": fresh(chk_srv) or fresh(chk_dev), "check": chk_srv or chk_dev, "check_devices": chk_dev, "issues": iss,
            "generated": _ts(now)}


def _data_line(cs, fs, cd, fd):
    if not cs and not cd:
        return "NO HEALTH CHECK IMPORTED YET"

    def one(label, c, f):
        return "%s: %s" % (label, ("CURRENT (imported %s)" if f else "NOT CURRENT (last import %s)") % c["at"][:16]) if c else \
            "%s: none imported" % label
    return "%s; %s" % (one("Server & services", cs, fs), one("Firewall status", cd, fd))


# ------------------------------------------------------------------ Excel (bank submission)
def write_health_report(dash, store, path, operator=""):
    C = core()

    def stl(s):
        if s not in FILL:
            return None
        bg, fg = FILL[s]
        return C.sty(bold=True, color=fg, fill=bg, h="center")
    bk = C.Book()
    gen = "Generated %s by %s | PolicyPulse AlgoSec Health Checkup v%s | read-only" % (dash["generated"], operator or "(operator not set)", MODULE_VERSION)
    chk = dash["check"] or {}
    src = "Health data: %s | source: %s" % (dash["summary"]["Health data"], chk.get("source", "-"))
    note = "GREEN/YELLOW/RED only from imported AlgoSec CLI/UI output or the AlgoSec API (marked 'derived'); GREY = unknown / manual check required."
    ws = bk.sheet("Executive Summary")
    C.title_block(ws, "AlgoSec Health Check Report", [gen, src, note])
    last = C.table(ws, 6, ["Metric", "Value"], [[k, LABEL.get(v, v) if isinstance(v, str) else v] for k, v in dash["summary"].items()],
                   [60, 50], freeze=False, filt=False)
    for i, (k, v) in enumerate(dash["summary"].items(), 7):
        if v in FILL:
            ws.restyle(i, 2, stl(v))
    w2 = bk.sheet("Firewall Health Status")
    C.title_block(w2, "Firewall Health Status (device-wise)", [src])
    cols = DEVICE_COLUMNS + ["Overall Status", "Last Checked", "Error Details", "Data Source", "Check Result"]
    rows = []
    for r in dash["rows"]:
        err = "; ".join("%s: %s" % (p, r[p + "_why"]) for p, lab in (("analysis", "A"), ("monitoring", "M"), ("log", "L"))
                        if r[p] in (RED, YELLOW, GREY))
        rows.append([r["name"], r["host"], r["type"], r["analysis"], r["monitoring"], r["log"], r["remarks"], r["overall"],
                     r["last_checked"], err, r["source"], LABEL[r["overall"]]])
    C.table(w2, 4, cols, rows or [["(no firewalls)"] + [""] * (len(cols) - 1)], [30, 16, 18, 12, 12, 14, 40, 13, 18, 70, 40, 30])
    for i, r in enumerate(rows, 5):
        for j in (4, 5, 6, 8):
            if r[j - 1] in FILL:
                w2.restyle(i, j, stl(r[j - 1]))
    w3 = bk.sheet("AlgoSec Server Health")
    C.title_block(w3, "AlgoSec Server Health", [src])
    srows = [[x["field"], x["value"], x["status"] or "", x["note"]] for x in dash["server"]]
    C.table(w3, 4, ["Item", "Value", "Status", "Note"], srows, [32, 36, 12, 60])
    for i, r in enumerate(srows, 5):
        if r[2] in FILL:
            w3.restyle(i, 3, stl(r[2]))
    w4 = bk.sheet("AlgoSec Services Status")
    C.title_block(w4, "AlgoSec Services Status", [src])
    vrows = [[s["name"], s["status"], s["detail"]] for s in dash["services"]]
    C.table(w4, 4, ["Services", "Status", "Detail / evidence"], vrows, [28, 12, 90])
    for i, r in enumerate(vrows, 5):
        w4.restyle(i, 2, stl(r[1]))
    w5 = bk.sheet("Open Issues and RCA")
    C.title_block(w5, "AlgoSec Issues, vendor cases and RCA", ["Entered / imported by the team - PolicyPulse does not generate RCA."])
    iss = sorted(dash["issues"], key=lambda i: (i["status"] == "Resolved", str(i.get("from") or "")))
    irows = [[i["description"], i["reference"], i["from"], i["resolved"], i["rca"], i["status"], i["affected"], i["severity"],
              i["owner"], i["last_updated"], i["action"]] for i in iss]
    C.table(w5, 3, ISSUE_COLUMNS + ISSUE_EXTRA, irows or [["(no issues recorded)"] + [""] * 10],
            [45, 30, 16, 16, 70, 16, 22, 10, 16, 18, 40])
    w6 = bk.sheet("Historical Health Check")
    C.title_block(w6, "Historical Health Checks (imports)", ["One row per imported check; values as recorded at that time."])
    hrows = []
    for ck in reversed(store.data.get("checks") or []):
        dv = ck.get("devices") or []
        sv = ck.get("services") or {}
        hrows.append([ck.get("at", ""), ck.get("by", ""), ck.get("source", ""), len(dv),
                      sum(1 for d in dv if overall_of([d["analysis"], d["monitoring"], d["log"]]) == GREEN),
                      sum(1 for d in dv if RED in (d["analysis"], d["monitoring"], d["log"])),
                      sum(1 for s in sv.values() if s["status"] == GREEN), sum(1 for s in sv.values() if s["status"] == RED),
                      (ck.get("server") or {}).get("Current Hotfix Version", "")])
    C.table(w6, 3, ["Checked at", "By", "Source", "Devices", "Devices all GREEN", "Devices with RED", "Services OK", "Services failed",
                    "Hotfix"], hrows or [["(no checks)"] + [""] * 8], [20, 14, 40, 9, 12, 12, 11, 12, 30])
    bk.save(path)
    return path


# ------------------------------------------------------------------ GUI page (sidebar: AlgoSec Health Checkup)
def build_health_page(page, api):
    """api: root, UI, px, make_sortable, user(), toast, save_path(name), open_path, ask_open(filetypes), data_root(),
    inventory() (AlgoSec device list or None), make_card(parent, title)."""
    import tkinter as tk
    from tkinter import ttk, messagebox
    UI, px = api["UI"], api.get("px") or (lambda n: n)
    st = {"dash": None}

    def store():
        return HealthStore(os.path.join(api["data_root"](), STORE_FILE))
    top_card, top = api["make_card"](page, None)
    top_card.pack(fill="x", pady=(0, 6))
    bar = tk.Frame(top, bg="#FFFFFF")
    bar.pack(fill="x")
    when_v = tk.StringVar(value="")
    tiles = tk.Frame(top, bg="#FFFFFF")
    tiles.pack(fill="x", pady=(6, 0))
    body = ttk.Notebook(page)
    body.pack(fill="both", expand=True)

    def tree(parent, cols, widths):
        fr = tk.Frame(parent, bg="#FFFFFF")
        fr.pack(fill="both", expand=True)
        t = ttk.Treeview(fr, columns=cols, show="headings")
        for c, w in zip(cols, widths):
            t.heading(c, text=c)
            t.column(c, width=px(w), anchor="w")
        api["make_sortable"](t, cols)
        for s_, (bg, fg) in FILL.items():
            t.tag_configure(s_, background="#" + bg, foreground="#" + fg)
        ys = ttk.Scrollbar(fr, orient="vertical", command=t.yview)
        t.configure(yscrollcommand=ys.set)
        ys.pack(side="right", fill="y")
        t.pack(fill="both", expand=True)
        return t
    f_fw = tk.Frame(body, bg=UI["bg"])
    body.add(f_fw, text="Firewall Health")
    fw_t = tree(f_fw, ("Firewall", "Host", "Device Type", "Analysis", "Monitoring", "Log Collection", "Overall", "Remarks / Action Taken",
                       "Last Checked", "Source"), (190, 110, 120, 90, 95, 105, 90, 220, 130, 260))
    det_v = tk.StringVar(value="Select a firewall to see the detail of each status (source and evidence).")
    tk.Label(f_fw, textvariable=det_v, bg="#FFFFFF", fg=UI["ink"], justify="left", anchor="w", wraplength=px(1200),
             font=("Segoe UI", 9), padx=10, pady=6).pack(fill="x")
    f_sv = tk.Frame(body, bg=UI["bg"])
    body.add(f_sv, text="Server & Services")
    srv_t = tree(f_sv, ("Item", "Value", "Status", "Note"), (230, 260, 90, 420))
    svc_t = tree(f_sv, ("Service", "Status", "Detail / evidence"), (230, 90, 680))
    f_is = tk.Frame(body, bg=UI["bg"])
    body.add(f_is, text="Issues & RCA")
    is_t = tree(f_is, ("Issue description", "SMAX-SR & TAC No", "From", "Resolved", "Status", "Severity", "Affected Firewall", "Owner",
                       "Details & RCA"), (260, 170, 90, 90, 100, 70, 130, 100, 420))
    f_h = tk.Frame(body, bg=UI["bg"])
    body.add(f_h, text="History")
    h_t = tree(f_h, ("Checked at", "By", "Source", "Devices", "Services OK", "Services failed"), (140, 100, 360, 70, 90, 100))

    def fill():
        s = store()
        try:
            inv = api["inventory"]()
        except Exception:
            inv = None
        d = build_dashboard(s, inv)
        st["dash"] = d
        for t in (fw_t, srv_t, svc_t, is_t, h_t):
            for i in t.get_children():
                t.delete(i)
        for i, r in enumerate(d["rows"]):
            fw_t.insert("", "end", iid="fw%d" % i, tags=(r["overall"],), values=(
                r["name"], r["host"], r["type"], r["analysis"], r["monitoring"], r["log"], r["overall"], r["remarks"],
                r["last_checked"][:16], r["source"]))
        for r in d["server"]:
            srv_t.insert("", "end", tags=((r["status"],) if r["status"] else ()), values=(r["field"], r["value"], r["status"] or "", r["note"]))
        for x in d["services"]:
            svc_t.insert("", "end", tags=(x["status"],), values=(x["name"], x["status"], x["detail"]))
        for x in d["issues"]:
            is_t.insert("", "end", iid=x["id"], tags=((RED,) if x["status"] != "Resolved" else (GREEN,)), values=(
                x["description"], x["reference"], x["from"], x["resolved"], x["status"], x["severity"], x["affected"], x["owner"],
                x["rca"][:300]))
        for ck in reversed(s.data.get("checks") or []):
            sv = ck.get("services") or {}
            h_t.insert("", "end", values=(ck.get("at", ""), ck.get("by", ""), ck.get("source", ""), len(ck.get("devices") or []),
                                          sum(1 for v in sv.values() if v["status"] == GREEN), sum(1 for v in sv.values() if v["status"] == RED)))
        for w in tiles.winfo_children():
            w.destroy()
        items = [(k, v) for k, v in d["summary"].items() if k != "Health data"]
        per_row = 6
        for i, (k, v) in enumerate(items):
            col = FILL.get(v)
            cell = tk.Frame(tiles, bg="#" + col[0] if col else UI["card"], padx=8, pady=4,
                            highlightthickness=1, highlightbackground=UI["border"])
            cell.grid(row=i // per_row, column=i % per_row, sticky="nsew", padx=3, pady=2)
            tiles.columnconfigure(i % per_row, weight=1)
            tk.Label(cell, text=str(LABEL.get(v, v)) if col else str(v), bg=cell["bg"], fg=("#" + col[1]) if col else UI["ink"],
                     font=("Segoe UI", 11, "bold")).pack(anchor="w")
            tk.Label(cell, text=k, bg=cell["bg"], fg=UI["muted"], font=("Segoe UI", 7)).pack(anchor="w")
        when_v.set("Health data: %s   •   GREY = unknown / manual check required (never shown as healthy)" % d["summary"]["Health data"])

    def on_sel(_e=None):
        sel = fw_t.selection()
        if not sel or st["dash"] is None:
            return
        r = st["dash"]["rows"][int(sel[0][2:])]
        det_v.set("%s  —  Analysis: %s [%s]   •   Monitoring: %s [%s]   •   Log Collection: %s [%s]   •   Overall: %s" % (
            r["name"], LABEL[r["analysis"]], r["analysis_why"], LABEL[r["monitoring"]], r["monitoring_why"], LABEL[r["log"]], r["log_why"],
            LABEL[r["overall"]]))
    fw_t.bind("<<TreeviewSelect>>", on_sel)

    def import_text():
        win = tk.Toplevel(api["root"])
        win.title("Import AlgoSec CLI / UI output")
        win.geometry("%dx%d" % (px(900), px(620)))
        tk.Label(win, text="Paste the text of the read-only AlgoSec CLI / UI screens you check today: service status list, "
                           "server facts (version, hotfix, licence, expiries, issue counts) and the device table "
                           "(Name, Host, Device Type, Analysis, Monitoring, Log Collection, Remarks). Nothing is sent anywhere.",
                 wraplength=px(860), justify="left").pack(fill="x", padx=10, pady=6)
        tx = tk.Text(win, wrap="none", font=("Consolas", 9))
        tx.pack(fill="both", expand=True, padx=10)
        res_v = tk.StringVar(value="")
        tk.Label(win, textvariable=res_v, justify="left", anchor="w", wraplength=px(860), fg=UI["primary"]).pack(fill="x", padx=10, pady=4)
        state = {"chk": None}

        def load_file():
            p = api["ask_open"]([("Text", "*.txt *.log *.csv"), ("All files", "*.*")])
            if p:
                with open(p, "r", encoding="utf-8", errors="replace") as f:
                    tx.delete("1.0", "end")
                    tx.insert("1.0", f.read())

        def preview():
            ck = check_from_text(tx.get("1.0", "end"), api["user"]())
            state["chk"] = ck
            sv = ck["services"].values()
            res_v.set("Preview: %d service(s) recognised (%d OK, %d failed, %d other), %d server field(s), %d device(s) in the device table, "
                      "%d line(s) not understood%s." % (len(ck["services"]), sum(1 for x in sv if x["status"] == GREEN),
                                                        sum(1 for x in sv if x["status"] == RED), sum(1 for x in sv if x["status"] in (GREY, YELLOW)),
                                                        len(ck["server"]), len(ck["devices"]), len(ck["unparsed"]),
                                                        (" (first: %s)" % ck["unparsed"][0][:80]) if ck["unparsed"] else ""))
            save_b.configure(state="normal" if (ck["services"] or ck["devices"] or ck["server"]) else "disabled")

        def save():
            if state["chk"] is None:
                return
            if not messagebox.askyesno("Save health check", "Save this import as the current AlgoSec health check (%s)?" % _ts(), parent=win):
                return
            store().add_check(state["chk"])
            win.destroy()
            fill()
            api["toast"]("Health check saved", "Imported %d service(s), %d device(s)." % (len(state["chk"]["services"]), len(state["chk"]["devices"])), "ok")
        bb = tk.Frame(win)
        bb.pack(fill="x", padx=10, pady=8)
        ttk.Button(bb, text="Load from file…", command=load_file).pack(side="left")
        ttk.Button(bb, text="Preview", style="DXC.TButton", command=preview).pack(side="left", padx=6)
        save_b = ttk.Button(bb, text="Save as current health check", command=save, state="disabled")
        save_b.pack(side="left")
        ttk.Button(bb, text="Close", command=win.destroy).pack(side="right")

    def import_wb():
        p = api["ask_open"]([("Excel workbook", "*.xlsx")])
        if not p:
            return
        try:
            wb = import_checklist_workbook(p)
        except Exception as e:
            messagebox.showerror("Checklist workbook", "Could not read the workbook: %s" % e)
            return
        ck = check_from_workbook(wb, api["user"]())
        s = store()
        if not messagebox.askyesno("Import checklist workbook",
                                   "Workbook dated %s: %d service(s), %d server field(s), %d device row(s), %d issue(s).\n\n"
                                   "The values are stored as recorded on that date; older than 24 h they are shown as history "
                                   "(GREY 'not current'), never as today's health. New issues are added to the issue register. Import?"
                                   % (wb.get("date") or "?", len(ck["services"]), len(ck["server"]), len(ck["devices"]), len(wb["issues"]))):
            return
        s.add_check(ck)
        n = s.merge_issues(wb["issues"])
        fill()
        api["toast"]("Checklist imported", "%d new issue(s) added to the register." % n, "ok")

    def edit_issue(existing=None):
        win = tk.Toplevel(api["root"])
        win.title("Issue / vendor case")
        frm = tk.Frame(win, padx=12, pady=10)
        frm.pack(fill="both", expand=True)
        fields = [("description", "Issue description"), ("reference", "SMAX-SR & algosec-TAC No"), ("from", "Issue from date"),
                  ("resolved", "Issue resolved date"), ("affected", "Affected Firewall"), ("severity", "Severity"), ("owner", "Owner"),
                  ("action", "Action Required")]
        vs = {}
        for i, (k, lab) in enumerate(fields):
            tk.Label(frm, text=lab, anchor="w").grid(row=i, column=0, sticky="w", pady=2)
            v = tk.StringVar(value=(existing or {}).get(k, ""))
            ttk.Entry(frm, textvariable=v, width=70).grid(row=i, column=1, sticky="ew", pady=2)
            vs[k] = v
        tk.Label(frm, text="Details & RCA", anchor="w").grid(row=len(fields), column=0, sticky="nw")
        rca = tk.Text(frm, height=6, width=70, wrap="word")
        rca.grid(row=len(fields), column=1, sticky="ew")
        rca.insert("1.0", (existing or {}).get("rca", ""))

        def save():
            if not vs["description"].get().strip():
                messagebox.showwarning("Issue", "An issue description is required.", parent=win)
                return
            it = new_issue(vs["description"].get().strip(), vs["reference"].get().strip(), vs["from"].get().strip(),
                           vs["resolved"].get().strip(), rca.get("1.0", "end").strip(), vs["affected"].get().strip(),
                           vs["severity"].get().strip(), vs["owner"].get().strip(), vs["action"].get().strip(),
                           source="entered by %s" % (api["user"]() or "operator"))
            if existing:
                it["id"] = existing["id"]
            store().upsert_issue(it)
            win.destroy()
            fill()
        ttk.Button(frm, text="Save issue", style="DXC.TButton", command=save).grid(row=len(fields) + 1, column=1, sticky="e", pady=8)

    def edit_selected():
        sel = is_t.selection()
        if not sel:
            return edit_issue(None)
        it = next((x for x in store().data["issues"] if x["id"] == sel[0]), None)
        edit_issue(it)

    def export():
        d = st["dash"] or build_dashboard(store(), api["inventory"]())
        s = d["summary"]
        if not messagebox.askyesno("Export AlgoSec Health Check Report", "Preview:\n\n%s\n\nExport the bank-ready workbook?" % "\n".join(
                "%s: %s" % (k, LABEL.get(v, v)) for k, v in s.items())):
            return
        p = api["save_path"]("AlgoSec_Health_Check_Report_%s.xlsx" % _now().strftime("%d-%m-%Y_%H%M"))
        if not p:
            return
        write_health_report(d, store(), p, api["user"]())
        api["toast"]("Health report saved", os.path.basename(p), "ok")
        api["open_path"](p)
    ttk.Button(bar, text="Import CLI / UI output…", style="DXC.TButton", command=import_text).pack(side="left")
    ttk.Button(bar, text="Import checklist workbook…", command=import_wb).pack(side="left", padx=6)
    ttk.Button(bar, text="Refresh", command=fill).pack(side="left")
    ttk.Button(bar, text="Add / edit issue…", command=edit_selected).pack(side="left", padx=6)
    ttk.Button(bar, text="Export Health Check Report…", style="DXC.TButton", command=export).pack(side="right")
    tk.Label(top, textvariable=when_v, bg="#FFFFFF", fg=UI["muted"], font=("Segoe UI", 8)).pack(anchor="w", pady=(4, 0))
    page.bind("<Map>", lambda _e: fill(), add="+")
    fill()
    return {"refresh": fill, "state": st}


# ------------------------------------------------------------------ self-test
SAMPLE_CLI = """AlgoSec services
crond                OK
iptables             OK
httpd (pid 2231) is running...
postgresql: running
activemq             OK
syslog-ng            OK
keycloak             FAILED
traffic-simulation   DOWN
watchdog             Warning
elasticsearch        OK
● kibana.service - Kibana
   Active: active (running) since Tue 2026-12-01 08:00:00 IST
● logstash.service - logstash
   Active: inactive (dead)
some banner text the parser does not know

Host Name: fmatap-sim01
Current Hotfix Version: Version A33.20.120-b12 (64 bit)
Latest Hotfix Version: Version A33.20.180.50
Firewall usage License: 17 (of 17)
License Expiration date: %(lic)s
Password Expiry: %(pwd)s
Analysis Issues: 1
Log Collection Issues: 0
Monitoring Issues: 2
Not-Placed: 0

Name | Host | Device Type | Analysis | Monitoring | Log Collection | Remarks - Action Taken
SIM-DC-CORE | 10.0.0.1 | Palo Alto | OK | OK | OK |
SIM-DR-CORE | 10.0.0.2 | Palo Alto | OK | Failed | OK | TAC case 9001 raised
SIM-DR-INT | 10.0.0.3 | Check Point | Failed | OK | Failed | logs missing after hotfix
SIM-DR-EXT | 10.0.0.4 | Fortinet | OK | OK | - |
"""


def run_selftest(core_mod=None):
    import shutil
    import tempfile
    if core_mod is not None:
        set_core(core_mod)
    if _CORE["mod"] is None:
        c = _sibling("policypulse") or _sibling("fwaudit_233")
        if c is None:
            print("core not found")
            return False
        set_core(c)
    C = core()
    results = []

    def check(label, cond, detail=""):
        results.append((label, bool(cond)))
        print("%s %s%s" % ("PASS" if cond else "FAIL", label, ("  -> %s" % (str(detail)[:400],)) if (detail and not cond) else ""))

    tmp = tempfile.mkdtemp(prefix="fwaudit_health_test_")
    try:
        now = datetime.datetime(2026, 12, 2, 10, 0, 0)
        sm = dict((w, status_of(w)[0]) for w in ("OK", "OK(Auto)", "running", "active (running)", "not running", "inactive (dead)",
                                                  "FAILED", "Down", "Warning", "degraded", "", "-", "unknown", "something odd"))
        check("STATUS words: OK / running / active -> GREEN; not running / inactive / failed / down -> RED; warning / degraded -> YELLOW; "
              "empty / unknown / unrecognised -> GREY (never GREEN)",
              [sm[k] for k in ("OK", "OK(Auto)", "running", "active (running)")] == [GREEN] * 4
              and [sm[k] for k in ("not running", "inactive (dead)", "FAILED", "Down")] == [RED] * 4
              and [sm[k] for k in ("Warning", "degraded")] == [YELLOW] * 2
              and [sm[k] for k in ("", "-", "unknown", "something odd")] == [GREY] * 4, sm)
        text = SAMPLE_CLI % {"lic": "2031-12-26", "pwd": "2026-12-20"}
        ck = check_from_text(text, "tester", at=now - datetime.timedelta(hours=1))
        sv = ck["services"]
        check("CLI import: service columns, 'is running', 'name: status' and systemd blocks parsed (all 12 services of the sample)",
              len(sv) == 12 and sv["httpd"]["status"] == GREEN and sv["postgresql"]["status"] == GREEN and sv["kibana"]["status"] == GREEN
              and sv["logstash"]["status"] == RED and sv["keycloak"]["status"] == RED and sv["trafficsimulation"]["status"] == RED
              and sv["watchdog"]["status"] == YELLOW, dict((k, v["status"]) for k, v in sv.items()))
        check("CLI import: lines not understood are listed (never silently treated as OK)", any("banner" in u for u in ck["unparsed"]), ck["unparsed"])
        check("CLI import: server facts read with the checklist's field names", ck["server"].get("Host Name") == "fmatap-sim01"
              and ck["server"].get("Monitoring Issues") == "2" and ck["server"].get("Firewall usage License") == "17 (of 17)", ck["server"])
        dv = dict((d["name"], d) for d in ck["devices"])
        check("CLI import: device table (Analysis / Monitoring / Log Collection) parsed; '-' -> GREY",
              len(dv) == 4 and dv["SIM-DC-CORE"]["analysis"] == GREEN and dv["SIM-DR-CORE"]["monitoring"] == RED
              and dv["SIM-DR-INT"]["analysis"] == RED and dv["SIM-DR-INT"]["log"] == RED and dv["SIM-DR-EXT"]["log"] == GREY, dv)
        st = HealthStore(os.path.join(tmp, STORE_FILE))
        st.add_check(ck)
        inv = [{"display": "SIM-DC-CORE", "ip": "10.0.0.1", "brand": "Palo Alto", "last_report": "2026-12-02 06:00:00"},
               {"display": "SIM-DR-CORE", "ip": "10.0.0.2", "brand": "Palo Alto", "last_report": "2026-12-02 05:00:00"},
               {"display": "SIM-DR-INT", "ip": "10.0.0.3", "brand": "Check Point", "last_report": ""},
               {"display": "SIM-DR-EXT", "ip": "10.0.0.4", "brand": "Fortinet", "last_report": ""},
               {"display": "SIM-NEW-FW", "ip": "10.0.0.9", "brand": "Fortinet", "last_report": "2026-11-27 06:00:00"}]
        d = build_dashboard(st, inv, now=now)
        rw = dict((r["name"], r) for r in d["rows"])
        check("DASHBOARD: Analysis GREEN / RED, Monitoring GREEN / RED, Log Collection GREEN / RED from the import; overall = worst",
              rw["SIM-DC-CORE"]["overall"] == GREEN and rw["SIM-DR-CORE"]["monitoring"] == RED and rw["SIM-DR-CORE"]["overall"] == RED
              and rw["SIM-DR-INT"]["analysis"] == RED and rw["SIM-DR-INT"]["log"] == RED, rw)
        check("DASHBOARD: an unknown part keeps the firewall GREY overall (SIM-DR-EXT log '-' -> GREY, not GREEN)",
              rw["SIM-DR-EXT"]["log"] == GREY and rw["SIM-DR-EXT"]["overall"] == GREY)
        check("DASHBOARD: firewall in the AlgoSec inventory but not in the import -> Monitoring / Log GREY 'not in the imported health "
              "check'; Analysis DERIVED from the last completed analysis (5 days old -> RED, labelled derived)",
              rw["SIM-NEW-FW"]["monitoring"] == GREY and rw["SIM-NEW-FW"]["log"] == GREY and rw["SIM-NEW-FW"]["analysis"] == RED
              and "derived from AlgoSec API" in rw["SIM-NEW-FW"]["analysis_why"], rw["SIM-NEW-FW"])
        svd = dict((s["name"], s) for s in d["services"])
        check("SERVICES: checklist services missing from the import -> GREY 'MANUAL CHECK REQUIRED' (e.g. chronyd, ABF); failure -> RED",
              svd["chronyd"]["status"] == GREY and "MANUAL CHECK REQUIRED" in svd["chronyd"]["detail"] and svd["ABF"]["status"] == GREY
              and svd["keycloak"]["status"] == RED and len(d["services"]) >= 34)
        srv = dict((r["field"], r) for r in d["server"])
        check("SERVER: password expiry in 18 days -> YELLOW warning; licence 2031 -> GREEN; newer hotfix available -> YELLOW; "
              "Monitoring Issues 2 -> RED; licence 17 of 17 -> YELLOW (fully used)",
              srv["Password Expiry"]["status"] == YELLOW and srv["License Expiration date"]["status"] == GREEN
              and srv["Latest Hotfix Version"]["status"] == YELLOW and srv["Monitoring Issues"]["status"] == RED
              and srv["Firewall usage License"]["status"] == YELLOW and d["server_status"] == RED, dict((k, v["status"]) for k, v in srv.items()))
        ck2 = check_from_text(SAMPLE_CLI % {"lic": "2026-11-30", "pwd": "2027-06-01"}, "tester", at=now)
        st2 = HealthStore(os.path.join(tmp, "s2.json"))
        st2.add_check(ck2)
        d2 = build_dashboard(st2, None, now=now)
        check("SERVER: licence expired -> RED 'EXPIRED'", [r for r in d2["server"] if r["field"] == "License Expiration date"][0]["status"] == RED)
        d_old = build_dashboard(st, inv, now=now + datetime.timedelta(days=3))
        ro = dict((r["name"], r) for r in d_old["rows"])
        check("STALE: an import older than 24 h is history - firewall statuses and services shown GREY 'not current' (never GREEN), "
              "'NOT CURRENT' in the summary", ro["SIM-DC-CORE"]["monitoring"] == GREY and "not current" in ro["SIM-DC-CORE"]["monitoring_why"]
              and all(s["status"] == GREY for s in d_old["services"]) and "NOT CURRENT" in d_old["summary"]["Health data"])
        # checklist workbook (the team's 3-sheet format)
        bk = C.Book()
        s1 = bk.sheet("Sheet1")
        rows1 = [("Date", datetime.datetime(2026, 12, 2)), ("Server IP", "10.0.0.100"), ("Host Name", "fmatap-sim01"), ("Device Setup", "HA/DR"),
                 ("Current Hotfix Version", "Version A33.20.120-b12 (64 bit)"), ("Latest Hotfix Version", "Version A33.20.180.50"),
                 ("Firewall usage License", "17 (of 17)"), ("License Expiration date", datetime.datetime(2031, 12, 26)),
                 ("Issues", "No. of Devices"), ("Analysis Issues", 0), ("Log Collection Issues", 0), ("Monitoring Issues", 0), ("Not-Placed", 0),
                 ("Services", "Status")] + [(n, "OK") for n in CHECKLIST_SERVICES[:-1]] + [("Backup", "Status"), ("", "OK(Auto)")]
        for i, (a, b) in enumerate(rows1, 1):
            s1.raw(i, 2, a)
            s1.raw(i, 3, b)
        s1.raw(1, 4, "User Expiry(AFRAFFID)")
        s1.raw(1, 5, "Password Expiry")
        s1.raw(2, 4, datetime.datetime(2027, 6, 30))
        s1.raw(2, 5, datetime.datetime(2027, 1, 25))
        s2 = bk.sheet("Sheet2")
        for j, h in enumerate(["Name", "Host", "Device Type", "Ananlysis", "Monitoring", "Log Collection", "Remarks - Action Taken"], 1):
            s2.raw(1, j, h)
        s3 = bk.sheet("Sheet3")
        for j, h in enumerate(ISSUE_COLUMNS, 1):
            s3.raw(1, j, h)
        for i, r in enumerate([("Traffic-simulation service was showing DOWN in CLI", "Case: 201440", datetime.datetime(2026, 1, 31),
                                datetime.datetime(2026, 2, 20), "Restarted Traffic-simulation services"),
                               ("Auto Backup Failure", "Case: 412071, Case: 207525", datetime.datetime(2026, 4, 23), "",
                                "Connection timeout while attempting to establish SFTP channel"),
                               ("NDR HYD secondary device integration", "", datetime.datetime(2026, 5, 5), "", ""),
                               ("Checkpoint firewall log issue", "Case #187418", "25th Jun 2025", "",
                                "Severity is critical as algosec application is not of much use")], 2):
            for j, v in enumerate(r, 1):
                s3.raw(i, j, v)
        wp = os.path.join(tmp, "checklist.xlsx")
        bk.save(wp)
        wb = import_checklist_workbook(wp)
        check("WORKBOOK: Sheet1 server facts, user/password expiry, issue counts, 33 services + Backup read exactly as written",
              wb["server"].get("Host Name") == "fmatap-sim01" and wb["server"].get("Server IP") == "10.0.0.100"
              and wb["server"].get("Password Expiry") == "2027-01-25" and wb["server"].get("User Expiry (AFRAFFID)") == "2027-06-30"
              and len(wb["services"]) == 34 and wb["services"]["backup"]["raw"] == "OK(Auto)", (wb["server"], len(wb["services"])))
        iss = dict((i["description"][:20], i) for i in wb["issues"])
        check("WORKBOOK: Sheet3 issues -> Resolved (resolved date) / Pending vendor (case number, no resolved date) / Open; severity only "
              "when stated ('Severity is critical'); RCA text kept as written",
              iss["Traffic-simulation s"]["status"] == "Resolved" and iss["Auto Backup Failure"]["status"] == "Pending vendor"
              and iss["NDR HYD secondary de"]["status"] == "Open" and iss["Checkpoint firewall "]["severity"] == "Critical"
              and iss["Auto Backup Failure"]["severity"] == "" and "SFTP channel" in iss["Auto Backup Failure"]["rca"], iss)
        st3 = HealthStore(os.path.join(tmp, "s3.json"))
        st3.add_check(check_from_workbook(wb, "tester"))
        n1 = st3.merge_issues(wb["issues"])
        n2 = st3.merge_issues(wb["issues"])
        d3 = build_dashboard(st3, None, now=datetime.datetime(2026, 12, 2, 18, 0))
        check("WORKBOOK: today's checklist counts as current (services OK -> GREEN); importing the same issues twice adds nothing",
              all(s["status"] == GREEN for s in d3["services"][:34]) and n1 == 4 and n2 == 0, [s["status"] for s in d3["services"][:5]])
        d3o = build_dashboard(st3, None, now=datetime.datetime(2026, 12, 5, 9, 0))
        check("WORKBOOK: a checklist from an earlier day is NOT today's status ('OK' last recorded -> GREY not current)",
              all(s["status"] == GREY for s in d3o["services"]))
        st4 = HealthStore(os.path.join(tmp, "s4.json"))
        st4.add_check(check_from_text(SAMPLE_CLI % {"lic": "2031-12-26", "pwd": "2027-06-01"}, "tester", at=now - datetime.timedelta(hours=2)))
        st4.add_check(dict(check_from_workbook(wb, "tester"), at=_ts(now - datetime.timedelta(hours=1))))
        d4 = build_dashboard(st4, None, now=now)
        r4 = dict((r["name"], r) for r in d4["rows"])
        check("MERGE: a later checklist import WITHOUT device rows keeps the device statuses of the earlier CLI import; services come "
              "from the newer import; each part states its own time",
              len(r4) == 4 and r4["SIM-DR-CORE"]["monitoring"] == RED and all(s["status"] == GREEN for s in d4["services"][:34])
              and "Server & services: CURRENT" in d4["summary"]["Health data"] and "Firewall status: CURRENT" in d4["summary"]["Health data"],
              d4["summary"]["Health data"])
        check("ISSUES: open vendor issues / resolved counted from the register",
              d3["summary"]["Open vendor issues"] == 3 and d3["summary"]["Resolved issues"] == 1, d3["summary"])
        p = write_health_report(d, st, os.path.join(tmp, "health.xlsx"), "tester")
        xb = C.XlsxBook(p)
        names = xb.names()
        fw = xb.rows("Firewall Health Status")
        sv_rows = xb.rows("AlgoSec Services Status")
        xb.close()
        hi = next(i for i, r in enumerate(fw) if C.clean(r[0]) == "Name")
        hdr = [C.clean(x) for x in fw[hi]]
        check("EXCEL: 6 sheets (Executive Summary, Firewall Health Status, AlgoSec Server Health, AlgoSec Services Status, Open Issues "
              "and RCA, Historical Health Check); device columns keep the checklist's terms + Overall / Last Checked / Error / Source / Result",
              names == ["Executive Summary", "Firewall Health Status", "AlgoSec Server Health", "AlgoSec Services Status", "Open Issues and RCA",
                        "Historical Health Check"] and hdr[:7] == DEVICE_COLUMNS and "Data Source" in hdr and "Check Result" in hdr, (names, hdr))
        frow = dict((C.clean(r[0]), [C.clean(x) for x in r]) for r in fw[hi + 1:] if C.clean(r[0]))
        check("EXCEL: no guessed status exported as confirmed - unknown parts are GREY with the reason; derived Analysis says 'derived'",
              frow["SIM-NEW-FW"][4] == GREY and "derived from AlgoSec API" in frow["SIM-NEW-FW"][9] and frow["SIM-DR-EXT"][7] == GREY
              and any(C.clean(r[1]) == GREY for r in sv_rows[4:]), frow.get("SIM-NEW-FW"))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    failed = [l for l, ok in results if not ok]
    print("HEALTH CHECKUP SELFTEST %s (%d checks, %d failed)" % ("PASSED" if not failed else "FAILED", len(results), len(failed)))
    return not failed


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "selftest":
        sys.exit(0 if run_selftest() else 1)
    print("usage: python fwaudit_health.py selftest")
