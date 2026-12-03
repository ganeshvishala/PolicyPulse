"""
PolicyPulse - Phase 4 Automation Engine (fwaudit_auto.py)
==========================================================

Scheduled and on-demand analysis jobs, automated reports, alerts, reminders
and trend data.  Network-free: jobs that need AlgoSec call an adapter that the
GUI injects (it reuses the one shared, logged-in AlgoSec session).  The
password is never stored, so AlgoSec jobs only run while PolicyPulse is open
and connected; a due AlgoSec job waits for the connection instead of failing.

Safety (unchanged from the rest of PolicyPulse):
  * read-only - no job deletes, modifies or deploys rules or approves RFCs
  * every run is appended to history.jsonl and the review audit trail
  * missing data is reported as "not available", never as 0
  * AlgoSec jobs are serialised, rate-limited (minimum gap, daily cap,
    minimum interval) and never run continuously

Files (under <algosec data>/automation/):
  jobs.json      job configuration + last/next run state
  history.jsonl  append-only run history (status, metrics, report, alerts)
  alerts.json    alerts with de-duplication, acknowledgement, auto-resolve
  reports/<job>/ generated Excel reports

python fwaudit_auto.py selftest
"""
from __future__ import print_function

import collections
import copy
import datetime
import glob
import importlib.util
import json
import os
import re
import sys
import threading
import traceback

MODULE_VERSION = "1.0.0"
NA = "N/A"
WEEKDAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")

_CORE = {"mod": None}


def set_core(mod):
    _CORE["mod"] = mod


def core():
    if _CORE["mod"] is not None:
        return _CORE["mod"]
    here = os.path.dirname(os.path.abspath(__file__))
    for p in sorted((glob.glob(os.path.join(here, "policypulse*.py")) + glob.glob(os.path.join(here, "fwaudit*.py"))), key=os.path.getmtime, reverse=True):
        try:
            with open(p, "r", encoding="utf-8", errors="ignore") as f:
                txt = f.read()
        except OSError:
            continue
        if "\ndef run_audit(" in txt and "\ndef run_gui(" in txt:
            spec = importlib.util.spec_from_file_location("fwaudit_core_auto", p)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            _CORE["mod"] = mod
            return mod
    raise RuntimeError("fwaudit core not found next to %s" % __file__)


# ------------------------------------------------------------------ limits
LIMITS = {
    "min_algosec_gap_minutes": 60,       # between two scheduled AlgoSec jobs
    "max_algosec_runs_per_day": 6,       # scheduled AlgoSec job runs per calendar day
    "min_interval_hours": 1,             # interval schedules (local jobs)
    "min_algosec_interval_hours": 4,     # interval schedules (AlgoSec jobs)
    "retry_backoff_minutes": (15, 30, 60),
    "tick_seconds": 60,                  # scheduler check interval in the GUI
}


class NotConnected(Exception):
    """An AlgoSec job is due but no AlgoSec session is open."""


# --------------------------------------------------------------- job types
def _sched(kind, time_="07:00", weekday=0, hours=24):
    return {"kind": kind, "time": time_, "weekday": weekday, "hours": hours}


JOB_TYPES = collections.OrderedDict([
    ("sync", {"title": "Daily policy sync & change extraction", "algosec": True, "schedule": _sched("daily", "06:30"),
              "enabled": False, "options": {},
              "desc": "Takes a read-only snapshot of the selected firewalls from AlgoSec, extracts rule changes since the "
                      "previous snapshot and writes the Daily Firewall Review (same as 'Daily review' on AlgoSec Live)."}),
    ("zero_hit", {"title": "Daily zero-hit rule analysis", "algosec": False, "schedule": _sched("daily", "07:00"),
                  "enabled": False, "options": {},
                  "desc": "Enabled rules with 0 hits in the latest snapshot, per firewall. Firewalls without usage data "
                          "are reported as 'not available', never as 0."}),
    ("risky", {"title": "Daily risky-rule report", "algosec": False, "schedule": _sched("daily", "07:10"),
               "enabled": False, "options": {},
               "desc": "AlgoSec risky rules (from the latest AlgoSec Optimization runs) plus High-priority ANY / overly "
                       "permissive rules found by PolicyPulse. Alerts on newly appearing high-risk rules."}),
    ("optimization", {"title": "Weekly firewall optimization (AlgoSec)", "algosec": True, "schedule": _sched("weekly", "07:30", 0),
                      "enabled": False, "options": {},
                      "desc": "Retrieves AlgoSec's optimization analytics (unused, covered, redundant, risky, ...) for the "
                              "selected firewalls - the same as the AlgoSec Optimization page. Proposals go to the review queue."}),
    ("new_opps", {"title": "New optimization opportunities", "algosec": False, "schedule": _sched("weekly", "08:00", 0),
                  "enabled": False, "options": {},
                  "desc": "Runs the Advanced Analysis on stored data and reports findings that did not exist in the previous "
                          "run (the first run records a baseline)."}),
    ("dcdr", {"title": "Weekly DC/DR rule consistency", "algosec": False, "schedule": _sched("weekly", "08:15", 0),
              "enabled": False, "options": {},
              "desc": "Compares every DC/DR firewall pair: rules missing on one side and different ports for the same flow."}),
    ("rfc", {"title": "RFC implementation verification", "algosec": False, "schedule": _sched("daily", "08:30"),
             "enabled": False, "options": {"rfc_folder": ""},
             "desc": "Verifies the RFC port sheets in the RFC folder against the current policy (RFC Intelligence). "
                     "Alerts only when an RFC's status is new or gets worse. Never approves anything."}),
    ("changes", {"title": "Firewall policy change comparison", "algosec": False, "schedule": _sched("daily", "07:05"),
                 "enabled": False, "options": {},
                 "desc": "Compares the two latest stored snapshots of each firewall: added, removed and modified rules."}),
    ("reminders", {"title": "Pending review reminders", "algosec": False, "schedule": _sched("daily", "09:00"),
                   "enabled": True, "options": {"sla_days": 7},
                   "desc": "Optimization / tightening / analysis proposals still pending review; overdue after the SLA."}),
    ("stale", {"title": "Stale analysis / data alerts", "algosec": False, "schedule": _sched("interval", hours=6),
               "enabled": True, "options": {"max_snapshot_hours": 36, "max_optimization_days": 8},
               "desc": "Old or missing snapshots, missing usage data, old optimization runs and repeatedly failing jobs."}),
])


def _now():
    return datetime.datetime.now().replace(microsecond=0)


def _fmt(dt):
    return dt.strftime("%Y-%m-%d %H:%M:%S") if dt else ""


def _parse(s):
    if not s:
        return None
    if isinstance(s, datetime.datetime):
        return s
    for f in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            return datetime.datetime.strptime(str(s)[:19], f)
        except ValueError:
            continue
    return None


# ------------------------------------------------------------ scheduling
def describe_schedule(s):
    k = (s or {}).get("kind", "manual")
    if k == "daily":
        return "Daily %s" % s.get("time", "07:00")
    if k == "weekly":
        return "Weekly %s %s" % (WEEKDAYS[int(s.get("weekday", 0)) % 7], s.get("time", "07:00"))
    if k == "interval":
        return "Every %s h" % s.get("hours", 24)
    return "Manual only"


def validate_schedule(s, algosec=False):
    errs = []
    k = (s or {}).get("kind")
    if k not in ("daily", "weekly", "interval", "manual"):
        errs.append("Schedule must be daily, weekly, interval or manual.")
        return errs
    if k in ("daily", "weekly") and not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", str(s.get("time", ""))):
        errs.append("Time must be HH:MM (24 h).")
    if k == "weekly":
        try:
            if not 0 <= int(s.get("weekday")) <= 6:
                raise ValueError
        except (TypeError, ValueError):
            errs.append("Weekday must be Mon..Sun.")
    if k == "interval":
        lim = LIMITS["min_algosec_interval_hours"] if algosec else LIMITS["min_interval_hours"]
        try:
            h = float(s.get("hours"))
        except (TypeError, ValueError):
            h = 0
        if h < lim:
            errs.append("Interval must be at least %s hour(s)%s." % (lim, " for AlgoSec jobs (protects the AlgoSec API)" if algosec else ""))
    return errs


def next_after(s, t):
    """First scheduled time strictly after t (None for manual)."""
    k = (s or {}).get("kind", "manual")
    if k == "interval":
        return t + datetime.timedelta(hours=float(s.get("hours", 24)))
    if k not in ("daily", "weekly"):
        return None
    hh, mm = [int(x) for x in str(s.get("time", "07:00")).split(":")]
    cand = t.replace(hour=hh, minute=mm, second=0, microsecond=0)
    if k == "daily":
        return cand if cand > t else cand + datetime.timedelta(days=1)
    wd = int(s.get("weekday", 0)) % 7
    cand += datetime.timedelta(days=(wd - t.weekday()) % 7)
    return cand if cand > t else cand + datetime.timedelta(days=7)


# --------------------------------------------------------------- job store
class JobStore(object):
    def __init__(self, path):
        self.path = path
        self.lock = threading.RLock()
        self.data = {"version": 1, "jobs": {}}
        if path and os.path.isfile(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    d = json.load(f)
                if isinstance(d, dict) and isinstance(d.get("jobs"), dict):
                    self.data = d
            except (OSError, ValueError):
                pass
        for k, t in JOB_TYPES.items():
            j = self.data["jobs"].setdefault(k, {})
            j.setdefault("enabled", t["enabled"])
            j.setdefault("schedule", copy.deepcopy(t["schedule"]))
            j.setdefault("firewalls", [])
            opts = j.setdefault("options", {})
            for ok, ov in t["options"].items():
                opts.setdefault(ok, ov)
            j.setdefault("enabled_at", _fmt(_now()) if j["enabled"] else "")
            j.setdefault("state", {})

    def save(self):
        if not self.path:
            return
        with self.lock:
            os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.data, f, indent=2)
            os.replace(tmp, self.path)

    def job(self, key):
        with self.lock:
            j = copy.deepcopy(self.data["jobs"][key])
        j["key"] = key
        j.update(dict((k, JOB_TYPES[key][k]) for k in ("title", "algosec", "desc")))
        return j

    def keys(self):
        return list(JOB_TYPES)

    def configure(self, key, enabled=None, schedule=None, firewalls=None, options=None, now=None):
        now = now or _now()
        with self.lock:
            j = self.data["jobs"][key]
            if schedule is not None:
                errs = validate_schedule(schedule, JOB_TYPES[key]["algosec"])
                if errs:
                    raise ValueError(" ".join(errs))
                j["schedule"] = dict(schedule)
                j["enabled_at"] = _fmt(now)          # new schedule counts from now (no surprise immediate run)
            if enabled is not None:
                if enabled and not j["enabled"]:
                    j["enabled_at"] = _fmt(now)
                j["enabled"] = bool(enabled)
                if not enabled:
                    j["state"].pop("retry_at", None)
                    j["state"].pop("waiting", None)
            if firewalls is not None:
                j["firewalls"] = list(firewalls)
            if options is not None:
                j["options"].update(options)
        self.save()

    def set_state(self, key, **kw):
        with self.lock:
            st = self.data["jobs"][key]["state"]
            for k, v in kw.items():
                if v is None:
                    st.pop(k, None)
                else:
                    st[k] = v
        self.save()

    def next_run(self, key, now=None):
        j = self.data["jobs"][key]
        if not j["enabled"] or j["schedule"].get("kind") == "manual":
            return None
        st = j["state"]
        if st.get("retry_at"):
            return _parse(st["retry_at"])
        base = max([d for d in (_parse(st.get("last_scheduled")), _parse(j.get("enabled_at"))) if d] or [now or _now()])
        return next_after(j["schedule"], base)


# ------------------------------------------------------------ history/alerts
class History(object):
    """Append-only JSON lines."""

    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()

    def add(self, rec):
        with self.lock:
            os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, sort_keys=True, default=str) + "\n")

    def read(self, job=None, limit=None):
        out = []
        if not os.path.isfile(self.path):
            return out
        with open(self.path, "r", encoding="utf-8") as f:
            for line in f:
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                if job is None or r.get("job") == job:
                    out.append(r)
        out.reverse()
        return out[:limit] if limit else out


SEV_RANK = {"High": 0, "Medium": 1, "Low": 2, "Info": 3}


class AlertStore(object):
    def __init__(self, path):
        self.path = path
        self.lock = threading.RLock()
        self.data = {"version": 1, "alerts": []}
        if path and os.path.isfile(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    d = json.load(f)
                if isinstance(d, dict) and isinstance(d.get("alerts"), list):
                    self.data = d
            except (OSError, ValueError):
                pass

    def save(self):
        with self.lock:
            os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.data, f, indent=1)
            os.replace(tmp, self.path)

    def all(self):
        with self.lock:
            return copy.deepcopy(self.data["alerts"])

    def open_alerts(self):
        return [a for a in self.all() if a["status"] == "Open"]

    def publish(self, job, alerts, run_id, now=None, resolve_missing=True):
        """De-duplicate by key; alerts of this job no longer raised are auto-resolved."""
        now = _fmt(now or _now())
        new = 0
        with self.lock:
            by_key = dict((a["key"], a) for a in self.data["alerts"] if a["job"] == job and a["status"] in ("Open", "Acknowledged"))
            raised = set()
            for x in alerts:
                k = "%s|%s" % (job, x["key"])
                raised.add(k)
                a = by_key.get(k)
                if a:
                    a.update(last_seen=now, count=a.get("count", 1) + 1, detail=x.get("detail", a["detail"]),
                             severity=x.get("severity", a["severity"]), last_run=run_id)
                    continue
                self.data["alerts"].append({"id": "A%s%03d" % (re.sub(r"\D", "", now), len(self.data["alerts"]) % 1000),
                                            "key": k, "job": job, "severity": x.get("severity", "Info"), "title": x["title"],
                                            "detail": x.get("detail", ""), "firewall": x.get("firewall", ""), "first_seen": now,
                                            "last_seen": now, "count": 1, "status": "Open", "ack_by": "", "ack_at": "", "ack_note": "",
                                            "first_run": run_id, "last_run": run_id, "resolved_at": ""})
                new += 1
            if resolve_missing:
                for k, a in by_key.items():
                    if k not in raised:
                        a.update(status="Resolved", resolved_at=now, ack_note=(a.get("ack_note") or "") +
                                 (" " if a.get("ack_note") else "") + "Cleared automatically: no longer raised by run %s." % run_id)
            self.data["alerts"] = self.data["alerts"][-5000:]
        self.save()
        return new

    def acknowledge(self, ids, by, note=""):
        if not (by or "").strip():
            raise ValueError("A name is required to acknowledge alerts.")
        n = 0
        with self.lock:
            for a in self.data["alerts"]:
                if a["id"] in ids and a["status"] == "Open":
                    a.update(status="Acknowledged", ack_by=by, ack_at=_fmt(_now()), ack_note=note or "")
                    n += 1
        self.save()
        return n


# ---------------------------------------------------------------- reports
def _write_book(path, title, lines, sheets):
    """sheets: [(name, headers, rows, widths)]"""
    C = core()
    bk = C.Book()
    first = True
    for name, headers, rows, widths in sheets:
        ws = bk.sheet(name[:31])
        r0 = 1
        if first:
            C.title_block(ws, title, lines)
            r0 = 3 + len(lines)
            first = False
        C.table(ws, r0, headers, rows or [["(none)"] + [""] * (len(headers) - 1)], widths)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    bk.save(path)
    return path


def _report_path(ctx, key, now):
    pre = "SIMULATED_" if getattr(core(), "SIMULATED", False) else ""     # offline development mode (simulated AlgoSec)
    return os.path.join(ctx["reports_dir"], key, "%sPolicyPulse_%s_%s.xlsx" % (pre, key, now.strftime("%Y-%m-%d_%H%M%S")))


def _scope(job, index):
    fws = [f for f in (job.get("firewalls") or []) if f in index.firewalls] if job.get("firewalls") else list(index.firewalls)
    missing = [f for f in (job.get("firewalls") or []) if f not in index.firewalls]
    return fws, missing


def _index_note(index):
    ats = sorted(i["snapshot_at"] for i in index.firewalls.values() if i.get("snapshot_at"))
    return "Policy data: stored AlgoSec snapshots %s .. %s (%d firewall(s))" % (ats[0] if ats else "?", ats[-1] if ats else "?", len(index.firewalls))


def _need_index(ctx):
    idx = ctx["get_index"]()
    if not idx.firewalls:
        raise RuntimeError("No stored AlgoSec snapshots yet - enable the 'Daily policy sync' job or run Daily review on AlgoSec Live.")
    return idx


# ------------------------------------------------------------ job bodies
def job_sync(job, ctx, now):
    ad = ctx.get("algosec")
    if ad is None or not ad.connected():
        raise NotConnected()
    out = ad.sync(job.get("firewalls") or None, ctx.get("progress"))
    if ctx.get("on_snapshots_changed"):
        ctx["on_snapshots_changed"]()
    alerts, by_fw = [], {}
    for r in out.get("results") or []:
        dn = r["device"]["display"]
        df = r.get("diff")
        by_fw[dn] = {"rules": r["rules"], "added": len(df["added"]) if df else None, "removed": len(df["removed"]) if df else None,
                     "edited": len(df["edited"]) if df else None}
        if df and (df["added"] or df["removed"] or df["edited"]):
            alerts.append({"key": "changes|%s|%s" % (dn, out.get("date")), "severity": "Medium" if df["removed"] else "Info", "firewall": dn,
                           "title": "%s: %d added, %d removed, %d edited rule(s)" % (dn, len(df["added"]), len(df["removed"]), len(df["edited"])),
                           "detail": "Detected by the daily sync %s (change report: %s)." % (out.get("date"), r.get("change_report") or "-")})
    for d, e in out.get("errors") or []:
        alerts.append({"key": "syncfail|%s" % d["display"], "severity": "High", "firewall": d["display"],
                       "title": "%s: sync from AlgoSec failed" % d["display"], "detail": str(e)[:300]})
    tot = lambda k: sum(v[k] for v in by_fw.values() if v[k] is not None) if any(v[k] is not None for v in by_fw.values()) else None
    status = "Success" if not out.get("errors") else ("Partial" if out.get("results") else "Failed")
    return {"status": status, "report": out.get("review"),
            "summary": "%d firewall(s) synced, %d failed; changes: %s added, %s removed, %s edited" % (
                len(by_fw), len(out.get("errors") or []), tot("added") if tot("added") is not None else "baseline",
                tot("removed") if tot("removed") is not None else "-", tot("edited") if tot("edited") is not None else "-"),
            "metrics": {"synced": len(by_fw), "failed": len(out.get("errors") or []), "added": tot("added"), "removed": tot("removed"),
                        "edited": tot("edited"), "by_fw": by_fw},
            "alerts": alerts, "firewalls": sorted(by_fw)}


def job_zero_hit(job, ctx, now):
    idx = _need_index(ctx)
    fws, missing = _scope(job, idx)
    prev = (job["state"].get("last_metrics") or {}).get("by_fw") or {}
    rows, by_fw, alerts, cover = [], {}, [], []
    for fw in fws:
        info = idx.firewalls[fw]
        if not info["has_hits"]:
            by_fw[fw] = None
            alerts.append({"key": "nousage|%s" % fw, "severity": "Low", "firewall": fw, "title": "%s: no usage (hit count) data" % fw,
                           "detail": "Zero-hit analysis is not possible for this firewall - reported as not available, not as 0."})
            cover.append([fw, "Not available", NA, info["snapshot_at"]])
            continue
        z = [r for r in idx.rules if r["fw"] == fw and r["hits"] == 0 and r["enabled"] is True]
        by_fw[fw] = len(z)
        cover.append([fw, "Available", len(z), info["snapshot_at"]])
        for r in z:
            rows.append([fw, r["rule_num"], r["rule_id"], r["rule_name"], ", ".join(r["source"]), ", ".join(r["destination"]),
                         ", ".join(r["service"]), r["action"], r["last_hit"] or NA, r["zero_hit_evidence"] or "hit count = 0", r["snapshot_at"]])
        p = prev.get(fw)
        if p is not None and len(z) > p:
            alerts.append({"key": "zerorise|%s" % fw, "severity": "Medium", "firewall": fw,
                           "title": "%s: zero-hit rules rose from %d to %d" % (fw, p, len(z)),
                           "detail": "Compared with the previous zero-hit run (%s)." % job["state"].get("last_end", "?")})
    known = [v for v in by_fw.values() if v is not None]
    total = sum(known) if known else None
    path = _write_book(_report_path(ctx, "zero_hit", now), "Daily zero-hit rule analysis", [
        "Generated %s (automation, read-only). %s" % (_fmt(now), _index_note(idx)),
        "Usage data available for %d of %d firewall(s); firewalls without it are 'Not available', not 0." % (len(known), len(fws))], [
        ("Summary", ["Firewall", "Usage Data", "Zero-hit Enabled Rules", "Snapshot"], cover, [30, 14, 20, 22]),
        ("Zero-hit Rules", ["Firewall", "Rule No.", "Rule ID", "Rule Name", "Source", "Destination", "Service", "Action", "Last Hit",
                            "Evidence", "Snapshot"], rows, [24, 8, 16, 26, 30, 30, 20, 9, 14, 34, 20])])
    return {"status": "Success" if known else "No data", "report": path,
            "summary": ("%d zero-hit enabled rule(s) on %d firewall(s) with usage data" % (total, len(known))) if known
            else "No usage data for any firewall in scope",
            "metrics": {"total": total, "by_fw": by_fw, "with_usage": len(known), "scope_missing": missing},
            "alerts": alerts, "firewalls": fws}


def _opt_runs(ctx):
    return ctx["mods"]["I"].latest_runs(os.path.join(ctx["data_root"], "optimization", "runs"), "optimization")


def job_risky(job, ctx, now):
    A = ctx["mods"]["A"]
    idx = _need_index(ctx)
    fws, missing = _scope(job, idx)
    opt = _opt_runs(ctx)
    res, notes = A.run_analysis(idx, opt, ctx["snap_root"], fws)
    risk = res["Risk Analysis"]
    anyh = [f for f in res["Any / Overly Permissive"] if f["priority"] == "High"]
    seen = set(job["state"].get("last_keys") or [])
    keys, alerts, by_fw = [], [], collections.Counter()
    for f in risk + anyh:
        k = "%s|%s|%s" % (f["category"], f["firewall"], f["rule_id"])
        keys.append(k)
        by_fw[f["firewall"]] += 1
        if job["state"].get("last_keys") is not None and k not in seen and f["priority"] == "High":
            alerts.append({"key": "newrisk|" + k, "severity": "High", "firewall": f["firewall"],
                           "title": "%s: new high-risk rule %s %s" % (f["firewall"], f["rule_num"] or f["rule_id"], f["rule_name"]),
                           "detail": "%s - %s" % (f["category"], f["explanation"][:240])})
    if len(alerts) > 30:
        extra = len(alerts) - 25
        alerts = alerts[:25] + [{"key": "newrisk|more", "severity": "High", "title": "%d more new high-risk rules" % extra,
                                 "detail": "See the risky-rule report."}]
    for fw in notes["missing_algosec"]:
        alerts.append({"key": "noriskdata|%s" % fw, "severity": "Low", "firewall": fw,
                       "title": "%s: no AlgoSec risk data" % fw,
                       "detail": "Run the AlgoSec Optimization job/page for this firewall; AlgoSec risky rules are not available until then."})
    sub = collections.OrderedDict([("Risk Analysis", risk), ("Any / Overly Permissive", anyh)])
    path = _report_path(ctx, "risky", now)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    A.export_analysis(sub, notes, path, ctx.get("by", "scheduler"))
    risk_known = None if not notes["algosec_firewalls"] else len(risk)
    return {"status": "Success", "report": path,
            "summary": "%s AlgoSec risky rule(s), %d high-priority ANY/permissive rule(s), %d new" % (
                risk_known if risk_known is not None else "no AlgoSec risk data;", len(anyh), len([a for a in alerts if a["key"].startswith("newrisk")])),
            "metrics": {"risky_algosec": risk_known, "any_high": len(anyh), "by_fw": dict(by_fw), "scope_missing": missing},
            "alerts": alerts, "firewalls": fws, "state": {"last_keys": keys}}


def job_optimization(job, ctx, now):
    ad = ctx.get("algosec")
    if ad is None or not ad.connected():
        raise NotConnected()
    T = ctx["mods"]["T"]
    raw, findings, summaries = ad.optimize(job.get("firewalls") or None, ctx.get("progress"))
    path = _report_path(ctx, "optimization", now)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    T.write_optimization_custom(findings, summaries, path, ctx.get("by", "scheduler"))
    cats = collections.Counter(f["category"] for f in findings)
    na = [(s["firewall"], c) for s in summaries for c in s["not_available"]]
    alerts = [{"key": "optna|%s|%s" % (fw, c), "severity": "Low", "firewall": fw, "title": "%s: AlgoSec '%s' not available" % (fw, c),
               "detail": "AlgoSec did not return this optimization category (license/report/permission). It is reported as not available."}
              for fw, c in na[:40]]
    return {"status": "Success" if not na else "Partial", "report": path,
            "summary": "%d finding(s) on %d firewall(s); %d categor%s not available" % (len(findings), len(summaries), len(na), "y" if len(na) == 1 else "ies"),
            "metrics": {"findings": len(findings), "by_category": dict(cats),
                        "by_fw": dict(collections.Counter(f["firewall"] for f in findings)), "not_available": len(na)},
            "alerts": alerts, "firewalls": [s["firewall"] for s in summaries]}


def job_new_opps(job, ctx, now):
    A = ctx["mods"]["A"]
    idx = _need_index(ctx)
    fws, missing = _scope(job, idx)
    res, notes = A.run_analysis(idx, _opt_runs(ctx), ctx["snap_root"], fws)
    allf = [f for cat in res for f in res[cat]]
    key = lambda f: "%s|%s|%s|%s" % (f["category"], f["firewall"], f["rule_id"] or f.get("object", ""), f["fingerprint"])
    prev = job["state"].get("last_keys")
    keys = [key(f) for f in allf]
    if prev is None:
        new, gone = [], []
    else:
        ps = set(prev)
        new = [f for f in allf if key(f) not in ps]
        ks = set(keys)
        gone = [k for k in prev if k not in ks]
    alerts = []
    per = collections.Counter(f["firewall"] for f in new)
    for fw, n in per.items():
        alerts.append({"key": "newopp|%s|%s" % (fw, now.strftime("%Y-%m-%d")), "severity": "Medium", "firewall": fw,
                       "title": "%s: %d new optimization opportunit%s" % (fw, n, "y" if n == 1 else "ies"),
                       "detail": ", ".join(sorted(collections.Counter(f["category"] for f in new if f["firewall"] == fw)))})
    sub = collections.OrderedDict((cat, [f for f in new if f["category"] == cat]) for cat in res)
    path = _report_path(ctx, "new_opps", now)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    A.export_analysis(sub if prev is not None else res, notes, path, ctx.get("by", "scheduler"))
    return {"status": "Success", "report": path,
            "summary": ("Baseline recorded: %d finding(s)" % len(allf)) if prev is None else
            "%d new and %d resolved finding(s) since the previous run (%d in total)" % (len(new), len(gone), len(allf)),
            "metrics": {"total": len(allf), "new": None if prev is None else len(new), "resolved": None if prev is None else len(gone),
                        "by_fw": dict(per), "scope_missing": missing},
            "alerts": alerts, "firewalls": fws, "state": {"last_keys": keys}}


def job_dcdr(job, ctx, now):
    O = ctx["mods"]["O"]
    idx = _need_index(ctx)
    fws, missing = _scope(job, idx)
    sel = set(fws)
    pairs = [p for p in O.pair_firewalls(idx) if p[0] in sel or p[1] in sel]
    if not pairs:
        return {"status": "No data", "report": None, "summary": "No DC/DR firewall pairs found in scope",
                "metrics": {"pairs": 0, "differences": None, "by_pair": {}},
                "alerts": [{"key": "nopairs", "severity": "Low", "title": "No DC/DR pairs found",
                            "detail": "Pairs come from tab mappings or groups/names like DC_Core / DR_Core."}], "firewalls": fws}
    dl, by_pair, alerts = [], {}, []
    for dc, dr, base in pairs:
        d = O.dcdr_compare(idx, dc, dr)
        dl.append(d)
        miss = [r for r in d["rows"] if r["Status"].startswith("Missing")]
        ports = [r for r in d["rows"] if r["Status"] == "Different ports for the same flow"]
        by_pair["%s vs %s" % (dc, dr)] = len(miss) + len(ports)
        if miss or ports:
            alerts.append({"key": "dcdr|%s|%s" % (dc, dr), "severity": "Medium", "firewall": "%s / %s" % (dc, dr),
                           "title": "%s vs %s: %d rule(s) missing on one side, %d with different ports" % (dc, dr, len(miss), len(ports)),
                           "detail": "; ".join("%s %s (%s)" % (r["Firewall"], r["Rule Name"], r["Status"]) for r in (miss + ports)[:8])})
    path = _report_path(ctx, "dcdr", now)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    O.export_xfw(None, dl, path, ctx.get("by", "scheduler"))
    tot = sum(by_pair.values())
    return {"status": "Success", "report": path, "summary": "%d pair(s) compared, %d difference(s)" % (len(pairs), tot),
            "metrics": {"pairs": len(pairs), "differences": tot, "by_pair": by_pair}, "alerts": alerts, "firewalls": fws}


def job_rfc(job, ctx, now):
    O = ctx["mods"]["O"]
    folder = job["options"].get("rfc_folder") or ctx.get("rfc_folder") or ""
    if not folder or not os.path.isdir(folder):
        raise RuntimeError("RFC folder not set or not found (%s). Set it in the job options or on Run Audit." % (folder or "empty"))
    idx = _need_index(ctx)
    fws, missing = _scope(job, idx)
    sheets, problems = ctx["load_rfc_folder"](folder)
    if not sheets:
        raise RuntimeError("No RFC port sheets could be read from %s." % folder)
    v = O.verify_rfcs(sheets, idx, fws if job.get("firewalls") else None)
    rank = O._RANK
    prev = job["state"].get("last_rfc_status")
    cur = dict((r["RFC"], r["Status"]) for r in v["rfcs"])
    alerts = []
    if prev is not None:
        for rfc, st in cur.items():
            p = prev.get(rfc)
            if st == O.ST_OK:
                continue
            if p is None or rank.get(st, 9) > rank.get(p, 9):
                alerts.append({"key": "rfc|%s|%s" % (rfc, st), "severity": "High" if st in (O.ST_NONE, O.ST_FW) else "Medium",
                               "title": "%s: %s%s" % (rfc, st, "" if p is None else " (was %s)" % p),
                               "detail": "RFC verification against %s." % _index_note(idx)})
    path = _report_path(ctx, "rfc", now)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    O.export_rfc_report(v, path, ctx.get("by", "scheduler"), {"policy": "stored AlgoSec snapshots (automation)", "audit": None})
    c = collections.Counter(cur.values())
    return {"status": "Success", "report": path,
            "summary": "%d RFC(s): %d verified, %d not implemented, %d other; %d sheet problem(s)" % (
                len(cur), c.get(O.ST_OK, 0), c.get(O.ST_NONE, 0), len(cur) - c.get(O.ST_OK, 0) - c.get(O.ST_NONE, 0), len(problems)),
            "metrics": {"rfcs": len(cur), "verified": c.get(O.ST_OK, 0), "not_implemented": c.get(O.ST_NONE, 0),
                        "by_status": dict(c), "dcdr": len(v["dcdr"])},
            "alerts": alerts, "firewalls": fws, "state": {"last_rfc_status": cur}}


def job_changes(job, ctx, now):
    A = ctx["mods"]["A"]
    idx = _need_index(ctx)
    fws, missing = _scope(job, idx)
    summ, detail, alerts, by_fw = [], [], [], {}
    for fw in fws:
        dates = A.snapshot_dates_for(ctx["snap_root"], fw)
        if len(dates) < 2:
            summ.append([fw, dates[-1] if dates else "-", "-", NA, NA, NA, "Only one stored snapshot - nothing to compare yet"])
            by_fw[fw] = None
            continue
        c = A.compare_snapshots(ctx["snap_root"], fw, dates[-2], dates[-1])
        by_fw[fw] = {"added": c["added"], "removed": c["removed"], "modified": c["modified"]}
        summ.append([fw, c["from"], c["to"], c["added"], c["removed"], c["modified"], "%d -> %d rules" % (c["rules_before"], c["rules_after"])])
        for r in c["rows"]:
            detail.append([fw, c["from"], c["to"], r["Change"], r["Rule ID"], r["Rule No."], r["Rule Name"], r["Field"], r["Before"], r["After"]])
        if c["added"] or c["removed"] or c["modified"]:
            alerts.append({"key": "chg|%s|%s" % (fw, c["to"]), "severity": "Medium" if c["removed"] else "Info", "firewall": fw,
                           "title": "%s: +%d / -%d / ~%d rule(s) (%s -> %s)" % (fw, c["added"], c["removed"], c["modified"], c["from"], c["to"]),
                           "detail": "Policy change comparison of stored snapshots."})
    known = [v for v in by_fw.values() if v is not None]
    path = _write_book(_report_path(ctx, "changes", now), "Firewall policy change comparison", [
        "Generated %s (automation, read-only). Latest two stored snapshots per firewall." % _fmt(now)], [
        ("Summary", ["Firewall", "From", "To", "Added", "Removed", "Modified", "Note"], summ, [30, 12, 12, 9, 9, 9, 50]),
        ("Changes", ["Firewall", "From", "To", "Change", "Rule ID", "Rule No.", "Rule Name", "Field", "Before", "After"], detail,
         [24, 11, 11, 18, 16, 8, 26, 14, 40, 40])])
    tot = lambda k: sum(v[k] for v in known) if known else None
    return {"status": "Success" if known else "No data", "report": path,
            "summary": ("%d firewall(s) compared: +%d / -%d / ~%d" % (len(known), tot("added"), tot("removed"), tot("modified"))) if known
            else "Fewer than two snapshots for every firewall - nothing to compare yet",
            "metrics": {"compared": len(known), "added": tot("added"), "removed": tot("removed"), "modified": tot("modified"), "by_fw": by_fw},
            "alerts": alerts, "firewalls": fws}


def review_queue(ctx, now=None, sla_days=7):
    """All proposals awaiting review with their age - used by the reminders job and the GUI queue."""
    I = ctx["mods"]["I"]
    now = now or _now()
    try:
        with open(ctx["reviews_path"], "r", encoding="utf-8") as f:
            rv = json.load(f)
    except (OSError, ValueError):
        rv = {"items": {}}
    opt = _opt_runs(ctx)
    tight = I.latest_runs(os.path.join(ctx["data_root"], "tightening", "runs"), "tightening")
    rows = []
    for k, it in (rv.get("items") or {}).items():
        if it.get("status") != "Pending Review":
            continue
        p = k.split("|")
        rows.append({"Firewall": p[0], "Item": p[1] if len(p) > 1 else "", "Finding": p[2] if len(p) > 2 else "",
                     "Source": "Review store (reset to pending)", "Since": it.get("at", "")})
    for x in I._pending_unreviewed({}, tight, set(), rv):
        rows.append({"Firewall": x["Firewall Name"], "Item": x["Rule / Object"], "Finding": x["Finding"], "Source": "Rule tightening run",
                     "Since": (tight.get(x["Firewall Name"]) or {}).get("at", "")})
    for x in I._pending_unreviewed(opt, {}, set(), rv):
        rows.append({"Firewall": x["Firewall Name"], "Item": x["Rule / Object"], "Finding": x["Finding"], "Source": "AlgoSec optimization run",
                     "Since": (opt.get(x["Firewall Name"]) or {}).get("at", "")})
    for r in rows:
        d = _parse(r["Since"])
        r["Age (days)"] = round((now - d).total_seconds() / 86400.0, 1) if d else None
        r["Overdue"] = "Yes" if (r["Age (days)"] is not None and r["Age (days)"] > sla_days) else ("Unknown" if r["Age (days)"] is None else "No")
    rows.sort(key=lambda r: -(r["Age (days)"] or 0))
    return rows


def job_reminders(job, ctx, now):
    sla = float(job["options"].get("sla_days") or 7)
    rows = review_queue(ctx, now, sla)
    if job.get("firewalls"):
        rows = [r for r in rows if r["Firewall"] in set(job["firewalls"])]
    over = [r for r in rows if r["Overdue"] == "Yes"]
    alerts = []
    for fw, n in collections.Counter(r["Firewall"] for r in over).items():
        alerts.append({"key": "overdue|%s" % fw, "severity": "Medium", "firewall": fw,
                       "title": "%s: %d review item(s) overdue (> %g days)" % (fw, n, sla),
                       "detail": "Open AlgoSec Optimization / Rule Tightening / Advanced Analysis to approve, reject or defer."})
    pend = collections.Counter(r["Firewall"] for r in rows)
    for fw, n in pend.items():
        if fw not in set(r["Firewall"] for r in over):
            alerts.append({"key": "pending|%s" % fw, "severity": "Info", "firewall": fw, "title": "%s: %d item(s) pending review" % (fw, n),
                           "detail": "Within the %g-day review SLA." % sla})
    cols = ["Firewall", "Item", "Finding", "Source", "Since", "Age (days)", "Overdue"]
    path = _write_book(_report_path(ctx, "reminders", now), "Pending review reminders", [
        "Generated %s (automation). Review SLA: %g days. Decisions are made only by people on the review pages." % (_fmt(now), sla)], [
        ("Pending Reviews", cols, [[r[c] if r[c] is not None else NA for c in cols] for r in rows], [26, 20, 26, 26, 18, 10, 9])])
    return {"status": "Success", "report": path, "summary": "%d item(s) pending review, %d overdue" % (len(rows), len(over)),
            "metrics": {"pending": len(rows), "overdue": len(over), "by_fw": dict(pend)}, "alerts": alerts,
            "firewalls": sorted(pend)}


def job_stale(job, ctx, now):
    opts = job["options"]
    max_h = float(opts.get("max_snapshot_hours") or 36)
    max_opt = float(opts.get("max_optimization_days") or 8)
    idx = ctx["get_index"]()
    rows, alerts = [], []
    if not idx.firewalls:
        alerts.append({"key": "nosnap", "severity": "High", "title": "No stored AlgoSec snapshots",
                       "detail": "All analysis is unavailable until a Daily review / sync job has run."})
    fws, missing = _scope(job, idx)
    for fw in missing:
        rows.append([fw, "Never synced", NA, "Selected in this job but no stored snapshot"])
        alerts.append({"key": "never|%s" % fw, "severity": "Low", "firewall": fw, "title": "%s: never synced" % fw,
                       "detail": "Selected for automation but no stored snapshot exists."})
    for fw in fws:
        info = idx.firewalls[fw]
        at = _parse(info["snapshot_at"])
        age = (now - at).total_seconds() / 3600.0 if at else None
        state = "Unknown age" if age is None else ("Stale" if age > max_h else "Fresh")
        rows.append([fw, state, NA if age is None else round(age, 1), "snapshot %s%s" % (info["snapshot_at"] or "?",
                                                                                 "" if info["has_hits"] else "; no usage data")])
        if age is None or age > max_h:
            alerts.append({"key": "stalesnap|%s" % fw, "severity": "Medium", "firewall": fw,
                           "title": "%s: snapshot is %s" % (fw, "of unknown age" if age is None else "%.1f days old" % (age / 24.0)),
                           "detail": "Older than %g h. Results based on it are flagged stale." % max_h})
    inv = ctx.get("inventory") or []
    for fw in sorted(set(inv) - set(idx.firewalls)):
        if not job.get("firewalls") or fw in job["firewalls"]:
            rows.append([fw, "Not synced", NA, "on AlgoSec, never synced to PolicyPulse"])
    for fw, run in sorted(_opt_runs(ctx).items()):
        if fw not in set(fws):
            continue
        at = _parse(run["at"])
        if at and (now - at).days >= max_opt:
            alerts.append({"key": "staleopt|%s" % fw, "severity": "Low", "firewall": fw,
                           "title": "%s: AlgoSec optimization data is %d days old" % (fw, (now - at).days),
                           "detail": "Older than %g days." % max_opt})
    for k in JOB_TYPES:
        st = (ctx.get("job_states") or {}).get(k) or {}
        if (st.get("fail_count") or 0) >= len(LIMITS["retry_backoff_minutes"]) + 1:
            alerts.append({"key": "jobfail|%s" % k, "severity": "High", "title": "Automation job '%s' keeps failing" % JOB_TYPES[k]["title"],
                           "detail": "%d failed run(s) in a row. Last error: %s" % (st["fail_count"], (st.get("last_error") or "")[:200])})
    path = _write_book(_report_path(ctx, "stale", now), "Stale analysis / data check", [
        "Generated %s. Snapshot limit %g h, optimization data limit %g days." % (_fmt(now), max_h, max_opt)], [
        ("Data Freshness", ["Firewall", "State", "Age (hours)", "Detail"], rows, [30, 14, 12, 70]),
        ("Alerts", ["Severity", "Title", "Detail"], [[a["severity"], a["title"], a["detail"]] for a in alerts], [10, 60, 80])])
    stale_n = sum(1 for a in alerts if a["key"].startswith("stalesnap"))
    return {"status": "Success", "report": path, "summary": "%d stale snapshot(s), %d alert(s)" % (stale_n, len(alerts)),
            "metrics": {"stale_snapshots": stale_n, "firewalls": len(fws), "alerts": len(alerts)}, "alerts": alerts, "firewalls": fws}


JOB_IMPL = {"sync": job_sync, "zero_hit": job_zero_hit, "risky": job_risky, "optimization": job_optimization,
            "new_opps": job_new_opps, "dcdr": job_dcdr, "rfc": job_rfc, "changes": job_changes,
            "reminders": job_reminders, "stale": job_stale}


# --------------------------------------------------------------- runner
class Engine(object):
    def __init__(self, folder):
        self.folder = folder
        self.store = JobStore(os.path.join(folder, "jobs.json"))
        self.history = History(os.path.join(folder, "history.jsonl"))
        self.alerts = AlertStore(os.path.join(folder, "alerts.json"))
        self.reports_dir = os.path.join(folder, "reports")
        self.running = None

    def _algosec_runs_today(self, now):
        d = now.strftime("%Y-%m-%d")
        return [r for r in self.history.read() if r.get("algosec") and r.get("trigger") != "manual" and str(r.get("start", "")).startswith(d)]

    def plan(self, now=None, connected=False):
        """[(key, action, reason)] for due jobs; action in run / wait / defer. Pure - no side effects."""
        now = now or _now()
        out = []
        runs = None
        for k in self.store.keys():
            nr = self.store.next_run(k, now)
            if nr is None or nr > now:
                continue
            if JOB_TYPES[k]["algosec"]:
                if not connected:
                    out.append((k, "wait", "Waiting for an AlgoSec connection (due %s)" % _fmt(nr)))
                    continue
                runs = runs if runs is not None else self._algosec_runs_today(now)
                last = max((_parse(r["start"]) for r in runs), default=None)
                if last and (now - last).total_seconds() < LIMITS["min_algosec_gap_minutes"] * 60:
                    out.append((k, "defer", "AlgoSec API protection: another AlgoSec job ran at %s" % _fmt(last)))
                    continue
                if len(runs) >= LIMITS["max_algosec_runs_per_day"]:
                    out.append((k, "defer", "AlgoSec API protection: daily limit of %d scheduled AlgoSec runs reached" % LIMITS["max_algosec_runs_per_day"]))
                    continue
            out.append((k, "run", "due %s" % _fmt(nr)))
        return out

    def note_plan(self, plan):
        for k, act, why in plan:
            if act in ("wait", "defer"):
                self.store.set_state(k, waiting=why)

    def run(self, key, ctx, trigger="scheduled", by="", now=None):
        now = now or _now()
        job = self.store.job(key)
        run_id = "%s-%s" % (key, now.strftime("%Y%m%d%H%M%S"))
        ctx = dict(ctx, reports_dir=self.reports_dir, by=by or "scheduler",
                   job_states=dict((k, self.store.job(k)["state"]) for k in self.store.keys()))
        rec = {"run_id": run_id, "job": key, "title": job["title"], "trigger": trigger, "by": by or "scheduler", "start": _fmt(now),
               "algosec": job["algosec"], "firewalls_selected": job.get("firewalls") or "all"}
        self.running = key
        try:
            res = JOB_IMPL[key](job, ctx, now)
        except NotConnected:
            self.running = None
            self.store.set_state(key, waiting="Waiting for an AlgoSec connection")
            return None
        except Exception as e:
            res = {"status": "Failed", "error": "%s: %s" % (type(e).__name__, str(e)[:500]), "summary": "Failed: %s" % str(e)[:200],
                   "metrics": {}, "alerts": [], "report": None, "trace": traceback.format_exc()[-1500:]}
        self.running = None
        end = _now()
        rec.update(end=_fmt(end), status=res["status"], summary=res.get("summary", ""), metrics=res.get("metrics", {}),
                   report=res.get("report"), error=res.get("error", ""), firewalls=res.get("firewalls", []),
                   alerts=len(res.get("alerts") or []))
        st = self.store.job(key)["state"]
        upd = {"last_start": rec["start"], "last_end": rec["end"], "last_status": rec["status"], "last_summary": rec["summary"],
               "last_report": rec["report"], "last_run_id": run_id, "waiting": None}
        if trigger != "manual":
            upd["last_scheduled"] = rec["start"]
        if res["status"] == "Failed":
            fc = (st.get("fail_count") or 0) + 1
            upd.update(fail_count=fc, last_error=res.get("error", ""))
            backoff = LIMITS["retry_backoff_minutes"]
            if fc <= len(backoff) and trigger != "manual":
                upd["retry_at"] = _fmt(end + datetime.timedelta(minutes=backoff[fc - 1]))
                rec["retry_at"] = upd["retry_at"]
            else:
                upd["retry_at"] = None
        else:
            upd.update(fail_count=0, last_error=None, retry_at=None, last_metrics=res.get("metrics", {}))
            for k2, v2 in (res.get("state") or {}).items():
                upd[k2] = v2
        self.store.set_state(key, **upd)
        if res["status"] != "Failed":
            rec["new_alerts"] = self.alerts.publish(key, res.get("alerts") or [], run_id, end)
        else:
            rec["new_alerts"] = self.alerts.publish(key, [{"key": "failed", "severity": "High" if (upd.get("fail_count") or 0) > 1 else "Medium",
                                                           "title": "Automation job '%s' failed" % job["title"], "detail": res.get("error", "")}],
                                                    run_id, end, resolve_missing=False)
        self.history.add(rec)
        if ctx.get("trail") is not None:
            ctx["trail"].add("automation_run", by or "scheduler", "", "", {"job": key, "run_id": run_id, "trigger": trigger,
                                                                         "status": rec["status"], "summary": rec["summary"],
                                                                         "report": rec["report"], "alerts": rec["alerts"]})
        return rec

    def retry_now(self, key):
        self.store.set_state(key, retry_at=_fmt(_now()))


# ---------------------------------------------------------------- trends
TREND_METRICS = collections.OrderedDict([
    ("Zero-hit enabled rules", ("zero_hit", "total")),
    ("AlgoSec risky rules", ("risky", "risky_algosec")),
    ("High-priority ANY / permissive rules", ("risky", "any_high")),
    ("Optimization findings (AlgoSec)", ("optimization", "findings")),
    ("Analysis findings (all categories)", ("new_opps", "total")),
    ("DC/DR differences", ("dcdr", "differences")),
    ("RFCs not implemented", ("rfc", "not_implemented")),
    ("RFCs verified", ("rfc", "verified")),
    ("Rule changes: added", ("changes", "added")),
    ("Rule changes: removed", ("changes", "removed")),
    ("Reviews pending", ("reminders", "pending")),
    ("Reviews overdue", ("reminders", "overdue")),
    ("Stale snapshots", ("stale", "stale_snapshots")),
])


def trend_series(history, label, firewall=None):
    """[(at, value)] from successful runs; runs without data are left out (gaps), never plotted as 0."""
    job, metric = TREND_METRICS[label]
    pts = []
    for r in reversed(history):
        if r.get("job") != job or r.get("status") not in ("Success", "Partial"):
            continue
        m = r.get("metrics") or {}
        if firewall:
            v = (m.get("by_fw") or {}).get(firewall)
            if isinstance(v, dict):
                v = v.get(metric)
        else:
            v = m.get(metric)
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            pts.append((r["start"], v))
    return pts


def trend_firewalls(history, label):
    job, _m = TREND_METRICS[label]
    out = set()
    for r in history:
        if r.get("job") == job:
            out |= set(((r.get("metrics") or {}).get("by_fw") or {}).keys())
    return sorted(out)


def export_history(engine, path, by=""):
    hist = engine.history.read()
    al = engine.alerts.all()
    return _write_book(path, "PolicyPulse Automation - run history & alerts", [
        "Exported %s by %s. Append-only history; all jobs are read-only analyses." % (_fmt(_now()), by or "operator")], [
        ("Run History", ["Run ID", "Job", "Trigger", "By", "Start", "End", "Status", "Summary", "Alerts", "Report", "Error"],
         [[r.get("run_id"), r.get("title"), r.get("trigger"), r.get("by"), r.get("start"), r.get("end"), r.get("status"), r.get("summary"),
           r.get("alerts"), r.get("report") or "", r.get("error") or ""] for r in hist], [26, 30, 10, 12, 18, 18, 9, 60, 7, 50, 40]),
        ("Alerts", ["ID", "Severity", "Status", "Job", "Firewall", "Title", "Detail", "First Seen", "Last Seen", "Count",
                    "Acknowledged By", "Acknowledged At", "Note"],
         [[a["id"], a["severity"], a["status"], a["job"], a["firewall"], a["title"], a["detail"], a["first_seen"], a["last_seen"], a["count"],
           a["ack_by"], a["ack_at"], a["ack_note"]] for a in al], [18, 9, 13, 12, 22, 50, 60, 18, 18, 6, 14, 18, 40])])


# --------------------------------------------------------------- selftest
def _load_sibling(name):
    p = os.path.join(os.path.dirname(os.path.abspath(__file__)), name + ".py")
    spec = importlib.util.spec_from_file_location(name + "_for_auto", p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    m.set_core(core())
    return m


def run_selftest():
    import shutil
    import tempfile
    C = core()
    I, A, O, T = (_load_sibling(n) for n in ("fwaudit_intel", "fwaudit_analysis", "fwaudit_ops", "fwaudit_tightening"))
    results = []

    def check(label, cond, detail=""):
        results.append((label, bool(cond)))
        print(("PASS " if cond else "FAIL ") + label + ("" if cond else "   -> %s" % (detail,)))

    tmp = tempfile.mkdtemp(prefix="fwaudit_auto_")
    try:
        root = os.path.join(tmp, "algosec_data")
        snap = os.path.join(root, "snapshots")
        now = datetime.datetime(2026, 11, 30, 10, 0, 0)

        def put(day, fw, s):
            os.makedirs(os.path.join(snap, day), exist_ok=True)
            with open(os.path.join(snap, day, fw + ".json"), "w", encoding="utf-8") as f:
                json.dump(s, f)
        dc1 = I._fake_snapshot("DC_Core", "Palo Alto", "DC_Core", 30, "2026-11-29")
        dc2 = I._fake_snapshot("DC_Core", "Palo Alto", "DC_Core", 32, "2026-11-30")
        dr = I._fake_snapshot("DR_Core", "Palo Alto", "DR_Core", 28, "2026-11-30")
        old = I._fake_snapshot("BR_FW", "Fortinet", "Branch", 10, "2026-11-20", with_hits=False, seed=3)
        put("2026-11-29", "DC_Core", dc1)
        put("2026-11-30", "DC_Core", dc2)
        put("2026-11-30", "DR_Core", dr)
        put("2026-11-20", "BR_FW", old)
        state = {"idx": None}

        def get_index():
            if state["idx"] is None:
                state["idx"] = I.RuleIndex.from_snapshots(snap, C.CONFIG)
            return state["idx"]

        class FakeAlgoSec(object):
            def __init__(self):
                self.up = False
                self.calls = []

            def connected(self):
                return self.up

            def sync(self, fws, progress=None):
                self.calls.append(("sync", fws))
                return {"date": "2026-11-30", "results": [{"device": {"display": "DC_Core"}, "rules": 32,
                                                           "diff": {"added": [1, 2], "removed": [], "edited": [3]}, "change_report": "x.xlsx"}],
                        "errors": [({"display": "DR_Core"}, "HTTP 500")], "review": None}

            def optimize(self, fws, progress=None):
                self.calls.append(("optimize", fws))
                return {}, [], [{"firewall": "DC_Core", "findings": 0, "by_category": {}, "rules_total": 32,
                                 "not_available": {"Risky Rules": "HTTP 404 (not licensed)"}}]
        fake = FakeAlgoSec()
        ctx = {"data_root": root, "snap_root": snap, "mods": {"I": I, "A": A, "O": O, "T": T}, "get_index": get_index,
               "algosec": fake, "reviews_path": os.path.join(tmp, "reviews.json"), "rfc_folder": "",
               "load_rfc_folder": lambda f: C.load_rfc_folder(f, C.CONFIG["rfc"]["filename_regex"], C.CONFIG["rfc"]),
               "trail": T.AuditTrail(os.path.join(root, "audit", "review_trail.jsonl")), "inventory": ["DC_Core", "DR_Core", "BR_FW", "NEW_FW"]}
        eng = Engine(os.path.join(root, "automation"))

        # ---- scheduling
        t = datetime.datetime(2026, 11, 30, 8, 0)
        check("daily schedule: later today, else tomorrow", next_after(_sched("daily", "09:00"), t) == datetime.datetime(2026, 11, 30, 9, 0)
              and next_after(_sched("daily", "07:00"), t) == datetime.datetime(2026, 12, 1, 7, 0))
        check("weekly schedule: next Monday", next_after(_sched("weekly", "07:30", 0), t) == datetime.datetime(2026, 12, 7, 7, 30)
              and next_after(_sched("weekly", "07:30", 2), t) == datetime.datetime(2026, 12, 2, 7, 30))
        check("interval schedule", next_after(_sched("interval", hours=6), t) == datetime.datetime(2026, 11, 30, 14, 0))
        check("AlgoSec interval below 4 h rejected (API protection)", validate_schedule(_sched("interval", hours=1), True)
              and not validate_schedule(_sched("interval", hours=1), False))
        check("bad time rejected", validate_schedule(_sched("daily", "25:00")))
        eng.store.configure("zero_hit", enabled=True, schedule=_sched("daily", "07:00"), now=datetime.datetime(2026, 11, 30, 9, 0))
        check("enabling after today's slot does not fire immediately",
              eng.store.next_run("zero_hit", now) == datetime.datetime(2026, 12, 1, 7, 0), eng.store.next_run("zero_hit", now))
        eng.store.configure("changes", enabled=True, schedule=_sched("daily", "07:05"), now=datetime.datetime(2026, 11, 26, 9, 0))
        p = eng.plan(now)
        check("missed runs while closed -> exactly one catch-up run", [x for x in p if x[0] == "changes"] == [("changes", "run", "due 2026-11-27 07:05:00")], p)
        check("disabled jobs are never due", not [x for x in p if x[0] in ("risky", "dcdr", "rfc")])

        # ---- AlgoSec gating
        eng.store.configure("sync", enabled=True, schedule=_sched("daily", "06:30"), now=datetime.datetime(2026, 11, 29, 12, 0))
        eng.store.configure("optimization", enabled=True, schedule=_sched("daily", "06:45"), now=datetime.datetime(2026, 11, 29, 12, 0))
        p = dict((k, a) for k, a, _w in eng.plan(now, connected=False))
        check("AlgoSec job waits for the connection instead of failing", p.get("sync") == "wait" and p.get("optimization") == "wait", p)
        r = eng.run("sync", ctx, now=now)
        check("not connected -> no run recorded, state 'waiting'", r is None and "Waiting" in eng.store.job("sync")["state"].get("waiting", ""))
        fake.up = True
        r = eng.run("sync", ctx, now=now)
        check("sync: partial when a firewall fails, alert raised", r["status"] == "Partial" and r["metrics"]["added"] == 2
              and any(a["title"].startswith("DR_Core: sync") and a["severity"] == "High" for a in eng.alerts.open_alerts()), r)
        p = dict((k, a) for k, a, _w in eng.plan(now + datetime.timedelta(minutes=10), connected=True))
        check("second AlgoSec job within the gap is deferred", p.get("optimization") == "defer", p)
        p = dict((k, a) for k, a, _w in eng.plan(now + datetime.timedelta(minutes=70), connected=True))
        check("after the gap it may run", p.get("optimization") == "run", p)

        # ---- local jobs
        r = eng.run("zero_hit", ctx, now=now)
        idx = get_index()
        exp_dc = sum(1 for x in idx.rules if x["fw"] == "DC_Core" and x["hits"] == 0 and x["enabled"] is True)
        check("zero-hit counts reconcile with the index", r["metrics"]["by_fw"]["DC_Core"] == exp_dc and r["metrics"]["total"] ==
              exp_dc + r["metrics"]["by_fw"]["DR_Core"], r["metrics"])
        check("firewall without usage data -> None (not 0) + alert", r["metrics"]["by_fw"]["BR_FW"] is None and
              any(a["key"] == "zero_hit|nousage|BR_FW" for a in eng.alerts.open_alerts()))
        check("report written", r["report"] and os.path.isfile(r["report"]))
        r = eng.run("changes", ctx, now=now)
        check("policy change comparison: added rules found", r["metrics"]["by_fw"]["DC_Core"]["added"] == 2 and r["metrics"]["by_fw"]["DR_Core"] is None, r["metrics"])
        r = eng.run("dcdr", ctx, now=now)
        check("DC/DR consistency: pair found, differences alerted", r["metrics"]["pairs"] == 1 and r["metrics"]["differences"] > 0
              and any(a["job"] == "dcdr" for a in eng.alerts.open_alerts()), r["metrics"])
        r = eng.run("stale", ctx, now=now)
        keys = set(a["key"] for a in eng.alerts.open_alerts())
        check("stale data: old snapshot flagged, fresh not", "stale|stalesnap|BR_FW" in keys and "stale|stalesnap|DC_Core" not in keys, keys)
        r1 = eng.run("new_opps", ctx, now=now)
        check("new opportunities: first run is a baseline (no alerts)", r1["metrics"]["new"] is None and r1["new_alerts"] == 0, r1)
        put("2026-11-30", "DR_Core", I._fake_snapshot("DR_Core", "Palo Alto", "DR_Core", 40, "2026-11-30"))
        state["idx"] = None
        r2 = eng.run("new_opps", ctx, now=now + datetime.timedelta(days=7))
        check("new opportunities: second run reports only new findings", r2["metrics"]["new"] and r2["metrics"]["new"] > 0
              and r2["metrics"]["new"] < r2["metrics"]["total"], r2["metrics"])
        r = eng.run("risky", ctx, now=now)
        check("risky report without AlgoSec risk data -> 'not available' (None)", r["metrics"]["risky_algosec"] is None and r["status"] == "Success", r["metrics"])

        # ---- reminders / review queue
        rv = {"items": {"DC_Core|R1|Unused Rules": {"status": "Pending Review", "at": "2026-11-01 10:00:00"},
                        "DC_Core|R2|Unused Rules": {"status": "Approved", "at": "2026-11-01 10:00:00"},
                        "DR_Core|R3|Unused Rules": {"status": "Pending Review", "at": "2026-11-29 10:00:00"}}}
        with open(ctx["reviews_path"], "w", encoding="utf-8") as f:
            json.dump(rv, f)
        r = eng.run("reminders", ctx, now=now)
        check("reminders: pending and overdue counted (approved excluded)", r["metrics"]["pending"] == 2 and r["metrics"]["overdue"] == 1, r["metrics"])
        check("overdue alert for DC_Core only", any(a["key"] == "reminders|overdue|DC_Core" for a in eng.alerts.open_alerts())
              and not any(a["key"] == "reminders|overdue|DR_Core" for a in eng.alerts.open_alerts()))

        # ---- alerts: dedupe / ack / auto-resolve
        n0 = len(eng.alerts.all())
        eng.run("reminders", ctx, now=now + datetime.timedelta(hours=1))
        a = [x for x in eng.alerts.all() if x["key"] == "reminders|overdue|DC_Core"][0]
        check("repeated alert de-duplicated (count increments)", a["count"] == 2 and len(eng.alerts.all()) == n0, (a["count"], len(eng.alerts.all()), n0))
        try:
            eng.alerts.acknowledge([a["id"]], "")
            ok = False
        except ValueError:
            ok = True
        check("acknowledge requires a name", ok)
        eng.alerts.acknowledge([a["id"]], "ganesh", "owner informed")
        rv["items"]["DC_Core|R1|Unused Rules"]["status"] = "Approved"
        with open(ctx["reviews_path"], "w", encoding="utf-8") as f:
            json.dump(rv, f)
        eng.run("reminders", ctx, now=now + datetime.timedelta(hours=2))
        a = [x for x in eng.alerts.all() if x["key"] == "reminders|overdue|DC_Core"][0]
        check("alert auto-resolved when the condition clears (ack kept)", a["status"] == "Resolved" and a["ack_by"] == "ganesh", a)

        # ---- failure / retry
        r = eng.run("rfc", ctx, now=now)
        st = eng.store.job("rfc")["state"]
        check("failure recorded with reason, retry scheduled with backoff", r["status"] == "Failed" and "RFC folder" in r["error"]
              and st["retry_at"] == _fmt(_parse(r["end"]) + datetime.timedelta(minutes=15)), (r, st))
        for i in range(3):
            eng.run("rfc", ctx, now=now)
        st = eng.store.job("rfc")["state"]
        check("after the retry budget no further automatic retry", st["fail_count"] == 4 and not st.get("retry_at"), st)
        eng.run("stale", ctx, now=now)
        check("repeatedly failing job raises a High alert", any(a["key"] == "stale|jobfail|rfc" and a["severity"] == "High" for a in eng.alerts.open_alerts()))
        rfc_dir = os.path.join(tmp, "rfc")
        os.makedirs(rfc_dir)
        C._sample(rfc_dir)
        eng.store.configure("rfc", options={"rfc_folder": rfc_dir})
        r = eng.run("rfc", ctx, now=now, trigger="manual", by="ganesh")
        check("RFC verification job runs; first run records statuses without alert flood", r["status"] == "Success" and r["metrics"]["rfcs"] > 0
              and r["new_alerts"] == 0 and eng.store.job("rfc")["state"]["fail_count"] == 0, r)
        check("job failure alert resolved after success", not any(a["key"] == "rfc|failed" for a in eng.alerts.open_alerts()))

        # ---- optimization (AlgoSec) + not-available categories
        r = eng.run("optimization", ctx, now=now + datetime.timedelta(hours=3))
        check("optimization job: AlgoSec 'not available' category reported, not hidden", r["status"] == "Partial"
              and r["metrics"]["not_available"] == 1, r)

        # ---- history, trends, audit trail, exports
        h = eng.history.read()
        check("append-only history has every run", len(h) >= 15 and all("status" in x for x in h), len(h))
        s = trend_series(h, "Zero-hit enabled rules")
        check("trend series from history", len(s) == 1 and s[0][1] == eng.history.read("zero_hit")[0]["metrics"]["total"], s)
        s = trend_series(h, "Zero-hit enabled rules", "BR_FW")
        check("trend: missing data is a gap, never 0", s == [], s)
        tr = ctx["trail"].read()
        check("audit trail records automation runs", sum(1 for x in tr if x["event"] == "automation_run") == len(h))
        px = export_history(eng, os.path.join(tmp, "hist.xlsx"), "selftest")
        check("history export", os.path.isfile(px))
        blob = open(eng.history.path, encoding="utf-8").read() + open(eng.alerts.path, encoding="utf-8").read()
        check("no secrets in automation files", "password" not in blob.lower() and "sessionid" not in blob.lower())
        check("read-only: no write calls to AlgoSec", all(c[0] in ("sync", "optimize") for c in fake.calls))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    failed = [l for l, ok in results if not ok]
    print("AUTOMATION SELFTEST %s (%d failed)" % ("PASSED" if not failed else "FAILED", len(failed)))
    return not failed


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "selftest":
        sys.exit(0 if run_selftest() else 1)
    print(__doc__)
