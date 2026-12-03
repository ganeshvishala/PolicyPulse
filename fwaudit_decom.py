#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
PolicyPulse - Online IP Decommission + firewall inventory synchronisation records.

Read-only. Nothing here talks to a firewall or to AlgoSec: it works on the PolicyPulse snapshots that the
AlgoSec connector already stored (Daily review / Sync All Firewalls) and on the AlgoSec device list.

1. Online IP Decommission
   For every submitted IP: every rule, on every synchronised firewall, whose Source and/or Destination
   contains the IP - as an exact address, inside a CIDR / range, or through an address object / group whose
   members AlgoSec returned. 'Any' is NOT a dependency (the IP is not configured there) and is only counted.
   Object names AlgoSec did not resolve are never guessed (not even from an IP inside the name): they are
   reported as unresolved, per firewall, so a 'not found' can be read correctly.

2. Firewall inventory store (algosec_data/inventory.json)
   One record per firewall, keyed by AlgoSec's own device id (falls back to the device tree name). A renamed
   firewall keeps its record (previous names kept). Every Sync All run is reconciled against the full AlgoSec
   device list: new / updated / renamed / failed / missing / duplicate-merged, with a sync history (log).
   Policy-data status per firewall: Inventory Synced - Policy Data Available / Not Available, Synchronization
   Failed, Policy Data Stale.

No firewall is changed, no rule removed, nothing committed: every result is advisory, for an approved RFC.

CLI:  python fwaudit_decom.py selftest
"""
from __future__ import print_function

import collections
import csv
import datetime
import glob
import importlib.util
import ipaddress
import json
import os
import re
import sys

MODULE_VERSION = "1.0.0"

LOC_SRC = "SOURCE"
LOC_DST = "DESTINATION"
LOC_BOTH = "SOURCE AND DESTINATION"
ACTION_TEXT = {
    LOC_SRC: ("IP DECOMMISSION REVIEW – Submitted IP{ip} is present in the Source configuration. Review and remove/replace the IP "
              "from the Source field of this firewall rule, subject to approved change validation."),
    LOC_DST: ("IP DECOMMISSION REVIEW – Submitted IP{ip} is present in the Destination configuration. Review and remove/replace the "
              "IP from the Destination field of this firewall rule, subject to approved change validation."),
    LOC_BOTH: ("IP DECOMMISSION REVIEW – Submitted IP{ip} is present in both Source and Destination configurations. Review both "
               "components and remove/replace the IP wherever applicable, subject to approved change validation."),
}
NOT_FOUND = "NO MATCHING FIREWALL RULE FOUND IN AVAILABLE SYNCHRONIZED DATA"
REPORT_COLUMNS = ["Firewall Name", "Rule Name", "Source", "Destination", "Service and Port", "Action Required"]
DETAIL_COLUMNS = ["Submitted IP", "Firewall Name", "Firewall IP", "Vendor", "Rule Name", "Rule ID", "Rule No.", "Rule Enabled",
                  "IP Match Location", "Source Match", "Destination Match", "Source", "Destination", "Service and Port",
                  "Action Required", "Policy Data Status", "Snapshot Taken"]

ST_OK = "Inventory Synced – Policy Data Available"
ST_NO_POLICY = "Inventory Synced – Policy Data Not Available"
ST_FAILED = "Synchronization Failed"
ST_STALE = "Policy Data Stale"
ST_OFFLINE = "Policy Data Available – not in the current AlgoSec inventory"
DEFAULTS = {"snapshot_max_age_hours": 24}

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
    spec = importlib.util.spec_from_file_location(name + "_decom", p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


_INTEL = {"mod": None}


def _non_firewall(snap):
    if _INTEL["mod"] is None:
        _INTEL["mod"] = _sibling("fwaudit_intel") or False
    m = _INTEL["mod"]
    return m.non_firewall_snapshot(snap) if m else ""


# ------------------------------------------------------------------ IP input
def parse_ip_input(text):
    """Submitted IPs (one per line, or separated by comma / semicolon / space). Single IPv4 / IPv6 addresses only.
    -> {"ips": [unique valid, in order], "invalid": [(token, reason)], "duplicates": [ip], "total": n tokens}"""
    toks = [t.strip().strip('"\'') for t in re.split(r"[\s,;]+", str(text or "")) if t.strip().strip('"\'')]
    ips, seen, dup, bad = [], set(), [], []
    for t in toks:
        try:
            ip = ipaddress.ip_address(t)
        except ValueError:
            if re.fullmatch(r"[0-9a-fA-F:.]+/\d{1,3}", t) or re.fullmatch(r"[\d.]+\s*-\s*[\d.]+", t):
                bad.append((t, "network / range - enter the individual IPs to decommission"))
            else:
                bad.append((t, "not a valid IPv4 / IPv6 address"))
            continue
        k = str(ip)
        if k in seen:
            dup.append(k)
            continue
        seen.add(k)
        ips.append(k)
    return {"ips": ips, "invalid": bad, "duplicates": dup, "total": len(toks)}


def read_ip_file(path):
    """IP list from a .txt / .csv / .xlsx file -> text for parse_ip_input (every cell is read)."""
    low = path.lower()
    if low.endswith((".xlsx", ".xlsm")):
        C = core()
        wb = C.XlsxBook(path)
        try:
            cells = [C.clean(c) for n in wb.names() for r in wb.rows(n) for c in r]
        finally:
            wb.close()
        return "\n".join(c for c in cells if c)
    with open(path, "r", encoding="utf-8-sig", errors="replace", newline="") as f:
        if low.endswith(".csv"):
            return "\n".join(c for r in csv.reader(f) for c in r)
        return f.read()


# ------------------------------------------------------------------ address parsing (no guessing)
def _ranges(text):
    """[(version, lo, hi)] for one literal address text: IP, CIDR (incl. dotted mask), 'a-b' range. [] if not literal."""
    t = str(text or "").strip()
    if not t:
        return []
    m = re.fullmatch(r"([0-9a-fA-F:.]+)\s*-\s*([0-9a-fA-F:.]+)", t)
    if m:
        try:
            a, b = ipaddress.ip_address(m.group(1)), ipaddress.ip_address(m.group(2))
            if a.version == b.version:
                return [(a.version, min(int(a), int(b)), max(int(a), int(b)))]
        except ValueError:
            return []
        return []
    try:
        n = ipaddress.ip_network(t, strict=False)
        return [(n.version, int(n.network_address), int(n.broadcast_address))]
    except ValueError:
        return []


def _is_any(n):
    return str(n or "").strip().lower() in ("any", "*", "any4", "any6", "all", "0.0.0.0/0", "::/0")


def _describe(r):
    v, lo, hi = r
    A = ipaddress.IPv4Address if v == 4 else ipaddress.IPv6Address
    if lo == hi:
        return str(A(lo))
    nets = list(ipaddress.summarize_address_range(A(lo), A(hi)))
    return str(nets[0]) if len(nets) == 1 else "%s-%s" % (A(lo), A(hi))


def entry_match(entry, ip, objects):
    """How (if at all) one Source / Destination entry contains ip.
    -> ("match", how) | ("any", "") | ("unresolved", "") | (None, "")"""
    if _is_any(entry):
        return "any", ""
    v, x = ip.version, int(ip)
    lit = _ranges(entry)
    if lit:
        for r in lit:
            if r[0] == v and r[1] <= x <= r[2]:
                return "match", ("exact IP" if r[1] == r[2] else "inside %s" % _describe(r))
        return None, ""
    members = (objects or {}).get(entry)
    if members is None:
        return "unresolved", ""       # never read an IP out of an object NAME
    for mem in members:
        for r in _ranges(mem):
            if r[0] == v and r[1] <= x <= r[2]:
                return "match", "object %s (member %s)" % (entry, "exact IP" if r[1] == r[2] else _describe(r))
    return None, ""


# ------------------------------------------------------------------ snapshots
def latest_snapshots(snap_root):
    """Latest stored snapshot per firewall (one per AlgoSec device id; routers / groups left out). -> [snap]"""
    latest = {}
    dates = sorted(d for d in (os.listdir(snap_root) if os.path.isdir(snap_root) else []) if re.match(r"^\d{4}-\d{2}-\d{2}$", d))
    for d in dates:
        for p in glob.glob(os.path.join(snap_root, d, "*.json")):
            latest[os.path.basename(p)] = p
    out, by_id = [], {}
    for p in sorted(latest.values()):
        try:
            with open(p, "r", encoding="utf-8") as f:
                sn = json.load(f)
        except (OSError, ValueError):
            continue
        if _non_firewall(sn):
            continue
        did = (sn.get("device") or {}).get("id")
        if did not in (None, ""):
            prev = by_id.get(str(did))
            if prev is not None and str(prev.get("fetched_at", "")) >= str(sn.get("fetched_at", "")):
                continue
            if prev is not None:
                out.remove(prev)
            by_id[str(did)] = sn
        out.append(sn)
    return out


def _svc_text(names, services):
    out = []
    for n in names or []:
        defs = [re.sub(r"/\*$", "", str(x)) for x in (services or {}).get(n) or []]
        out.append("%s (%s)" % (n, ", ".join(defs)) if defs and [n] != defs else str(n))
    return ", ".join(out) or "—"


def _hours_since(ts, now):
    try:
        t = datetime.datetime.strptime(str(ts)[:19], "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None
    return (now - t).total_seconds() / 3600.0


# ------------------------------------------------------------------ inventory store
class InventoryStore(object):
    """Firewall inventory as last seen in AlgoSec, with sync results. Keyed by AlgoSec device id."""

    def __init__(self, path):
        self.path = path
        self.data = {"version": 1, "firewalls": {}, "history": []}
        if path and os.path.isfile(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    d = json.load(f)
                if isinstance(d, dict) and isinstance(d.get("firewalls"), dict):
                    self.data = d
                    self.data.setdefault("history", [])
            except (OSError, ValueError):
                pass

    @staticmethod
    def key_of(dev):
        did = dev.get("id")
        return ("id:%s" % did) if did not in (None, "") else ("tree:%s" % str(dev.get("tree") or dev.get("display") or "").lower())

    def records(self, present_only=False):
        return [r for r in self.data["firewalls"].values() if r.get("present") or not present_only]

    def find(self, name):
        n = str(name or "").lower()
        for r in self.data["firewalls"].values():
            if n in (str(r.get("display", "")).lower(), str(r.get("tree", "")).lower()) or n in [x.lower() for x in r.get("previous_names") or []]:
                return r
        return None

    def reconcile(self, devices, results=None, errors=None, started=None, now=None, note=""):
        """devices = the FULL firewall list just read from AlgoSec (connector devices(), firewalls only).
        results / errors = run_daily output of this sync (None: inventory only). Idempotent."""
        now = now or datetime.datetime.now()
        ts = now.strftime("%Y-%m-%d %H:%M:%S")
        fws = self.data["firewalls"]
        stats = collections.OrderedDict([("available", len(devices)), ("new", []), ("updated", []), ("renamed", []),
                                         ("unchanged", []), ("missing", []), ("duplicates_merged", 0),
                                         ("synced_ok", []), ("failed", []), ("not_attempted", [])])
        ok_by = dict((self.key_of(r["device"]), r) for r in results or [])
        err_by = dict((self.key_of(d), e) for d, e in errors or [])
        seen = set()
        for dev in devices:
            k = self.key_of(dev)
            if k in seen:
                stats["duplicates_merged"] += 1          # the same firewall listed twice by AlgoSec: one record
                continue
            seen.add(k)
            rec = fws.get(k)
            if rec is None:
                # a record created earlier without an id (or under another key) for the same tree: merge, do not duplicate
                alt = [kk for kk, rr in fws.items() if kk != k and str(rr.get("tree", "")).lower() == str(dev.get("tree", "")).lower()]
                if alt:
                    rec = fws.pop(alt[0])
                    stats["duplicates_merged"] += 1
                    for extra in alt[1:]:
                        fws.pop(extra, None)
                        stats["duplicates_merged"] += 1
            name = dev.get("display") or dev.get("tree")
            if rec is None:
                rec = {"key": k, "algosec_id": dev.get("id"), "first_seen": ts, "previous_names": [], "last_sync_status": "NOT ATTEMPTED",
                       "last_sync_at": "", "last_error": "", "last_snapshot_at": "", "last_snapshot_rules": None}
                stats["new"].append(name)
            else:
                changed = [f for f in ("display", "tree", "brand", "ip") if str(rec.get(f) or "") != str(dev.get(f) or "")]
                if rec.get("display") and rec.get("display") != dev.get("display"):
                    rec.setdefault("previous_names", [])
                    if rec["display"] not in rec["previous_names"]:
                        rec["previous_names"].append(rec["display"])
                    stats["renamed"].append("%s -> %s" % (rec["display"], name))
                (stats["updated"] if changed else stats["unchanged"]).append(name)
            rec.update({"key": k, "algosec_id": dev.get("id"), "tree": dev.get("tree"), "display": dev.get("display"),
                        "brand": dev.get("brand"), "ip": dev.get("ip"), "kind": dev.get("kind", "firewall"),
                        "last_report": dev.get("last_report", ""), "present": True, "last_seen": ts})
            if k in ok_by:
                r = ok_by[k]
                rec.update(last_sync_status="OK", last_sync_at=ts, last_error="",
                           last_snapshot_at=(r.get("snapshot_at") or ts), last_snapshot_rules=r.get("rules"))
                stats["synced_ok"].append(name)
            elif k in err_by:
                rec.update(last_sync_status="FAILED", last_sync_at=ts, last_error=str(err_by[k])[:300])
                stats["failed"].append((name, str(err_by[k])[:300]))
            elif results is not None or errors is not None:
                stats["not_attempted"].append(name)
            fws[k] = rec
        for k, rec in fws.items():
            if k not in seen and rec.get("present"):
                rec["present"] = False
                rec["missing_since"] = ts
                stats["missing"].append(rec.get("display") or rec.get("tree"))
        stats["in_policypulse"] = len([r for r in fws.values() if r.get("present")])
        stats["with_policy_data_this_sync"] = len(stats["synced_ok"])
        hist = {"started": (started or now).strftime("%Y-%m-%d %H:%M:%S"), "ended": ts, "retrieved": len(devices),
                "processed": len(ok_by) + len(err_by), "new": len(stats["new"]), "updated": len(stats["updated"]),
                "renamed": len(stats["renamed"]), "missing": len(stats["missing"]), "failed": len(stats["failed"]),
                "duplicates_merged": stats["duplicates_merged"], "errors": [("%s: %s" % f)[:200] for f in stats["failed"]],
                "status": ("COMPLETED WITH FAILURES" if stats["failed"] else "COMPLETED") if (results is not None or errors is not None)
                else "INVENTORY ONLY", "note": note}
        self.data["history"].append(hist)
        self.data["history"] = self.data["history"][-200:]
        stats["status"] = hist["status"]
        self.save()
        return stats

    def save(self):
        if not self.path:
            return
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.data, f, indent=2)
        os.replace(tmp, self.path)

    def failed(self):
        return [r for r in self.records(True) if r.get("last_sync_status") == "FAILED"]


def coverage(store, snaps, now=None, max_age_hours=None):
    """Per firewall: inventory record + policy data status. -> (rows, counts)"""
    now = now or datetime.datetime.now()
    lim = float(max_age_hours or DEFAULTS["snapshot_max_age_hours"])
    snap_by = {}
    for sn in snaps:
        dv = sn.get("device") or {}
        snap_by[InventoryStore.key_of(dv)] = sn
        snap_by.setdefault("name:" + str(dv.get("display") or "").lower(), sn)
    rows, used = [], set()
    recs = store.records(True) if store else []
    for rec in sorted(recs, key=lambda r: str(r.get("display") or "").lower()):
        sn = snap_by.get(rec["key"]) or snap_by.get("name:" + str(rec.get("display") or "").lower())
        if sn is None:
            for pn in rec.get("previous_names") or []:
                sn = sn or snap_by.get("name:" + pn.lower())
        if sn is not None:
            used.add(id(sn))
        age = _hours_since(sn.get("fetched_at"), now) if sn else None
        if rec.get("last_sync_status") == "FAILED":
            st = ST_FAILED + (" – last good policy data %s" % sn.get("fetched_at", "")[:16] if sn else "")
        elif sn is None:
            st = ST_NO_POLICY
        elif age is not None and age > lim:
            st = "%s (%.0f h old)" % (ST_STALE, age)
        else:
            st = ST_OK
        rows.append({"firewall": rec.get("display") or rec.get("tree"), "ip": rec.get("ip") or "", "brand": rec.get("brand") or "",
                     "status": st, "searched": sn is not None, "rules": len(sn.get("rules") or []) if sn else 0,
                     "snapshot_at": sn.get("fetched_at", "") if sn else "", "error": rec.get("last_error", ""),
                     "last_sync": rec.get("last_sync_at", "")})
    for sn in snaps:
        if id(sn) in used:
            continue
        dv = sn.get("device") or {}
        rows.append({"firewall": dv.get("display") or dv.get("tree"), "ip": dv.get("ip") or "", "brand": dv.get("brand") or "",
                     "status": ST_OFFLINE if recs else ST_OK, "searched": True, "rules": len(sn.get("rules") or []),
                     "snapshot_at": sn.get("fetched_at", ""), "error": "", "last_sync": ""})
    cnt = collections.Counter(r["status"].split(" (")[0].split(" – last")[0] for r in rows)
    return rows, cnt


# ------------------------------------------------------------------ dependency analysis
def analyze(ip_text, snaps, cov_rows=None):
    """Every rule that configures a submitted IP. snaps = latest_snapshots(...). Read-only."""
    parsed = parse_ip_input(ip_text)
    ips = [(s, ipaddress.ip_address(s)) for s in parsed["ips"]]
    matches, any_only = [], collections.Counter()
    unresolved = collections.OrderedDict()
    for sn in snaps:
        dv = sn.get("device") or {}
        fw = dv.get("display") or dv.get("tree") or "?"
        objs, svcs = sn.get("objects") or {}, sn.get("services") or {}
        n_un = 0
        for r in sn.get("rules") or []:
            src, dst = list(r.get("source") or []), list(r.get("destination") or [])
            un_here = [e for e in src + dst if entry_match(e, ipaddress.ip_address("0.0.0.1"), objs)[0] == "unresolved"]
            n_un += len(un_here)
            for s, ip in ips:
                hs, hd, anys = [], [], False
                for side, entries, acc in (("src", src, hs), ("dst", dst, hd)):
                    for e in entries:
                        k, how = entry_match(e, ip, objs)
                        if k == "match":
                            acc.append(how if how != "exact IP" else "exact IP %s" % s)
                        elif k == "any":
                            anys = True
                if not hs and not hd:
                    if anys:
                        any_only[s] += 1
                    continue
                loc = LOC_BOTH if (hs and hd) else (LOC_SRC if hs else LOC_DST)
                neg = [x for x, f in (("Source", r.get("neg_src") and hs), ("Destination", r.get("neg_dst") and hd)) if f]
                act = ACTION_TEXT[loc].format(ip=" %s" % s)
                if neg:
                    act += (" NOTE: the %s field of this rule is NEGATED (the rule applies to every address EXCEPT the listed ones)."
                            % " and ".join(neg))
                en = str(r.get("enable", "")).lower()
                matches.append({"ip": s, "firewall": fw, "fw_ip": dv.get("ip") or "", "vendor": dv.get("brand") or "",
                                "rule_name": r.get("name") or r.get("id") or "", "rule_id": str(r.get("id", "")),
                                "rule_num": str(r.get("num", "")),
                                "enabled": "Disabled" if en in ("disabled", "false", "no", "0") else ("Enabled" if en else "Not available"),
                                "location": loc, "src_how": "; ".join(hs), "dst_how": "; ".join(hd),
                                "source": ", ".join(src) or "—", "destination": ", ".join(dst) or "—",
                                "service": _svc_text(r.get("service"), svcs), "action": act,
                                "snapshot_at": sn.get("fetched_at", "")})
        if n_un:
            unresolved[fw] = n_un
    st_by = dict((c["firewall"], c["status"]) for c in cov_rows or [])
    for m in matches:
        m["policy_status"] = st_by.get(m["firewall"], ST_OK)
    matches.sort(key=lambda m: (m["firewall"].lower(), _num(m["rule_num"]), m["rule_name"], m["ip"]))
    found = set(m["ip"] for m in matches)
    not_searched = [c for c in cov_rows or [] if not c["searched"]]
    nf = []
    for s, _ip in ips:
        if s in found:
            continue
        why = ["searched %d firewall(s) with policy data" % len(snaps)]
        if not_searched:
            why.append("%d firewall(s) without policy data NOT searched: %s" % (len(not_searched), ", ".join(c["firewall"] for c in not_searched[:8])))
        if unresolved:
            why.append("%d rule address entr(ies) on %d firewall(s) are object names AlgoSec did not resolve - not checked"
                       % (sum(unresolved.values()), len(unresolved)))
        if any_only.get(s):
            why.append("allowed only through 'Any' in %d rule(s) - not a configured dependency" % any_only[s])
        nf.append({"ip": s, "status": "NOT FOUND", "result": NOT_FOUND,
                   "note": "Not found within the firewall policy data currently available to PolicyPulse (%s). This does not mean the "
                           "IP is unused anywhere else." % "; ".join(why)})
    rules = set((m["firewall"], m["rule_id"] or m["rule_name"]) for m in matches)
    summ = collections.OrderedDict([
        ("Total IPs submitted", parsed["total"]), ("Unique IPs submitted", len(parsed["ips"])),
        ("Invalid entries", len(parsed["invalid"])), ("Duplicate entries", len(parsed["duplicates"])),
        ("IPs with firewall dependencies", len(found)), ("IPs without matching firewall rules", len(nf)),
        ("Total matching firewall rules", len(rules)), ("Total affected firewalls", len(set(m["firewall"] for m in matches))),
        ("Source matches", sum(1 for m in matches if m["location"] == LOC_SRC)),
        ("Destination matches", sum(1 for m in matches if m["location"] == LOC_DST)),
        ("Source and Destination matches", sum(1 for m in matches if m["location"] == LOC_BOTH)),
        ("Firewalls searched (policy data available)", len(snaps)),
        ("Firewalls NOT searched (no policy data)", len(not_searched)),
        ("Rules searched", sum(len(sn.get("rules") or []) for sn in snaps)),
        ("Unresolved object entries (not checked)", sum(unresolved.values())),
        ("Rule matches only through 'Any' (not dependencies)", sum(any_only.values()))])
    return {"parsed": parsed, "matches": matches, "not_found": nf, "summary": summ, "unresolved": unresolved,
            "coverage": list(cov_rows or []), "any_only": dict(any_only)}


def _num(x):
    try:
        return int(str(x))
    except ValueError:
        return 10 ** 9


# ------------------------------------------------------------------ Excel
def write_report(res, path, by="", source_label=""):
    C = core()
    bk = C.Book()
    WRAP = C.sty(wrap=True) if _sty_has(C, "wrap") else None
    ws = bk.sheet("IP Decommission Report")
    rows = [[m["firewall"], m["rule_name"], m["source"], m["destination"], m["service"], m["action"]] for m in res["matches"]]
    C.table(ws, 1, REPORT_COLUMNS, rows or [["(no submitted IP is configured in any rule of the available policy data)", "", "", "", "", ""]],
            [24, 30, 40, 40, 28, 90])
    if WRAP is not None:
        for i in range(2, len(rows) + 2):
            ws.restyle(i, 6, WRAP)
    wsum = bk.sheet("IP Decommission Summary")
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    C.title_block(wsum, "IP Decommission Summary", [
        "Generated %s by %s - PolicyPulse Online IP Decommission %s%s" % (now, by or "operator", MODULE_VERSION,
                                                                          (" - " + source_label) if source_label else ""),
        "Read-only analysis of the stored AlgoSec policy data. Advisory: every change needs an approved RFC. No firewall was changed."])
    C.table(wsum, 5, ["Metric", "Value"], [[k, v] for k, v in res["summary"].items()], [52, 14], center_cols=(2,))
    r0 = 5 + len(res["summary"]) + 3
    if res["parsed"]["invalid"] or res["parsed"]["duplicates"]:
        C.table(wsum, r0, ["Input entry", "Issue"], [[t, why] for t, why in res["parsed"]["invalid"]] +
                [[d, "duplicate - analysed once"] for d in res["parsed"]["duplicates"]], [30, 70])
    wnf = bk.sheet("IPs Not Found")
    C.table(wnf, 1, ["Submitted IP", "Search Status", "Result", "Scope of the search"],
            [[n["ip"], n["status"], n["result"], n["note"]] for n in res["not_found"]] or [["(every submitted IP was found)", "", "", ""]],
            [18, 14, 60, 110])
    wdet = bk.sheet("IP Dependency Detail")
    C.table(wdet, 1, DETAIL_COLUMNS, [[m["ip"], m["firewall"], m["fw_ip"], m["vendor"], m["rule_name"], m["rule_id"], m["rule_num"],
                                       m["enabled"], m["location"], m["src_how"], m["dst_how"], m["source"], m["destination"],
                                       m["service"], m["action"], m["policy_status"], m["snapshot_at"]] for m in res["matches"]]
            or [["(none)"] + [""] * 16], [16, 22, 15, 14, 26, 16, 8, 10, 22, 34, 34, 36, 36, 26, 80, 34, 18])
    wcov = bk.sheet("Firewall Coverage")
    C.table(wcov, 1, ["Firewall Name", "Firewall IP", "Vendor", "Policy Data Status", "Searched", "Rules Searched", "Snapshot Taken",
                      "Last Sync", "Last Sync Error", "Unresolved Object Entries"],
            [[c["firewall"], c["ip"], c["brand"], c["status"], "Yes" if c["searched"] else "NO", c["rules"], c["snapshot_at"],
              c["last_sync"], c["error"], res["unresolved"].get(c["firewall"], 0)] for c in res["coverage"]] or [["(none)"] + [""] * 9],
            [24, 15, 16, 50, 9, 10, 18, 18, 60, 12], center_cols=(5, 6, 10))
    bk.save(path)
    return path


def _sty_has(C, kw):
    try:
        C.sty(**{kw: True})
        return True
    except TypeError:
        return False


# ------------------------------------------------------------------ self-test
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
    results = []

    def check(label, cond, detail=""):
        results.append((label, bool(cond)))
        print("%s %s%s" % ("PASS" if cond else "FAIL", label, ("  -> %s" % (detail,)) if (detail and not cond) else ""))

    tmp = tempfile.mkdtemp(prefix="fwaudit_decom_test_")
    try:
        now = datetime.datetime(2026, 12, 1, 12, 0, 0)

        def rule(i, src, dst, svc=("https",), en="enabled", **kw):
            d = {"id": "R%d" % i, "num": str(i), "name": "RULE-%d" % i, "source": list(src), "destination": list(dst),
                 "service": list(svc), "action": "allow", "enable": en}
            d.update(kw)
            return d

        def snap(did, fw, rules, objs=None, at="2026-12-01 07:00:00"):
            return {"device": {"id": did, "display": fw, "tree": fw.lower(), "ip": "10.255.0.%d" % did, "brand": "Palo Alto", "kind": "firewall"},
                    "fetched_at": at, "rules": rules, "objects": objs or {}, "services": {"https": ["tcp/443/*"], "web": ["tcp/80/*", "tcp/443/*"]}}
        objs1 = {"H_10.10.10.10": ["10.10.10.10"], "NET_APP": ["10.20.20.0/24"], "GRP_WEB": ["10.30.30.10", "10.30.30.20-10.30.30.30"],
                 "H_V6": ["2001:db8::10"]}
        fw1 = snap(1, "DC-FW-01", [
            rule(1, ["H_10.10.10.10", "10.10.10.20"], ["10.40.40.1"]),                      # src via object
            rule(2, ["10.50.50.5"], ["NET_APP"], svc=("web",)),                            # dst via CIDR object
            rule(3, ["10.60.60.6"], ["10.60.60.6"]),                                       # both
            rule(4, ["any"], ["GRP_WEB"]),                                                 # group member range
            rule(5, ["10.10.10.20"], ["10.70.70.0/24"], en="disabled"),                    # src again, disabled rule
            rule(6, ["H_UNKNOWN_10.99.99.99"], ["10.80.80.8"]),                            # unresolved object (name has an IP!)
            rule(7, ["H_V6"], ["10.90.90.9"]),                                             # IPv6 via object
            rule(8, ["10.11.0.0-10.11.0.255"], ["any"]),                                   # literal range
            rule(9, ["10.12.12.12"], ["10.13.13.13"], neg_src=True),                       # negated source
        ], objs1)
        fw2 = snap(2, "DR-FW-01", [rule(21, ["any"], ["10.20.20.30", "10.20.20.40"], svc=("web",)),
                                   rule(22, ["10.10.10.20"], ["10.20.20.30"])])
        snaps = [fw1, fw2]
        a1 = analyze("10.10.10.10", snaps)
        m = a1["matches"]
        check("DECOM 1: IP in Source (through address object H_10.10.10.10) -> SOURCE, source-side comment",
              len(m) == 1 and m[0]["location"] == LOC_SRC and "object H_10.10.10.10" in m[0]["src_how"]
              and "present in the Source configuration" in m[0]["action"], m)
        a2 = analyze("10.20.20.30", snaps)
        locs = sorted((x["firewall"], x["rule_id"], x["location"]) for x in a2["matches"])
        check("DECOM 2: IP in Destination (CIDR object on DC-FW-01, literal on DR-FW-01) -> DESTINATION",
              locs == [("DC-FW-01", "R2", LOC_DST), ("DR-FW-01", "R21", LOC_DST), ("DR-FW-01", "R22", LOC_DST)]
              and all("present in the Destination configuration" in x["action"] for x in a2["matches"]), locs)
        a3 = analyze("10.60.60.6", snaps)
        check("DECOM 3: IP in Source and Destination of the same rule -> SOURCE AND DESTINATION, both-sides comment",
              [x["location"] for x in a3["matches"]] == [LOC_BOTH] and "both Source and Destination" in a3["matches"][0]["action"])
        a4 = analyze("10.10.10.20", snaps)
        check("DECOM 4/5: IP in several rules and on several firewalls -> every rule returned (incl. the disabled one)",
              sorted((x["firewall"], x["rule_id"]) for x in a4["matches"]) == [("DC-FW-01", "R1"), ("DC-FW-01", "R5"), ("DR-FW-01", "R22")]
              and [x["enabled"] for x in a4["matches"] if x["rule_id"] == "R5"] == ["Disabled"], [(x["firewall"], x["rule_id"]) for x in a4["matches"]])
        multi = analyze("10.10.10.10\n10.60.60.6, 10.20.20.30;10.10.10.20", snaps)
        check("DECOM 6: several IPs together -> each IP's rules, dependency per IP kept",
              collections.Counter(x["ip"] for x in multi["matches"]) == collections.Counter(
                  {"10.10.10.10": 1, "10.60.60.6": 1, "10.20.20.30": 3, "10.10.10.20": 3}))
        ips25 = "\n".join(["10.10.10.10", "10.20.20.30"] + ["172.31.0.%d" % i for i in range(1, 24)])
        a25 = analyze(ips25, snaps)
        check("DECOM 7: 25 IPs in one run -> 25 analysed, 2 with dependencies, 23 reported NOT FOUND (none dropped)",
              a25["summary"]["Unique IPs submitted"] == 25 and a25["summary"]["IPs with firewall dependencies"] == 2
              and len(a25["not_found"]) == 23, a25["summary"])
        pi = parse_ip_input("10.1.1.1\n10.1.1.1\n10.1.1.2 10.1.1.1, 300.1.1.1; 10.1.1.0/24 hello 2001:db8::1")
        check("DECOM 8/9: duplicates detected (analysed once); invalid entries reported with the reason; IPv6 accepted",
              pi["ips"] == ["10.1.1.1", "10.1.1.2", "2001:db8::1"] and pi["duplicates"] == ["10.1.1.1", "10.1.1.1"]
              and [t for t, _ in pi["invalid"]] == ["300.1.1.1", "10.1.1.0/24", "hello"] and "network" in pi["invalid"][1][1], pi)
        a10 = analyze("10.11.0.77\n10.20.20.99", snaps)
        how = dict((x["ip"], x["src_how"] or x["dst_how"]) for x in a10["matches"])
        check("DECOM 10: IP inside a configured range / CIDR -> matched, with how ('inside 10.11.0.0/24', CIDR member)",
              how.get("10.11.0.77") == "inside 10.11.0.0/24" and "object NET_APP (member 10.20.20.0/24)" == how.get("10.20.20.99"), how)
        a11 = analyze("10.30.30.25", snaps)
        check("DECOM 11: IP inside an address group (range member) -> matched through the group, 'any' source ignored",
              len(a11["matches"]) == 1 and a11["matches"][0]["location"] == LOC_DST
              and "object GRP_WEB (member 10.30.30.20-10.30.30.30)" == a11["matches"][0]["dst_how"], a11["matches"])
        a12 = analyze("10.99.99.99", snaps)
        check("DECOM 12: IP not found -> NOT FOUND with scope (unresolved object NOT guessed from its name 'H_UNKNOWN_10.99.99.99')",
              not a12["matches"] and a12["not_found"][0]["result"] == NOT_FOUND and "did not resolve" in a12["not_found"][0]["note"]
              and "does not mean the IP is unused" in a12["not_found"][0]["note"], a12)
        a_any = analyze("10.40.40.1\n192.0.2.55", snaps)
        check("'Any' is not a dependency: an IP covered only by Any is NOT listed, but counted in the not-found note",
              [x["ip"] for x in a_any["matches"]] == ["10.40.40.1"] and "only through 'Any'" in a_any["not_found"][0]["note"], a_any["not_found"])
        a6 = analyze("2001:db8::10\n10.12.12.12", snaps)
        neg = [x for x in a6["matches"] if x["ip"] == "10.12.12.12"]
        check("IPv6 matched through an object; a NEGATED source is flagged in the comment",
              any(x["ip"] == "2001:db8::10" and x["rule_id"] == "R7" for x in a6["matches"]) and neg and "NEGATED" in neg[0]["action"])
        # inventory store + coverage
        st = InventoryStore(os.path.join(tmp, "inventory.json"))
        D = lambda i, n, tree=None: {"id": i, "display": n, "tree": tree or n.lower(), "brand": "Palo Alto", "ip": "10.255.0.%d" % i, "kind": "firewall"}
        inv12 = [D(i, "FW-%02d" % i) for i in range(1, 13)]
        res12 = [{"device": d, "rules": 10, "snapshot_at": "2026-12-01 07:00:00"} for d in inv12]
        s1 = st.reconcile(inv12, res12, [], now=now)
        check("SYNC 1: existing 12 firewalls synchronized -> 12 new records, 12 synced, coverage 12 of 12",
              len(s1["new"]) == 12 and len(s1["synced_ok"]) == 12 and s1["in_policypulse"] == 12 and s1["available"] == 12, s1)
        inv17 = inv12 + [D(i, "FW-%02d" % i) for i in range(13, 18)]
        res17 = [{"device": d, "rules": 10, "snapshot_at": "2026-12-01 08:00:00"} for d in inv17[:15]]
        errs = [(inv17[15], "HTTP 500 ... failed to locate last completed report"), (inv17[16], "Cannot reach https://<server>")]
        s2 = st.reconcile(inv17, res17, errs, now=now + datetime.timedelta(hours=1))
        check("SYNC 2/3/7: complete inventory (17) -> 5 newly discovered added, counts from data, 15 synced / 2 failed",
              s2["available"] == 17 and sorted(s2["new"]) == ["FW-13", "FW-14", "FW-15", "FW-16", "FW-17"]
              and len(s2["synced_ok"]) == 15 and len(s2["failed"]) == 2 and s2["in_policypulse"] == 17, s2)
        check("SYNC 8: failures recorded per firewall with the reason; status COMPLETED WITH FAILURES",
              s2["status"] == "COMPLETED WITH FAILURES" and st.data["firewalls"]["id:16"]["last_sync_status"] == "FAILED"
              and "last completed report" in st.data["firewalls"]["id:16"]["last_error"], s2["failed"])
        s3 = st.reconcile(inv17, [{"device": d, "rules": 10} for d in inv17[15:]], [], now=now + datetime.timedelta(hours=2), note="retry failed")
        check("SYNC 9: retry of the failed firewalls -> both now OK, nobody duplicated, nothing new",
              sorted(s3["synced_ok"]) == ["FW-16", "FW-17"] and not s3["new"] and len(st.data["firewalls"]) == 17 and not st.failed(), s3)
        s4 = st.reconcile(inv17, [{"device": d, "rules": 10} for d in inv17], [], now=now + datetime.timedelta(hours=3))
        check("SYNC 5/11: repeated synchronization -> no duplicate records (still 17), nothing new",
              len(st.data["firewalls"]) == 17 and not s4["new"] and s4["duplicates_merged"] == 0)
        inv_ren = [dict(d) for d in inv17]
        inv_ren[0]["display"] = "FW-01-RENAMED"
        inv_ren[1]["brand"] = "Palo Alto Networks"
        s5 = st.reconcile(inv_ren, None, None, now=now + datetime.timedelta(hours=4))
        check("SYNC 4/6: renamed firewall keeps its record (AlgoSec id); changed vendor = updated; still 17 records",
              len(st.data["firewalls"]) == 17 and "FW-01 -> FW-01-RENAMED" in s5["renamed"] and "FW-02" in s5["updated"]
              and "FW-01" in st.data["firewalls"]["id:1"]["previous_names"], s5)
        dup = st.reconcile(inv_ren + [inv_ren[3]], None, None, now=now + datetime.timedelta(hours=5))
        st_old = InventoryStore(os.path.join(tmp, "inv2.json"))
        st_old.reconcile([dict(D(30, "OLD-FW"), id=None)], None, None, now=now)
        merged = st_old.reconcile([D(30, "OLD-FW")], None, None, now=now)
        check("SYNC 5: duplicates prevented (AlgoSec lists one twice; an id-less record of the same firewall is merged)",
              dup["duplicates_merged"] == 1 and len(st.data["firewalls"]) == 17 and merged["duplicates_merged"] == 1
              and list(st_old.data["firewalls"]) == ["id:30"], (dup["duplicates_merged"], list(st_old.data["firewalls"])))
        gone = st.reconcile(inv_ren[:-1], None, None, now=now + datetime.timedelta(hours=6))
        check("SYNC 10: inventory coverage - a firewall no longer in AlgoSec is reported missing, not silently dropped",
              gone["missing"] == ["FW-17"] and gone["in_policypulse"] == 16 and gone["available"] == 16, gone)
        check("SYNC log: every run recorded (start, end, retrieved, processed, new, failed, errors, status)",
              len(st.data["history"]) == 7 and st.data["history"][1]["failed"] == 2 and st.data["history"][1]["new"] == 5
              and set(("started", "ended", "retrieved", "processed", "errors", "status")) <= set(st.data["history"][1]))
        # coverage + decom across synced inventory
        st2 = InventoryStore(os.path.join(tmp, "inv3.json"))
        inv3 = [{"id": 1, "display": "DC-FW-01", "tree": "dc-fw-01", "ip": "10.255.0.1", "brand": "Palo Alto"},
                {"id": 2, "display": "DR-FW-01", "tree": "dr-fw-01", "ip": "10.255.0.2", "brand": "Palo Alto"},
                {"id": 3, "display": "NEW-FW-03", "tree": "new-fw-03", "ip": "10.255.0.3", "brand": "Fortinet"},
                {"id": 4, "display": "BROKEN-FW-04", "tree": "broken-fw-04", "ip": "10.255.0.4", "brand": "Check Point"}]
        st2.reconcile(inv3, [{"device": d, "rules": 2} for d in inv3[:2]], [(inv3[3], "HTTP 500")], now=now)
        cov, cnt = coverage(st2, snaps, now=now)
        cstat = dict((c["firewall"], c["status"]) for c in cov)
        check("DECOM 13: inventory firewall without policy data / failed sync shown, never silently excluded",
              cstat["NEW-FW-03"] == ST_NO_POLICY and cstat["BROKEN-FW-04"].startswith(ST_FAILED) and cstat["DC-FW-01"] == ST_OK, cstat)
        a13 = analyze("10.99.0.1", snaps, cov)
        check("DECOM 13b: not-found note names the firewalls that could not be searched",
              "NEW-FW-03" in a13["not_found"][0]["note"] and "BROKEN-FW-04" in a13["not_found"][0]["note"], a13["not_found"])
        fw3 = snap(3, "NEW-FW-03", [rule(31, ["10.10.10.10"], ["10.1.1.1"])], at="2026-12-01 11:00:00")
        cov2, _ = coverage(st2, snaps + [fw3], now=now)
        a13c = analyze("10.10.10.10", snaps + [fw3], cov2)
        check("SYNC 12: after the new firewall is synchronized its policy data is searched too",
              sorted(x["firewall"] for x in a13c["matches"]) == ["DC-FW-01", "NEW-FW-03"], [x["firewall"] for x in a13c["matches"]])
        old = snap(2, "DR-FW-01", fw2["rules"], at="2026-11-28 07:00:00")
        cov3, _ = coverage(st2, [fw1, old], now=now)
        check("policy data older than the limit -> 'Policy Data Stale' (default 24 h)",
              [c["status"] for c in cov3 if c["firewall"] == "DR-FW-01"][0].startswith(ST_STALE))
        # Excel
        rep = analyze("10.10.10.10\n10.20.20.30\n10.60.60.6\n10.99.99.99\n10.60.60.6\nbad", snaps, cov)
        p = write_report(rep, os.path.join(tmp, "decom.xlsx"), "tester")
        C = core()
        wb = C.XlsxBook(p)
        names = wb.names()
        main = wb.rows("IP Decommission Report")
        summ = wb.rows("IP Decommission Summary")
        nf = wb.rows("IPs Not Found")
        wb.close()
        check("DECOM 14: Excel - 'IP Decommission Report' first, exactly the six required columns, one row per IP x rule",
              names[0] == "IP Decommission Report" and [C.clean(x) for x in main[0]] == REPORT_COLUMNS and len(main) == 1 + len(rep["matches"])
              and {"IP Decommission Summary", "IPs Not Found", "IP Dependency Detail", "Firewall Coverage"} <= set(names), (names, main[0]))
        flat = " ".join(C.clean(c) for r in summ for c in r)
        check("DECOM 14b: summary metrics and the NOT FOUND list (with the 'not unused enterprise-wide' caveat)",
              "IPs with firewall dependencies" in flat and "Source and Destination matches" in flat and "Total affected firewalls" in flat
              and C.clean(nf[1][0]) == "10.99.99.99" and C.clean(nf[1][2]) == NOT_FOUND)
        comments = dict(((C.clean(r[0]), C.clean(r[1]), C.clean(r[5]).split(" is present")[0][-12:]), C.clean(r[5])) for r in main[1:])
        ok15 = all(("Source configuration" in v and LOC_SRC == m["location"]) or ("Destination configuration" in v and LOC_DST == m["location"])
                   or ("both Source and Destination" in v and LOC_BOTH == m["location"])
                   for m in rep["matches"] for v in [m["action"]])
        rows_ok = all(C.clean(r[5]).startswith("IP DECOMMISSION REVIEW – Submitted IP ") for r in main[1:])
        check("DECOM 15: Action Required wording follows the real match location (Source / Destination / Both)",
              ok15 and rows_ok and bool(comments))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    failed = [l for l, ok in results if not ok]
    print("IP DECOMMISSION SELFTEST %s (%d checks, %d failed)" % ("PASSED" if not failed else "FAILED", len(results), len(failed)))
    return not failed


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "selftest":
        sys.exit(0 if run_selftest() else 1)
    print("usage: python fwaudit_decom.py selftest")
