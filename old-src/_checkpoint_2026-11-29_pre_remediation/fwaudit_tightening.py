"""fwaudit_tightening.py - Rule Tightening + AlgoSec Optimization analysis and
reports for PolicyPulse (fwaudit).

NO network code here: this module only analyses data that was already fetched
(fwaudit_algosec.py) or imported from a file, so it can be tested offline and
audited on its own.

Safety rules built into the engine
  * Nothing here (or anywhere in PolicyPulse) changes a firewall. Every result
    is a PROPOSAL that needs human review (Pending Review / Approved / Rejected).
  * An object is proposed for removal only when per-object usage exists for it,
    shows zero hits, and the monitoring window is valid (enough days of logs,
    not stale, not too many days without logs). Missing data = no removal.
  * Absence of a hit count is never read as zero.
  * A zero-hit RULE (whole rule unused) is reported separately from zero-hit
    OBJECTS inside a used rule.
  * A field is never proposed empty: if every object of a field looks unused
    while the rule has traffic, the rule is flagged 'inconsistent - review'.
  * Original rule data is preserved in every report and in the run snapshot;
    every proposal and review decision is written to an append-only audit trail.

Data basis for per-object usage
  AlgoSec documents per-IP / per-port usage inside a rule only in its
  "tighten permissive rules" analysis (trafficBreakdown). Rules outside that
  analysis get rule-level results only. Per-object usage from another source
  can be imported with the CSV template (write_usage_template / load_usage_csv).
"""
import collections
import csv
import datetime
import glob
import hashlib
import importlib.util
import json
import os
import re
import sys

MODULE_VERSION = "1.0.0"
REVIEW_STATES = ("Pending Review", "Approved", "Rejected")
FIELDS = ("Source", "Destination", "Service")
_FT = {"src": "Source", "source": "Source", "dst": "Destination", "destination": "Destination",
       "srv": "Service", "service": "Service"}

KIND_TIGHTEN = "Object tightening"
KIND_ZERO_RULE = "Zero-hit rule"
KIND_ALL_USED = "No change - all objects used"
KIND_NO_DATA = "No change - no per-object usage data"
KIND_INSUFF = "No change - insufficient / stale data"
KIND_INCONS = "Review - inconsistent usage data"

NA = "Not available"
# Data validity per rule (shown in the GUI and the report)
VALIDITY = {KIND_TIGHTEN: "Valid", KIND_ZERO_RULE: "Valid", KIND_ALL_USED: "Valid",
            KIND_INSUFF: "Insufficient / stale data", KIND_NO_DATA: "No per-object usage data", KIND_INCONS: "Inconclusive"}
# Evidence classification (how strong the evidence behind a row is)
EVIDENCE_STRONG = "Strong - AlgoSec per-object usage (valid window)"
EVIDENCE_RULE = "Rule-level - AlgoSec unused-rules analysis"
EVIDENCE_IMPORT = "Imported usage file (valid window)"
EVIDENCE_NONE = "INSUFFICIENT EVIDENCE"
EVIDENCE = {KIND_TIGHTEN: EVIDENCE_STRONG, KIND_ALL_USED: EVIDENCE_STRONG, KIND_ZERO_RULE: EVIDENCE_RULE,
            KIND_INSUFF: EVIDENCE_NONE, KIND_NO_DATA: EVIDENCE_NONE, KIND_INCONS: EVIDENCE_NONE}
LIMITATIONS = [
    "Recommendations only. PolicyPulse never changes, deletes or deploys firewall rules; every row needs human review before an RFC.",
    "Per-object (IP / port) usage exists only for rules in AlgoSec's permissive-rules analysis; other rules get rule-level results only.",
    "Missing hit counts or usage are shown as 'Not available' / INSUFFICIENT EVIDENCE and are never treated as zero.",
    "An object is proposed for removal only when AlgoSec shows zero usage for it in a valid window (enough log days, not stale).",
    "A field is never proposed empty: if every object of a field shows zero hits on a used rule, the rule is marked Inconclusive.",
    "Object names are matched to AlgoSec's traffic breakdown by name; unmatched objects are kept (no usage data).",
    "Zero-hit RULES (whole rule unused) are reported separately; no object-level change is proposed for them.",
]
# What each recommendation category means (Summary sheet legend)
CATEGORY_HELP = [
    (KIND_TIGHTEN, "Zero-hit OBJECTS inside an ACTIVE rule: AlgoSec per-object usage shows these IPs / ports had no traffic."),
    (KIND_ZERO_RULE, "Zero-hit RULE: the whole rule had no traffic in the analysis window (no object-level change is proposed)."),
    (KIND_ALL_USED, "Every object with usage data had traffic - nothing to remove."),
    (KIND_NO_DATA, "Missing usage information: AlgoSec gave no per-object usage for this rule - nothing is proposed."),
    (KIND_INSUFF, "Usage evidence exists but is not reliable (too few log days, gaps or stale analysis) - nothing is proposed."),
    (KIND_INCONS, "Inconclusive: every object of a field shows zero hits although the rule is in use - investigate manually."),
]

DEFAULTS = {"min_log_days": 30, "max_analysis_age_days": 7, "max_log_gap_ratio": 0.25, "low_hit_threshold": 10}

# ---------------------------------------------------------------- core access
_CORE = {"mod": None}


def set_core(mod):
    _CORE["mod"] = mod


def core():
    if _CORE["mod"] is not None:
        return _CORE["mod"]
    here = os.path.dirname(os.path.abspath(__file__))
    def _is_core(p):
        try:
            with open(p, "r", encoding="utf-8", errors="ignore") as f:
                txt = f.read()
            return "\ndef run_audit(" in txt and "\ndef run_gui(" in txt
        except OSError:
            return False
    cands = [p for p in glob.glob(os.path.join(here, "fwaudit*.py")) if _is_core(p)]
    if not cands:
        raise RuntimeError("fwaudit core (fwaudit*.py) not found next to %s" % __file__)
    cands.sort(key=os.path.getmtime, reverse=True)
    spec = importlib.util.spec_from_file_location("fwaudit_core_t", cands[0])
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    _CORE["mod"] = mod
    return mod


def _s(settings):
    out = dict(DEFAULTS)
    out.update(settings or {})
    return out


def _as_list(v):
    if v is None:
        return []
    if isinstance(v, (list, tuple)):
        out = []
        for x in v:
            if isinstance(x, dict):
                x = x.get("name") or x.get("canonizedName") or x.get("displayName") or json.dumps(x, sort_keys=True)
            out.append(str(x))
        return out
    return [str(v)]


def _int(v):
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None


def _parse_dt(v):
    if v in (None, ""):
        return None
    t = str(v).strip()
    if re.fullmatch(r"\d{12,13}", t):
        return datetime.datetime.fromtimestamp(int(t) / 1000.0)
    for f in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d", "%b-%d-%Y %H:%M", "%d-%m-%Y %H:%M", "%d-%m-%Y"):
        try:
            return datetime.datetime.strptime(t[:19], f)
        except ValueError:
            continue
    return None


# ------------------------------------------------------- monitoring window
def window_status(meta, unused_meta, settings, now=None, source="AlgoSec"):
    """Is the usage evidence strong enough to call something unused?"""
    s = _s(settings)
    now = now or datetime.datetime.now()
    meta, unused_meta = meta or {}, unused_meta or {}
    log_days = _int(meta.get("daysWithLogs"))
    if log_days is None:
        log_days = _int(meta.get("totalLogDays"))
    if log_days is None:
        log_days = _int(unused_meta.get("configuredLogAnalysisDays"))
    total = _int(meta.get("totalLogDays"))
    gap = _int(meta.get("daysWithoutLogs"))
    calc_raw = meta.get("calculationTime") or unused_meta.get("calculationTime") or meta.get("endDate")
    calc = _parse_dt(calc_raw)
    problems = []
    if log_days is None:
        problems.append("monitoring period unknown")
    elif log_days < int(s["min_log_days"]):
        problems.append("only %d day(s) of logs (minimum %d)" % (log_days, int(s["min_log_days"])))
    if total and gap is not None and total > 0 and gap / float(total) > float(s["max_log_gap_ratio"]):
        problems.append("%d of %d days had no logs" % (gap, total))
    if calc is None:
        problems.append("analysis date unknown")
    else:
        age = (now - calc).days
        if age > int(s["max_analysis_age_days"]):
            problems.append("analysis is %d day(s) old (stale, max %d)" % (age, int(s["max_analysis_age_days"])))
    return {"ok": not problems, "log_days": log_days, "total_days": total, "gap_days": gap,
            "calculated": calc.strftime("%Y-%m-%d %H:%M") if calc else (str(calc_raw) if calc_raw else ""),
            "problems": problems, "source": source,
            "start": str(meta.get("startDate") or ""), "end": str(meta.get("endDate") or ""),
            "report": str(meta.get("reportName") or unused_meta.get("reportName") or "")}


# ------------------------------------------------------- rule tightening
def _disp(name, objects):
    ips = (objects or {}).get(name)
    if ips and [name] != ips:
        return "%s (%s)" % (name, ", ".join(ips[:8]) + (" +%d" % (len(ips) - 8) if len(ips) > 8 else ""))
    return name


def _norm_key(x):
    return re.sub(r"\s+", "", str(x)).lower()


def _object_states(field, names, tbs, objects):
    """Per-object usage from AlgoSec trafficBreakdown entries of one field."""
    by = {}
    for tb in tbs:
        by.setdefault(_norm_key(tb.get("name", "")), []).append(tb)
    rows = []
    for n in names:
        ent = by.get(_norm_key(n), [])
        usage = [u for tb in ent for u in (tb.get("usage") or [])]
        unused = [str(u) for tb in ent for u in (tb.get("unused") or [])]
        hits = sum(_int(u.get("count")) or 0 for u in usage)
        last = max((str(u.get("date") or "") for u in usage), default="")
        is_any = _norm_key(n) in ("any", "*", "any4", "all")
        if not ent:
            state, action = "No usage data", "Retain (no data)"
        elif not usage and unused:
            state, action = "Zero hits", ("Retain - 'Any' is never removed; narrow per AlgoSec" if is_any else "Review for removal")
        elif usage and unused:
            state, action = "Partially used", "Retain - consider narrowing to used values"
        elif usage:
            state, action = "Used", "Retain"
        else:
            state, action = "No usage data", "Retain (no data)"
        rows.append({"field": field, "name": n, "display": _disp(n, objects), "hits": hits if ent else None,
                     "last": last, "state": state, "action": action, "is_any": is_any,
                     "used": [str(u.get("name")) for u in usage], "unused": unused})
    return rows


def _fingerprint(fw, rid, kind, removed, narrowed):
    raw = json.dumps([fw, rid, kind, removed, narrowed], sort_keys=True)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:20]


def analyze_tightening(data, settings=None, now=None, imported=None):
    """data = fwaudit_algosec.fetch_tightening_data(...) for ONE firewall.
    imported = {rule_id: {"log_days": n, "calculated": "YYYY-MM-DD", "objects": [(field, name, hits, last)]}}"""
    s = _s(settings)
    now = now or datetime.datetime.now()
    dev = data.get("device") or {}
    fw = dev.get("display") or dev.get("tree") or "?"
    objects = data.get("objects") or {}
    hits = data.get("hits")            # None = not available (never treated as zero)
    unused = data.get("unused")        # None = not available
    perm = data.get("permissive")      # None = analysis not available
    perm_by = {}
    perm_meta = {}
    for it in perm or []:
        rd = it.get("ruleData") if isinstance(it.get("ruleData"), dict) else {}
        perm_by[str(rd.get("ruleId", ""))] = it
        perm_meta = it.get("_meta") or perm_meta
    win_obj = window_status(perm_meta, data.get("unused_meta"), s, now, "AlgoSec permissive-rules analysis")
    win_rule = window_status({}, data.get("unused_meta"), s, now, "AlgoSec unused-rules analysis")
    perm_err = (data.get("errors") or {}).get("Per-object usage (permissive analysis)")
    results = []
    for r in data.get("rules") or []:
        rid = str(r.get("id", ""))
        orig = {"Source": list(r.get("source") or []), "Destination": list(r.get("destination") or []),
                "Service": list(r.get("service") or [])}
        it = perm_by.get(rid)
        rule_hits = None
        if hits is not None and rid in hits:
            rule_hits = hits[rid]
        elif it is not None and _int(it.get("count")) is not None:
            rule_hits = _int(it.get("count"))
        last_hit = ""
        if unused is not None and rid in unused:
            last_hit = unused[rid] or "never (in analysis window)"
        elif it is not None:
            last_hit = str(it.get("lastUse") or "")
        res = {"firewall": fw, "tree": dev.get("tree", ""), "rule_id": rid, "rule_num": r.get("num", ""),
               "rule_name": r.get("name", ""), "action": r.get("action", ""), "enabled": r.get("enable", ""),
               "from_zone": r.get("from_zone", ""), "to_zone": r.get("to_zone", ""),
               "original": dict((f, [_disp(n, objects) for n in orig[f]]) for f in FIELDS),
               "original_names": orig, "hits": rule_hits, "last_hit": last_hit, "objects": [],
               "proposed": dict((f, [_disp(n, objects) for n in orig[f]]) for f in FIELDS),
               "removed": dict((f, []) for f in FIELDS), "narrowed": dict((f, []) for f in FIELDS),
               "mixed": dict((f, False) for f in FIELDS), "kind": "", "recommendation": "", "reason": "",
               "data_basis": "", "window": None}
        is_zero_rule = (unused is not None and rid in unused) or (rule_hits == 0)
        imp = (imported or {}).get(rid) or (imported or {}).get("%s|%s" % (fw, rid))
        if is_zero_rule:
            res["window"] = win_rule
            if win_rule["ok"]:
                res["kind"] = KIND_ZERO_RULE
                res["recommendation"] = "Review the whole rule for removal or disable (no object-level change proposed)"
                res["reason"] = ("No traffic matched this rule in %s day(s) of logs (AlgoSec unused-rules analysis, "
                                 "calculated %s; last use: %s)." % (win_rule["log_days"], win_rule["calculated"], last_hit or "never"))
            else:
                res["kind"] = KIND_INSUFF
                res["recommendation"] = "No change - verify usage data first"
                res["reason"] = "Rule looks unused, but the usage evidence is not reliable: %s." % "; ".join(win_rule["problems"])
            res["data_basis"] = "Rule-level usage"
        elif it is not None or imp:
            if imp:
                win = window_status({"daysWithLogs": imp.get("log_days"), "calculationTime": imp.get("calculated")},
                                    {}, s, now, "Imported usage file")
                tb_by = collections.defaultdict(list)
                for (fld, name, h, last) in imp.get("objects") or []:
                    fld = _FT.get(str(fld).lower(), str(fld).title())
                    hv = _int(h)
                    tb_by[fld].append({"name": name, "usage": [{"name": name, "count": hv, "date": last}] if hv else [],
                                       "unused": [] if hv else ([name] if hv == 0 else [])})
                res["data_basis"] = "Per-object usage (imported file)"
            else:
                win = win_obj
                tb_by = collections.defaultdict(list)
                for tb in it.get("trafficBreakdown") or []:
                    tb_by[_FT.get(str(tb.get("fieldType", "")).lower(), str(tb.get("fieldType")))].append(tb)
                res["data_basis"] = "Per-object usage (AlgoSec permissive-rules analysis)"
            res["window"] = win
            for f in FIELDS:
                res["objects"].extend(_object_states(f, orig[f], tb_by.get(f, []), objects))
            if not win["ok"]:
                res["kind"] = KIND_INSUFF
                res["recommendation"] = "No change - usage evidence not reliable"
                res["reason"] = "Per-object usage exists but: %s." % "; ".join(win["problems"])
            else:
                incons = []
                for f in FIELDS:
                    objs = [o for o in res["objects"] if o["field"] == f]
                    zero = [o for o in objs if o["state"] == "Zero hits" and not o["is_any"]]
                    used = [o for o in objs if o["state"] in ("Used", "Partially used")]
                    res["mixed"][f] = bool(zero) and bool(used)
                    if zero and len(zero) == len(objs):
                        incons.append(f)
                        continue
                    for o in zero:
                        res["removed"][f].append(o["display"])
                    for o in objs:
                        if o["state"] == "Partially used" or (o["is_any"] and o["state"] == "Zero hits"):
                            res["narrowed"][f].append("%s -> used: %s" % (o["display"], ", ".join(o["used"][:10]) or "-"))
                    res["proposed"][f] = [o["display"] for o in objs if o["display"] not in res["removed"][f]]
                rem_n = sum(len(v) for v in res["removed"].values())
                nar_n = sum(len(v) for v in res["narrowed"].values())
                basis = "%s day(s) of logs, %s, analysis %s" % (win["log_days"], win["source"], win["calculated"])
                if incons:
                    res["kind"] = KIND_INCONS
                    res["recommendation"] = "Review manually - no automatic proposal"
                    res["reason"] = ("Every object in %s shows zero hits although the rule is in use (%s). "
                                     "A field is never proposed empty." % (", ".join(incons), basis))
                    for f in FIELDS:
                        res["removed"][f], res["narrowed"][f] = [], []
                        res["proposed"][f] = list(res["original"][f])
                elif rem_n or nar_n:
                    res["kind"] = KIND_TIGHTEN
                    parts = ["remove %d %s object(s)" % (len(res["removed"][f]), f.lower()) for f in FIELDS if res["removed"][f]]
                    parts += ["narrow %d %s object(s)" % (len(res["narrowed"][f]), f.lower()) for f in FIELDS if res["narrowed"][f]]
                    res["recommendation"] = "Tighten rule: " + ", ".join(parts)
                    why = ["%s %s: 0 hits" % (f, ", ".join(res["removed"][f])) for f in FIELDS if res["removed"][f]]
                    res["reason"] = ("%s in %s." % ("; ".join(why), basis)) if why else ("Partially used objects (%s)." % basis)
                else:
                    res["kind"] = KIND_ALL_USED
                    res["recommendation"] = "No change"
                    res["reason"] = "Every object with usage data had traffic (%s)." % basis
        else:
            res["kind"] = KIND_NO_DATA
            res["recommendation"] = "No change proposed"
            res["data_basis"] = "Rule-level usage only"
            if perm is None:
                res["reason"] = ("AlgoSec's per-object usage (permissive-rules analysis) is not available for this firewall%s."
                                 % ((": " + perm_err[:120]) if perm_err else ""))
            else:
                res["reason"] = ("AlgoSec reports per-IP/port usage only for rules in its permissive-rules analysis; "
                                 "this rule is not in it, so no object can be called unused.")
            if rule_hits is None and hits is None:
                res["reason"] += " Rule hit counts are not available either."
        # --- Policy Tuner additions (descriptive only; the decision logic above is unchanged)
        res["vendor"] = dev.get("brand") or NA
        res["application"] = list(r.get("application") or [])
        res["algosec_recs"] = dict((f, []) for f in FIELDS)
        for rc in (it.get("tightenPermissiveRuleRecommendations") or []) if it is not None else []:
            fld = _FT.get(str(rc.get("fieldType", "")).lower())
            if fld:
                res["algosec_recs"][fld].append("%s = %s (%s)" % (rc.get("name") or "?", ", ".join(_as_list(rc.get("definition"))) or "?",
                                                                 rc.get("recommendationOperation") or "AlgoSec recommendation"))
        res["validity"] = VALIDITY.get(res["kind"], NA)
        res["evidence_class"] = EVIDENCE.get(res["kind"], EVIDENCE_NONE)
        if res["evidence_class"] == EVIDENCE_STRONG and "imported" in (res["data_basis"] or "").lower():
            res["evidence_class"] = EVIDENCE_IMPORT
        win_ = res.get("window") or {}
        ev_src = res["data_basis"] or "none"
        for o in res["objects"]:
            o["evidence"] = ev_src
            if o["hits"] is None:
                o["validity"] = "No usage data for this object"
                o["evidence_class"] = EVIDENCE_NONE
            elif not win_.get("ok"):
                o["validity"] = "Insufficient / stale data: " + "; ".join(win_.get("problems") or [])
                o["evidence_class"] = EVIDENCE_NONE
            else:
                o["validity"] = "Valid (%s day(s) of logs, analysis %s)" % (win_.get("log_days"), win_.get("calculated"))
                o["evidence_class"] = EVIDENCE_IMPORT if "imported" in ev_src.lower() else EVIDENCE_STRONG
        res["fingerprint"] = _fingerprint(fw, rid, res["kind"], res["removed"], res["narrowed"])
        res["review_status"], res["remarks"], res["reviewed_by"], res["reviewed_at"] = "Pending Review", "", "", ""
        results.append(res)
    summary = {"firewall": fw, "vendor": dev.get("brand") or NA, "tree": dev.get("tree", ""),
               "permissive_available": perm is not None, "hits_available": hits is not None, "unused_available": unused is not None,
               "rules": len(results), "window_objects": win_obj, "window_rules": win_rule,
               "by_kind": dict(collections.Counter(r["kind"] for r in results)),
               "remove_src": sum(len(r["removed"]["Source"]) for r in results),
               "remove_dst": sum(len(r["removed"]["Destination"]) for r in results),
               "remove_svc": sum(len(r["removed"]["Service"]) for r in results),
               "errors": dict(data.get("errors") or {}), "fetched_at": data.get("fetched_at", "")}
    return results, summary


# --------------------------------------------------- AlgoSec Optimization
_REC = {
    "Unused Rules": ("Review rule for removal or disable", "AlgoSec unused-rules analysis: no traffic matched this rule"),
    "Covered / Shadowed": ("Remove - rule is fully covered (shadowed)", "AlgoSec covered-rules analysis"),
    "Redundant Special-Case": ("Review - redundant special case", "AlgoSec redundant special-case analysis"),
    "Consolidation Candidates": ("Merge into one rule", "AlgoSec consolidation analysis"),
    "Disabled Rules": ("Remove after confirming it is no longer needed", "Rule is disabled"),
    "Rules Without Logging": ("Enable logging", "AlgoSec: rule does not log traffic"),
    "Rules With Empty Comments": ("Add a comment / RFC reference", "AlgoSec: rule has no comment"),
    "Over-Permissive Rules": ("Tighten - see Rule Tightening", "AlgoSec permissive-rules analysis: unused ranges in the rule"),
    "Risky Rules": ("Restrict - address the AlgoSec risks", "AlgoSec risk analysis"),
    "Unattached Objects": ("Delete unused object", "AlgoSec: object is not used by any rule or rule group"),
    "Low-Hit Rules": ("Review necessity - low usage", "Rule hit count in the latest AlgoSec report period"),
}


def _rule_fields(x):
    return {"rule_id": str(x.get("ruleId", x.get("rule_id", ""))),
            "rule_num": str(x.get("ruleNumber", x.get("ruleNum", ""))),
            "rule_name": str(x.get("ruleName") or x.get("name") or x.get("ruleId") or ""),
            "source": _as_list(x.get("sources", x.get("source"))),
            "destination": _as_list(x.get("destinations", x.get("destination"))),
            "service": _as_list(x.get("services", x.get("service"))),
            "action": str(x.get("action") or "")}


def optimization_findings(data, settings=None):
    """data = fwaudit_algosec.fetch_optimization(...) for ONE firewall."""
    s = _s(settings)
    dev = data.get("device") or {}
    fw = dev.get("display") or dev.get("tree") or "?"
    rules = dict((str(r.get("id")), r) for r in data.get("rules") or [])
    hits = data.get("hits") or {}
    cats = data.get("categories") or {}
    umeta = data.get("unused_meta") or {}
    last_use = dict((str(u.get("ruleId")), str(u.get("lastUseDate") or "")) for u in cats.get("Unused Rules") or [])
    out = []

    def add(cat, x, extra_rec="", extra_reason=""):
        f = _rule_fields(x)
        base = rules.get(f["rule_id"]) or {}
        rec, why = _REC[cat]
        out.append({
            "firewall": fw, "category": cat, "rule_id": f["rule_id"], "rule_num": f["rule_num"] or base.get("num", ""),
            "rule_name": (base.get("name") if base.get("name") and f["rule_name"] == f["rule_id"] else f["rule_name"]) or base.get("name", ""),
            "source": f["source"] or base.get("source", []), "destination": f["destination"] or base.get("destination", []),
            "service": f["service"] or base.get("service", []), "action": f["action"] or base.get("action", ""),
            "hits": hits.get(f["rule_id"]) if f["rule_id"] in hits else (0 if cat == "Unused Rules" else None),
            "last_hit": last_use.get(f["rule_id"], ""),
            "recommendation": rec + (" " + extra_rec if extra_rec else ""),
            "reason": why + (": " + extra_reason if extra_reason else "") + ".",
            "review_status": "Pending Review", "remarks": ""})

    for x in cats.get("Unused Rules") or []:
        add("Unused Rules", x, "", "no hits in %s day(s) (calculated %s); last use %s" % (
            umeta.get("configuredLogAnalysisDays", "?"), umeta.get("calculationTime", "?"), x.get("lastUseDate") or "never"))
    for x in cats.get("Covered / Shadowed") or []:
        by = ", ".join(str(c.get("ruleName") or c.get("ruleNumber") or c.get("ruleId")) for c in (x.get("coveredBy") or []))
        add("Covered / Shadowed", x, "by %s" % by if by else "", "every flow is matched earlier by %s" % (by or "other rules"))
    for x in cats.get("Redundant Special-Case") or []:
        main, sc = x.get("rule") or {}, x.get("specialCaseRule") or {}
        add("Redundant Special-Case", sc, "of rule %s" % (main.get("ruleNum") or main.get("ruleId", "")),
            "this rule is a special case of rule %s with the same outcome" % (main.get("ruleNum") or main.get("ruleId", "")))
    for g in cats.get("Consolidation Candidates") or []:
        members = g.get("rules") or []
        ids = ", ".join(str(m.get("ruleNum") or m.get("ruleId")) for m in members)
        for m in members:
            add("Consolidation Candidates", m, "(rules %s)" % ids, "rules differ only in %s" % str(g.get("consolidatedBy", "one field")).lower())
    for cat in ("Disabled Rules", "Rules Without Logging", "Rules With Empty Comments"):
        for x in cats.get(cat) or []:
            add(cat, x)
    for x in cats.get("Over-Permissive Rules") or []:
        rd = x.get("ruleData") if isinstance(x.get("ruleData"), dict) else x
        add("Over-Permissive Rules", rd, "", "rule used for %s of its allowed traffic; last use %s" % (x.get("percentage", "?"), x.get("lastUse", "?")))
    for x in cats.get("Risky Rules") or []:
        risks = "; ".join("%s %s" % (k.get("severity", ""), k.get("title", "")) for k in (x.get("risks") or []))
        add("Risky Rules", x, "", risks[:300])
    for x in cats.get("Unattached Objects") or []:
        out.append({"firewall": fw, "category": "Unattached Objects", "rule_id": "", "rule_num": "", "rule_name": "",
                    "source": [], "destination": [], "service": [], "action": "", "hits": None, "last_hit": "",
                    "object": "%s (%s)" % (x.get("name"), x.get("kind")),
                    "recommendation": _REC["Unattached Objects"][0] + ": " + str(x.get("name")),
                    "reason": _REC["Unattached Objects"][1] + ".", "review_status": "Pending Review", "remarks": ""})
    thr = int(s["low_hit_threshold"])
    listed_unused = set(last_use)
    for rid, h in hits.items():
        if rid in listed_unused or h is None:
            continue
        if 0 <= h < thr:
            add("Low-Hit Rules", {"ruleId": rid}, "(%d hit(s))" % h, "%d hit(s), below the low-hit threshold of %d" % (h, thr))
    for f in out:
        f["fingerprint"] = _fingerprint(f["firewall"], f["rule_id"] or f.get("object", ""), f["category"], f["recommendation"], "")
    summary = {"firewall": fw, "findings": len(out), "by_category": dict(collections.Counter(f["category"] for f in out)),
               "not_available": dict(data.get("errors") or {}), "rules_total": len(rules),
               "fetched_at": data.get("fetched_at", "")}
    return out, summary


# ----------------------------------------------------- review store + audit
class ReviewStore(object):
    """Review decisions keyed by firewall|rule|kind; a decision applies only
    while the proposal is unchanged (same fingerprint)."""

    def __init__(self, path):
        self.path = path
        self.data = {"version": 1, "items": {}}
        if path and os.path.isfile(path):
            with open(path, "r", encoding="utf-8") as f:
                d = json.load(f)
            if isinstance(d, dict) and isinstance(d.get("items"), dict):
                self.data = d

    @staticmethod
    def key(r):
        return "%s|%s|%s" % (r.get("firewall"), r.get("rule_id") or r.get("object", ""), r.get("kind") or r.get("category"))

    def apply(self, results):
        for r in results:
            it = self.data["items"].get(self.key(r))
            if not it:
                continue
            if it.get("fingerprint") == r.get("fingerprint"):
                r["review_status"], r["remarks"] = it.get("status", "Pending Review"), it.get("remarks", "")
                r["reviewed_by"], r["reviewed_at"] = it.get("by", ""), it.get("at", "")
            else:
                r["review_status"] = "Pending Review"
                r["remarks"] = "Earlier decision (%s by %s on %s) no longer applies: the proposal changed." % (
                    it.get("status"), it.get("by"), it.get("at"))
        return results

    def decide(self, results, status, remarks, by, trail=None):
        if status not in REVIEW_STATES:
            raise ValueError("status must be one of %s" % (REVIEW_STATES,))
        if status != "Pending Review" and not (by or "").strip():
            raise ValueError("A reviewer name is required.")
        now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        for r in results:
            k = self.key(r)
            it = self.data["items"].setdefault(k, {"history": []})
            prev = it.get("status", "Pending Review")
            it.update({"fingerprint": r.get("fingerprint"), "status": status, "remarks": remarks or "", "by": by, "at": now})
            it["history"].append({"at": now, "by": by, "from": prev, "to": status, "remarks": remarks or "",
                                  "fingerprint": r.get("fingerprint")})
            r["review_status"], r["remarks"], r["reviewed_by"], r["reviewed_at"] = status, remarks or "", by, now
            if trail:
                trail.add("review_decision", by, r.get("firewall"), r.get("rule_id") or r.get("object", ""),
                          {"from": prev, "to": status, "remarks": remarks or "", "kind": r.get("kind") or r.get("category"),
                           "fingerprint": r.get("fingerprint")})
        self.save()

    def save(self):
        if not self.path:
            return
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.data, f, indent=2)
        os.replace(tmp, self.path)


class AuditTrail(object):
    """Append-only JSON-lines log of analyses, proposals, decisions, exports."""

    def __init__(self, path):
        self.path = path

    def add(self, event, by, firewall="", rule_id="", details=None):
        if not self.path:
            return
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        rec = {"at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "event": event, "by": by or "",
               "firewall": firewall or "", "rule_id": rule_id or "", "details": details or {}}
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, sort_keys=True) + "\n")

    def read(self, firewalls=None):
        out = []
        if not self.path or not os.path.isfile(self.path):
            return out
        with open(self.path, "r", encoding="utf-8") as f:
            for line in f:
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if firewalls is None or rec.get("firewall") in firewalls or not rec.get("firewall"):
                    out.append(rec)
        return out


def save_run_snapshot(folder, kind, raw_by_fw, results, by):
    """Preserve the original data and the proposals of one analysis run."""
    os.makedirs(folder, exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    p = os.path.join(folder, "%s_run_%s.json" % (kind, stamp))
    with open(p, "w", encoding="utf-8") as f:
        json.dump({"module": MODULE_VERSION, "kind": kind, "at": stamp, "by": by, "input": raw_by_fw,
                   "results": results}, f, default=str)
    return p


# --------------------------------------------------- usage import template
TEMPLATE_HEADERS = ["Firewall", "Rule ID", "Field (Source/Destination/Service)", "Object or IP/Port", "Hit Count",
                    "Last Hit Date", "Log Days Covered", "Analysis Date (YYYY-MM-DD)"]


def write_usage_template(path):
    with open(path, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(TEMPLATE_HEADERS)
        w.writerow(["DC-CORE-FW-01", "APP_TO_DB_ACCESS", "Source", "10.10.10.10", "150", "2026-11-20", "90", "2026-11-27"])
        w.writerow(["DC-CORE-FW-01", "APP_TO_DB_ACCESS", "Source", "10.10.10.20", "0", "", "90", "2026-11-27"])
    return path


def load_usage_csv(path):
    """-> {"FW|RULE": {"log_days", "calculated", "objects": [(field, name, hits, last)]}}"""
    out = {}
    with open(path, "r", encoding="utf-8-sig", newline="") as f:
        rd = csv.reader(f)
        head = next(rd, None)
        if not head or len(head) < 6:
            raise ValueError("Not a PolicyPulse usage template (expected columns: %s)" % ", ".join(TEMPLATE_HEADERS))
        for row in rd:
            if len(row) < 5 or not row[0].strip() or not row[1].strip():
                continue
            k = "%s|%s" % (row[0].strip(), row[1].strip())
            rec = out.setdefault(k, {"log_days": None, "calculated": None, "objects": []})
            hv = row[4].strip()
            rec["objects"].append((row[2].strip(), row[3].strip(), hv if hv != "" else None, row[5].strip() if len(row) > 5 else ""))
            if len(row) > 6 and row[6].strip():
                rec["log_days"] = row[6].strip()
            if len(row) > 7 and row[7].strip():
                rec["calculated"] = row[7].strip()
    return out


def data_from_import(imported):
    """Offline mode: build per-firewall analysis input from an imported usage
    file alone (no AlgoSec connection). Rule hit count = sum of object hits
    only when every object has a hit value; otherwise unknown."""
    by_fw = collections.OrderedDict()
    for key, rec in imported.items():
        fw, rid = key.split("|", 1) if "|" in key else ("Imported", key)
        d = by_fw.setdefault(fw, {"device": {"display": fw, "tree": fw}, "fetched_at": "", "rules": [], "objects": {},
                                  "hits": {}, "unused": None, "unused_meta": {}, "permissive": [],
                                  "errors": {}, "source": "Imported usage file"})
        flds = collections.OrderedDict((f, []) for f in FIELDS)
        vals = []
        for (fld, name, h, _last) in rec["objects"]:
            f = _FT.get(str(fld).lower(), str(fld).title())
            if f in flds and name not in flds[f]:
                flds[f].append(name)
            vals.append(_int(h))
        d["rules"].append({"id": rid, "num": "", "name": rid, "source": flds["Source"], "destination": flds["Destination"],
                           "service": flds["Service"], "action": "", "enable": ""})
        if vals and all(v is not None for v in vals):
            d["hits"][rid] = sum(vals)
    for d in by_fw.values():
        if not d["hits"]:
            d["hits"] = None
    return by_fw


# --------------------------------------------------------------- Excel
CUSTOM_COLUMNS = ["Firewall Name", "Rule ID", "Rule Name", "Source IP", "Destination IP", "Service / Port", "Hit Count",
                  "Last Hit Date", "Proposed Source IP", "Proposed Destination IP", "Proposed Service / Port",
                  "Removed Source IP", "Removed Destination IP", "Removed Service / Port", "Recommendation", "Reason",
                  "Review Status", "Remarks"]
_KIND_FILL = {KIND_TIGHTEN: ("FFEB9C", "7F6000"), KIND_ZERO_RULE: ("FFC7CE", "9C0006"),
              KIND_INCONS: ("FCE4D6", "843C0C"), KIND_INSUFF: ("EDEDED", "595959"),
              KIND_NO_DATA: ("F2F2F2", "595959"), KIND_ALL_USED: ("C6EFCE", "006100")}
_REVIEW_FILL = {"Approved": ("C6EFCE", "006100"), "Rejected": ("FFC7CE", "9C0006"), "Pending Review": ("FFEB9C", "9C5700")}


def _j(v):
    return "\n".join(v) if isinstance(v, (list, tuple)) else ("" if v is None else str(v))


def _stamp_lines(title_extra, by):
    return ["Generated %s by %s - PolicyPulse %s" % (datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), by or "operator", MODULE_VERSION),
            title_extra,
            "Recommendations only. No firewall rule was changed. Every row needs human review before an RFC."]


DETAIL_COLUMNS = ["Firewall Name", "Firewall Vendor", "Rule ID", "Rule Name", "Original Source", "Proposed Source", "Removed Source",
                  "Original Destination", "Proposed Destination", "Removed Destination", "Original Service / Port",
                  "Proposed Service / Port", "Removed Service / Port", "Rule Action", "Rule Status", "Hit Count", "Last Usage Date",
                  "Recommendation Category", "Recommendation Reason"]
DETAIL_EXTRA = ["Recommendation", "AlgoSec Recommended Objects", "Narrow (partially used objects)", "Data Validity",
                "Evidence Classification", "Evidence Basis", "Rule No.", "Application", "From Zone", "To Zone", "Review Status", "Remarks",
                "Reviewed By", "Reviewed At", "Proposal ID"]


def _data_source():
    """'SIMULATED ...' when PolicyPulse runs in offline development mode (set by the GUI on the core proxy)."""
    C = core()
    if getattr(C, "SIMULATED", False):
        return "SIMULATED ALGOSEC DATA - OFFLINE DEVELOPMENT MODE (not real Bank firewall data)"
    return "AlgoSec API (read-only)"


def _na(v):
    return NA if v in (None, "") else v


def write_tightening_custom(results, summaries, path, by="", trail=None):
    """Customized PolicyPulse Rule Tightening report: Summary, Rule Tightening Details,
    Object Usage Evidence, Data Validity (+ Audit Trail). Values are AlgoSec's; nothing is invented."""
    C = core()
    bk = C.Book()
    RED = C.sty(bold=True, color="9C0006", fill="FFC7CE")
    GREEN = C.sty(color="006100", fill="C6EFCE")
    GREY = C.sty(italic=True, color="595959", fill="EDEDED")
    now_txt = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    # ---- Sheet 1 Summary
    ws = bk.sheet("Summary")
    C.title_block(ws, "Intelligence Policy Tuner - AlgoSec Rule Tightening (PolicyPulse customized report)", _stamp_lines(
        "Firewalls: %s" % ", ".join(sm["firewall"] for sm in summaries), by))
    with_rec = [r for r in results if r["kind"] == KIND_TIGHTEN]
    manual = [r for r in results if r["kind"] in (KIND_INSUFF, KIND_NO_DATA, KIND_INCONS)]
    totals = [["Total firewalls analyzed", len(summaries)], ["Total rules analyzed", len(results)],
              ["Total rules with tightening recommendations", len(with_rec)],
              ["Zero-hit rules (whole rule unused)", sum(1 for r in results if r["kind"] == KIND_ZERO_RULE)],
              ["Source IPs / objects proposed for removal", sum(len(r["removed"]["Source"]) for r in results)],
              ["Destination IPs / objects proposed for removal", sum(len(r["removed"]["Destination"]) for r in results)],
              ["Services / ports proposed for removal", sum(len(r["removed"]["Service"]) for r in results)],
              ["Rules requiring manual investigation (insufficient / missing / inconclusive data)", len(manual)],
              ["Rules with INSUFFICIENT EVIDENCE", sum(1 for r in results if r.get("evidence_class") == EVIDENCE_NONE)],
              ["Analysis date and time", max((sm.get("fetched_at") or "" for sm in summaries), default="") or now_txt],
              ["Report generated", now_txt],
              ["Data source", _data_source()]]
    r0 = 6
    C.table(ws, r0, ["Item", "Value"], totals, [62, 24], center_cols=(2,))
    r1 = r0 + len(totals) + 3
    rows = []
    for sm in summaries:
        k = sm["by_kind"]
        wo = sm["window_objects"]
        rows.append([sm["firewall"], sm.get("vendor", NA), sm["rules"], k.get(KIND_TIGHTEN, 0), k.get(KIND_ZERO_RULE, 0), sm["remove_src"],
                     sm["remove_dst"], sm["remove_svc"], k.get(KIND_INSUFF, 0) + k.get(KIND_NO_DATA, 0) + k.get(KIND_INCONS, 0),
                     "Valid" if wo["ok"] else "Not valid: " + "; ".join(wo["problems"])])
    C.table(ws, r1, ["Firewall", "Vendor", "Rules", "Rules With Recommendations", "Zero-Hit Rules", "Source Removals",
                     "Destination Removals", "Service Removals", "Manual Investigation", "Per-Object Data Validity"],
            rows or [["(none)"] + [""] * 9], [26, 16, 8, 14, 10, 11, 12, 11, 12, 60], center_cols=range(3, 10))
    r2 = r1 + len(rows) + 3
    C.table(ws, r2, ["Recommendation Category", "Meaning"], [list(x) for x in CATEGORY_HELP], [36, 110])
    if "SIMULATED" in _data_source():
        ws.restyle(r0 + len(totals), 2, RED)
    frows = []
    for sm in summaries:
        wo, wr = sm["window_objects"], sm["window_rules"]
        frows.append([sm["firewall"], sm.get("vendor", NA), sm.get("tree") or NA, sm["rules"],
                      "Available" if sm.get("hits_available") else NA, "Available" if sm.get("unused_available") else NA,
                      "Available" if sm.get("permissive_available") else NA, NA if wo["log_days"] is None else wo["log_days"],
                      wo["calculated"] or NA, sm.get("fetched_at") or NA, _data_source()])
    fw_info = lambda wf: C.table(wf, 1, ["Firewall Name", "Vendor", "AlgoSec Device Tree Name", "Rules Analyzed", "Rule Hit Counts", "Unused-Rules Analysis",
                    "Per-Object Usage (tightenPermissive)", "Log Days", "AlgoSec Analysis Date", "Retrieved At", "Data Source"],
            frows or [["(none)"] + [""] * 10], [26, 18, 24, 10, 14, 16, 22, 9, 18, 18, 50], center_cols=(4, 5, 6, 7, 8))
    # ---- Sheet 2 Rule Tightening Details
    wd = bk.sheet("Rule Tightening Details")
    drows = []
    for r in results:
        drows.append([r["firewall"], r.get("vendor", NA), r["rule_id"], r["rule_name"],
                      _j(r["original"]["Source"]), _j(r["proposed"]["Source"]), _j(r["removed"]["Source"]),
                      _j(r["original"]["Destination"]), _j(r["proposed"]["Destination"]), _j(r["removed"]["Destination"]),
                      _j(r["original"]["Service"]), _j(r["proposed"]["Service"]), _j(r["removed"]["Service"]),
                      _na(r["action"]), _na(r["enabled"]), NA if r["hits"] is None else r["hits"], _na(r["last_hit"]),
                      r["kind"], r["reason"],
                      r["recommendation"], _j(sum((r.get("algosec_recs", {}).get(f, []) for f in FIELDS), [])),
                      _j(sum((r["narrowed"][f] for f in FIELDS), [])), r.get("validity", NA), r.get("evidence_class", EVIDENCE_NONE),
                      r["data_basis"], r["rule_num"],
                      _j(r.get("application") or []), r["from_zone"], r["to_zone"], r["review_status"], r["remarks"],
                      r.get("reviewed_by", ""), r.get("reviewed_at", ""), r["fingerprint"]])
    widths = [22, 14, 16, 24, 30, 30, 26, 30, 30, 26, 22, 22, 20, 10, 10, 9, 16, 26, 50,
              32, 36, 34, 22, 30, 30, 8, 16, 12, 12, 15, 26, 14, 17, 22]
    C.table(wd, 1, DETAIL_COLUMNS + DETAIL_EXTRA, drows or [["(no rules)"] + [""] * 33], widths, center_cols=(14, 15, 16, 30))
    for i, r in enumerate(results, 2):
        for f, (cp, cr) in zip(FIELDS, ((6, 7), (9, 10), (12, 13))):
            if r["removed"][f]:
                wd.restyle(i, cr, RED)
                wd.restyle(i, cp, GREEN)
        if r["hits"] is None:
            wd.restyle(i, 16, GREY)
        kf = _KIND_FILL.get(r["kind"])
        if kf:
            wd.restyle(i, 18, C.sty(bold=True, color=kf[1], fill=kf[0]))
        if r.get("validity") != "Valid":
            wd.restyle(i, 23, GREY)
        if r.get("evidence_class") == EVIDENCE_NONE:
            wd.restyle(i, 24, C.sty(bold=True, color="9C5700", fill="FFEB9C"))
        rf = _REVIEW_FILL.get(r["review_status"])
        if rf:
            wd.restyle(i, 30, C.sty(bold=True, color=rf[1], fill=rf[0], h="center"))
    if results:
        wd.validations.append(("AD2:AD%d" % (len(results) + 1), list(REVIEW_STATES)))
    # ---- Sheet 3 Object Usage Evidence
    wo_ = bk.sheet("Object Usage Evidence")
    orows = []
    for r in results:
        for o in r["objects"]:
            is_svc = o["field"] == "Service"
            orows.append([r["firewall"], r["rule_id"], r["rule_name"], o["field"], "" if is_svc else o["display"], o["display"] if is_svc else "",
                          NA if o["hits"] is None else o["hits"], _na(o["last"]), "%s - %s" % (o["state"], o["action"]),
                          o.get("evidence", r["data_basis"]), o.get("validity", NA),
                          ", ".join(o["used"][:15]) or "-", ", ".join(o["unused"][:15]) or "-", o.get("evidence_class", EVIDENCE_NONE)])
    C.table(wo_, 1, ["Firewall Name", "Rule ID", "Rule Name", "Object Type", "Object Name / IP", "Service / Port", "Usage Count",
                     "Last Usage Date", "Recommendation", "Evidence Source", "Data Validity", "Used Values (AlgoSec)", "Unused Ranges (AlgoSec)",
                     "Evidence Classification"],
            orows or [["(no per-object usage data returned by AlgoSec)"] + [""] * 13],
            [22, 16, 24, 12, 34, 22, 11, 16, 40, 40, 40, 34, 40, 30], center_cols=(7,))
    for i, row in enumerate(orows, 2):
        if row[8].startswith("Zero hits"):
            wo_.restyle(i, 9, RED)
        elif row[8].startswith("Used"):
            wo_.restyle(i, 9, GREEN)
        if row[6] == NA:
            wo_.restyle(i, 7, GREY)
        if not str(row[10]).startswith("Valid"):
            wo_.restyle(i, 11, GREY)
    # ---- Sheet 4 Data Validity
    wv = bk.sheet("Data Validity")
    vrows = []
    for sm in summaries:
        errs = sm.get("errors") or {}
        for label, w, avail_key, err_key in (("Per-object usage (tightenPermissive)", sm["window_objects"], "permissive_available",
                                              "Per-object usage (permissive analysis)"),
                                             ("Rule-level usage (unused rules / hit counts)", sm["window_rules"], "unused_available", "Unused rules")):
            avail = sm.get(avail_key, True)
            log_status = (NA if w["log_days"] is None else "%s day(s) with logs%s" % (
                w["log_days"], (", %s day(s) without logs" % w["gap_days"]) if w["gap_days"] is not None else ""))
            period = ("%s .. %s" % (w["start"], w["end"])) if (w.get("start") or w.get("end")) else (
                ("%s day(s)" % w["total_days"]) if w.get("total_days") else NA)
            fresh = NA if not w["calculated"] else ("analysis %s" % w["calculated"] + (" (STALE)" if any("stale" in p for p in w["problems"]) else ""))
            api = ("OK" if avail else "Not available: %s" % (errs.get(err_key) or "no data returned")[:200])
            valid = "Valid" if (w["ok"] and avail) else "Not valid"
            why = "" if valid == "Valid" else ("; ".join(w["problems"]) or "API data not available")
            vrows.append([sm["firewall"], label, sm.get("fetched_at", ""), log_status, period, fresh, api, valid, why])
        for k, v in errs.items():
            if k not in ("Per-object usage (permissive analysis)", "Unused rules"):
                vrows.append([sm["firewall"], k, sm.get("fetched_at", ""), NA, NA, NA, "Not available: %s" % v[:200], "Not used", v[:300]])
    C.table(wv, 1, ["Firewall", "Evidence", "Analysis Date", "Log Collection Status", "Available Analysis Period", "Data Freshness",
                    "API Response Status", "Recommendation Validation", "Reason For Insufficient Data"],
            vrows or [["(none)"] + [""] * 8], [24, 36, 18, 30, 26, 26, 50, 16, 70])
    for i, row in enumerate(vrows, 2):
        wv.restyle(i, 8, C.sty(bold=True, h="center", color="006100" if row[7] == "Valid" else "9C0006",
                               fill="C6EFCE" if row[7] == "Valid" else "FFC7CE"))
    # ---- Firewall Information
    wf = bk.sheet("Firewall Information")
    fw_info(wf)
    for i, row in enumerate(frows, 2):
        for c in (5, 6, 7):
            if row[c - 1] == NA:
                wf.restyle(i, c, GREY)
    # ---- Limitations
    wl = bk.sheet("Limitations")
    lim = list(LIMITATIONS)
    if "SIMULATED" in _data_source():
        lim.insert(0, "THIS REPORT USES SIMULATED ALGOSEC DATA (offline development mode). It is NOT real Bank firewall or AlgoSec data "
                      "and must not be used to prepare real RFCs.")
    C.table(wl, 1, ["#", "Limitation"], [[i, x] for i, x in enumerate(lim, 1)], [5, 150])
    if "SIMULATED" in _data_source():
        wl.restyle(2, 2, RED)
    _audit_sheet(bk, trail, set(sm["firewall"] for sm in summaries))
    bk.save(path)
    if trail:
        trail.add("export_custom_report", by, "", "", {"path": path, "rows": len(results)})
    return path


def _audit_sheet(bk, trail, fws):
    C = core()
    wa = bk.sheet("Audit Trail")
    ev = trail.read(fws) if trail else []
    C.table(wa, 1, ["At", "Event", "By", "Firewall", "Rule ID", "Details"],
            [[e["at"], e["event"], e["by"], e["firewall"], e["rule_id"], json.dumps(e["details"], sort_keys=True)[:1000]] for e in ev[-5000:]]
            or [["(no events yet)", "", "", "", "", ""]], [19, 22, 16, 22, 18, 100])


def write_optimization_custom(findings, summaries, path, by="", trail=None):
    C = core()
    bk = C.Book()
    ws = bk.sheet("Summary")
    C.title_block(ws, "AlgoSec Optimization - PolicyPulse review report", _stamp_lines(
        "Firewalls: %s" % ", ".join(sm["firewall"] for sm in summaries), by))
    cats = ["Unused Rules", "Low-Hit Rules", "Covered / Shadowed", "Redundant Special-Case", "Consolidation Candidates",
            "Disabled Rules", "Rules Without Logging", "Rules With Empty Comments", "Over-Permissive Rules", "Risky Rules",
            "Unattached Objects"]
    rows = [[sm["firewall"], sm["rules_total"]] + [sm["by_category"].get(c, 0) for c in cats] +
            [", ".join(sm["not_available"].keys()) or "-"] for sm in summaries]
    C.table(ws, 6, ["Firewall", "Rules"] + cats + ["Not Available From AlgoSec"], rows or [["(none)"] + [""] * 13],
            [24, 8] + [11] * len(cats) + [44], center_cols=range(2, 14))
    wd = bk.sheet("Findings")
    drows = []
    for f in findings:
        drows.append([f["firewall"], f["rule_id"], f["rule_name"] or f.get("object", ""), _j(f["source"]), _j(f["destination"]),
                      _j(f["service"]), "" if f["hits"] is None else f["hits"], f["last_hit"],
                      _j(f["source"]), _j(f["destination"]), _j(f["service"]), "", "", "",
                      f["recommendation"], f["reason"], f["review_status"], f["remarks"], f["category"], f["rule_num"], f["action"]])
    C.table(wd, 1, CUSTOM_COLUMNS + ["Finding Category", "Rule No.", "Action"], drows or [["(no findings)"] + [""] * 20],
            [22, 16, 24, 28, 28, 20, 9, 16, 28, 28, 20, 14, 14, 14, 36, 48, 15, 30, 24, 8, 9], center_cols=(7, 17, 20))
    for i, f in enumerate(findings, 2):
        rf = _REVIEW_FILL.get(f["review_status"])
        if rf:
            wd.restyle(i, 17, C.sty(bold=True, color=rf[1], fill=rf[0], h="center"))
        if f["category"] in ("Unused Rules", "Covered / Shadowed", "Unattached Objects"):
            wd.restyle(i, 15, C.sty(bold=True, color="9C0006", fill="FFC7CE"))
    if findings:
        wd.validations.append(("Q2:Q%d" % (len(findings) + 1), list(REVIEW_STATES)))
    wn = bk.sheet("Not Available")
    nrows = [[sm["firewall"], k, v] for sm in summaries for k, v in sm["not_available"].items()]
    C.table(wn, 1, ["Firewall", "Category", "Reason (from AlgoSec)"], nrows or [["(everything was available)", "", ""]], [24, 28, 110])
    _audit_sheet(bk, trail, set(sm["firewall"] for sm in summaries))
    bk.save(path)
    if trail:
        trail.add("export_custom_report", by, "", "", {"path": path, "rows": len(findings), "kind": "optimization"})
    return path


def _flatten(v):
    if isinstance(v, list):
        return "; ".join(_flatten(x) for x in v)
    if isinstance(v, dict):
        if "name" in v and len(v) <= 3:
            return str(v.get("name"))
        return json.dumps(v, sort_keys=True)
    return "" if v is None else str(v)


def write_algosec_data_workbook(raw_by_fw, path, title, standard_files=None):
    """AlgoSec data with AlgoSec's own field names and values, one sheet per
    category. No PolicyPulse interpretation is added."""
    C = core()
    bk = C.Book()
    ws = bk.sheet("Index")
    C.title_block(ws, title, ["Generated %s. Field names and values exactly as returned by the AlgoSec API."
                              % datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                              "AlgoSec's own report files (PDF/CSV) are listed below and saved unchanged next to this workbook."])
    idx = []
    for fw, data in raw_by_fw.items():
        for cat, items in (data.get("categories") or {}).items():
            idx.append([fw, cat, len(items), "available"])
        for cat, err in (data.get("errors") or {}).items():
            idx.append([fw, cat, "", "NOT available: %s" % err[:200]])
        for sf in (standard_files or {}).get(fw, {}).get("files", []):
            idx.append([fw, sf["what"], os.path.basename(sf["file"]) if sf["file"] else "", sf["status"]])
    C.table(ws, 5, ["Firewall", "AlgoSec Data / File", "Items / File", "Status"], idx or [["(none)", "", "", ""]], [26, 44, 40, 80])
    used = set()
    for fw, data in raw_by_fw.items():
        for cat, items in (data.get("categories") or {}).items():
            flat = []
            for it in items or []:
                if not isinstance(it, dict):
                    it = {"value": it}
                flat.append(dict((k, v) for k, v in it.items() if not str(k).startswith("_")))
            keys = []
            for it in flat:
                for k in it:
                    if k not in keys:
                        keys.append(k)
            nm = re.sub(r"[\[\]:*?/\\]", "_", ("%s %s" % (fw, cat)))[:31]
            base, n = nm, 2
            while nm in used:
                nm = (base[:28] + "_%d" % n)
                n += 1
            used.add(nm)
            sh = bk.sheet(nm)
            C.table(sh, 1, ["firewall"] + keys or ["firewall"], [[fw] + [_flatten(it.get(k)) for k in keys] for it in flat]
                    or [[fw, "(empty)"]], [20] + [22] * len(keys))
    bk.save(path)
    return path


# ------------------------------------------------------------- self-test
def _example_data(now):
    """The worked example: DC-CORE-FW-01 / APP_TO_DB_ACCESS."""
    calc = (now - datetime.timedelta(days=1)).strftime("%Y-%m-%d %H:%M")
    rule = {"id": "R100", "num": "12", "name": "APP_TO_DB_ACCESS", "source": ["10.10.10.10", "10.10.10.20", "10.10.10.30"],
            "destination": ["172.16.10.10", "172.16.10.20"], "service": ["TCP-443", "TCP-8443", "TCP-8080"],
            "action": "allow", "enable": "enabled", "from_zone": "app", "to_zone": "db"}

    def tb(ft, name, hits):
        return {"fieldType": ft, "name": name, "usage": [{"name": name, "count": hits, "date": "2026-11-26 10:00"}] if hits else [],
                "unused": [] if hits else [name]}
    item = {"ruleData": {"ruleId": "R100", "ruleNumber": 12, "ruleName": "APP_TO_DB_ACCESS"}, "count": 575, "lastUse": "2026-11-26 10:00",
            "trafficBreakdown": [tb("src", "10.10.10.10", 150), tb("src", "10.10.10.20", 0), tb("src", "10.10.10.30", 75),
                                 tb("dst", "172.16.10.10", 200), tb("dst", "172.16.10.20", 0),
                                 tb("srv", "TCP-443", 100), tb("srv", "TCP-8443", 0), tb("srv", "TCP-8080", 50)],
            "_meta": {"totalLogDays": 90, "daysWithLogs": 90, "daysWithoutLogs": 0, "calculationTime": calc, "reportName": "afa-900"}}
    zero = {"id": "R200", "num": "13", "name": "OLD_FTP", "source": ["10.9.9.9"], "destination": ["172.16.9.9"],
            "service": ["TCP-21"], "action": "allow", "enable": "enabled"}
    other = {"id": "R300", "num": "14", "name": "WEB_IN", "source": ["any"], "destination": ["172.16.1.1"],
             "service": ["TCP-443"], "action": "allow", "enable": "enabled"}
    return {"device": {"display": "DC-CORE-FW-01", "tree": "dc_core_fw_01"}, "fetched_at": now.strftime("%Y-%m-%d %H:%M:%S"),
            "rules": [rule, zero, other], "objects": {}, "hits": {"R100": 575, "R300": 9000},
            "unused": {"R200": "2026-03-01"}, "unused_meta": {"configuredLogAnalysisDays": 90, "calculationTime": calc},
            "permissive": [item], "errors": {}}


def run_selftest(core_mod=None):
    import tempfile
    import zipfile
    import shutil
    import xml.etree.ElementTree as ET
    if core_mod is not None:
        set_core(core_mod)
    lines, fails = [], []

    def check(label, cond, detail=""):
        lines.append("%s %s%s" % ("PASS" if cond else "FAIL", label, (" - " + str(detail)) if (detail and not cond) else ""))
        if not cond:
            fails.append(label)

    now = datetime.datetime(2026, 11, 28, 9, 0)
    tmp = tempfile.mkdtemp(prefix="fwaudit_tight_test_")
    try:
        d = _example_data(now)
        res, sm = analyze_tightening(d, {}, now)
        by = dict((r["rule_id"], r) for r in res)
        r = by["R100"]
        check("worked example: object tightening proposed", r["kind"] == KIND_TIGHTEN, r["kind"])
        check("zero-hit source IP detected", r["removed"]["Source"] == ["10.10.10.20"], r["removed"]["Source"])
        check("zero-hit destination IP detected", r["removed"]["Destination"] == ["172.16.10.20"], r["removed"]["Destination"])
        check("zero-hit service port detected", r["removed"]["Service"] == ["TCP-8443"], r["removed"]["Service"])
        check("proposed rule keeps the used values", r["proposed"] == {"Source": ["10.10.10.10", "10.10.10.30"],
              "Destination": ["172.16.10.10"], "Service": ["TCP-443", "TCP-8080"]}, r["proposed"])
        check("original rule preserved", r["original"]["Source"] == ["10.10.10.10", "10.10.10.20", "10.10.10.30"])
        check("mixed used/unused flagged per field", r["mixed"] == {"Source": True, "Destination": True, "Service": True})
        check("reason states evidence + window", "0 hits" in r["reason"] and "90 day(s)" in r["reason"], r["reason"])
        z = by["R200"]
        check("zero-hit RULE kept separate from zero-hit objects", z["kind"] == KIND_ZERO_RULE and not any(z["removed"].values()), z["kind"])
        o = by["R300"]
        check("rule without per-object data: no change proposed", o["kind"] == KIND_NO_DATA and not any(o["removed"].values()))
        # stale analysis
        d2 = _example_data(now)
        d2["permissive"][0]["_meta"]["calculationTime"] = "2026-10-01 00:00"
        r2 = dict((x["rule_id"], x) for x in analyze_tightening(d2, {}, now)[0])["R100"]
        check("stale analysis -> no removals", r2["kind"] == KIND_INSUFF and not any(r2["removed"].values()), r2["reason"])
        # short window
        d3 = _example_data(now)
        d3["permissive"][0]["_meta"].update(daysWithLogs=10, totalLogDays=10)
        r3 = dict((x["rule_id"], x) for x in analyze_tightening(d3, {}, now)[0])["R100"]
        check("too few log days -> no removals", r3["kind"] == KIND_INSUFF and "only 10 day(s)" in r3["reason"], r3["reason"])
        # too many days without logs
        d3b = _example_data(now)
        d3b["permissive"][0]["_meta"].update(daysWithoutLogs=40)
        r3b = dict((x["rule_id"], x) for x in analyze_tightening(d3b, {}, now)[0])["R100"]
        check("log gaps -> no removals", r3b["kind"] == KIND_INSUFF and "had no logs" in r3b["reason"], r3b["reason"])
        # missing hit data entirely
        d4 = _example_data(now)
        d4["hits"], d4["unused"], d4["permissive"] = None, None, None
        d4["errors"] = {"Per-object usage (permissive analysis)": "HTTP 400 not supported"}
        r4 = analyze_tightening(d4, {}, now)[0]
        check("missing usage data -> nothing proposed, never zero", all(x["kind"] == KIND_NO_DATA and x["hits"] is None for x in r4),
              [x["kind"] for x in r4])
        check("absent hit count is not read as zero", dict((x["rule_id"], x) for x in r4)["R200"]["kind"] != KIND_ZERO_RULE)
        # all objects of a field zero while rule used -> inconsistent
        d5 = _example_data(now)
        for t in d5["permissive"][0]["trafficBreakdown"]:
            if t["fieldType"] == "dst":
                t["usage"], t["unused"] = [], [t["name"]]
        r5 = dict((x["rule_id"], x) for x in analyze_tightening(d5, {}, now)[0])["R100"]
        check("field never proposed empty -> inconsistent, review", r5["kind"] == KIND_INCONS and not any(r5["removed"].values()), r5["kind"])
        # 'Any' never removed
        d6 = _example_data(now)
        d6["rules"][0]["source"] = ["any"]
        d6["permissive"][0]["trafficBreakdown"] = [t for t in d6["permissive"][0]["trafficBreakdown"] if t["fieldType"] != "src"] + [
            {"fieldType": "src", "name": "Any", "usage": [{"name": "10.10.10.10", "count": 150}], "unused": ["0.0.0.0 - 10.10.10.9"]}]
        r6 = dict((x["rule_id"], x) for x in analyze_tightening(d6, {}, now)[0])["R100"]
        check("'Any' is narrowed, never removed", "any" in [x.lower() for x in r6["proposed"]["Source"]] and r6["narrowed"]["Source"], r6["narrowed"])
        # imported usage file
        tp = write_usage_template(os.path.join(tmp, "usage.csv"))
        imp = load_usage_csv(tp)
        d7 = _example_data(now)
        d7["permissive"] = []
        d7["rules"] = [{"id": "APP_TO_DB_ACCESS", "num": "1", "name": "APP_TO_DB_ACCESS", "source": ["10.10.10.10", "10.10.10.20"],
                        "destination": ["172.16.10.10"], "service": ["TCP-443"], "action": "allow", "enable": "enabled"}]
        d7["hits"] = {"APP_TO_DB_ACCESS": 150}
        r7 = analyze_tightening(d7, {}, now, imported=imp)[0][0]
        check("imported usage template drives object analysis", r7["removed"]["Source"] == ["10.10.10.20"]
              and "imported" in r7["data_basis"], (r7["kind"], r7["reason"]))
        off = data_from_import(imp)
        r8 = analyze_tightening(off["DC-CORE-FW-01"], {}, now, imported=imp)[0][0]
        check("offline mode: import file alone (no AlgoSec) gives the same proposal",
              list(off) == ["DC-CORE-FW-01"] and r8["removed"]["Source"] == ["10.10.10.20"]
              and r8["proposed"]["Source"] == ["10.10.10.10"], (r8["kind"], r8["reason"]))
        # review store
        store = ReviewStore(os.path.join(tmp, "reviews.json"))
        trail = AuditTrail(os.path.join(tmp, "audit", "trail.jsonl"))
        try:
            store.decide([r], "Approved", "ok", "", trail)
            check("approval needs a reviewer name", False)
        except ValueError:
            check("approval needs a reviewer name", True)
        store.decide([r], "Approved", "Confirmed with app owner", "ganesh", trail)
        res_b, _ = analyze_tightening(_example_data(now), {}, now)
        ReviewStore(os.path.join(tmp, "reviews.json")).apply(res_b)
        rb = dict((x["rule_id"], x) for x in res_b)["R100"]
        check("decision persists for the same proposal", rb["review_status"] == "Approved" and rb["reviewed_by"] == "ganesh")
        d8 = _example_data(now)
        d8["permissive"][0]["trafficBreakdown"][1]["usage"] = [{"name": "10.10.10.20", "count": 3}]
        d8["permissive"][0]["trafficBreakdown"][1]["unused"] = []
        res_c, _ = analyze_tightening(d8, {}, now)
        ReviewStore(os.path.join(tmp, "reviews.json")).apply(res_c)
        rc = dict((x["rule_id"], x) for x in res_c)["R100"]
        check("changed proposal resets to Pending Review", rc["review_status"] == "Pending Review" and "no longer applies" in rc["remarks"])
        ev = trail.read()
        check("audit trail records the decision", any(e["event"] == "review_decision" and e["details"]["to"] == "Approved" for e in ev))
        # Excel outputs
        p = write_tightening_custom(res_b, [sm], os.path.join(tmp, "custom.xlsx"), "ganesh", trail)
        z = zipfile.ZipFile(p)
        for n in z.namelist():
            if n.endswith(".xml"):
                ET.fromstring(z.read(n))
        wb = core().XlsxBook(p)
        names = wb.names()
        hdr = wb.rows("Rule Tightening Details")[0]
        rows = wb.rows("Rule Tightening Details")
        ev_rows = wb.rows("Object Usage Evidence")
        dv_rows = wb.rows("Data Validity")
        sm_rows = wb.rows("Summary")
        wb.close()
        check("details sheet has the 19 required columns in order", [core().clean(x) for x in hdr[:19]] == DETAIL_COLUMNS, hdr[:19])
        check("custom report sheets", all(n in names for n in ("Summary", "Rule Tightening Details", "Object Usage Evidence",
                                                                "Data Validity", "Audit Trail")), names)
        xml = z.read("xl/worksheets/sheet2.xml").decode()
        check("filters, frozen header, Review Status dropdown", "autoFilter" in xml and 'state="frozen"' in xml and "dataValidation " in xml)
        r100 = [x for x in rows if len(x) > 2 and core().clean(x[2]) == "R100"][0]
        check("removed values in report (source / destination / service)", "10.10.10.20" in core().clean(r100[6])
              and "TCP-8443" in core().clean(r100[12]), r100[:13])
        check("vendor and recommendation category in report", core().clean(r100[1]) not in ("",) and core().clean(r100[17]) == KIND_TIGHTEN)
        check("evidence sheet columns", [core().clean(x) for x in ev_rows[0][:11]] == [
            "Firewall Name", "Rule ID", "Rule Name", "Object Type", "Object Name / IP", "Service / Port", "Usage Count", "Last Usage Date",
            "Recommendation", "Evidence Source", "Data Validity"], ev_rows[0])
        check("data validity sheet columns", [core().clean(x) for x in dv_rows[0][:9]] == [
            "Firewall", "Evidence", "Analysis Date", "Log Collection Status", "Available Analysis Period", "Data Freshness",
            "API Response Status", "Recommendation Validation", "Reason For Insufficient Data"], dv_rows[0])
        flat_sum = " ".join(core().clean(c) for r_ in sm_rows for c in r_)
        check("summary totals present", "Total rules analyzed" in flat_sum and "Rules requiring manual investigation" in flat_sum
              and "Analysis date and time" in flat_sum)
        nd = [o for x in res_b for o in x["objects"] if o["hits"] is None]
        check("objects without usage: 'No usage data', never 0", all(o["validity"].startswith("No usage data") for o in nd))
        nd_rows = [x for x in ev_rows[1:] if len(x) > 6 and core().clean(x[6]) == NA]
        check("missing usage shown as 'Not available' in Excel", len(nd_rows) == len(nd), (len(nd_rows), len(nd)))
        check("rule validity labels", set(x["validity"] for x in res_b) <= set(VALIDITY.values()))
        d_b = _example_data(now)
        d_b["device"] = {"display": "DR-CORE-FW-02", "tree": "dr_core_fw_02"}
        d_b["permissive"][0]["_meta"]["daysWithLogs"] = 5
        res_b2, sm_b2 = analyze_tightening(d_b, {}, now)
        multi = res_b + res_b2
        pm = write_tightening_custom(multi, [sm, sm_b2], os.path.join(tmp, "multi.xlsx"), "ganesh")
        wbm = core().XlsxBook(pm)
        det = wbm.rows("Rule Tightening Details")
        summ = wbm.rows("Summary")
        wbm.close()
        fw_rows = collections.Counter(core().clean(x[0]) for x in det[1:])
        check("multiple firewalls: separate rows, summaries and verdicts",
              fw_rows == collections.Counter({"DC-CORE-FW-01": 3, "DR-CORE-FW-02": 3})
              and dict((x["rule_id"], x["kind"]) for x in res_b2)["R100"] == KIND_INSUFF
              and dict((x["rule_id"], x["kind"]) for x in res_b)["R100"] == KIND_TIGHTEN
              and any("DR-CORE-FW-02" in " ".join(core().clean(c) for c in r) for r in summ), fw_rows)
        pe = write_tightening_custom([], [], os.path.join(tmp, "empty.xlsx"), "x")
        check("empty report still valid", os.path.isfile(pe))
        # optimisation findings + reports
        opt = {"device": {"display": "FW1", "tree": "fw1"}, "rules": [{"id": "R1", "num": "1", "name": "A", "source": ["a"],
               "destination": ["b"], "service": ["https"], "action": "allow"}], "hits": {"R1": 4, "R2": 5000},
               "unused_meta": {"configuredLogAnalysisDays": 90, "calculationTime": "2026-11-27 01:00"},
               "categories": {"Unused Rules": [{"ruleId": "R9", "ruleNumber": 9, "sources": ["x"], "destinations": ["y"], "services": ["ssh"],
                                                "action": "allow", "lastUseDate": "2026-01-01"}],
                              "Covered / Shadowed": [{"ruleId": "R7", "ruleNumber": 7, "ruleName": "dup", "coveredBy": [{"ruleName": "R1"}]}],
                              "Unattached Objects": [{"kind": "Unattached", "name": "OLD_HOST", "id": 5}]},
               "errors": {"Over-Permissive Rules": "HTTP 400 not supported"}}
        fnd, fsm = optimization_findings(opt, {})
        cats = collections.Counter(f["category"] for f in fnd)
        check("optimisation findings: unused, covered, unattached, low-hit", cats == collections.Counter(
            {"Unused Rules": 1, "Covered / Shadowed": 1, "Unattached Objects": 1, "Low-Hit Rules": 1}), cats)
        check("unavailable category reported, not hidden", "Over-Permissive Rules" in fsm["not_available"])
        po = write_optimization_custom(fnd, [fsm], os.path.join(tmp, "opt.xlsx"), "ganesh", trail)
        wb = core().XlsxBook(po)
        check("optimisation custom report columns", [core().clean(x) for x in wb.rows("Findings")[0][:18]] == CUSTOM_COLUMNS)
        wb.close()
        pr = write_algosec_data_workbook({"FW1": opt}, os.path.join(tmp, "raw.xlsx"), "AlgoSec data")
        wb = core().XlsxBook(pr)
        sheets = wb.names()
        raw_rows = wb.rows([n for n in sheets if "Unused" in n][0])
        wb.close()
        check("AlgoSec data workbook keeps AlgoSec field names", "lastUseDate" in [core().clean(x) for x in raw_rows[0]], raw_rows[0])
        sp = save_run_snapshot(os.path.join(tmp, "runs"), "tightening", {"DC-CORE-FW-01": d}, res, "ganesh")
        check("run snapshot preserves original input", json.load(open(sp, encoding="utf-8"))["input"]["DC-CORE-FW-01"]["rules"][0]["name"] == "APP_TO_DB_ACCESS")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    lines.append("RULE TIGHTENING SELFTEST %s (%d failed)" % ("FAILED" if fails else "PASSED", len(fails)))
    return not fails, lines


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "selftest":
        ok, ls = run_selftest()
        print("\n".join(ls))
        sys.exit(0 if ok else 1)
    if len(sys.argv) > 2 and sys.argv[1] == "template":
        print(write_usage_template(sys.argv[2]))
        sys.exit(0)
    print("usage: python fwaudit_tightening.py selftest | template <file.csv>")
    sys.exit(2)
