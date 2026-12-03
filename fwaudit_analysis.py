"""fwaudit_analysis.py - Advanced AlgoSec Analysis engine for PolicyPulse.
NO network code: works on the PolicyPulse index (fwaudit_intel.RuleIndex,
built from stored AlgoSec snapshots) and on saved AlgoSec Optimization runs.

Categories
  Risk Analysis              AlgoSec risk analysis (risky rules + risks); PolicyPulse never invents a risk
  Duplicate & Redundant      PolicyPulse: identical normalised policy in one firewall
                             AlgoSec: redundant special-case + consolidation evidence
  Shadowed Rules             PolicyPulse: later rule fully covered by an earlier enabled rule
                             AlgoSec: covered rules
  Any / Overly Permissive    PolicyPulse: ANY / broad fields, prioritised with context
                             (action, status, usage, AlgoSec risk) - never "unsafe" by itself
                             AlgoSec: permissive-rule analysis
  Disabled Rules             PolicyPulse index + AlgoSec disabled rules
  Unused Rules               zero-hit evidence + hit history across stored snapshots + AlgoSec unused
  Unused Objects             AlgoSec unattached objects
  Policy Change History      compare any two stored snapshots of a firewall

Every finding carries: source system(s), firewall, rule id, analysis time,
policy data time, collection period (when known), evidence, confidence,
recommendation and review fields. Rules that cannot be evaluated (unresolved
objects, negation) are counted, never guessed.
"""
import collections
import datetime
import glob
import hashlib
import importlib.util
import json
import os
import re

MODULE_VERSION = "1.0.0"
NA = "N/A"
CATEGORIES = ("Risk Analysis", "Duplicate & Redundant", "Shadowed Rules", "Any / Overly Permissive", "Disabled Rules",
              "Unused Rules", "Unused Objects")
BROAD_ADDRESSES = 65536          # a /16 or larger counts as a broad range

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
            spec = importlib.util.spec_from_file_location("fwaudit_core_a", p)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            _CORE["mod"] = mod
            return mod
    raise RuntimeError("fwaudit core not found next to %s" % __file__)


def _now():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _num(s):
    m = re.match(r"\d+", str(s or ""))
    return int(m.group(0)) if m else None


def _is_allow(a):
    return str(a or "").strip().lower().startswith(("allow", "accept", "permit", "pass"))


def _names(v):
    """AlgoSec returns lists of strings or of objects ({canonizedName}, {name}...)."""
    if v is None:
        return ""
    if not isinstance(v, (list, tuple)):
        return str(v)
    out = []
    for x in v:
        if isinstance(x, dict):
            x = x.get("name") or x.get("canonizedName") or x.get("displayName") or x.get("value") or json.dumps(x, sort_keys=True)
        out.append(str(x))
    return ", ".join(out)


def _finding(category, rec, explanation, recommendation, source, confidence="High", priority="", related=None,
             policy_at=None, period="", extra=None):
    f = {"category": category, "firewall": rec.get("fw") or rec.get("firewall", ""), "tree": rec.get("tree", ""),
         "rule_id": str(rec.get("rule_id", "")), "rule_num": str(rec.get("rule_num", "")), "rule_name": str(rec.get("rule_name", "") or ""),
         "source": _names(rec.get("source")), "destination": _names(rec.get("destination")), "service": _names(rec.get("service")),
         "action": rec.get("action", ""),
         "status": NA if rec.get("enabled") is None else ("Enabled" if rec.get("enabled") else "Disabled"),
         "hits": NA if rec.get("hits") is None else rec.get("hits"), "last_hit": rec.get("last_hit") or NA,
         "related": related or [], "explanation": explanation, "recommendation": recommendation,
         "confidence": confidence, "priority": priority, "data_source": source, "analyzed_at": _now(),
         "policy_at": policy_at if policy_at is not None else rec.get("snapshot_at", ""), "period": period,
         "review_status": "Pending Review", "remarks": "", "reviewed_by": "", "reviewed_at": ""}
    f.update(extra or {})
    f["kind"] = category
    f["fingerprint"] = hashlib.sha256(json.dumps([category, f["firewall"], f["rule_id"], f["recommendation"],
                                                  [r.get("rule_id") for r in f["related"]]], sort_keys=True).encode()).hexdigest()[:20]
    return f


def _rel(rec, relation):
    return {"rule_id": rec.get("rule_id", ""), "rule_num": rec.get("rule_num", ""), "rule_name": rec.get("rule_name", ""),
            "relation": relation, "source": _names(rec.get("source")), "destination": _names(rec.get("destination")),
            "service": _names(rec.get("service")), "action": rec.get("action", "")}


def _merge(findings):
    """Same firewall+rule+category from AlgoSec and PolicyPulse -> one row, sources combined."""
    out, by = [], {}
    for f in findings:
        k = (f["category"], f["firewall"], f["rule_id"]) if f["rule_id"] else None
        if k and k in by:
            g = by[k]
            if f["data_source"] not in g["data_source"]:
                g["data_source"] += " + " + f["data_source"]
                g["confidence"] = "High (AlgoSec and PolicyPulse agree)"
            g["explanation"] += "  |  " + f["explanation"]
            seen = set(r["rule_id"] for r in g["related"])
            g["related"] += [r for r in f["related"] if r["rule_id"] not in seen]
            continue
        if k:
            by[k] = f
        out.append(f)
    return out


# ------------------------------------------------------------ local analyses
def _fw_rules(index, fw):
    return [r for r in index.rules if r["fw"] == fw]


def _resolvable(r):
    return not (r["src_unres"] or r["dst_unres"] or r["svc_unres"] or r.get("negated"))


def _bounds(s):
    return (s.iv[0][0], s.iv[-1][1]) if s and s.iv else None


def _zones_ok(a, b):
    """-> (compatible, known). Unknown zones (empty) cannot be confirmed."""
    za, zb = (a["from_zone"] or "", a["to_zone"] or ""), (b["from_zone"] or "", b["to_zone"] or "")
    if not any(za) and not any(zb):
        return True, False
    for x, y in zip(za, zb):
        if x.lower() in ("", "any") and x:
            continue
        if x.lower() == "any":
            continue
        if x.lower() != y.lower():
            return False, True
    return True, True


def _apps_cover(a, b):
    aa = [x.lower() for x in a.get("application") or [] if x.lower() not in ("any", "")]
    if not aa:
        return True
    bb = [x.lower() for x in b.get("application") or [] if x.lower() not in ("any", "")]
    return bool(bb) and set(bb) <= set(aa)


def analyze_duplicates(index, fws=None):
    """Identical normalised policy (addresses, ports, action, zones, applications, status) in one firewall.
    Names are never compared."""
    out, skipped = [], 0
    for fw in fws or list(index.firewalls):
        groups = collections.OrderedDict()
        for r in _fw_rules(index, fw):
            if not _resolvable(r):
                skipped += 1
                continue
            key = (tuple(r["src"].iv), tuple(r["dst"].iv), tuple(r["ports"].items()), r["svc_any"], r["action"].lower(),
                   (r["from_zone"] or "").lower(), (r["to_zone"] or "").lower(),
                   tuple(sorted(x.lower() for x in r.get("application") or [])), r["enabled"])
            groups.setdefault(key, []).append(r)
        for key, rs in groups.items():
            if len(rs) < 2:
                continue
            rs = sorted(rs, key=lambda x: (_num(x["rule_num"]) or 10 ** 9))
            keep = rs[0]
            for dup in rs[1:]:
                zknown = bool(keep["from_zone"] or keep["to_zone"])
                out.append(_finding("Duplicate & Redundant", dup,
                                    "Identical policy to rule %s (%s): same source, destination, service/ports, action%s and status."
                                    % (keep["rule_num"] or keep["rule_id"], keep["rule_name"], ", zones" if zknown else ""),
                                    "Remove this duplicate after confirming; rule %s already provides the same access." % (keep["rule_num"] or keep["rule_id"]),
                                    "PolicyPulse analysis of AlgoSec snapshot",
                                    "High" if zknown else "Medium (zones not in AlgoSec rule data)",
                                    related=[_rel(keep, "Identical earlier rule")],
                                    extra={"relation": "Duplicate"}))
    return out, skipped


def analyze_shadowed(index, fws=None):
    """A later rule B is shadowed when an earlier ENABLED rule A matches all of
    B's traffic (source, destination, service, applications, zones). Same
    action -> redundant; different action -> B never takes effect."""
    out, skipped = [], 0
    for fw in fws or list(index.firewalls):
        rules = sorted([r for r in _fw_rules(index, fw) if _num(r["rule_num"]) is not None], key=lambda x: _num(x["rule_num"]))
        # A can cover B only if A's destination range contains B's. Bucket
        # earlier rules by how wide their destination is:
        #   any / wide (>1 /8) / mid (within one /8, >1 /16) / narrow (within one /16)
        any_bucket, wide, mid, narrow = [], [], collections.defaultdict(list), collections.defaultdict(list)
        exact_seen = {}
        for b in rules:
            if not _resolvable(b):
                skipped += 1
            elif b["enabled"] is not False and b["dst"] and b["src"]:
                bb_dst, bb_src = _bounds(b["dst"]), _bounds(b["src"])
                bkey = (tuple(b["src"].iv), tuple(b["dst"].iv), tuple(b["ports"].items()), b["svc_any"])
                cands = list(any_bucket) + list(wide)
                if bb_dst[0] >> 24 == bb_dst[1] >> 24:
                    cands += mid.get(bb_dst[0] >> 24, [])
                    if bb_dst[0] >> 16 == bb_dst[1] >> 16:
                        cands += narrow.get(bb_dst[0] >> 16, [])
                best = None
                for a in cands:
                    ab_src, ab_dst = _bounds(a["src"]), _bounds(a["dst"])
                    if ab_src[0] > bb_src[0] or ab_src[1] < bb_src[1] or ab_dst[0] > bb_dst[0] or ab_dst[1] < bb_dst[1]:
                        continue
                    if (b["src"] - a["src"]) or (b["dst"] - a["dst"]):
                        continue
                    if not a["svc_any"] and (b["svc_any"] or (b["ports"] - a["ports"])):
                        continue
                    if not _apps_cover(a, b):
                        continue
                    zok, zknown = _zones_ok(a, b)
                    if not zok:
                        continue
                    if best is None or _num(a["rule_num"]) < _num(best[0]["rule_num"]):
                        best = (a, zknown)
                if best and exact_seen.get(bkey) is best[0]:
                    best = None      # identical pair is reported as a duplicate, not twice
                if best:
                    a, zknown = best
                    same = a["action"].lower() == b["action"].lower()
                    out.append(_finding(
                        "Shadowed Rules", b,
                        ("Earlier rule %s (%s) already matches all of this rule's traffic (source, destination, service%s). %s"
                         % (a["rule_num"], a["rule_name"], ", zones" if zknown else "",
                            "Same action: this rule is redundant." if same else
                            "Different action (%s vs %s): this rule never takes effect." % (a["action"], b["action"]))),
                        ("Remove after confirming (redundant)." if same else
                         "Review: the intended %s is never applied - fix the order or remove." % b["action"]),
                        "PolicyPulse analysis of AlgoSec snapshot",
                        "High" if zknown else "Medium (zones not in AlgoSec rule data)",
                        priority="High" if not same else "Medium",
                        related=[_rel(a, "Shadowing rule (earlier)")],
                        extra={"relation": "Redundant (same action)" if same else "Shadowed (conflicting action)"}))
            if b["enabled"] is not False and _resolvable(b) and b["src"] and b["dst"]:
                k = (tuple(b["src"].iv), tuple(b["dst"].iv), tuple(b["ports"].items()), b["svc_any"])
                exact_seen.setdefault(k, b)
                db = _bounds(b["dst"])
                if b["dst_any"]:
                    any_bucket.append(b)
                elif db[0] >> 24 != db[1] >> 24:
                    wide.append(b)
                elif db[0] >> 16 != db[1] >> 16:
                    mid[db[0] >> 24].append(b)
                else:
                    narrow[db[0] >> 16].append(b)
    return out, skipped


def analyze_any(index, fws=None, risky_ids=None, broad=BROAD_ADDRESSES):
    """ANY / broad rules with a review priority from context - not auto-'unsafe'."""
    risky_ids = risky_ids or set()
    out = []
    for fw in fws or list(index.firewalls):
        for r in _fw_rules(index, fw):
            fields = []
            if r["src_any"]:
                fields.append("Source ANY")
            elif r["src"] and r["src"].count() >= broad:
                fields.append("Source broad (%s addresses)" % "{:,}".format(r["src"].count()))
            if r["dst_any"]:
                fields.append("Destination ANY")
            elif r["dst"] and r["dst"].count() >= broad:
                fields.append("Destination broad (%s addresses)" % "{:,}".format(r["dst"].count()))
            if r["svc_any"] or (r["ports"] and r["ports"].is_everything()):
                fields.append("Service ANY")
            if not fields:
                continue
            n_any = sum(1 for x in fields if "ANY" in x)
            ctx, score = [], 0
            allow = _is_allow(r["action"])
            risky = (fw, r["rule_id"]) in risky_ids
            if not allow:
                ctx.append("action is %s: it blocks traffic, so ANY is usually intentional (e.g. cleanup/block rule)" % (r["action"] or "not allow"))
                if r["hits"]:
                    ctx.append("%s hit(s) = traffic being blocked" % r["hits"])
            if r["enabled"] is False:
                ctx.append("rule is disabled")
                score -= 2
            if allow:
                if r["hits"] == 0:
                    ctx.append("no hits recorded - removal candidate")
                    score += 1
                elif r["hits"] is None:
                    ctx.append("usage unknown")
                else:
                    ctx.append("%s hit(s) - in use: tighten using real traffic (Rule Tightening)" % r["hits"])
                    score += 1
                score += n_any * 2 + (len(fields) - n_any)
            if risky:
                ctx.append("AlgoSec flags this rule as risky")
                score += 2 if allow else 3
            pattern = "ANY-to-ANY on all services" if n_any == 3 else ("ANY in %d fields" % n_any if n_any else "Broad ranges")
            prio = "High" if score >= 6 else ("Medium" if score >= 3 else "Low")
            rec_txt = ("Review urgently with the owner: restrict to the real source/destination/service." if prio == "High" else
                       "Review the business need; tighten if possible." if prio == "Medium" else
                       ("Low priority: confirm the block rule is intentional." if not allow else
                        "Low priority: confirm it is still needed."))
            out.append(_finding("Any / Overly Permissive", r, "%s: %s. Context: %s." % (pattern, "; ".join(fields), "; ".join(ctx)),
                                rec_txt, "PolicyPulse analysis of AlgoSec snapshot",
                                "High", priority=prio, extra={"pattern": pattern, "fields": "; ".join(fields)}))
    return out


def snapshot_history(snap_root, fw, max_dates=30):
    """{rule_id: {"first_seen": date, "hits": [(date, hits or None)]}} across stored snapshots of one firewall."""
    from_name = re.sub(r'[<>:"/\\|?*\x00-\x1f]+', "_", fw).strip(" ._") or "device"
    dates = sorted(d for d in (os.listdir(snap_root) if os.path.isdir(snap_root) else []) if re.match(r"^\d{4}-\d{2}-\d{2}$", d))
    hist = {}
    for d in dates[-max_dates:]:
        p = os.path.join(snap_root, d, from_name + ".json")
        if not os.path.isfile(p):
            continue
        try:
            with open(p, "r", encoding="utf-8") as f:
                sn = json.load(f)
        except (OSError, ValueError):
            continue
        hits = sn.get("hits") or {}
        unused = sn.get("unused") or {}
        for r in sn.get("rules") or []:
            rid = str(r.get("id", ""))
            h = hits.get(rid) if rid in hits else (0 if rid in unused else None)
            rec = hist.setdefault(rid, {"first_seen": d, "hits": []})
            rec["hits"].append((d, h))
    return hist


def analyze_disabled_unused(index, snap_root=None, fws=None):
    dis, unused = [], []
    for fw in fws or list(index.firewalls):
        hist = snapshot_history(snap_root, fw) if snap_root else {}
        for r in _fw_rules(index, fw):
            h = hist.get(r["rule_id"]) or {}
            seq = h.get("hits") or []
            hist_txt = ", ".join("%s: %s" % (d, "n/a" if v is None else v) for d, v in seq[-6:]) or "single snapshot"
            if r["enabled"] is False:
                dis.append(_finding("Disabled Rules", r, "Rule is disabled in the AlgoSec policy data (first seen %s)." % (h.get("first_seen") or "?"),
                                    "Remove if no longer needed (keep a record in the RFC).", "PolicyPulse analysis of AlgoSec snapshot",
                                    extra={"first_seen": h.get("first_seen", ""), "history": hist_txt}))
            if r["hits"] == 0:
                zero_runs = sum(1 for _d, v in seq if v == 0)
                unused.append(_finding("Unused Rules", r,
                                       "%s. Zero hits in %d of %d stored snapshot(s): %s." % (
                                           r["zero_hit_evidence"] or "AlgoSec hit count = 0", zero_runs, len(seq) or 1, hist_txt),
                                       "Review for removal or disable; confirm with the owner first.",
                                       "AlgoSec usage data (via PolicyPulse snapshots)",
                                       "High" if zero_runs >= 2 else "Medium (single snapshot)",
                                       extra={"first_seen": h.get("first_seen", ""), "history": hist_txt}))
    return dis, unused


# ------------------------------------------------------- AlgoSec evidence
_SEV_ORDER = {"HIGH": 0, "SUSP_HIGH": 1, "SUSPECTED HIGH": 1, "MEDIUM": 2, "LOW": 3}


def algosec_findings(opt_runs, index=None, fws=None):
    """Turn saved AlgoSec Optimization runs into analysis findings."""
    by_rule = {}
    if index is not None:
        for r in index.rules:
            by_rule[(r["fw"], r["rule_id"])] = r
    out = collections.defaultdict(list)
    for fw, run in (opt_runs or {}).items():
        if fws and fw not in fws:
            continue
        at = run.get("at", "")
        raw = (run.get("raw") or {}).get("categories") or {}
        umeta = (run.get("raw") or {}).get("unused_meta") or {}
        period = ("%s day(s) of logs, calculated %s" % (umeta.get("configuredLogAnalysisDays"), umeta.get("calculationTime"))
                  if umeta else "")

        def base(rid, name="", src="", dst="", svc="", act=""):
            r = dict(by_rule.get((fw, str(rid))) or {})
            r.setdefault("fw", fw)
            r.update({"rule_id": str(rid)})
            for k, v in (("rule_name", name), ("source", src), ("destination", dst), ("service", svc), ("action", act)):
                if v and not r.get(k):
                    r[k] = v
            return r
        src_lbl = "AlgoSec (optimization run %s)" % at
        for it in raw.get("Risky Rules") or []:
            risks = sorted(it.get("risks") or [], key=lambda k: _SEV_ORDER.get(str(k.get("severity", "")).upper(), 9))
            top = str(risks[0].get("severity", "")).upper() if risks else ""
            prio = {"HIGH": "High", "SUSP_HIGH": "High", "MEDIUM": "Medium", "LOW": "Low"}.get(top, "Medium")
            expl = "; ".join("%s: %s%s" % (k.get("severity", ""), k.get("title", ""), (" [%s]" % k.get("code")) if k.get("code") else "")
                             for k in risks) or "AlgoSec lists this rule as risky"
            rid = it.get("ruleId", it.get("rule_id", ""))
            r = base(rid, str(it.get("ruleName") or rid), it.get("source"), it.get("destination"), it.get("service"), it.get("action", ""))
            rec = ("Restrict or remove - address: %s" % risks[0].get("title")) if risks else "Review the AlgoSec risk details"
            out["Risk Analysis"].append(_finding("Risk Analysis", r, "AlgoSec risks - " + expl + (
                "  (traffic count: %s)" % it.get("trafficCount") if it.get("trafficCount") is not None else ""),
                rec, src_lbl, "High (AlgoSec risk analysis)", priority=prio, policy_at=at,
                extra={"risk_category": risks[0].get("title") if risks else "", "severity": top or NA}))
        for it in raw.get("Covered / Shadowed") or []:
            by_ = ", ".join(str(c.get("ruleNumber") or c.get("ruleName") or c.get("ruleId")) for c in it.get("coveredBy") or [])
            r = base(it.get("ruleId", ""), it.get("ruleName") or "", it.get("sources"), it.get("destinations"), it.get("services"), it.get("action", ""))
            rel = [{"rule_id": str(c.get("ruleId", "")), "rule_num": str(c.get("ruleNumber", "")), "rule_name": c.get("ruleName", ""),
                    "relation": "Covering rule (AlgoSec)", "source": "", "destination": "", "service": "", "action": c.get("action", "")}
                   for c in it.get("coveredBy") or []]
            out["Shadowed Rules"].append(_finding("Shadowed Rules", r, "AlgoSec: fully covered by rule(s) %s." % (by_ or "?"),
                                                  "Remove after confirming (AlgoSec covered-rule analysis).", src_lbl, "High (AlgoSec)",
                                                  related=rel, policy_at=at, period=period))
        for it in raw.get("Redundant Special-Case") or []:
            main, sc = it.get("rule") or {}, it.get("specialCaseRule") or {}
            r = base(sc.get("ruleId", ""), "", sc.get("source"), sc.get("destination"), sc.get("service"), sc.get("action", ""))
            out["Duplicate & Redundant"].append(_finding(
                "Duplicate & Redundant", r, "AlgoSec: redundant special case of rule %s." % (main.get("ruleNum") or main.get("ruleId", "")),
                "Remove after confirming (AlgoSec redundant special-case analysis).", src_lbl, "High (AlgoSec)",
                related=[{"rule_id": str(main.get("ruleId", "")), "rule_num": str(main.get("ruleNum", "")), "rule_name": "",
                          "relation": "General rule (AlgoSec)", "source": "", "destination": "", "service": "", "action": ""}],
                policy_at=at, extra={"relation": "Redundant special case"}))
        for grp in raw.get("Consolidation Candidates") or []:
            members = grp.get("rules") or []
            for m in members:
                r = base(m.get("ruleId", ""), "", m.get("source"), m.get("destination"), m.get("service"), m.get("action", ""))
                others = [x for x in members if x is not m]
                out["Duplicate & Redundant"].append(_finding(
                    "Duplicate & Redundant", r, "AlgoSec: can be merged with rule(s) %s - they differ only in %s." % (
                        ", ".join(str(x.get("ruleNum") or x.get("ruleId")) for x in others), str(grp.get("consolidatedBy", "one field")).lower()),
                    "Consider consolidating into one rule.", src_lbl, "High (AlgoSec)", priority="Low",
                    related=[{"rule_id": str(x.get("ruleId", "")), "rule_num": str(x.get("ruleNum", "")), "rule_name": "",
                              "relation": "Consolidate with (AlgoSec)", "source": "", "destination": "", "service": "", "action": ""} for x in others],
                    policy_at=at, extra={"relation": "Overlapping (consolidation)"}))
        for it in raw.get("Over-Permissive Rules") or []:
            rd = it.get("ruleData") if isinstance(it.get("ruleData"), dict) else it
            r = base(rd.get("ruleId", ""), rd.get("ruleName") or "", rd.get("sources"), rd.get("destinations"), rd.get("services"), rd.get("action", ""))
            meta = it.get("_meta") or {}
            out["Any / Overly Permissive"].append(_finding(
                "Any / Overly Permissive", r, "AlgoSec permissive-rule analysis: rule used for %s of what it allows; last use %s." % (
                    it.get("percentage", "?"), it.get("lastUse", "?")),
                "Tighten using the traffic actually seen (Rule Tightening page).", src_lbl, "High (AlgoSec)", priority="Medium",
                policy_at=at, period=("%s day(s) with logs" % meta.get("daysWithLogs")) if meta.get("daysWithLogs") is not None else ""))
        for it in raw.get("Disabled Rules") or []:
            r = base(it.get("ruleId", ""), "", it.get("source"), it.get("destination"), it.get("service"), it.get("action", ""))
            out["Disabled Rules"].append(_finding("Disabled Rules", r, "AlgoSec lists this rule as disabled.",
                                                  "Remove if no longer needed.", src_lbl, "High (AlgoSec)", policy_at=at))
        for it in raw.get("Unused Rules") or []:
            r = base(it.get("ruleId", ""), it.get("ruleName") or "", it.get("sources"), it.get("destinations"), it.get("services"), it.get("action", ""))
            r["last_hit"] = it.get("lastUseDate") or "never"
            out["Unused Rules"].append(_finding("Unused Rules", r, "AlgoSec unused-rule analysis: no traffic; last use %s." % (it.get("lastUseDate") or "never"),
                                                "Review for removal or disable.", src_lbl, "High (AlgoSec)", policy_at=at, period=period))
        for it in raw.get("Unattached Objects") or []:
            out["Unused Objects"].append(_finding("Unused Objects", {"fw": fw, "rule_id": "", "rule_name": str(it.get("name", ""))},
                                                  "AlgoSec: object %s is not used by any rule or rule group (%s)." % (it.get("name"), it.get("kind", "")),
                                                  "Delete the object after confirming.", src_lbl, "High (AlgoSec)", policy_at=at,
                                                  extra={"object": it.get("name"), "object_kind": it.get("kind", "")}))
    return out


def run_analysis(index, opt_runs=None, snap_root=None, fws=None):
    """All Phase-2 categories for the firewalls in scope."""
    fws = fws or list(index.firewalls)
    alg = algosec_findings(opt_runs, index, set(fws) | set(opt_runs or {}) if not fws else set(fws))
    risky_ids = set((f["firewall"], f["rule_id"]) for f in alg.get("Risk Analysis", []))
    dup, s1 = analyze_duplicates(index, fws)
    sh, s2 = analyze_shadowed(index, fws)
    anyf = analyze_any(index, fws, risky_ids)
    dis, unused = analyze_disabled_unused(index, snap_root, fws)
    res = collections.OrderedDict()
    res["Risk Analysis"] = alg.get("Risk Analysis", [])
    res["Duplicate & Redundant"] = _merge(dup + alg.get("Duplicate & Redundant", []))
    res["Shadowed Rules"] = _merge(sh + alg.get("Shadowed Rules", []))
    res["Any / Overly Permissive"] = _merge(anyf + alg.get("Any / Overly Permissive", []))
    res["Disabled Rules"] = _merge(dis + alg.get("Disabled Rules", []))
    res["Unused Rules"] = _merge(unused + alg.get("Unused Rules", []))
    res["Unused Objects"] = alg.get("Unused Objects", [])
    for cat in res:
        res[cat].sort(key=lambda f: ({"High": 0, "Medium": 1, "Low": 2}.get(f["priority"], 1), f["firewall"].lower(),
                                     _num(f["rule_num"]) or 10 ** 9))
    alg_fw = [fw for fw in (opt_runs or {}) if fw in set(fws)]
    notes = {"not_evaluated": {"duplicates": s1, "shadowed": s2},
             "algosec_firewalls": alg_fw, "missing_algosec": [fw for fw in fws if fw not in set(alg_fw)],
             "analyzed_at": _now()}
    return res, notes


# ------------------------------------------------------- policy comparison
def _snap_path(snap_root, fw, date):
    name = re.sub(r'[<>:"/\\|?*\x00-\x1f]+', "_", fw).strip(" ._") or "device"
    p = os.path.join(snap_root, date, name + ".json")
    return p if os.path.isfile(p) else None


def snapshot_dates_for(snap_root, fw):
    return [d for d in sorted(os.listdir(snap_root) if os.path.isdir(snap_root) else []) if re.match(r"^\d{4}-\d{2}-\d{2}$", d)
            and _snap_path(snap_root, fw, d)]


def _expand(names, objs):
    out = []
    for n in names or []:
        ips = (objs or {}).get(n)
        out.append("%s (%s)" % (n, ", ".join(ips)) if ips and ips != [n] else n)
    return out


def compare_snapshots(snap_root, fw, date_a, date_b):
    """Rule-level differences between two stored snapshots of one firewall."""
    pa, pb = _snap_path(snap_root, fw, date_a), _snap_path(snap_root, fw, date_b)
    if not pa or not pb:
        raise ValueError("No stored snapshot of %s on %s" % (fw, date_a if not pa else date_b))
    with open(pa, "r", encoding="utf-8") as f:
        a = json.load(f)
    with open(pb, "r", encoding="utf-8") as f:
        b = json.load(f)
    key = lambda r: str(r.get("id") or "#%s|%s" % (r.get("num"), r.get("name")))
    ra, rb = dict((key(r), r) for r in a.get("rules") or []), dict((key(r), r) for r in b.get("rules") or [])
    rows = []

    def row(ct, r, field, before, after):
        rows.append({"Change": ct, "Rule ID": key(r), "Rule No.": str(r.get("num", "")), "Rule Name": r.get("name", ""),
                     "Field": field, "Before": before, "After": after})
    for k in rb:
        if k not in ra:
            r = rb[k]
            row("Added", r, "rule", "", "%s -> %s : %s (%s)" % (", ".join(r.get("source") or []), ", ".join(r.get("destination") or []),
                                                                 ", ".join(r.get("service") or []), r.get("action", "")))
    for k in ra:
        if k not in rb:
            r = ra[k]
            row("Removed", r, "rule", "%s -> %s : %s (%s)" % (", ".join(r.get("source") or []), ", ".join(r.get("destination") or []),
                                                              ", ".join(r.get("service") or []), r.get("action", "")), "")
    for k in rb:
        if k not in ra:
            continue
        x, y = ra[k], rb[k]
        for fld, label in (("source", "Source"), ("destination", "Destination"), ("service", "Service"), ("application", "Application")):
            ex = _expand(x.get(fld), a.get("objects") if fld != "service" else a.get("services"))
            ey = _expand(y.get(fld), b.get("objects") if fld != "service" else b.get("services"))
            if ex != ey:
                gone = [t for t in ex if t not in ey]
                new = [t for t in ey if t not in ex]
                obj_only = sorted(x.get(fld) or []) == sorted(y.get(fld) or [])
                row("Modified" + (" (object contents)" if obj_only else ""), y, label, "; ".join(gone) or "-", "; ".join(new) or "-")
        for fld, label in (("action", "Action"), ("enable", "Status"), ("from_zone", "From zone"), ("to_zone", "To zone"),
                           ("name", "Rule name"), ("comment", "Comment")):
            if str(x.get(fld, "")) != str(y.get(fld, "")):
                row("Modified", y, label, str(x.get(fld, "")), str(y.get(fld, "")))
    order = {"Added": 0, "Removed": 1}
    rows.sort(key=lambda r: (order.get(r["Change"], 2), _num(r["Rule No."]) or 10 ** 9))
    summ = collections.Counter(r["Change"].split(" ")[0] for r in rows if r["Field"] == "rule")
    modified_rules = len(set(r["Rule ID"] for r in rows if r["Change"].startswith("Modified")))
    return {"firewall": fw, "from": date_a, "to": date_b, "from_at": a.get("fetched_at", ""), "to_at": b.get("fetched_at", ""),
            "rows": rows, "added": summ.get("Added", 0), "removed": summ.get("Removed", 0), "modified": modified_rules,
            "rules_before": len(ra), "rules_after": len(rb)}


# ---------------------------------------------------------------- export
FIND_COLS = ["Category", "Priority", "Firewall Name", "Rule ID", "Rule No.", "Rule Name", "Source", "Destination", "Service",
             "Action", "Rule Status", "Hit Count", "Last Hit", "Related Rule(s)", "Explanation / Evidence", "Recommendation",
             "Confidence", "Data Source", "Policy Data Time", "Collection Period", "Analysed At", "Review Status", "Reviewer",
             "Reviewed At", "Remarks"]


def finding_row(f):
    rel = "; ".join("%s %s%s" % (r.get("relation", ""), r.get("rule_num") or r.get("rule_id"), (" (%s)" % r["rule_name"]) if r.get("rule_name") else "")
                    for r in f["related"])
    return [f["category"], f["priority"] or "-", f["firewall"], f["rule_id"] or f.get("object", "") or NA, f["rule_num"] or NA,
            f["rule_name"] or NA, f["source"] or NA, f["destination"] or NA, f["service"] or NA, f["action"] or NA, f["status"],
            f["hits"], f["last_hit"], rel or "-", f["explanation"], f["recommendation"], f["confidence"], f["data_source"],
            f["policy_at"] or NA, f["period"] or NA, f["analyzed_at"], f["review_status"], f.get("reviewed_by", ""),
            f.get("reviewed_at", ""), f.get("remarks", "")]


def export_analysis(results, notes, path, by="", comparison=None):
    C = core()
    bk = C.Book()
    ws = bk.sheet("Summary")
    C.title_block(ws, "Advanced AlgoSec Analysis - PolicyPulse", [
        "Generated %s by %s (module %s). Read-only analysis; every row needs review before any change." % (_now(), by or "operator", MODULE_VERSION),
        "AlgoSec evidence for: %s | No AlgoSec run for: %s" % (", ".join(notes.get("algosec_firewalls") or []) or "none",
                                                              ", ".join(notes.get("missing_algosec") or []) or "none"),
        "Rules not evaluated by PolicyPulse (unresolved objects / negation): duplicates %(duplicates)s, shadowed %(shadowed)s" % notes["not_evaluated"]])
    C.table(ws, 6, ["Category", "Findings", "High", "Medium", "Low", "Pending Review", "Approved", "Rejected"],
            [[c, len(v), sum(1 for f in v if f["priority"] == "High"), sum(1 for f in v if f["priority"] == "Medium"),
              sum(1 for f in v if f["priority"] == "Low"), sum(1 for f in v if f["review_status"] == "Pending Review"),
              sum(1 for f in v if f["review_status"] == "Approved"), sum(1 for f in v if f["review_status"] == "Rejected")]
             for c, v in results.items()], [30, 10, 8, 9, 8, 14, 10, 10], center_cols=range(2, 9))
    widths = [20, 9, 20, 16, 8, 24, 28, 28, 20, 9, 10, 9, 14, 30, 60, 40, 22, 30, 18, 22, 18, 15, 14, 18, 30]
    for cat, items in results.items():
        sh = bk.sheet(cat.replace("/", "-")[:31])
        rows = [finding_row(f) for f in items]
        C.table(sh, 1, FIND_COLS, rows or [["(no findings)"] + [""] * (len(FIND_COLS) - 1)], widths, center_cols=(2, 5, 12))
        for i, f in enumerate(items, 2):
            col = {"High": ("FFC7CE", "9C0006"), "Medium": ("FFEB9C", "9C5700"), "Low": ("DDEBF7", "1F3864")}.get(f["priority"])
            if col:
                sh.restyle(i, 2, C.sty(bold=True, fill=col[0], color=col[1], h="center"))
        if items:
            sh.validations.append(("V2:V%d" % (len(items) + 1), ["Pending Review", "Approved", "Rejected"]))
    if comparison:
        sc = bk.sheet("Policy Changes")
        C.title_block(sc, "Policy changes: %s  %s -> %s" % (comparison["firewall"], comparison["from"], comparison["to"]),
                      ["Rules: %d -> %d | Added %d, Removed %d, Modified %d (from stored AlgoSec snapshots %s and %s)" % (
                          comparison["rules_before"], comparison["rules_after"], comparison["added"], comparison["removed"],
                          comparison["modified"], comparison["from_at"], comparison["to_at"])])
        cols = ["Change", "Rule ID", "Rule No.", "Rule Name", "Field", "Before", "After"]
        C.table(sc, 4, cols, [[r[c] for c in cols] for r in comparison["rows"]] or [["(no differences)"] + [""] * 6],
                [20, 18, 8, 26, 14, 60, 60])
    bk.save(path)
    return path


# ---------------------------------------------------------------- self-test
def _rule(i, src, dst, svc, action="allow", enable="enabled", name=None, fz="", tz="", app=None):
    return {"id": "R%d" % i, "num": str(i), "name": name or "RULE_%d" % i, "source": src, "destination": dst, "service": svc,
            "action": action, "enable": enable, "comment": "", "from_zone": fz, "to_zone": tz, "application": app or []}


def _test_snapshot(day, extra_rules=(), hits_override=None):
    objs = {"H1": ["10.1.1.1"], "H2": ["10.1.1.2"], "NET10": ["10.1.0.0/16"], "WEB": ["172.16.1.10"], "DB": ["172.16.2.20"],
            "BIGNET": ["10.0.0.0/8"]}
    svcs = {"TCP-443": ["tcp/443/*"], "TCP-22": ["tcp/22/*"], "TCP-1521": ["tcp/1521/*"]}
    rules = [
        _rule(1, ["NET10"], ["WEB"], ["TCP-443"]),                               # broad allow
        _rule(2, ["H1"], ["WEB"], ["TCP-443"], name="APP_A"),                     # shadowed by 1 (same action)
        _rule(3, ["H1"], ["WEB"], ["TCP-443"], name="APP_A_COPY"),                # duplicate of 2
        _rule(4, ["H2"], ["WEB"], ["TCP-443"], action="deny"),                    # shadowed by 1, conflicting action
        _rule(5, ["H1"], ["DB"], ["TCP-1521"], fz="app", tz="db"),
        _rule(6, ["H1"], ["DB"], ["TCP-1521"], fz="web", tz="db"),                # same values, other zone: NOT shadowed
        _rule(7, ["any"], ["any"], ["any"]),                                      # any-any-any allow
        _rule(8, ["any"], ["any"], ["any"], action="deny", name="CLEANUP"),       # any deny: low priority
        _rule(9, ["UNKNOWN_GRP"], ["WEB"], ["TCP-443"]),                          # unresolved: not evaluated
        _rule(10, ["BIGNET"], ["DB"], ["TCP-22"], enable="disabled"),
    ] + list(extra_rules)
    hits = {"R1": 500, "R2": 0, "R3": 0, "R4": 3, "R5": 40, "R6": 0, "R7": 1000, "R8": 50, "R10": 0}
    hits.update(hits_override or {})
    return {"device": {"display": "FW-A", "tree": "fw_a", "brand": "Palo Alto", "ip": "10.0.0.1", "group": "DC Core"},
            "fetched_at": "%s 07:00:00" % day, "rules": rules, "objects": objs, "services": svcs, "hits": hits, "unused": {}}


def run_selftest(core_mod=None):
    import shutil
    import tempfile
    import time
    import zipfile
    import xml.etree.ElementTree as ET
    if core_mod is not None:
        set_core(core_mod)
    C = core()
    here = os.path.dirname(os.path.abspath(__file__))
    spec = importlib.util.spec_from_file_location("fwaudit_intel_a", os.path.join(here, "fwaudit_intel.py"))
    I = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(I)
    I.set_core(C)
    lines, fails = [], []

    def check(label, cond, detail=""):
        lines.append("%s %s%s" % ("PASS" if cond else "FAIL", label, (" - " + str(detail)) if (detail and not cond) else ""))
        if not cond:
            fails.append(label)

    tmp = tempfile.mkdtemp(prefix="fwaudit_analysis_test_")
    try:
        root = os.path.join(tmp, "snapshots")
        for day, snap in (("2026-11-25", _test_snapshot("2026-11-25", hits_override={"R2": 0, "R6": 7})),
                          ("2026-11-27", _test_snapshot("2026-11-27", extra_rules=[_rule(11, ["H2"], ["DB"], ["TCP-22"], name="NEW_SSH")]))):
            os.makedirs(os.path.join(root, day))
            with open(os.path.join(root, day, "FW-A.json"), "w", encoding="utf-8") as f:
                json.dump(snap, f)
        idx = I.RuleIndex.from_snapshots(root)
        opt = {"FW-A": {"at": "2026-11-27 08:00", "items": [], "raw": {
            "unused_meta": {"configuredLogAnalysisDays": 90, "calculationTime": "2026-11-27 06:00"},
            "categories": {
                "Risky Rules": [{"ruleId": "R7", "ruleNum": "7", "source": ["any"], "destination": ["any"], "service": ["any"], "action": "allow",
                                 "risks": [{"code": "R01", "severity": "HIGH", "title": "Any source to any destination"},
                                           {"code": "R09", "severity": "LOW", "title": "No logging"}], "trafficCount": 1000}],
                "Covered / Shadowed": [{"ruleId": "R2", "ruleNumber": 2, "ruleName": "APP_A", "coveredBy": [{"ruleId": "R1", "ruleNumber": 1}]}],
                "Redundant Special-Case": [{"rule": {"ruleId": "R1", "ruleNum": "1"}, "specialCaseRule": {"ruleId": "R3", "ruleNum": "3"}}],
                "Consolidation Candidates": [{"consolidatedBy": "DESTINATION", "rules": [
                    {"ruleId": "R5", "ruleNum": "5", "source": [{"canonizedName": "H1", "invalidNamedObject": False}]},
                    {"ruleId": "R11", "ruleNum": "11", "source": [{"canonizedName": "H2"}], "destination": [{"canonizedName": "DB"}]}]}],
                "Unattached Objects": [{"kind": "Unattached", "name": "OLD_HOST"}],
                "Unused Rules": [{"ruleId": "R2", "ruleNumber": 2, "lastUseDate": "2026-01-10"}]}}}}
        res, notes = run_analysis(idx, opt, root)
        ids = lambda cat, **kw: sorted(f["rule_id"] for f in res[cat] if all(f.get(k) == v for k, v in kw.items()))
        dup = [f for f in res["Duplicate & Redundant"] if f.get("relation") == "Duplicate"]
        check("duplicate found by normalised policy (not by name)", [f["rule_id"] for f in dup] == ["R3"]
              and dup[0]["related"][0]["rule_id"] == "R2", [(f["rule_id"], f["related"]) for f in dup])
        sh = dict((f["rule_id"], f) for f in res["Shadowed Rules"])
        check("shadowed (same action) by earlier broader rule", "R2" in sh and sh["R2"]["related"][0]["rule_id"] == "R1"
              and sh["R2"]["relation"] == "Redundant (same action)", sh.get("R2"))
        check("AlgoSec and PolicyPulse agree -> one row, both sources", "AlgoSec" in sh["R2"]["data_source"]
              and "PolicyPulse" in sh["R2"]["data_source"] and "agree" in sh["R2"]["confidence"], sh["R2"]["data_source"])
        check("conflicting action shadow flagged High", sh.get("R4", {}).get("relation") == "Shadowed (conflicting action)"
              and sh["R4"]["priority"] == "High", sh.get("R4"))
        check("identical duplicate not reported twice as shadowed", "R3" not in sh or "Duplicate" not in sh["R3"].get("relation", ""))
        check("different zones -> not shadowed", "R6" not in sh, sh.get("R6"))
        check("unresolved / negated rules counted, not guessed", notes["not_evaluated"]["shadowed"] >= 1 and "R9" not in sh)
        anyf = dict((f["rule_id"], f) for f in res["Any / Overly Permissive"])
        check("ANY-ANY-ANY allow with AlgoSec risk -> High", anyf["R7"]["priority"] == "High" and "AlgoSec flags" in anyf["R7"]["explanation"],
              anyf.get("R7"))
        check("ANY deny cleanup rule -> Low (context, not auto-unsafe)", anyf["R8"]["priority"] == "Low", anyf.get("R8"))
        check("broad ranges detected (/16, /8)", "R1" in anyf and "R10" in anyf and "broad" in anyf["R1"]["explanation"].lower())
        rk = res["Risk Analysis"]
        check("risk analysis from AlgoSec with severity, explanation, action", len(rk) == 1 and rk[0]["priority"] == "High"
              and "Any source to any destination" in rk[0]["explanation"] and rk[0]["recommendation"].startswith("Restrict"), rk)
        check("risk rows carry source system and policy time", rk[0]["data_source"].startswith("AlgoSec") and rk[0]["policy_at"])
        dr = dict((f["rule_id"], f) for f in res["Duplicate & Redundant"])
        check("AlgoSec redundant evidence merged into the duplicate row; consolidation rows added",
              "AlgoSec" in dr["R3"]["data_source"] and "redundant special case of rule 1" in dr["R3"]["explanation"]
              and dr.get("R5", {}).get("relation") == "Overlapping (consolidation)", sorted(dr))
        check("disabled rules listed", ids("Disabled Rules") == ["R10"], ids("Disabled Rules"))
        un = dict((f["rule_id"], f) for f in res["Unused Rules"])
        check("unused rules with hit history across snapshots", set(un) == {"R2", "R3", "R6", "R10"}
              and "2026-11-25: 0" in un["R2"]["explanation"] and un["R2"]["confidence"].startswith("High"), sorted(un))
        check("single-snapshot zero hit gets Medium confidence", un["R6"]["confidence"].startswith("Medium"), un["R6"]["confidence"])
        check("AlgoSec unused evidence merged (last use + period)", "AlgoSec" in un["R2"]["data_source"], un["R2"]["data_source"])
        check("unused objects from AlgoSec", [f["object"] for f in res["Unused Objects"]] == ["OLD_HOST"])
        check("every finding has evidence fields", all(f["data_source"] and f["analyzed_at"] and f["explanation"] and f["recommendation"]
                                                       and f["fingerprint"] for v in res.values() for f in v))
        cmp_ = compare_snapshots(root, "FW-A", "2026-11-25", "2026-11-27")
        check("policy comparison: added rule + counts", cmp_["added"] == 1 and cmp_["removed"] == 0 and cmp_["rules_before"] == 10
              and cmp_["rules_after"] == 11 and cmp_["rows"][0]["Rule ID"] == "R11", (cmp_["added"], cmp_["removed"], cmp_["rows"][:1]))
        # modified fields + object contents
        snap_c = _test_snapshot("2026-11-28")
        snap_c["rules"][4]["service"] = ["TCP-1521", "TCP-22"]
        snap_c["rules"][6]["action"] = "deny"
        snap_c["objects"]["WEB"] = ["172.16.1.10", "172.16.1.11"]
        os.makedirs(os.path.join(root, "2026-11-28"))
        with open(os.path.join(root, "2026-11-28", "FW-A.json"), "w", encoding="utf-8") as f:
            json.dump(snap_c, f)
        cm2 = compare_snapshots(root, "FW-A", "2026-11-27", "2026-11-28")
        chg = set((r["Rule ID"], r["Field"], r["Change"]) for r in cm2["rows"])
        check("comparison: service, action and object-content changes",
              ("R5", "Service", "Modified") in chg and ("R7", "Action", "Modified") in chg and ("R1", "Destination", "Modified (object contents)") in chg
              and ("R11", "rule", "Removed") in chg, sorted(chg))
        try:
            compare_snapshots(root, "FW-A", "2026-01-01", "2026-11-28")
            check("missing snapshot date reported", False)
        except ValueError:
            check("missing snapshot date reported", True)
        p = export_analysis(res, notes, os.path.join(tmp, "a.xlsx"), "ganesh", cmp_)
        z = zipfile.ZipFile(p)
        for n in z.namelist():
            if n.endswith(".xml"):
                ET.fromstring(z.read(n))
        wb = C.XlsxBook(p)
        names = wb.names()
        hdr = [C.clean(x) for x in wb.rows("Shadowed Rules")[0]]
        wb.close()
        check("export: summary + one sheet per category + changes", "Summary" in names and "Policy Changes" in names
              and "Any - Overly Permissive" in names and hdr == FIND_COLS, (names, hdr[:5]))
        # scale: 5,000 rules in one firewall
        big = {"device": {"display": "FW-BIG", "tree": "fw_big", "brand": "PA", "ip": "", "group": ""}, "fetched_at": "2026-11-27 07:00:00",
               "rules": [], "objects": {}, "services": {"TCP-443": ["tcp/443/*"]}, "hits": {}, "unused": {}}
        for i in range(5000):
            a_, b_ = i % 250, (i * 7) % 250
            big["objects"]["S%d" % i] = ["10.%d.%d.%d" % (i % 9, a_, b_)]
            big["objects"]["D%d" % i] = ["172.%d.%d.0/24" % (16 + i % 10, b_)]
            big["rules"].append(_rule(i + 1, ["S%d" % i], ["D%d" % i], ["TCP-443"]))
        bidx = I.RuleIndex()
        bidx.add_snapshot(big)
        t0 = time.time()
        bsh, _ = analyze_shadowed(bidx)
        bdu, _ = analyze_duplicates(bidx)
        el = time.time() - t0
        check("5,000-rule firewall analysed in %.1fs" % el, el < 30, el)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    lines.append("ANALYSIS SELFTEST %s (%d failed)" % ("FAILED" if fails else "PASSED", len(fails)))
    return not fails, lines


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1 and sys.argv[1] == "selftest":
        ok, ls = run_selftest()
        print("\n".join(ls))
        sys.exit(0 if ok else 1)
    print("usage: python fwaudit_analysis.py selftest")
    sys.exit(2)
