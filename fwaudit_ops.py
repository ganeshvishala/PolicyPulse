"""fwaudit_ops.py - Phase 3 operations engine for PolicyPulse. NO network code.

  * Traffic Flow & Connectivity Analyzer  - normalises AlgoSec Traffic Simulation
    Query + route/NAT results (fetched by fwaudit_algosec.traffic_query). Nothing is
    simulated locally: every verdict, device and rule comes from AlgoSec.
  * RFC Intelligence & Change Verification - verifies every RFC port-sheet line
    against the CURRENT policy (stored AlgoSec snapshots or an uploaded rulebase)
    by actual flow coverage, and shows the PolicyPulse change-report audit verdict
    beside it. Never by rule-name similarity.
  * Cross-Firewall / DC-DR Intelligence - compares normalised policy values
    (addresses, ports, action, applications) across firewalls with confidence
    and evidence.
"""
import collections
import datetime
import glob
import importlib.util
import json
import os
import re

MODULE_VERSION = "1.0.0"
NA = "N/A"

_CORE = {"mod": None}


def set_core(mod):
    _CORE["mod"] = mod


def _lbl(n):
    """'RFC' + number, or the CRQ key as is (port sheets saved under a CRQ number)."""
    c = core()
    return c.ref_label(n) if hasattr(c, "ref_label") else "RFC" + str(n)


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
            spec = importlib.util.spec_from_file_location("fwaudit_core_o", p)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            _CORE["mod"] = mod
            return mod
    raise RuntimeError("fwaudit core not found next to %s" % __file__)


def _now():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _names(v):
    if v is None:
        return ""
    if not isinstance(v, (list, tuple)):
        return str(v)
    out = []
    for x in v:
        if isinstance(x, dict):
            x = x.get("name") or x.get("canonizedName") or x.get("displayName") or json.dumps(x, sort_keys=True)
        out.append(str(x))
    return ", ".join(out)


def _num(s):
    m = re.match(r"\d+", str(s or ""))
    return int(m.group(0)) if m else None


def _is_allow(a):
    return str(a or "").strip().lower().startswith(("allow", "accept", "permit", "pass"))


# =========================================================================
# 1. Traffic Flow & Connectivity Analyzer
# =========================================================================
def _allowed_value(v):
    """(True | False | None, raw text) for queryItem.isAllowed. Documented as a boolean; the Bank's AlgoSec
    sends a string (schema dump 30-Nov-2026). Only unambiguous words are mapped - anything else (e.g.
    'Partially') stays None with the raw text shown, never guessed."""
    if isinstance(v, bool):
        return v, ""
    t = str(v if v is not None else "").strip()
    tl = t.lower()
    if tl in ("true", "yes", "allowed", "allow", "accept", "accepted", "permit", "permitted"):
        return True, t
    if tl in ("false", "no", "blocked", "block", "denied", "deny", "drop", "dropped", "reject", "rejected"):
        return False, t
    return None, t


def _verdict(txt):
    t = str(txt or "").strip().lower()
    if not t:
        return "Unknown"
    if "partial" in t:
        return "Partially allowed"
    if "not routed" in t or "unreachable" in t or "notrouted" in t:
        return "Not routed"
    if "block" in t or "denied" in t or "drop" in t:
        return "Blocked"
    if "allow" in t:
        return "Allowed"
    return str(txt)


def normalize_traffic(res):
    """res = fwaudit_algosec.traffic_query(...) output."""
    q = res.get("query") or {}
    items = q.get("queryResult") or []
    first = items[0] if items else {}
    out = {"inputs": res.get("inputs") or {}, "at": res.get("at", ""), "source": "AlgoSec Traffic Simulation Query",
           "verdict": _verdict(first.get("finalResult")), "verdict_raw": first.get("finalResult", ""),
           "fip": first.get("fipResult", ""), "ui_url": q.get("queryUIResult", ""), "html": first.get("queryHTMLPath", ""),
           "devices": [], "paths": [], "nat": [], "routing_message": "", "routing_error": res.get("routing_error", ""),
           "explanation": [], "raw": res}
    for it in first.get("queryItem") or []:
        rules = []
        for r in it.get("rules") or []:
            rules.append({"rule_id": str(r.get("rule_id", r.get("ruleId", r.get("Rule", "")))),
                          "rule_name": str(r.get("ruleName", r.get("Rule", r.get("rule_id", "")))),
                          "action": str(r.get("action", r.get("Action", ""))), "source": _names(r.get("source", r.get("Source"))),
                          "destination": _names(r.get("destination", r.get("Destination"))),
                          "service": _names(r.get("service", r.get("Service"))),
                          "src_zone": str(r.get("sourceZone") or ""), "dst_zone": str(r.get("destinationZone") or ""),
                          "install": str(r.get("install") or "")})
        allowed, allowed_raw = _allowed_value(it.get("isAllowed"))
        imp = [x for x in (it.get("implicitRules") or []) if isinstance(x, dict)]
        out["devices"].append({"tree": str(it.get("deviceName", "")), "display": str(it.get("displayName") or it.get("deviceName", "")),
                               "allowed": allowed, "allowed_raw": allowed_raw, "rules": rules,
                               # Bank AlgoSec (30-Nov-2026): no 'rules' list in queryItem -> rule detail NOT reported (not "no rule")
                               "rules_reported": isinstance(it.get("rules"), list),
                               "implicit_rules": [{"implicit": x.get("implicit") is True, "nat": x.get("nat") is True,
                                                   "direction": str(x.get("direction") or "")} for x in imp]})
    for pth in first.get("paths") or []:
        out["paths"].append({"id": pth.get("pathId"), "result": _verdict(pth.get("pathResult")), "devices": [_names([d]) for d in pth.get("devices") or []]})
    route = res.get("routing") or {}
    out["routing_message"] = str(route.get("message") or "")
    for path in route.get("paths") or []:
        for hop in path or []:
            out["nat"].append({"device": hop.get("displayName") or hop.get("deviceName"), "tree": hop.get("deviceName", ""),
                               "brand": hop.get("brandName", ""), "source_nat": bool(hop.get("sourceNat")),
                               "destination_nat": bool(hop.get("destinationNat")), "destination_nat_ip": hop.get("destinationNatIp") or ""})
    # explanation, only from AlgoSec's own per-device result
    ex = []
    inp = out["inputs"]
    ex.append("AlgoSec result for %s -> %s on %s: %s." % (", ".join(inp.get("source") or []), ", ".join(inp.get("destination") or []),
                                                          ", ".join(inp.get("service") or []), out["verdict"]))
    if out["fip"] and out["fip"].lower() not in ("routed",):
        ex.append("Routing (FIP) result: %s - AlgoSec could not build a complete path, so the verdict may not cover all devices." % out["fip"])
    if not out["devices"]:
        ex.append("AlgoSec returned no device on the path. Check the query target and that the devices are analysed in AlgoSec.")
    for d in out["devices"]:
        if d["allowed"] is True:
            rr = [r for r in d["rules"] if _is_allow(r["action"])] or d["rules"]
            ex.append("%s: ALLOWED by %s." % (d["display"], "; ".join("rule %s (%s, %s -> %s, %s%s)" % (
                r["rule_name"] or r["rule_id"], r["action"], r["source"] or "?", r["destination"] or "?", r["service"] or "?",
                (", zones %s -> %s" % (r["src_zone"] or "?", r["dst_zone"] or "?")) if (r["src_zone"] or r["dst_zone"]) else "") for r in rr)
                                                           or "a rule AlgoSec did not detail"))
        elif d["allowed"] is False:
            deny = [r for r in d["rules"] if not _is_allow(r["action"])]
            if deny:
                ex.append("%s: BLOCKED by rule %s (%s)." % (d["display"], ", ".join(r["rule_name"] or r["rule_id"] for r in deny), deny[0]["action"]))
            elif d["rules"]:
                ex.append("%s: BLOCKED - matching rule(s) %s do not allow all of the requested traffic." % (
                    d["display"], ", ".join(r["rule_name"] or r["rule_id"] for r in d["rules"])))
            elif not d.get("rules_reported", True):
                ex.append("%s: BLOCKED (AlgoSec verdict%s). AlgoSec did not list the matching rules%s - open the AlgoSec query result "
                          "for rule details." % (d["display"], (" '%s'" % d["allowed_raw"]) if d.get("allowed_raw") else "",
                                                 "; an implicit rule was hit" if any(x["implicit"] for x in d.get("implicit_rules") or [])
                                                 else ""))
            else:
                ex.append("%s: BLOCKED - no rule allows this traffic (implicit / default deny)." % d["display"])
        elif d.get("allowed_raw"):
            ex.append("%s: AlgoSec result '%s' - not a plain allowed / blocked verdict; check the AlgoSec query result." % (
                d["display"], d["allowed_raw"]))
        else:
            ex.append("%s: result not reported by AlgoSec." % d["display"])
    for n in out["nat"]:
        if n["source_nat"] or n["destination_nat"]:
            ex.append("%s applies %s%s." % (n["device"], " and ".join(x for x, f in (("source NAT", n["source_nat"]), ("destination NAT", n["destination_nat"])) if f),
                                             (" (destination translated to %s)" % n["destination_nat_ip"]) if n["destination_nat_ip"] else ""))
    if out["routing_error"]:
        ex.append("Route/NAT details not available: %s" % out["routing_error"][:160])
    elif res.get("routing") is not None and not (route.get("paths") or []):
        # the Bank's AlgoSec answered the routing query with a message only (schema dump 30-Nov-2026)
        ex.append("Route/NAT details: AlgoSec returned no path%s - NAT not evaluated." % (
            (" (AlgoSec: %s)" % out["routing_message"][:160]) if out["routing_message"] else ""))
    out["explanation"] = ex
    return out


def export_traffic(t, path, by=""):
    C = core()
    bk = C.Book()
    ws = bk.sheet("Query")
    inp = t["inputs"]
    C.title_block(ws, "Traffic Flow & Connectivity - AlgoSec Traffic Simulation Query", [
        "Generated %s by %s. Result produced by AlgoSec (not simulated by PolicyPulse); query run %s." % (_now(), by or "operator", t["at"]),
        "AlgoSec query link: %s" % (t["ui_url"] or "-")])
    C.table(ws, 5, ["Item", "Value"], [["Source", ", ".join(inp.get("source") or [])], ["Destination", ", ".join(inp.get("destination") or [])],
                                       ["Service", ", ".join(inp.get("service") or [])], ["Application", ", ".join(inp.get("application") or [])],
                                       ["Target", inp.get("target") or "Entire network (all permitted devices)"],
                                       ["Description", inp.get("description") or "-"], ["VERDICT", t["verdict"]], ["Routing (FIP)", t["fip"] or "-"],
                                       ["Route message", t["routing_message"] or "-"]], [22, 90])
    C.table(bk.sheet("Explanation"), 1, ["#", "Explanation"], [[i, x] for i, x in enumerate(t["explanation"], 1)], [5, 140])
    rows = [[d["display"], "Allowed" if d["allowed"] else ("Blocked" if d["allowed"] is False else NA), r["rule_id"], r["rule_name"],
             r["action"], r["src_zone"] or NA, r["dst_zone"] or NA, r["source"], r["destination"], r["service"]]
            for d in t["devices"] for r in (d["rules"] or [{"rule_id": "-", "rule_name": "(no matching rule)", "action": "", "src_zone": "",
                                                              "dst_zone": "", "source": "", "destination": "", "service": ""}])]
    C.table(bk.sheet("Devices & Rules"), 1, ["Device", "Result", "Rule ID", "Rule Name", "Action", "Source Zone", "Destination Zone",
                                             "Source", "Destination", "Service"], rows or [["(no devices)"] + [""] * 9],
            [22, 10, 16, 26, 10, 14, 14, 30, 30, 22])
    C.table(bk.sheet("NAT & Path"), 1, ["Device", "Brand", "Source NAT", "Destination NAT", "Translated Destination"],
            [[n["device"], n["brand"], "Yes" if n["source_nat"] else "No", "Yes" if n["destination_nat"] else "No", n["destination_nat_ip"] or "-"]
             for n in t["nat"]] or [["(no route data)", "", "", "", ""]], [26, 18, 12, 14, 24])
    C.table(bk.sheet("AlgoSec Response"), 1, ["Raw AlgoSec response (evidence)"],
            [[line] for line in json.dumps(t["raw"], indent=1, default=str).splitlines()[:5000]], [160])
    bk.save(path)
    return path


# =========================================================================
# 2. RFC Intelligence & Change Verification
# =========================================================================
ST_OK = "Implemented and verified"
ST_PART = "Partially implemented"
ST_NONE = "Not implemented"
ST_SRC = "Source mismatch"
ST_DST = "Destination mismatch"
ST_PORT = "Port mismatch"
ST_FW = "Firewall mismatch"
ST_DUP = "Duplicate implementation"
ST_MAN = "Requires manual verification"
_RANK = {ST_OK: 0, ST_DUP: 1, ST_PORT: 2, ST_SRC: 3, ST_DST: 3, ST_PART: 4, ST_MAN: 5, ST_FW: 6, ST_NONE: 7}


def pair_firewalls(index):
    """DC <-> DR pairs from the tab mapping / group names (DC_Core <-> DR_Core)."""
    by_key = collections.defaultdict(lambda: {"DC": [], "DR": []})
    for fw, fi in index.firewalls.items():
        if fi["dcdr"] not in ("DC", "DR"):
            continue
        base = None
        tab = fi.get("tab") or ""
        for t in ((tab if tab != fw else ""), fi.get("group") or "", fw):
            m = re.match(r"^(DC|DR)[_\- ]?(.*)$", t.strip(), re.I)
            if m and m.group(2):
                base = m.group(2).strip().lower()
                break
        if base:
            by_key[base][fi["dcdr"]].append(fw)
    pairs = []
    for base, g in sorted(by_key.items()):
        if g["DC"] and g["DR"]:
            pairs.append((sorted(g["DC"])[0], sorted(g["DR"])[0], base.upper()))
    return pairs


def _overlaps(r, flows, ports):
    if not (r["ports"].overlaps(ports) or r["svc_any"]):
        return False
    for s, d in flows:
        if (r["src_any"] or (r["src"] and r["src"].overlaps(s))) and (r["dst_any"] or (r["dst"] and r["dst"].overlaps(d))):
            return True
    return False


def _near_miss(tagged, flows, ports):
    """An RFC-tagged rule that matches the request in all but ONE dimension (source, destination or port).
    Only rules carrying this RFC number qualify, so a mismatch is never invented from unrelated rules."""
    for r in tagged:
        if r.get("negated") or r["src_unres"] or r["dst_unres"] or r["svc_unres"]:
            continue
        p_ok = r["svc_any"] or r["ports"].overlaps(ports)
        for s, d in flows:
            s_ok = r["src_any"] or bool(r["src"] and r["src"].overlaps(s))
            d_ok = r["dst_any"] or bool(r["dst"] and r["dst"].overlaps(d))
            bad = [n for n, ok in (("source", s_ok), ("destination", d_ok), ("port", p_ok)) if not ok]
            if len(bad) == 1:
                return r, bad[0]
    return None


def _maybe(r, flows, ports):
    """Could this rule allow the flow if its unresolved objects were known?"""
    if not (r["src_unres"] or r["dst_unres"] or r["svc_unres"]):
        return False
    p_ok = r["svc_any"] or r["svc_unres"] or r["ports"].overlaps(ports)
    for s, d in flows:
        s_ok = r["src_any"] or r["src_unres"] or (r["src"] and r["src"].overlaps(s))
        d_ok = r["dst_any"] or r["dst_unres"] or (r["dst"] and r["dst"].overlaps(d))
        if p_ok and s_ok and d_ok:
            return True
    return False


def _cover(flows, ports, rules):
    """-> ("full"|"partial"|"none", uncovered, total)"""
    C = core()
    if not rules:
        return "none", None, None
    lines = []
    for r in rules:
        rp = C.PortSet([("tcp", 1, 65535), ("udp", 1, 65535), ("icmp", 0, 0)]) if r["svc_any"] else r["ports"]
        lines.append((C.IPSet.any() if r["src_any"] else r["src"], C.IPSet.any() if r["dst_any"] else r["dst"], rp))
    unc_t = tot_t = 0
    for s, d in flows:
        unc, tot, _ex = C.uncovered_flows(s, d, ports, lines)
        unc_t += unc
        tot_t += tot
    if unc_t == 0:
        return "full", 0, tot_t
    return ("none" if unc_t == tot_t else "partial"), unc_t, tot_t


def verify_rfcs(sheets, index, expected_fws=None, audit=None, rfc_filter=None):
    """sheets: {rfc_number: RfcSheet} (core.load_rfc_folder);
    audit: {rfc_number: {"impl", "pir", "rules"}} from a PolicyPulse change-report audit."""
    C = core()
    expected = list(expected_fws or index.firewalls)
    exp_set = set(expected)
    by_fw = collections.defaultdict(list)
    tagged_any = collections.defaultdict(list)
    for r in index.rules:
        by_fw[r["fw"]].append(r)
        for n in r["rfcs"]:
            tagged_any[n].append(r)
    pairs = [p for p in pair_firewalls(index) if p[0] in exp_set and p[1] in exp_set]
    line_rows, fw_rows, dcdr_rows, rfc_rows = [], [], [], []
    audit = audit or {}
    for num in sorted(sheets):
        if rfc_filter and num not in rfc_filter:
            continue
        sh = sheets[num]
        u_src, u_dst, u_ports = C.IPSet(), C.IPSet(), C.PortSet()
        for ln in sh.lines:
            u_src, u_dst, u_ports = u_src | ln.src, u_dst | ln.dst, u_ports | ln.ports
            if ln.bidirectional:
                u_src, u_dst = u_src | ln.dst, u_dst | ln.src
        tagged_all = tagged_any.get(num, [])
        wrong_fw = sorted(set(r["fw"] for r in tagged_all) - exp_set)
        line_best = []
        for ln in sh.lines:
            sr = ln.sr if ln.sr is not None else "?"
            req = "%s -> %s : %s%s" % (ln.src.fmt() if ln.src else "?", ln.dst.fmt() if ln.dst else "?", ln.ports.fmt() or "?",
                                        " (bidirectional)" if ln.bidirectional else "")
            if not (ln.src and ln.dst and ln.ports):
                line_rows.append({"RFC": _lbl(num), "Sr": sr, "Requested": req, "Firewall": "-", "Status": ST_MAN,
                                  "Evidence": "RFC line not machine-readable (missing/unparsed IP or port) - check the sheet.",
                                  "Implementing Rules": "", "Extra / Mismatch": "", "Confidence": "-"})
                line_best.append(ST_MAN)
                continue
            flows = [(ln.src, ln.dst)] + ([(ln.dst, ln.src)] if ln.bidirectional else [])
            per_fw = {}
            for fw in expected:
                rules = [r for r in by_fw.get(fw, []) if _is_allow(r["action"]) and r["enabled"] is not False]
                tagged = [r for r in rules if num in r["rfcs"]]
                t_over = [r for r in tagged if _overlaps(r, flows, ln.ports)]
                cov, unc, tot = _cover(flows, ln.ports, [r for r in t_over if not r.get("negated")])
                full_each = [r for r in t_over if _cover(flows, ln.ports, [r])[0] == "full"]
                unres = [r for r in t_over if r["src_unres"] or r["dst_unres"] or r["svc_unres"]]
                extras = []
                for r in t_over:
                    xp = (r["ports"] - u_ports) if not r["svc_any"] else None
                    if r["svc_any"]:
                        extras.append("rule %s allows ANY service" % (r["rule_num"] or r["rule_id"]))
                    elif xp:
                        extras.append("rule %s also opens %s (not in RFC)" % (r["rule_num"] or r["rule_id"], xp.fmt()))
                    if r["src_any"] or (r["src"] and (r["src"] - u_src)):
                        extras.append("rule %s source broader than RFC (%s)" % (r["rule_num"] or r["rule_id"], "ANY" if r["src_any"] else (r["src"] - u_src).fmt(3)))
                    if r["dst_any"] or (r["dst"] and (r["dst"] - u_dst)):
                        extras.append("rule %s destination broader than RFC (%s)" % (r["rule_num"] or r["rule_id"], "ANY" if r["dst_any"] else (r["dst"] - u_dst).fmt(3)))
                ev, conf = [], "High"
                if cov == "full":
                    if len(full_each) >= 2:
                        st = ST_DUP
                        ev.append("fully implemented by %d separate RFC rules: %s" % (len(full_each), ", ".join(r["rule_num"] or r["rule_id"] for r in full_each)))
                    elif extras:
                        st = ST_PORT if any("opens" in x or "ANY service" in x for x in extras) else (
                            ST_SRC if any("source broader" in x for x in extras) else ST_DST)
                        ev.append("requested flow fully implemented, but the rule allows more than the RFC")
                    else:
                        st = ST_OK
                        ev.append("every requested source/destination/port combination is allowed by RFC-tagged rule(s)")
                elif t_over:
                    miss = []
                    for r in t_over:
                        if not r["src_any"] and any(s - r["src"] for s, _d in flows):
                            miss.append("source")
                        if not r["dst_any"] and any(d - r["dst"] for _s, d in flows):
                            miss.append("destination")
                        if not r["svc_any"] and (ln.ports - r["ports"]):
                            miss.append("port")
                    miss = sorted(set(miss))
                    if cov == "partial":
                        st = ST_PART
                    else:
                        st = {"source": ST_SRC, "destination": ST_DST, "port": ST_PORT}.get(miss[0], ST_PART) if len(miss) == 1 else ST_PART
                    ev.append("RFC-tagged rule(s) overlap but do not cover: %s missing (%s of %s flow combinations uncovered)" % (
                        ", ".join(miss) or "combination", unc, tot))
                    if unres:
                        st, conf = ST_MAN, "Low"
                        ev.append("rule(s) %s contain objects without IPs" % ", ".join(r["rule_num"] or r["rule_id"] for r in unres))
                else:
                    others = [r for r in rules if _overlaps(r, flows, ln.ports)]
                    oc = _cover(flows, ln.ports, [r for r in others if not r.get("negated")])[0] if others else "none"
                    near = _near_miss(tagged, flows, ln.ports)
                    if near and oc != "full":
                        r_, dim_ = near
                        st, conf = {"source": ST_SRC, "destination": ST_DST, "port": ST_PORT}[dim_], "Medium"
                        have_ = {"source": "ANY" if r_["src_any"] else (r_["src"].fmt(3) if r_["src"] else "?"),
                                 "destination": "ANY" if r_["dst_any"] else (r_["dst"].fmt(3) if r_["dst"] else "?"),
                                 "port": "ANY" if r_["svc_any"] else (r_["ports"].fmt() or "?")}[dim_]
                        ev.append("RFC-tagged rule %s %s matches the request except the %s: rule has %s" % (
                            r_["rule_num"] or r_["rule_id"], r_["rule_name"], dim_, have_))
                        t_over = [r_]
                        extras.append("rule %s %s differs from RFC (%s)" % (r_["rule_num"] or r_["rule_id"], dim_, have_))
                    elif oc == "full":
                        st, conf = ST_MAN, "Medium"
                        ev.append("traffic is allowed, but only by rule(s) WITHOUT this RFC reference: %s" % ", ".join(
                            "%s %s" % (r["rule_num"] or r["rule_id"], r["rule_name"]) for r in others[:4]))
                    elif [r for r in rules if _maybe(r, flows, ln.ports)]:
                        mb = [r for r in rules if _maybe(r, flows, ln.ports)]
                        st, conf = ST_MAN, "Low"
                        ev.append("cannot rule out: rule(s) %s use objects without IPs (%s)" % (
                            ", ".join("%s %s" % (r["rule_num"] or r["rule_id"], r["rule_name"]) for r in mb[:4]),
                            ", ".join(sorted(set(r["src_unres"] + r["dst_unres"] + r["svc_unres"]) if len(mb) == 1 else set(x for r in mb for x in r["src_unres"] + r["dst_unres"] + r["svc_unres"])))[:120]))
                    else:
                        st = ST_NONE
                        ev.append("no rule on this firewall allows the requested traffic" + (" (partly allowed by untagged rules)" if oc == "partial" else ""))
                per_fw[fw] = st
                show = st != ST_NONE or tagged
                if show:
                    line_rows.append({"RFC": _lbl(num), "Sr": sr, "Requested": req, "Firewall": fw, "Status": st,
                                      "Evidence": "; ".join(ev), "Implementing Rules": ", ".join(
                                          "%s %s" % (r["rule_num"] or r["rule_id"], r["rule_name"]) for r in t_over[:6]),
                                      "Extra / Mismatch": "; ".join(sorted(set(extras)))[:500], "Confidence": conf,
                                      "Data": (t_over[0]["data_source"] if t_over else (by_fw.get(fw) or [{}])[0].get("data_source", ""))})
            best = min(per_fw.values(), key=lambda s: _RANK.get(s, 9)) if per_fw else ST_NONE
            if not any(x != ST_NONE for x in per_fw.values()):
                line_rows.append({"RFC": _lbl(num), "Sr": sr, "Requested": req, "Firewall": "(all %d in scope)" % len(expected), "Status": ST_NONE,
                                  "Evidence": "no firewall in scope allows the requested traffic" + (
                                      "; RFC-tagged rules exist on firewall(s) outside scope: %s" % ", ".join(wrong_fw) if wrong_fw else ""),
                                  "Implementing Rules": "", "Extra / Mismatch": "", "Confidence": "High"})
            line_best.append(best)
            for dc, dr, base in pairs:
                a, b = per_fw.get(dc, ST_NONE), per_fw.get(dr, ST_NONE)
                ok_a, ok_b = _RANK.get(a, 9) <= 3, _RANK.get(b, 9) <= 3
                if ok_a != ok_b or (a != b and (a == ST_NONE or b == ST_NONE)):
                    dcdr_rows.append({"RFC": _lbl(num), "Sr": sr, "Requested": req, "DC Firewall": dc, "DC Status": a,
                                      "DR Firewall": dr, "DR Status": b,
                                      "Finding": "Implemented on %s only" % (dc if ok_a else dr) if ok_a != ok_b else "Different implementation"})
        # RFC roll-up
        if wrong_fw and not any(x in (ST_OK, ST_DUP, ST_PORT, ST_SRC, ST_DST, ST_PART) for x in line_best):
            rstat = ST_FW
        elif line_best and all(x == ST_OK for x in line_best):
            rstat = ST_OK
        elif not line_best or all(x == ST_NONE for x in line_best):
            rstat = ST_NONE
        elif any(x in (ST_SRC, ST_DST, ST_PORT) for x in line_best) and all(x != ST_NONE for x in line_best):
            rstat = next(x for x in line_best if x in (ST_SRC, ST_DST, ST_PORT))
        elif any(x == ST_DUP for x in line_best) and all(x in (ST_OK, ST_DUP) for x in line_best):
            rstat = ST_DUP
        elif all(x == ST_MAN for x in line_best):
            rstat = ST_MAN
        else:
            rstat = ST_PART
        au = audit.get(num) or {}
        rfc_rows.append({"RFC": _lbl(num), "Status": rstat, "Lines": len(sh.lines),
                         "Verified Lines": sum(1 for x in line_best if x == ST_OK),
                         "Partial / Mismatch": sum(1 for x in line_best if x in (ST_PART, ST_SRC, ST_DST, ST_PORT, ST_DUP)),
                         "Not Implemented": sum(1 for x in line_best if x == ST_NONE),
                         "Manual Verification": sum(1 for x in line_best if x == ST_MAN),
                         "Firewalls With RFC Rules": ", ".join(sorted(set(r["fw"] for r in tagged_all))) or "-",
                         "Outside Scope": ", ".join(wrong_fw) or "-",
                         "DC/DR Differences": sum(1 for d in dcdr_rows if d["RFC"] == _lbl(num)),
                         "Change-Report Audit (PolicyPulse)": ("%s / %s" % (au.get("impl"), au.get("pir"))) if au else "not in audit",
                         "RFC Sheet": sh.filename, "RFC Date": sh.date.strftime("%d-%b-%Y") if getattr(sh, "date", None) else NA})
    for fw in expected:
        rs = [r for r in line_rows if r["Firewall"] == fw]
        if rs:
            c = collections.Counter(r["Status"] for r in rs)
            fw_rows.append({"Firewall": fw, "RFC Lines Checked": len(rs), ST_OK: c.get(ST_OK, 0), ST_PART: c.get(ST_PART, 0),
                            "Mismatches": c.get(ST_SRC, 0) + c.get(ST_DST, 0) + c.get(ST_PORT, 0), ST_DUP: c.get(ST_DUP, 0),
                            ST_MAN: c.get(ST_MAN, 0), ST_NONE: c.get(ST_NONE, 0),
                            "RFCs": ", ".join(sorted(set(r["RFC"] for r in rs)))[:300]})
    no_ev = [r for r in rfc_rows if r["Status"] in (ST_NONE, ST_FW) and r["Firewalls With RFC Rules"] == "-" and r["Change-Report Audit (PolicyPulse)"] == "not in audit"]
    return {"rfcs": rfc_rows, "lines": line_rows, "firewalls": fw_rows, "dcdr": dcdr_rows, "no_evidence": no_ev, "pairs": pairs,
            "scope": expected, "at": _now(), "index_freshness": _fresh(index)}


def _fresh(index):
    snaps = sorted(set(fi["snapshot_at"] for fi in index.firewalls.values() if fi["snapshot_at"]))
    return "%s .. %s" % (snaps[0], snaps[-1]) if snaps else "no data"


_ST_FILL = {ST_OK: ("C6EFCE", "006100"), ST_PART: ("FFEB9C", "9C5700"), ST_NONE: ("FFC7CE", "9C0006"), ST_SRC: ("FCE4D6", "843C0C"),
            ST_DST: ("FCE4D6", "843C0C"), ST_PORT: ("FCE4D6", "843C0C"), ST_FW: ("FFC7CE", "9C0006"), ST_DUP: ("DDEBF7", "1F3864"),
            ST_MAN: ("EDEDED", "595959")}


PROV_SIMULATED = "SIMULATED DATA"
PROV_IMPORTED = "IMPORTED DATA"
PROV_LIVE = "LIVE ALGOSEC DATA"


def provenance_label(parts):
    """Provenance of a result built from several inputs: one source -> its label; several -> MIXED SOURCES."""
    ps = sorted(set(p for p in parts if p))
    if not ps:
        return ""
    return ps[0] if len(ps) == 1 else "MIXED SOURCES: " + " + ".join(ps)


def provenance_prefix(label):
    """File-name prefix: never calls imported or live data 'simulated', never calls imported data 'live'."""
    if not label:
        return ""
    if label.startswith("MIXED"):
        return "MIXED_SOURCES_"
    return {PROV_IMPORTED: "UPLOADED_FILE_", PROV_SIMULATED: "SIMULATED_", PROV_LIVE: ""}.get(label, "")


def export_rfc_report(v, path, by="", sources=None):
    """Post-implementation review (PIR) workbook: RFC-wise, line-wise, firewall-wise, DC/DR, no-evidence."""
    C = core()
    bk = C.Book()
    ws = bk.sheet("Summary")
    c = collections.Counter(r["Status"] for r in v["rfcs"])
    C.title_block(ws, "RFC Intelligence & Change Verification - Post-Implementation Review", [
        "Generated %s by %s. Verification by actual flow coverage of each RFC line - never by rule-name similarity." % (_now(), by or "operator"),
        "Policy evidence: %s (%s) | Scope: %s" % ((sources or {}).get("policy", "stored AlgoSec snapshots"), v["index_freshness"], ", ".join(v["scope"])[:200]),
        "Change-report evidence: %s" % ((sources or {}).get("audit") or "none (run an audit on Run Audit to add PIR verdicts)")]
        + (["Data provenance: %s" % sources["provenance"]] if (sources or {}).get("provenance") else []))
    C.table(ws, 6, ["Status", "RFCs"], [[k, c.get(k, 0)] for k in (ST_OK, ST_PART, ST_NONE, ST_SRC, ST_DST, ST_PORT, ST_FW, ST_DUP, ST_MAN)],
            [34, 10], center_cols=(2,))
    for name, rows, widths in (("RFC-wise", v["rfcs"], [16, 28, 7, 9, 11, 11, 12, 30, 22, 10, 26, 30, 12]),
                               ("Line Verification", v["lines"], [16, 6, 48, 22, 26, 60, 36, 50, 12, 30]),
                               ("Firewall-wise", v["firewalls"], [24, 12, 12, 12, 11, 12, 14, 12, 60]),
                               ("DC-DR Differences", v["dcdr"], [16, 6, 48, 22, 26, 22, 26, 34]),
                               ("No Implementation Evidence", v["no_evidence"], [16, 28, 7, 9, 11, 11, 12, 30, 22, 10, 26, 30, 12])):
        sh = bk.sheet(name)
        cols = list(rows[0].keys()) if rows else ["(none)"]
        C.table(sh, 1, cols, [[r.get(k, "") for k in cols] for r in rows] or [["(none)"]], widths[:len(cols)])
        if rows and "Status" in cols:
            ci = cols.index("Status") + 1
            for i, r in enumerate(rows, 2):
                f = _ST_FILL.get(r["Status"])
                if f:
                    sh.restyle(i, ci, C.sty(bold=True, fill=f[0], color=f[1]))
    bk.save(path)
    return path


# =========================================================================
# 3. Cross-Firewall / DC-DR Intelligence
# =========================================================================
def _sig(r, zones=False):
    return (("ANY",) if r["src_any"] else tuple(r["src"].iv), ("ANY",) if r["dst_any"] else tuple(r["dst"].iv),
            ("ANY",) if r["svc_any"] else tuple(r["ports"].items()), "allow" if _is_allow(r["action"]) else "deny",
            tuple(sorted(x.lower() for x in r.get("application") or [] if x.lower() != "any")),
            ((r["from_zone"] or "").lower(), (r["to_zone"] or "").lower()) if zones else ())


def _comparable(r):
    return not (r["src_unres"] or r["dst_unres"] or r["svc_unres"] or r.get("negated")) and r["enabled"] is not False


def _row(r, status, counterpart="", confidence="", evidence=""):
    return {"Firewall": r["fw"], "Rule No.": r["rule_num"] or "", "Rule ID": r["rule_id"], "Rule Name": r["rule_name"],
            "Source": ", ".join(r["source"]) or NA, "Destination": ", ".join(r["destination"]) or NA, "Service": ", ".join(r["service"]) or NA,
            "Action": r["action"] or NA, "Hit Count": NA if r["hits"] is None else r["hits"], "Status": status, "Counterpart": counterpart,
            "Confidence": confidence, "Evidence": evidence}


def compare_firewalls(index, fws, zones=False):
    """Same normalised policy on two or more of the selected firewalls."""
    groups = collections.defaultdict(list)
    skipped = 0
    for r in index.rules:
        if r["fw"] not in fws:
            continue
        if not _comparable(r):
            skipped += 1
            continue
        groups[_sig(r, zones)].append(r)
    rows = []
    for sig, rs in groups.items():
        fwset = sorted(set(r["fw"] for r in rs))
        if len(fwset) < 2:
            continue
        names = sorted(set(r["rule_name"] for r in rs))
        status = "Same policy on %d firewalls" % len(fwset) + (" - different rule names" if len(names) > 1 else "")
        all_zero = all(r["hits"] == 0 for r in rs)
        for r in sorted(rs, key=lambda x: x["fw"]):
            others = ", ".join("%s:%s" % (o["fw"], o["rule_num"] or o["rule_id"]) for o in rs if o is not r)
            ev = "identical source, destination, service/ports, action%s%s" % (", applications" if sig[4] else "", ", zones" if zones else " (zones not compared across devices)")
            if all_zero:
                ev += "; zero hits on every copy - cleanup candidate"
            rows.append(_row(r, status, others, "High", ev))
    return {"rows": rows, "groups": sum(1 for rs in groups.values() if len(set(r["fw"] for r in rs)) >= 2), "not_compared": skipped}


def dcdr_compare(index, dc, dr):
    """Rules present on one side and missing / covered / different on the other."""
    C = core()
    side = {dc: [r for r in index.rules if r["fw"] == dc], dr: [r for r in index.rules if r["fw"] == dr]}
    out, skipped = [], 0
    for a, b in ((dc, dr), (dr, dc)):
        b_rules = [r for r in side[b] if _comparable(r)]
        b_sigs = collections.defaultdict(list)
        for r in b_rules:
            b_sigs[_sig(r)].append(r)
        for r in side[a]:
            if not _comparable(r):
                skipped += 1
                continue
            same = b_sigs.get(_sig(r))
            if same:
                if a == dc:
                    zero = r["hits"] == 0 and all(x["hits"] == 0 for x in same)
                    out.append(_row(r, "Unused on DC and DR" if zero else "Present on both", "%s: rule %s %s" % (b, same[0]["rule_num"] or same[0]["rule_id"], same[0]["rule_name"]),
                                    "High", "identical normalised policy" + ("; zero hits on both sides - cleanup candidate" if zero else "")))
                continue
            flows = [(C.IPSet.any() if r["src_any"] else r["src"], C.IPSet.any() if r["dst_any"] else r["dst"])]
            ports = C.PortSet([("tcp", 1, 65535), ("udp", 1, 65535)]) if r["svc_any"] else r["ports"]
            cands = [x for x in b_rules if _is_allow(x["action"]) == _is_allow(r["action"]) and _overlaps(x, flows, ports)]
            cov = _cover(flows, ports, cands)[0] if cands else "none"
            if cov == "full":
                out.append(_row(r, "Covered on %s by other rule(s)" % ("DR" if a == dc else "DC"),
                                "%s: %s" % (b, ", ".join("%s %s" % (x["rule_num"] or x["rule_id"], x["rule_name"]) for x in cands[:4])), "Medium",
                                "all of this rule's traffic is allowed on %s, but by differently built rule(s)" % b))
                continue
            same_addr = [x for x in b_rules if (x["src_any"], x["dst_any"]) == (r["src_any"], r["dst_any"])
                         and (r["src_any"] or x["src"] == r["src"]) and (r["dst_any"] or x["dst"] == r["dst"])
                         and _is_allow(x["action"]) == _is_allow(r["action"])]
            if same_addr:
                x = same_addr[0]
                out.append(_row(r, "Different ports for the same flow", "%s: rule %s %s (%s)" % (b, x["rule_num"] or x["rule_id"], x["rule_name"],
                                                                                                    "any" if x["svc_any"] else x["ports"].fmt()),
                                "High", "same source and destination; %s here vs %s on %s" % ("any" if r["svc_any"] else r["ports"].fmt(),
                                                                                              "any" if x["svc_any"] else x["ports"].fmt(), b)))
                continue
            out.append(_row(r, "Missing on %s" % ("DR" if a == dc else "DC"), "", "High" if cov == "none" else "Medium",
                            "no rule on %s allows this traffic%s" % (b, " (partly allowed by other rules)" if cov == "partial" else "")))
    c = collections.Counter(x["Status"] for x in out)
    return {"rows": out, "summary": dict(c), "not_compared": skipped, "dc": dc, "dr": dr}


def export_xfw(compare_res, dcdr_res_list, path, by=""):
    C = core()
    bk = C.Book()
    ws = bk.sheet("Summary")
    C.title_block(ws, "Cross-Firewall & DC/DR Intelligence", [
        "Generated %s by %s. Compared by normalised policy values (addresses, ports, action, applications); names are never used to match." % (_now(), by or "operator")])
    srows = [["Cross-firewall identical policies (groups)", compare_res["groups"] if compare_res else 0]]
    for d in dcdr_res_list or []:
        for k, val in sorted(d["summary"].items()):
            srows.append(["%s vs %s: %s" % (d["dc"], d["dr"], k), val])
    C.table(ws, 4, ["Finding", "Rules"], srows, [70, 10], center_cols=(2,))
    cols = ["Firewall", "Rule No.", "Rule ID", "Rule Name", "Source", "Destination", "Service", "Action", "Hit Count", "Status", "Counterpart", "Confidence", "Evidence"]
    w = [20, 8, 16, 26, 30, 30, 20, 9, 9, 30, 40, 10, 60]
    if compare_res:
        C.table(bk.sheet("Same Policy Across FWs"), 1, cols, [[r[c] for c in cols] for r in compare_res["rows"]] or [["(none)"] + [""] * 12], w)
    for d in dcdr_res_list or []:
        C.table(bk.sheet(("%s vs %s" % (d["dc"], d["dr"]))[:31]), 1, cols, [[r[c] for c in cols] for r in d["rows"]] or [["(none)"] + [""] * 12], w)
    bk.save(path)
    return path


# ---------------------------------------------------------------- self-test
def run_selftest(core_mod=None):
    import shutil
    import tempfile
    import zipfile
    import xml.etree.ElementTree as ET
    if core_mod is not None:
        set_core(core_mod)
    C = core()
    here = os.path.dirname(os.path.abspath(__file__))
    spec = importlib.util.spec_from_file_location("fwaudit_intel_o", os.path.join(here, "fwaudit_intel.py"))
    I = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(I)
    I.set_core(C)
    lines, fails = [], []

    def check(label, cond, detail=""):
        lines.append("%s %s%s" % ("PASS" if cond else "FAIL", label, (" - " + str(detail)) if (detail and not cond) else ""))
        if not cond:
            fails.append(label)

    tmp = tempfile.mkdtemp(prefix="fwaudit_ops_test_")
    try:
        # ---- traffic ------------------------------------------------------
        raw = {"at": "2026-11-28 10:00:00", "routing_error": "",
               "inputs": {"source": ["10.10.10.10"], "destination": ["172.16.10.10"], "service": ["tcp/443"], "application": ["any"], "target": "", "description": "DB check"},
               "query": {"queryUIResult": "/afa/php/home.php?segment=QUERY&queryId=1", "queryResult": [{
                   "fipResult": "Routed", "finalResult": "Partially allowed",
                   "queryItem": [{"isAllowed": True, "deviceName": "dc", "displayName": "DC-CORE-FW-01", "rules": [
                       {"ruleName": "APP_TO_DB", "rule_id": "R1", "action": "Allow", "source": ["H_10.10.10.10"], "destination": ["DB"],
                        "service": ["tcp/443"], "sourceZone": "app", "destinationZone": "db"}]},
                                 {"isAllowed": False, "deviceName": "dmz", "displayName": "DMZ-FW", "rules": []}],
                   "paths": [{"pathId": 1, "pathResult": "Partially allowed", "devices": [{"name": "dc"}, {"name": "dmz"}]}]}]},
               "routing": {"paths": [[{"deviceName": "dc", "displayName": "DC-CORE-FW-01", "brandName": "Palo Alto", "destinationNatIp": "192.168.1.10",
                                       "sourceNat": False, "destinationNat": True}]], "message": "The traffic is successfully routed"}}
        t = normalize_traffic(raw)
        check("traffic verdict and per-device results from AlgoSec", t["verdict"] == "Partially allowed"
              and [d["allowed"] for d in t["devices"]] == [True, False], (t["verdict"], t["devices"]))
        check("explanation: allowed-by rule with zones, implicit deny, NAT", any("ALLOWED by rule APP_TO_DB" in x and "zones app -> db" in x for x in t["explanation"])
              and any("implicit / default deny" in x for x in t["explanation"]) and any("192.168.1.10" in x for x in t["explanation"]), t["explanation"])
        tp = export_traffic(t, os.path.join(tmp, "t.xlsx"), "ganesh")
        wb = C.XlsxBook(tp)
        check("traffic export with evidence sheet", "AlgoSec Response" in wb.names() and "Devices & Rules" in wb.names())
        wb.close()
        t2 = normalize_traffic({"query": {"queryResult": [{"fipResult": "Unreachable", "finalResult": "Not routed", "queryItem": []}]}, "inputs": {}})
        check("not-routed result explained, nothing invented", t2["verdict"] == "Not routed" and any("no device" in x for x in t2["explanation"]))
        # Bank AlgoSec shape (schema dump 30-Nov-2026): isAllowed is a string, no 'rules' list, implicitRules instead
        rb = {"inputs": raw["inputs"], "query": {"queryResult": [{"fipResult": "Routed", "finalResult": "Blocked", "queryItem": [
            {"isAllowed": "true", "deviceName": "dc", "displayName": "DC-CORE-FW-01", "implicitRules": []},
            {"isAllowed": "false", "deviceName": "dmz", "displayName": "DMZ-FW",
             "implicitRules": [{"cruleId": "x", "direction": "in", "implicit": True, "nat": False}]},
            {"isAllowed": "Partially", "deviceName": "br", "displayName": "BR-FW"}]}]}}
        tb = normalize_traffic(rb)
        check("isAllowed as text (Bank AlgoSec): true/false mapped, other text kept raw - not guessed",
              [d["allowed"] for d in tb["devices"]] == [True, False, None] and tb["devices"][2]["allowed_raw"] == "Partially", tb["devices"])
        check("no 'rules' list from AlgoSec: blocked device NOT explained as default deny; implicit rule mentioned",
              not any("default deny" in x for x in tb["explanation"])
              and any("DMZ-FW: BLOCKED" in x and "did not list the matching rules" in x and "implicit rule" in x for x in tb["explanation"])
              and any("BR-FW: AlgoSec result 'Partially'" in x for x in tb["explanation"]), tb["explanation"])
        r3 = dict(raw, routing={"message": "No route between source and destination"})
        t3 = normalize_traffic(r3)
        check("routing answer with a message only (Bank AlgoSec shape): shown, no NAT invented",
              t3["nat"] == [] and any("returned no path" in x and "No route between" in x for x in t3["explanation"]), t3["explanation"])
        # ---- RFC verification --------------------------------------------
        def snap(fw, group, rules, objs, day="2026-11-27"):
            return {"device": {"display": fw, "tree": fw.lower(), "brand": "Palo Alto", "ip": "", "group": group},
                    "fetched_at": day + " 07:00:00", "rules": rules, "objects": objs,
                    "services": {"TCP-443": ["tcp/443/*"], "TCP-8443": ["tcp/8443/*"], "TCP-22": ["tcp/22/*"]}, "hits": {}, "unused": {}}

        def rl(i, name, s, d, svc, act="allow", en="enabled", comment=""):
            return {"id": "R%d" % i, "num": str(i), "name": name, "source": s, "destination": d, "service": svc, "action": act, "enable": en,
                    "comment": comment, "from_zone": "", "to_zone": ""}
        objs = {"APP1": ["10.10.10.10"], "APP2": ["10.10.10.20"], "DB": ["172.16.10.10"], "WEB": ["172.16.20.20"], "NET": ["10.10.0.0/16"]}
        idx = I.RuleIndex()
        idx.add_snapshot(snap("DC-CORE-FW-01", "DC_Core", [
            rl(1, "RFC251007622_APP_DB", ["APP1"], ["DB"], ["TCP-443"]),                 # verified
            rl(2, "RFC251007700_WEB", ["APP1"], ["WEB"], ["TCP-443", "TCP-8443"]),       # extra port
            rl(3, "RFC251007800_PART", ["APP1"], ["DB"], ["TCP-22"]),                    # partial (RFC asks APP1+APP2)
            rl(4, "GENERIC_ALLOW", ["NET"], ["WEB"], ["TCP-22"]),                        # untagged coverage
            rl(5, "RFC251007900_A", ["APP2"], ["DB"], ["TCP-443"]),                      # duplicate pair
            rl(6, "RFC251007900_B", ["APP2"], ["DB"], ["TCP-443"]),
            rl(7, "RFC251008100_WRONGPORT", ["APP1"], ["DB"], ["TCP-8443"]),           # right hosts, wrong port
        ], objs))
        idx.add_snapshot(snap("DR-CORE-FW-01", "DR_Core", [
            rl(1, "RFC251007622_APP_DB", ["APP1"], ["DB"], ["TCP-443"]),
        ], objs))
        idx.add_snapshot(snap("DC-INT-FW", "DC_INT", [rl(1, "RFC251008000_X", ["APP1"], ["WEB"], ["TCP-443"])], objs))
        pairs = pair_firewalls(idx)
        check("DC/DR pairing from tab/group names", pairs == [("DC-CORE-FW-01", "DR-CORE-FW-01", "CORE")]
              and all(p[0] != "DC-INT-FW" for p in pairs), pairs)

        def mk_sheet(num, specs):
            sh = C.RfcSheet(num, "RFC_%s.xlsx" % num)
            for i, (s, d, p) in enumerate(specs, 1):
                ln = C.RfcLine()
                ln.sr, ln.src, ln.dst = i, C.parse_ip_text(s), C.parse_ip_text(d)
                ln.ports, ln.unk_ports, _a = C.parse_rfc_ports(p, "TCP")
                sh.lines.append(ln)
            return sh
        sheets = {"251007622": mk_sheet("251007622", [("10.10.10.10", "172.16.10.10", "443")]),
                  "251007700": mk_sheet("251007700", [("10.10.10.10", "172.16.20.20", "443")]),
                  "251007800": mk_sheet("251007800", [("10.10.10.10, 10.10.10.20", "172.16.10.10", "22")]),
                  "251007850": mk_sheet("251007850", [("10.10.5.5", "172.16.20.20", "22")]),
                  "251007900": mk_sheet("251007900", [("10.10.10.20", "172.16.10.10", "443")]),
                  "251007950": mk_sheet("251007950", [("10.99.99.99", "172.16.99.99", "3389")]),
                  "251008000": mk_sheet("251008000", [("10.10.10.10", "172.16.20.20", "443")]),
                  "251008100": mk_sheet("251008100", [("10.10.10.10", "172.16.10.10", "9443")])}
        v = verify_rfcs(sheets, idx, ["DC-CORE-FW-01", "DR-CORE-FW-01"], audit={"251007622": {"impl": "Correctly Implemented", "pir": "PIR Verified"}})
        st = dict((r["RFC"], r["Status"]) for r in v["rfcs"])
        check("verified RFC (actual flow coverage by RFC-tagged rule)", st["RFC251007622"] == ST_OK, st)
        check("extra port -> Port mismatch with detail", st["RFC251007700"] == ST_PORT and any("8443" in r["Extra / Mismatch"] for r in v["lines"] if r["RFC"] == "RFC251007700"), st)
        check("partial source coverage -> Partially implemented", st["RFC251007800"] == ST_PART, st["RFC251007800"])
        check("RFC rule with right hosts but a different port -> Port mismatch (not 'Not implemented')",
              st["RFC251008100"] == ST_PORT and any("8443" in r["Evidence"] for r in v["lines"] if r["RFC"] == "RFC251008100"), st["RFC251008100"])
        check("allowed only by untagged rule -> manual verification (no name guess)", st["RFC251007850"] == ST_MAN, st["RFC251007850"])
        check("two identical RFC rules -> Duplicate implementation", st["RFC251007900"] == ST_DUP, st["RFC251007900"])
        check("no evidence anywhere -> Not implemented + listed", st["RFC251007950"] == ST_NONE and any(r["RFC"] == "RFC251007950" for r in v["no_evidence"]))
        check("RFC rules only on out-of-scope firewall -> Firewall mismatch", st["RFC251008000"] == ST_FW, st["RFC251008000"])
        dd = [d for d in v["dcdr"] if d["RFC"] == "RFC251007700"]
        check("DC/DR difference: implemented on DC only", dd and dd[0]["Finding"].startswith("Implemented on DC-CORE-FW-01"), v["dcdr"])
        check("RFC implemented on both DC and DR -> no DC/DR difference", not [d for d in v["dcdr"] if d["RFC"] == "RFC251007622"])
        check("change-report audit verdict shown beside live verification",
              [r for r in v["rfcs"] if r["RFC"] == "RFC251007622"][0]["Change-Report Audit (PolicyPulse)"] == "Correctly Implemented / PIR Verified")
        check("firewall-wise report", any(r["Firewall"] == "DC-CORE-FW-01" for r in v["firewalls"]))
        pr = export_rfc_report(v, os.path.join(tmp, "rfc.xlsx"), "ganesh")
        z = zipfile.ZipFile(pr)
        for n in z.namelist():
            if n.endswith(".xml"):
                ET.fromstring(z.read(n))
        wb = C.XlsxBook(pr)
        check("PIR workbook sheets", set(["RFC-wise", "Line Verification", "Firewall-wise", "DC-DR Differences", "No Implementation Evidence"]) <= set(wb.names()))
        wb.close()
        # uploaded rulebase as the implementation evidence
        rb = os.path.join(tmp, "DC-UPLOAD_-_Rulebase.csv")
        with open(rb, "w", encoding="utf-8", newline="") as f:
            f.write("No.,Name,Source,Destination,Service,Action,Enable,Hits\n1,RFC251007622_APP_DB,10.10.10.10,172.16.10.10,tcp/443,allow,enabled,12\n"
                    "2,LEGACY,UNKNOWN_GRP,172.16.20.20,tcp/22,allow,enabled,0\n")
        up = I.RuleIndex()
        n = up.add_rulebase_file(rb)
        v2 = verify_rfcs({"251007622": sheets["251007622"], "251007850": sheets["251007850"]}, up)
        st2 = dict((r["RFC"], r["Status"]) for r in v2["rfcs"])
        check("uploaded rulebase as implementation evidence", n == 2 and st2["RFC251007622"] == ST_OK, (n, st2))
        check("unresolved object in uploaded rule -> manual verification, not 'not implemented'", st2["RFC251007850"] == ST_MAN, st2)
        # ---- cross-firewall / DC-DR -----------------------------------
        xi = I.RuleIndex()
        xi.add_snapshot(snap("DC-CORE-FW-01", "DC_Core", [
            rl(1, "APP_DB_DC", ["APP1"], ["DB"], ["TCP-443"]),
            rl(2, "WEB_DC", ["APP1"], ["WEB"], ["TCP-443"]),
            rl(3, "SSH_DC", ["APP2"], ["DB"], ["TCP-22"]),
            rl(4, "OLD_DC", ["APP2"], ["WEB"], ["TCP-22"]),
            rl(5, "NET_DC", ["APP1"], ["WEB"], ["TCP-8443"]),
        ], objs))
        dr_snap = snap("DR-CORE-FW-01", "DR_Core", [
            rl(1, "APP_DB_DR_NAMED_DIFFERENTLY", ["APP1"], ["DB"], ["TCP-443"]),
            rl(2, "WEB_DR", ["APP1"], ["WEB"], ["TCP-8443"]),
            rl(3, "BROAD_DR", ["NET"], ["DB"], ["TCP-22"]),
            rl(4, "OLD_DR", ["APP2"], ["WEB"], ["TCP-22"]),
            rl(5, "ONLY_DR", ["APP2"], ["WEB"], ["TCP-443"]),
        ], objs)
        dr_snap["hits"] = {"R4": 0}
        xi.add_snapshot(dr_snap)
        xi.rules[3]["hits"] = 0
        cf = compare_firewalls(xi, {"DC-CORE-FW-01", "DR-CORE-FW-01"})
        same = [r for r in cf["rows"] if r["Firewall"] == "DC-CORE-FW-01"]
        check("same policy, different names matched by values", any(r["Rule Name"] == "APP_DB_DC" and "different rule names" in r["Status"] for r in same), same)
        dc_ = dcdr_compare(xi, "DC-CORE-FW-01", "DR-CORE-FW-01")
        sm = dict(((r["Firewall"], r["Rule Name"]), r["Status"]) for r in dc_["rows"])
        check("DC/DR: covered by broader DR rule (Medium)", sm.get(("DC-CORE-FW-01", "SSH_DC")) == "Covered on DR by other rule(s)", sm)
        check("DC/DR: different ports for the same flow", sm.get(("DC-CORE-FW-01", "WEB_DC")) == "Different ports for the same flow", sm)
        check("DC/DR: unused on both sides", sm.get(("DC-CORE-FW-01", "OLD_DC")) == "Unused on DC and DR", sm)
        check("DC/DR: missing on DC", sm.get(("DR-CORE-FW-01", "BROAD_DR")) == "Missing on DC", sm)
        check("DC/DR: same addresses, other port on DC -> different ports", sm.get(("DR-CORE-FW-01", "ONLY_DR")) == "Different ports for the same flow", sm)
        px = export_xfw(cf, [dc_], os.path.join(tmp, "x.xlsx"), "ganesh")
        check("cross-firewall export", os.path.isfile(px))
        # ---- data provenance --------------------------------------------------
        check("provenance: single sources keep their own label / prefix", provenance_label([PROV_IMPORTED]) == PROV_IMPORTED
              and provenance_prefix(PROV_IMPORTED) == "UPLOADED_FILE_" and provenance_prefix(PROV_SIMULATED) == "SIMULATED_"
              and provenance_prefix(PROV_LIVE) == "")
        mixed = provenance_label([PROV_SIMULATED, PROV_IMPORTED, PROV_SIMULATED])
        check("provenance: mixed sources named as mixed, never as live or simulated-only", mixed.startswith("MIXED SOURCES")
              and PROV_IMPORTED in mixed and PROV_SIMULATED in mixed and provenance_prefix(mixed) == "MIXED_SOURCES_"
              and provenance_label([PROV_IMPORTED, PROV_LIVE]).startswith("MIXED"))
        pp = export_rfc_report(v, os.path.join(tmp, "prov.xlsx"), "tester", {"policy": "uploaded rulebase(s): x.xlsx", "provenance": PROV_IMPORTED})
        wbp = C.XlsxBook(pp)
        ptxt = " ".join(C.clean(c) for r in wbp.rows("Summary")[:6] for c in r)
        wbp.close()
        check("provenance written into the PIR report", "Data provenance: IMPORTED DATA" in ptxt, ptxt[:200])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    lines.append("OPS SELFTEST %s (%d failed)" % ("FAILED" if fails else "PASSED", len(fails)))
    return not fails, lines


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1 and sys.argv[1] == "selftest":
        ok, ls = run_selftest()
        print("\n".join(ls))
        sys.exit(0 if ok else 1)
    print("usage: python fwaudit_ops.py selftest")
    sys.exit(2)
