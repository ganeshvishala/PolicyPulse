"""fwaudit_intel.py - Global Firewall Search + Firewall Intelligence Center
engine for PolicyPulse (fwaudit). NO network code.

Two search engines, every result labelled with its source and timestamp:
  * AlgoSec live search  - results fetched by fwaudit_algosec.global_search()
                           (AlgoSec's own object containment; max 5,000 rules)
  * PolicyPulse index    - built here from the stored AlgoSec snapshots
                           (exact IP/CIDR/port/protocol math, hit counts,
                           zero-hit, RFC correlation; freshness = snapshot time)

Rules for integrity
  * A filter that cannot be evaluated for a rule (unresolved object, no hit
    data, ...) makes the rule NOT VERIFIABLE - it is neither matched nor
    silently dropped; it is counted and listed separately.
  * Missing hit counts are never zero.
  * RFC association only from evidence: RFC number in the rule name or
    description, PolicyPulse audit history, RFC sheet present. Never from
    similar names.
  * Dashboard card counts are computed from the same lists the drill-down
    shows, so they always reconcile.
"""
import collections
import csv
import datetime
import glob
import importlib.util
import json
import os
import re
import sqlite3
import time

MODULE_VERSION = "1.0.0"
NA = "N/A"

# ---------------------------------------------------------------- core access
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
            spec = importlib.util.spec_from_file_location("fwaudit_core_i", p)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            _CORE["mod"] = mod
            return mod
    raise RuntimeError("fwaudit core not found next to %s" % __file__)


# ---------------------------------------------------------------- helpers
_ANY = ("any", "*", "any4", "all", "any-ipv4")


def _is_any(name):
    return str(name).strip().lower() in _ANY


def _enabled(v):
    t = str(v or "").strip().lower()
    if t.startswith(("dis", "no", "false", "off", "inactive")):
        return False
    if t.startswith(("en", "yes", "true", "on", "active")):
        return True
    return None


def _svc_def_to_token(d):
    d = str(d).strip()
    m = re.match(r"^(tcp|udp)/([\d\-]+|\*)(?:/.*)?$", d, re.I)
    if m:
        return "any" if m.group(2) == "*" else "%s/%s" % (m.group(1).lower(), m.group(2))
    if re.match(r"^icmp\b", d, re.I):
        return "icmp"
    return None


def rfc_numbers(text, digits=9):
    """RFC numbers (9 digits, boundary-aware) and CRQ references ('CRQ' + 12 digits, returned as 'CRQ000000008837' -
    the key of a port sheet saved under the CRQ number) found in a rule name / comment."""
    out = []
    t = str(text or "")
    for n in re.findall(r"(?<!\d)(\d{%d})(?!\d)" % digits, t):
        if n not in out:
            out.append(n)
    for n in re.findall(r"(?<![A-Za-z0-9])CRQ[\s._\-*:#]*(\d{12})(?!\d)", t, re.I):
        k = "CRQ" + n
        if k not in out:
            out.append(k)
    return out


def ref_label(n):
    s = str(n)
    return s if s[:3].upper() == "CRQ" else "RFC" + s


def dc_dr_of(display, tab, group):
    for t in (tab or "", group or "", display or ""):
        u = t.upper()
        if re.match(r"^(DC)([_\- ]|$)", u) or re.search(r"(^|[_\- ])DC([_\- ]|$)", u):
            return "DC"
        if re.match(r"^(DR)([_\- ]|$)", u) or re.search(r"(^|[_\- ])DR([_\- ]|$)", u):
            return "DR"
    return "Unclassified"


# ---------------------------------------------------------------- index
# Same built-in list as fwaudit_algosec.NON_FIREWALL_BRANDS (kept here so this module stays independent)
_NON_FIREWALL_BRAND_RX = re.compile(r"\brouters?\b|\bswitch(es)?\b|\bnexus\b|\bcatalyst\b|\bload[ -]?balanc|\bbig-?ip\b|\bf5\b|"
                                    r"\bwireless\b|\bwlc\b", re.I)


def non_firewall_snapshot(snap):
    """Reason text when a stored snapshot is not of a firewall (classified by the connector, or - for
    snapshots taken before that - by a router / switch / load-balancer brand); '' for a firewall."""
    dev = (snap or {}).get("device") or {}
    kind = dev.get("kind")
    if kind and kind != "firewall":
        return dev.get("kind_reason") or kind
    if not kind and _NON_FIREWALL_BRAND_RX.search(str(dev.get("brand") or "")):
        return "brand '%s' is not a firewall" % dev.get("brand")
    return ""


class RuleIndex(object):
    """All rules of the latest stored AlgoSec snapshot per firewall."""

    def __init__(self):
        self.rules = []
        self.firewalls = collections.OrderedDict()   # display -> info
        self.built_at = None
        self.snapshot_root = ""
        self.build_seconds = 0.0

    excluded_non_firewall = ()

    @classmethod
    def from_snapshots(cls, snap_root, cfg=None, as_of=None):
        idx = cls()
        idx.snapshot_root = snap_root
        t0 = time.time()
        dates = sorted(d for d in (os.listdir(snap_root) if os.path.isdir(snap_root) else [])
                       if re.match(r"^\d{4}-\d{2}-\d{2}$", d) and (as_of is None or d <= as_of))
        latest = {}
        for d in dates:
            for p in glob.glob(os.path.join(snap_root, d, "*.json")):
                latest[os.path.basename(p)] = p
        idx.excluded_non_firewall = []
        loaded, by_id = [], {}
        for p in sorted(latest.values()):
            try:
                with open(p, "r", encoding="utf-8") as f:
                    snap = json.load(f)
            except (OSError, ValueError):
                continue
            why = non_firewall_snapshot(snap)
            if why:      # router / switch / group synced before firewall-only filtering: not analysed
                idx.excluded_non_firewall.append(((snap.get("device") or {}).get("display") or os.path.basename(p), why))
                continue
            did = (snap.get("device") or {}).get("id")
            if did not in (None, ""):
                # one firewall = one AlgoSec device id: a renamed firewall keeps only its newest snapshot
                prev = by_id.get(str(did))
                if prev is not None and str(prev[1].get("fetched_at", "")) >= str(snap.get("fetched_at", "")):
                    continue
                if prev is not None:
                    loaded.remove(prev)
                by_id[str(did)] = (p, snap)
            loaded.append((p, snap))
        for p, snap in loaded:
            idx.add_snapshot(snap, cfg)
        idx.built_at = datetime.datetime.now()
        idx.build_seconds = time.time() - t0
        return idx

    def add_snapshot(self, snap, cfg=None):
        C = core()
        cfg = cfg or C.CONFIG
        dev = snap.get("device") or {}
        disp = dev.get("display") or dev.get("tree") or "?"
        tab = C._tab_for_device(disp, cfg)
        info = {"display": disp, "tree": dev.get("tree", ""), "brand": dev.get("brand", "") or NA, "ip": dev.get("ip", "") or NA,
                "group": dev.get("group", "") or "", "tab": tab, "dcdr": dc_dr_of(disp, tab, dev.get("group", "")),
                "snapshot_at": snap.get("fetched_at", ""), "has_hits": bool(snap.get("hits")) or bool(snap.get("unused")),
                "rules": 0}
        objs, svcs = snap.get("objects") or {}, snap.get("services") or {}
        hits, unused = snap.get("hits") or {}, snap.get("unused") or {}
        hits_known = "hits" in snap and snap.get("hits") is not None and bool(snap.get("hits"))
        cache_ip = {}
        named = cfg.get("named_services")

        def ipset(names):
            s, anyf, unres = C.IPSet(), False, []
            for n in names:
                if _is_any(n):
                    anyf = True
                    continue
                if n not in cache_ip:
                    ips = objs.get(n)
                    cache_ip[n] = C.parse_ip_text(", ".join(ips)) if ips else C.parse_ip_text(n)
                v = cache_ip[n]
                if v:
                    s = s | v
                else:
                    unres.append(n)
            if anyf:
                s = C.IPSet.any()
            return s, anyf, unres

        for r in snap.get("rules") or []:
            src, src_any, src_un = ipset(r.get("source") or [])
            dst, dst_any, dst_un = ipset(r.get("destination") or [])
            toks, svc_any = [], False
            for n in r.get("service") or []:
                if _is_any(n):
                    svc_any = True
                    toks.append("any")
                    continue
                defs = [t for t in (_svc_def_to_token(x) for x in (svcs.get(n) or [])) if t]
                toks.extend(defs or [n])
            sv = C.parse_services(toks, named)
            rid = str(r.get("id", ""))
            h = hits.get(rid) if rid in hits else (0 if rid in unused else None)
            last = unused.get(rid, "") if rid in unused else ""
            rec = {"fw": disp, "tree": info["tree"], "brand": info["brand"], "fw_ip": info["ip"], "group": info["group"] or tab,
                   "dcdr": info["dcdr"], "tab": tab, "snapshot_at": info["snapshot_at"],
                   "rule_id": rid, "rule_num": str(r.get("num", "")), "rule_name": str(r.get("name", "")),
                   "action": str(r.get("action", "")), "enabled": _enabled(r.get("enable")),
                   "from_zone": r.get("from_zone", ""), "to_zone": r.get("to_zone", ""),
                   "source": list(r.get("source") or []), "destination": list(r.get("destination") or []),
                   "service": list(r.get("service") or []), "application": list(r.get("application") or []),
                   "comment": str(r.get("comment", "")),
                   "negated": bool(r.get("neg_src") or r.get("neg_dst") or r.get("neg_svc")),
                   "src": src, "src_any": src_any, "src_unres": src_un, "dst": dst, "dst_any": dst_any, "dst_unres": dst_un,
                   "ports": sv.ports, "svc_any": svc_any or sv.any_service, "svc_unres": list(sv.unresolved),
                   "hits": h, "hits_known": hits_known or rid in unused, "last_hit": last,
                   "zero_hit_evidence": ("AlgoSec unused-rules analysis (last use: %s)" % (unused[rid] or "never")) if rid in unused
                   else ("AlgoSec hit count = 0" if (rid in hits and hits[rid] == 0) else ""),
                   "rfcs": rfc_numbers(str(r.get("name", "")) + " " + str(r.get("comment", ""))),
                   "data_source": "PolicyPulse index (AlgoSec snapshot %s)" % info["snapshot_at"]}
            self.rules.append(rec)
            info["rules"] += 1
        self.firewalls[disp] = info

    def add_rulebase_file(self, path, cfg=None, firewall=None):
        """Index an uploaded rulebase export (.xlsx/.csv) - the same files IP Decom
        and Rule Optimiser read. Object names without an address stay unresolved."""
        C = core()
        cfg = cfg or C.CONFIG
        rows = C.read_rulebase_file(path, cfg)
        stamp = datetime.datetime.fromtimestamp(os.path.getmtime(path)).strftime("%Y-%m-%d %H:%M:%S")
        n = 0
        for r in rows:
            fw = firewall or r["device"] or r["tab"]
            if fw not in self.firewalls:
                tab = r["tab"]
                self.firewalls[fw] = {"display": fw, "tree": fw, "brand": NA, "ip": NA, "group": "", "tab": tab,
                                      "dcdr": dc_dr_of(fw, tab, ""), "snapshot_at": stamp, "has_hits": False, "rules": 0}
            info = self.firewalls[fw]
            s_res, d_res = C.parse_addr_cell(r["src_raw"]), C.parse_addr_cell(r["dst_raw"])
            toks = [t.strip() for t in re.split(r"[,\n]+", r["service"] or "") if t.strip()]
            sv = C.parse_services([("tcp/" + t if t.isdigit() else t) for t in toks], cfg.get("named_services"))
            h = int(r["hits"]) if str(r.get("hits", "")).strip().isdigit() else None
            if h is not None:
                info["has_hits"] = True
            rec = {"fw": fw, "tree": fw, "brand": NA, "fw_ip": NA, "group": info["tab"], "dcdr": info["dcdr"], "tab": info["tab"],
                   "snapshot_at": stamp, "rule_id": str(r["rule_no"] or r["rule_name"]), "rule_num": str(r["rule_no"] or ""),
                   "rule_name": r["rule_name"], "action": r["action"] or "", "enabled": _enabled(r["status"]) if r["status"] else None,
                   "from_zone": r["zones"][0], "to_zone": r["zones"][1],
                   "source": [x for x in re.split(r"[\n,]+", r["src_raw"] or "") if x.strip()],
                   "destination": [x for x in re.split(r"[\n,]+", r["dst_raw"] or "") if x.strip()],
                   "service": toks, "application": [], "comment": r.get("description", ""), "negated": bool(s_res.negated or d_res.negated),
                   "src": s_res.ips, "src_any": s_res.any_addr, "src_unres": list(s_res.unresolved),
                   "dst": d_res.ips, "dst_any": d_res.any_addr, "dst_unres": list(d_res.unresolved),
                   "ports": sv.ports, "svc_any": sv.any_service, "svc_unres": list(sv.unresolved),
                   "hits": h, "hits_known": h is not None, "last_hit": "", "zero_hit_evidence": "Hit count 0 in uploaded rulebase" if h == 0 else "",
                   "rfcs": rfc_numbers(str(r["rule_name"]) + " " + str(r.get("description", ""))),
                   "data_source": "Uploaded rulebase %s (%s)" % (os.path.basename(path), stamp)}
            self.rules.append(rec)
            info["rules"] += 1
            n += 1
        self.built_at = datetime.datetime.now()
        return n


# ---------------------------------------------------------------- queries
FILTER_KEYS = ("src", "dst", "either", "service", "port", "protocol", "application", "firewalls", "fw_ip", "vendor", "group",
               "dcdr", "rule_name", "rule_id", "action", "from_zone", "to_zone", "enabled", "min_hits", "max_hits",
               "zero_hit", "rfc", "review")


def _wild(pattern, text):
    p = str(pattern).strip().lower()
    t = str(text or "").lower()
    if "*" in p:
        return re.fullmatch(re.escape(p).replace(r"\*", ".*"), t) is not None
    return p in t


def _ip_match(q, rset, rany, runres, exact, include_any):
    """-> (True/False/None, match type)"""
    if rany:
        return (True, "ANY") if include_any else (False, "ANY (excluded)")
    if rset and rset.overlaps(q):
        if rset == q:
            return True, "Exact"
        if exact:
            return (None, "Not exact (unresolved objects)") if runres else (False, "Not exact")
        if not (q - rset):
            return True, "Contained (rule object is broader)"
        if not (rset - q):
            return True, "Within searched range"
        return True, "Partial overlap"
    if runres:
        return None, "Unresolved object(s): %s" % ", ".join(runres[:3])
    return False, ""


def parse_port(text):
    t = str(text or "").strip()
    if not t:
        return None
    m = re.fullmatch(r"(\d{1,5})(?:\s*-\s*(\d{1,5}))?", t)
    if not m:
        raise ValueError("Port must be a number or range like 443 or 8080-8090")
    lo = int(m.group(1))
    hi = int(m.group(2)) if m.group(2) else lo
    if not (0 <= lo <= hi <= 65535):
        raise ValueError("Port out of range")
    return lo, hi


def evaluate(rec, flt, review_lookup=None):
    """-> ("match"|"no"|"unknown", reasons[list], match_types{field: type})"""
    C = core()
    res, reasons, mtypes = [], [], {}
    exact = bool(flt.get("exact"))
    inc_any = bool(flt.get("include_any"))
    for side, key, rk in (("Source", "src", "src"), ("Destination", "dst", "dst")):
        q = flt.get(key + "_set")
        if q is None:
            continue
        ok, mt = _ip_match(q, rec[rk], rec[rk + "_any"], rec[rk + "_unres"], exact, inc_any)
        res.append(ok)
        if ok:
            mtypes[side] = mt
            reasons.append("%s %s (%s)" % (side, flt.get(key), mt))
        elif ok is None:
            reasons.append("%s not verifiable: %s" % (side, mt))
    if flt.get("either_set") is not None:
        q = flt["either_set"]
        a = _ip_match(q, rec["src"], rec["src_any"], rec["src_unres"], exact, inc_any)
        b = _ip_match(q, rec["dst"], rec["dst_any"], rec["dst_unres"], exact, inc_any)
        ok = True if (a[0] or b[0]) else (None if (a[0] is None or b[0] is None) else False)
        res.append(ok)
        if ok:
            side_ = "Source" if a[0] else "Destination"
            mtypes[side_] = a[1] if a[0] else b[1]
            reasons.append("Source or destination %s (%s: %s)" % (flt["either"], side_, mtypes[side_]))
    if flt.get("port_range") or flt.get("protocol"):
        lo_hi = flt.get("port_range")
        proto = (flt.get("protocol") or "").lower()
        if rec["svc_any"]:
            ok, mt = (True, "ANY") if inc_any else (False, "ANY (excluded)")
        else:
            protos = [proto] if proto and proto != "any" else ["tcp", "udp"]
            if lo_hi:
                q = C.PortSet([(p, lo_hi[0], lo_hi[1]) for p in protos if p in ("tcp", "udp")] +
                              ([("icmp", 0, 0)] if "icmp" in protos else []))
                ok = rec["ports"].overlaps(q) if q else False
                mt = "Port allowed" if ok else ""
            else:
                ok = bool(rec["ports"].d.get(proto)) if proto != "icmp" else bool(rec["ports"].d.get("icmp"))
                mt = "Protocol %s" % proto.upper() if ok else ""
            if not ok and rec["svc_unres"]:
                ok, mt = None, "Unresolved service(s): %s" % ", ".join(rec["svc_unres"][:3])
        res.append(ok)
        if ok:
            mtypes["Service"] = mt
            reasons.append("Service %s%s (%s)" % (proto.upper() + "/" if proto and proto != "any" else "",
                                                 "%d-%d" % lo_hi if lo_hi and lo_hi[0] != lo_hi[1] else (str(lo_hi[0]) if lo_hi else ""), mt))
        elif ok is None:
            reasons.append("Service not verifiable: %s" % mt)
    if flt.get("service"):
        ok = any(_wild(flt["service"], s) for s in rec["service"])
        res.append(ok)
        if ok:
            reasons.append("Service name matches '%s'" % flt["service"])
    if flt.get("application"):
        ok = any(_wild(flt["application"], s) for s in rec["application"])
        res.append(ok)
        if ok:
            reasons.append("Application matches '%s'" % flt["application"])
    for key, field, label in (("rule_name", "rule_name", "Rule name"), ("rule_id", "rule_id", "Rule ID"),
                              ("from_zone", "from_zone", "From zone"), ("to_zone", "to_zone", "To zone")):
        if flt.get(key):
            ok = _wild(flt[key], rec[field])
            if not rec[field] and key in ("from_zone", "to_zone"):
                ok = None
            res.append(ok)
            if ok:
                reasons.append("%s matches '%s'" % (label, flt[key]))
    if flt.get("action") and flt["action"].lower() != "any":
        a = rec["action"].lower()
        want = flt["action"].lower()
        ok = (a.startswith(("allow", "accept", "permit", "pass")) if want == "allow"
              else a.startswith(("deny", "drop", "reject", "block", "reset")) if want == "deny" else a == want)
        res.append(ok)
        if ok:
            reasons.append("Action %s" % rec["action"])
    if flt.get("enabled") in ("Enabled", "Disabled"):
        ok = None if rec["enabled"] is None else (rec["enabled"] == (flt["enabled"] == "Enabled"))
        res.append(ok)
        if ok:
            reasons.append("Rule %s" % flt["enabled"].lower())
    if flt.get("zero_hit"):
        ok = (rec["hits"] == 0) if rec["hits"] is not None else None
        res.append(ok)
        if ok:
            reasons.append("Zero hits: %s" % (rec["zero_hit_evidence"] or "AlgoSec hit count = 0"))
        elif ok is None:
            reasons.append("Hit count not available")
    for key, op in (("min_hits", ">="), ("max_hits", "<=")):
        if flt.get(key) not in (None, ""):
            lim = int(flt[key])
            ok = None if rec["hits"] is None else (rec["hits"] >= lim if op == ">=" else rec["hits"] <= lim)
            res.append(ok)
            if ok:
                reasons.append("Hits %s %s %d" % (rec["hits"], op, lim))
    if flt.get("rfc"):
        want = re.sub(r"\D", "", flt["rfc"])
        ok = any(want and want in n for n in rec["rfcs"])
        res.append(ok)
        if ok:
            reasons.append("%s in rule name/description" % ref_label([n for n in rec["rfcs"] if want in n][0]))
    if flt.get("review") and review_lookup:
        st = review_lookup(rec)
        ok = (st == flt["review"]) if st else False
        res.append(ok)
        if ok:
            reasons.append("Review status %s" % st)
    if not res:
        return "match", ["All rules in scope"], mtypes
    if flt.get("op", "AND") == "OR":
        if any(x is True for x in res):
            return "match", reasons, mtypes
        return ("unknown" if any(x is None for x in res) else "no"), reasons, mtypes
    if all(x is True for x in res):
        return "match", reasons, mtypes
    if any(x is False for x in res):
        return "no", reasons, mtypes
    return "unknown", reasons, mtypes


def prepare_filters(f):
    """Validate the UI filter dict and pre-parse IPs/ports. Raises ValueError."""
    C = core()
    flt = dict((k, v) for k, v in f.items() if v not in (None, "", [], "Any", "All"))
    for key in ("src", "dst", "either"):
        if flt.get(key):
            s = C.parse_ip_text(flt[key])
            if not s:
                raise ValueError("'%s' is not an IP address, subnet or range" % flt[key])
            flt[key + "_set"] = s
    if flt.get("port"):
        flt["port_range"] = parse_port(flt["port"])
    if flt.get("protocol") and flt["protocol"].lower() not in ("tcp", "udp", "icmp", "any"):
        raise ValueError("Protocol must be TCP, UDP, ICMP or Any")
    for key in ("min_hits", "max_hits"):
        if flt.get(key) not in (None, ""):
            if not re.fullmatch(r"\d+", str(flt[key]).strip()):
                raise ValueError("Hit count filters must be whole numbers")
    flt.setdefault("op", f.get("op", "AND"))
    flt["exact"], flt["include_any"] = bool(f.get("exact")), bool(f.get("include_any"))
    return flt


def scope_rules(index, flt):
    fws = set(flt.get("firewalls") or [])
    out = []
    for r in index.rules:
        if fws and r["fw"] not in fws:
            continue
        if flt.get("fw_ip") and flt["fw_ip"] not in (r["fw_ip"] or ""):
            continue
        if flt.get("vendor") and not _wild(flt["vendor"], r["brand"]):
            continue
        if flt.get("group") and not _wild(flt["group"], r["group"]):
            continue
        if flt.get("dcdr") and r["dcdr"] != flt["dcdr"]:
            continue
        out.append(r)
    return out


def search_index(index, filters, review_lookup=None, limit=None):
    flt = prepare_filters(filters)
    matched, unknown = [], []
    for r in scope_rules(index, flt):
        verdict, reasons, mtypes = evaluate(r, flt, review_lookup)
        if verdict == "match":
            matched.append(_result(r, reasons, mtypes))
        elif verdict == "unknown":
            unknown.append(_result(r, reasons, mtypes, verifiable=False))
    matched.sort(key=lambda x: (x["Firewall Name"].lower(), _num(x["_rule_num"])))
    return {"engine": "PolicyPulse index", "results": matched[:limit] if limit else matched, "not_verifiable": unknown,
            "total": len(matched), "freshness": freshness(index), "filters": _public_filters(filters)}


def _num(s):
    m = re.match(r"\d+", str(s or ""))
    return int(m.group(0)) if m else 10 ** 9


def _ports_cols(rec):
    if rec.get("svc_any"):
        return "any", "any"
    items = rec["ports"].items() if rec.get("ports") is not None else []
    if not items:
        return NA, NA
    protos = sorted(set(p.upper() for p, _, _ in items))
    ports = []
    for p, lo, hi in items:
        if p == "icmp":
            continue
        txt = str(lo) if lo == hi else "%d-%d" % (lo, hi)
        if txt not in ports:
            ports.append(txt)
    return (", ".join(ports[:12]) + (" +%d" % (len(ports) - 12) if len(ports) > 12 else "")) or NA, ", ".join(protos)


def _result(r, reasons, mtypes, verifiable=True, source=None):
    port, proto = _ports_cols(r)
    mt = "; ".join("%s: %s" % kv for kv in mtypes.items()) or ("Rule-level match" if verifiable else "Not verifiable")
    return {"Firewall Name": r["fw"], "Firewall Type": r.get("brand") or NA, "Rule ID": r.get("rule_id") or NA,
            "Rule Name": r.get("rule_name") or NA, "Source": ", ".join(r.get("source") or []) or NA,
            "Destination": ", ".join(r.get("destination") or []) or NA, "Service": ", ".join(r.get("service") or []) or NA,
            "Port": port, "Protocol": proto, "Action": r.get("action") or NA,
            "Hit Count": NA if r.get("hits") is None else r["hits"], "Last Hit": r.get("last_hit") or NA,
            "RFC": ", ".join(ref_label(n) for n in r.get("rfcs") or []) or NA,
            "Rule Status": NA if r.get("enabled") is None else ("Enabled" if r["enabled"] else "Disabled"),
            "Last Updated": r.get("snapshot_at") or NA, "Match Type": mt, "Match Reason": "; ".join(reasons),
            "Data Source": source or r.get("data_source", ""), "_rule_num": r.get("rule_num", ""), "_tree": r.get("tree", ""),
            "_group": r.get("group", ""), "_dcdr": r.get("dcdr", ""), "_rec": r}


RESULT_COLUMNS = ["Firewall Name", "Firewall Type", "Rule ID", "Rule Name", "Source", "Destination", "Service", "Port",
                  "Protocol", "Action", "Hit Count", "Last Hit", "RFC", "Rule Status", "Last Updated"]
EXTRA_COLUMNS = ["Match Type", "Match Reason", "Data Source"]


def _public_filters(f):
    return dict((k, v) for k, v in f.items() if not k.endswith("_set") and k != "port_range" and v not in (None, "", [], False))


def freshness(index):
    snaps = sorted(set(fi["snapshot_at"] for fi in index.firewalls.values() if fi["snapshot_at"]))
    return {"firewalls": len(index.firewalls), "oldest": snaps[0] if snaps else "", "newest": snaps[-1] if snaps else "",
            "built_at": index.built_at.strftime("%Y-%m-%d %H:%M:%S") if index.built_at else ""}


# ---------------------------------------------------------- AlgoSec live results
def merge_algosec_results(live, index=None, filters=None):
    """Normalise fwaudit_algosec.global_search() output; enrich from the index
    (hits, ports, RFC) where that firewall/rule is in the stored snapshot, and
    apply filters AlgoSec cannot evaluate (port/protocol/hits/RFC) from it."""
    by_key = {}
    if index is not None:
        for r in index.rules:
            by_key[(r["tree"], r["rule_id"])] = r
            by_key[(r["fw"], r["rule_id"])] = r
    flt_local = prepare_filters(dict((k, v) for k, v in (filters or {}).items()
                                     if k in ("port", "protocol", "min_hits", "max_hits", "zero_hit", "rfc", "enabled", "op",
                                              "include_any", "exact")))
    has_local = any(flt_local.get(k) not in (None, "", False) for k in ("port_range", "protocol", "min_hits", "max_hits", "zero_hit", "rfc", "enabled"))
    out, unknown = [], []
    at = live.get("at", "")
    for rec in live.get("records") or []:
        base = by_key.get((rec["tree"], rec["rule_id"])) or by_key.get((rec["fw"], rec["rule_id"]))
        crit = rec.get("criteria") or []
        any_hit = any(any(str(v).strip().lower() == "any" for v in vals) for _f, vals in crit)
        mt = "ANY" if any_hit else "AlgoSec match (AlgoSec containment rules)"
        reasons = ["AlgoSec matched %s = %s" % (f_, ", ".join(str(v) for v in vals[:4])) for f_, vals in crit] or ["AlgoSec search match"]
        r = dict(base) if base else {"fw": rec["fw"], "tree": rec["tree"], "brand": rec.get("brand") or NA, "fw_ip": NA,
                                      "group": "", "dcdr": "", "snapshot_at": "", "hits": None, "last_hit": "", "rfcs": rfc_numbers(rec.get("name", "") + " " + rec.get("comment", "")),
                                      "ports": None, "svc_any": False, "svc_unres": list(rec.get("service") or [])}
        r.update({"rule_id": rec["rule_id"], "rule_num": rec.get("num", ""), "rule_name": rec.get("name") or rec["rule_id"],
                  "action": rec.get("action", ""), "enabled": _enabled(rec.get("enable")), "source": rec.get("source") or [],
                  "destination": rec.get("destination") or [], "service": rec.get("service") or []})
        src_note = "AlgoSec live search %s" % at + (" + PolicyPulse index (snapshot %s)" % base["snapshot_at"] if base else " (not in PolicyPulse index: hits/ports N/A)")
        if has_local:
            if base is None:
                unknown.append(_result(r, reasons + ["Port/protocol/hit/RFC filter needs this rule in the PolicyPulse index"], {}, False, src_note))
                continue
            verdict, lreasons, lmt = evaluate(r, dict(flt_local, op="AND"))
            if verdict == "no":
                continue
            if verdict == "unknown":
                unknown.append(_result(r, reasons + lreasons, {}, False, src_note))
                continue
            reasons += lreasons
        res = _result(r, reasons, {"Match": mt}, True, src_note)
        if r.get("ports") is None:
            res["Port"], res["Protocol"] = NA, NA
        out.append(res)
    out.sort(key=lambda x: (x["Firewall Name"].lower(), _num(x["_rule_num"])))
    return {"engine": "AlgoSec live search", "results": out, "not_verifiable": unknown, "total": len(out),
            "algosec_total": live.get("total"), "capped": live.get("capped"), "query": live.get("query"),
            "freshness": {"live_at": at, "index": freshness(index) if index else None}, "filters": _public_filters(filters or {})}


# ------------------------------------------------------- RFC evidence sources
def audit_history_by_rule(db_path):
    """Latest PolicyPulse audit verdict per (tab, rule name) from fwaudit_history.db."""
    out = {}
    if not db_path or not os.path.isfile(db_path):
        return out
    conn = sqlite3.connect(db_path)
    try:
        cur = conn.execute("""SELECT rs.tab, rs.rule_name, rs.rfcs, rs.status, rs.pir_cause, ar.run_time
                              FROM rule_snapshots rs JOIN audit_runs ar ON rs.run_id = ar.id ORDER BY rs.id""")
        for tab, name, rfcs, status, cause, run_time in cur.fetchall():
            out[(str(tab or "").lower(), str(name or "").strip().lower())] = {
                "rfcs": rfcs or "", "status": status or "", "cause": cause or "", "run_time": run_time or ""}
    except sqlite3.Error:
        return {}
    finally:
        conn.close()
    return out


def rfc_sheets_available(folder, digits=9):
    found = {}
    if not folder or not os.path.isdir(folder):
        return found
    for fn in os.listdir(folder):
        if fn.lower().endswith((".xlsx", ".xlsm", ".xls")) and not fn.startswith("~$"):
            for n in re.findall(r"RFC[._\- ]*(\d{%d})" % digits, fn, re.I):
                found.setdefault(n, fn)
            for n in re.findall(r"(?<![A-Za-z0-9])CRQ[._\- ]*(\d{12})(?!\d)", fn, re.I):   # port sheets saved under the CRQ
                found.setdefault("CRQ" + n, fn)
    return found


def rfc_evidence(result, history, sheets):
    """Evidence lines for one result's RFC association."""
    rec = result.get("_rec") or {}
    ev = []
    for n in rec.get("rfcs") or []:
        ev.append("%s appears in the rule name/description" % ref_label(n))
        if n in sheets:
            ev.append("%s port sheet present: %s" % (ref_label(n), sheets[n]))
        else:
            ev.append("%s port sheet NOT in the RFC folder" % ref_label(n))
    h = history.get((str(rec.get("tab", "")).lower(), str(rec.get("rule_name", "")).strip().lower()))
    if h:
        ev.append("PolicyPulse audit %s: PIR ISSUE = %s%s (RFCs: %s)" % (
            h["run_time"], h["status"], (" - " + h["cause"]) if h["cause"] and h["status"] != "NO" else "", h["rfcs"] or "none"))
    return ev


# ------------------------------------------------------- saved searches/history
class SearchStore(object):
    def __init__(self, path):
        self.path = path
        self.data = {"version": 1, "saved": {}, "history": []}
        if path and os.path.isfile(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    d = json.load(f)
                if isinstance(d, dict):
                    self.data.update(d)
            except (OSError, ValueError):
                pass

    def save(self):
        if not self.path:
            return
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.data, f, indent=2)
        os.replace(tmp, self.path)

    def save_search(self, name, filters):
        if not (name or "").strip():
            raise ValueError("Give the search a name")
        self.data["saved"][name.strip()] = _public_filters(filters)
        self.save()

    def delete_search(self, name):
        self.data["saved"].pop(name, None)
        self.save()

    def add_history(self, filters, engine, count, by=""):
        self.data["history"].insert(0, {"at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "by": by,
                                        "engine": engine, "count": count, "filters": _public_filters(filters)})
        del self.data["history"][200:]
        self.save()


def describe_filters(f):
    lab = {"src": "Source", "dst": "Destination", "either": "Src or Dst", "service": "Service name", "port": "Port",
           "protocol": "Protocol", "application": "Application", "firewalls": "Firewalls", "fw_ip": "Firewall IP",
           "vendor": "Vendor", "group": "Group", "dcdr": "DC/DR", "rule_name": "Rule name", "rule_id": "Rule ID",
           "action": "Action", "from_zone": "From zone", "to_zone": "To zone", "enabled": "Status", "min_hits": "Hits >=",
           "max_hits": "Hits <=", "zero_hit": "Zero-hit", "rfc": "RFC", "review": "Review"}
    parts = []
    for k in FILTER_KEYS:
        v = f.get(k)
        if v in (None, "", [], False, "Any", "All"):
            continue
        parts.append("%s=%s" % (lab.get(k, k), ",".join(v) if isinstance(v, list) else ("yes" if v is True else v)))
    if f.get("include_any"):
        parts.append("include ANY rules")
    if f.get("exact"):
        parts.append("exact match")
    return (" %s " % f.get("op", "AND")).join(parts) if parts else "(no filters - all rules in scope)"


# ---------------------------------------------------------------- exports
def export_results(result, path, by=""):
    C = core()
    rows = result["results"]
    if path.lower().endswith(".csv"):
        with open(path, "w", encoding="utf-8-sig", newline="") as f:
            w = csv.writer(f)
            w.writerow(RESULT_COLUMNS + EXTRA_COLUMNS)
            for r in rows:
                w.writerow([C.csv_safe(r[c]) if hasattr(C, "csv_safe") else r[c] for c in RESULT_COLUMNS + EXTRA_COLUMNS])
        return path
    bk = C.Book()
    ws = bk.sheet("Search")
    fr = result.get("freshness") or {}
    C.title_block(ws, "Global Firewall Search - %s" % result["engine"], [
        "Generated %s by %s - PolicyPulse intel %s" % (datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), by or "operator", MODULE_VERSION),
        "Query: %s" % describe_filters(result.get("filters") or {}),
        "Data: %s" % json.dumps(fr, default=str)[:300],
        "Matched rules: %d | Not verifiable (excluded): %d%s" % (result["total"], len(result.get("not_verifiable") or []),
            (" | WARNING: AlgoSec returned %s rules - its 5,000-rule limit may have truncated the results" % result.get("algosec_total"))
            if result.get("capped") else ""),
    ])
    groups = collections.Counter(r["Firewall Name"] for r in rows)
    C.table(ws, 7, ["Firewall", "Matching Rules"], [[k, v] for k, v in sorted(groups.items())] or [["(none)", 0]], [36, 16], center_cols=(2,))
    wd = bk.sheet("Results")
    C.table(wd, 1, RESULT_COLUMNS + EXTRA_COLUMNS, [[r[c] for c in RESULT_COLUMNS + EXTRA_COLUMNS] for r in rows]
            or [["(no matching rules)"] + [""] * 17], [22, 14, 16, 26, 32, 32, 24, 14, 9, 9, 9, 16, 16, 10, 18, 30, 60, 40],
            center_cols=(9, 10, 11, 14))
    nv = result.get("not_verifiable") or []
    if nv:
        wn = bk.sheet("Not Verifiable")
        C.table(wn, 1, RESULT_COLUMNS + ["Why not verifiable"], [[r[c] for c in RESULT_COLUMNS] + [r["Match Reason"]] for r in nv],
                [22, 14, 16, 26, 32, 32, 24, 14, 9, 9, 9, 16, 16, 10, 18, 60])
    bk.save(path)
    return path


# ------------------------------------------------------- Intelligence Center
def latest_runs(folder, kind):
    """Latest analysis run per firewall from saved run snapshots."""
    best = {}
    for p in sorted(glob.glob(os.path.join(folder, "%s_run_*.json" % kind))):
        try:
            with open(p, "r", encoding="utf-8") as f:
                d = json.load(f)
        except (OSError, ValueError):
            continue
        at = d.get("at", "")
        m = re.fullmatch(r"(\d{4})(\d{2})(\d{2})_(\d{2})(\d{2})(\d{2})", str(at))
        if m:
            at = "%s-%s-%s %s:%s" % m.groups()[:5]
        for fw in (d.get("input") or {}):
            items = [x for x in d.get("results") or [] if x.get("firewall") == fw]
            best[fw] = {"at": at, "items": items, "file": p, "raw": (d.get("input") or {}).get(fw) or {}}
    return best


def compute_dashboard(index, opt_runs=None, tight_runs=None, reviews=None, scope=None, inventory=None):
    """Every metric = (list of rows, source, as_of). Card value is len(list) so
    cards always reconcile with their drill-down."""
    scope = scope or {}
    rules = scope_rules(index, scope)
    fws = sorted(set(r["fw"] for r in rules)) if any(scope.get(k) for k in ("firewalls", "fw_ip", "vendor", "group", "dcdr")) \
        else list(index.firewalls)
    fwset = set(fws)
    fr = freshness(index)
    snap_src = "PolicyPulse index (AlgoSec snapshots %s .. %s)" % (fr["oldest"] or "?", fr["newest"] or "?")
    m = collections.OrderedDict()

    def put(key, label, rows, source, as_of, kind="rules", available=True, note=""):
        m[key] = {"label": label, "rows": rows, "value": len(rows) if available else None, "source": source, "as_of": as_of,
                  "kind": kind, "available": available, "note": note}

    inv_rows = [{"Firewall Name": fw, "Firewall Type": index.firewalls[fw]["brand"], "Firewall IP": index.firewalls[fw]["ip"],
                 "Group": index.firewalls[fw]["group"] or index.firewalls[fw]["tab"], "DC/DR": index.firewalls[fw]["dcdr"],
                 "Rules": index.firewalls[fw]["rules"], "Snapshot": index.firewalls[fw]["snapshot_at"]} for fw in fws]
    put("firewalls", "Firewalls (synced)", inv_rows, snap_src, fr["newest"], "firewalls",
        note=("%d visible on AlgoSec" % len(inventory)) if inventory is not None else "")
    as_res = lambda rs: [_result(r, [], {}) for r in rs]
    put("rules", "Total rules", as_res(rules), snap_src, fr["newest"])
    put("enabled", "Enabled rules", as_res([r for r in rules if r["enabled"] is True]), snap_src, fr["newest"])
    put("disabled", "Disabled rules", as_res([r for r in rules if r["enabled"] is False]), snap_src, fr["newest"])
    with_hits = [fw for fw in fws if index.firewalls[fw]["has_hits"]]
    put("zero_hit", "Zero-hit rules", as_res([r for r in rules if r["hits"] == 0]), snap_src, fr["newest"],
        available=bool(with_hits), note="usage data for %d of %d firewall(s)" % (len(with_hits), len(fws)))
    opt_runs = opt_runs or {}
    opt_fw = [fw for fw in opt_runs if fw in fwset]
    as_of_opt = max((opt_runs[fw]["at"] for fw in opt_fw), default="")

    def opt_rows(cats):
        rows = []
        for fw in opt_fw:
            for f in opt_runs[fw]["items"]:
                if f.get("category") in cats:
                    rows.append({"Firewall Name": fw, "Category": f.get("category"), "Rule ID": f.get("rule_id") or NA,
                                 "Rule Name": f.get("rule_name") or f.get("object") or NA, "Hit Count": NA if f.get("hits") is None else f["hits"],
                                 "Recommendation": f.get("recommendation", ""), "Reason": f.get("reason", ""),
                                 "Review Status": f.get("review_status", ""), "Analysis": opt_runs[fw]["at"]})
        return rows
    src_opt = "AlgoSec Optimization runs (%d firewall(s))" % len(opt_fw)
    av_opt = bool(opt_fw)
    note_opt = "" if av_opt else "Run AlgoSec Optimization for these firewalls"
    put("unused_objects", "Unused objects", opt_rows({"Unattached Objects"}), src_opt, as_of_opt, "findings", av_opt, note_opt)
    put("risky", "Risky rules", opt_rows({"Risky Rules"}), src_opt, as_of_opt, "findings", av_opt, note_opt)
    put("shadowed", "Shadowed rules", opt_rows({"Covered / Shadowed"}), src_opt, as_of_opt, "findings", av_opt, note_opt)
    put("redundant", "Redundant rules", opt_rows({"Redundant Special-Case"}), src_opt, as_of_opt, "findings", av_opt, note_opt)
    req = opt_rows({"Unused Rules", "Covered / Shadowed", "Redundant Special-Case", "Consolidation Candidates", "Disabled Rules",
                    "Over-Permissive Rules", "Low-Hit Rules"})
    uniq, seen = [], set()
    for r in req:
        k = (r["Firewall Name"], r["Rule ID"])
        if r["Rule ID"] != NA and k not in seen:
            seen.add(k)
            uniq.append(r)
    put("needs_opt", "Rules requiring optimization", uniq, src_opt, as_of_opt, "findings", av_opt, note_opt)
    rv_rows = []
    for k, it in ((reviews or {}).get("items") or {}).items():
        fw = k.split("|", 1)[0]
        if fw in fwset or not fws:
            rv_rows.append({"Firewall Name": fw, "Rule / Object": k.split("|")[1] if "|" in k else "",
                            "Finding": k.split("|")[2] if k.count("|") >= 2 else "", "Review Status": it.get("status", ""),
                            "Reviewer": it.get("by", ""), "Reviewed At": it.get("at", ""), "Remarks": it.get("remarks", "")})
    put("pending_reviews", "Recommendations pending review",
        [r for r in rv_rows if r["Review Status"] == "Pending Review"] + _pending_unreviewed(opt_runs, tight_runs, fwset, reviews),
        "PolicyPulse review store", "", "reviews")
    put("approved", "Approved optimization actions", [r for r in rv_rows if r["Review Status"] == "Approved"],
        "PolicyPulse review store", "", "reviews")
    # charts
    charts = collections.OrderedDict()
    charts["rules_by_fw"] = sorted(((fw, sum(1 for r in rules if r["fw"] == fw)) for fw in fws), key=lambda x: -x[1])
    charts["vendor"] = collections.Counter(index.firewalls[fw]["brand"] or NA for fw in fws).most_common()
    charts["dcdr"] = [(k, sum(1 for r in rules if r["dcdr"] == k)) for k in ("DC", "DR", "Unclassified")]
    charts["zero_by_fw"] = sorted(((fw, sum(1 for r in rules if r["fw"] == fw and r["hits"] == 0)) for fw in with_hits),
                                  key=lambda x: -x[1])
    charts["opt_categories"] = collections.Counter(f.get("category") for fw in opt_fw for f in opt_runs[fw]["items"]).most_common()
    charts["top_opt_fw"] = sorted(((fw, len(opt_runs[fw]["items"])) for fw in opt_fw), key=lambda x: -x[1])[:10]
    rs = collections.Counter(r["Review Status"] for r in rv_rows)
    charts["review_progress"] = [("Approved", rs.get("Approved", 0)), ("Rejected", rs.get("Rejected", 0)),
                                 ("Pending", len(m["pending_reviews"]["rows"]))]
    tight_runs = tight_runs or {}
    charts["tightening"] = collections.Counter(x.get("kind") for fw in tight_runs if fw in fwset for x in tight_runs[fw]["items"]
                                               if x.get("kind") in ("Object tightening", "Zero-hit rule")).most_common()
    return {"metrics": m, "charts": charts, "freshness": fr, "scope": _public_filters(scope), "firewalls": fws}


def _pending_unreviewed(opt_runs, tight_runs, fwset, reviews):
    """Proposals from the latest runs that have no review decision yet."""
    items = (reviews or {}).get("items") or {}
    out = []
    for runs, label in ((tight_runs or {}, "Rule tightening"), (opt_runs or {}, "AlgoSec optimization")):
        for fw, run in runs.items():
            if fwset and fw not in fwset:
                continue
            for x in run["items"]:
                kind = x.get("kind") or x.get("category")
                if label == "Rule tightening" and kind not in ("Object tightening", "Zero-hit rule"):
                    continue
                key = "%s|%s|%s" % (fw, x.get("rule_id") or x.get("object", ""), kind)
                if key not in items:
                    out.append({"Firewall Name": fw, "Rule / Object": x.get("rule_id") or x.get("object", ""), "Finding": kind,
                                "Review Status": "Pending Review", "Reviewer": "", "Reviewed At": "", "Remarks": label + " (not yet reviewed)"})
    return out


def snapshot_trend(snap_root, max_dates=60):
    """Rules per snapshot date (counted from stored snapshots; cached by mtime)."""
    cache_p = os.path.join(snap_root, "_trend_cache.json")
    try:
        with open(cache_p, "r", encoding="utf-8") as f:
            cache = json.load(f)
    except (OSError, ValueError):
        cache = {}
    out, changed = [], False
    dates = sorted(d for d in (os.listdir(snap_root) if os.path.isdir(snap_root) else []) if re.match(r"^\d{4}-\d{2}-\d{2}$", d))[-max_dates:]
    for d in dates:
        tot = 0
        for p in glob.glob(os.path.join(snap_root, d, "*.json")):
            key = "fw1|%s|%s" % (p, os.path.getmtime(p))   # 'fw1': counts made with firewall-only filtering
            if key not in cache:
                try:
                    with open(p, "r", encoding="utf-8") as f:
                        sn_ = json.load(f)
                    cache[key] = 0 if non_firewall_snapshot(sn_) else len(sn_.get("rules") or [])
                except (OSError, ValueError):
                    cache[key] = 0
                changed = True
            tot += cache[key]
        out.append((d, tot))
    if changed:
        try:
            with open(cache_p, "w", encoding="utf-8") as f:
                json.dump(cache, f)
        except OSError:
            pass
    return out


def export_dashboard(dash, path, by=""):
    C = core()
    bk = C.Book()
    ws = bk.sheet("Summary")
    fr = dash["freshness"]
    C.title_block(ws, "Firewall Intelligence Center - snapshot report", [
        "Generated %s by %s. NOT real-time: built from stored AlgoSec snapshots and analysis runs." % (
            datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), by or "operator"),
        "Snapshots: %s .. %s | Scope: %s" % (fr["oldest"] or "-", fr["newest"] or "-", json.dumps(dash["scope"]) if dash["scope"] else "all firewalls")])
    C.table(ws, 5, ["Metric", "Value", "Source", "As of", "Note"],
            [[v["label"], NA if v["value"] is None else v["value"], v["source"], v["as_of"] or "-", v["note"]] for v in dash["metrics"].values()],
            [34, 10, 52, 20, 44], center_cols=(2,))
    used = set()
    for k, v in dash["metrics"].items():
        if not v["rows"]:
            continue
        cols = [c for c in v["rows"][0].keys() if not c.startswith("_")]
        nm = v["label"][:31]
        while nm in used:
            nm = nm[:29] + "_2"
        used.add(nm)
        C.table(bk.sheet(nm), 1, cols, [[r.get(c, "") for c in cols] for r in v["rows"]], [22] * len(cols))
    bk.save(path)
    return path


# ---------------------------------------------------------------- self-test
def _fake_snapshot(fw, brand, group, n_rules, day, with_hits=True, seed=0):
    rules, objects, hits, unused = [], {}, {}, {}
    for i in range(n_rules):
        rid = "%s-R%d" % (fw, i)
        a, b = (i + seed) % 250 + 1, (i * 7 + seed) % 250 + 1
        src = "H_10.10.%d.%d" % (a % 200, b)
        dst = "NET_172.16.%d.0_24" % (b % 200)
        objects[src] = ["10.10.%d.%d" % (a % 200, b)]
        objects[dst] = ["172.16.%d.0/24" % (b % 200)]
        name = "RFC%09d_APP%d" % (251007000 + i % 900, i) if i % 3 == 0 else "APP_RULE_%d" % i
        rules.append({"id": rid, "num": str(i + 1), "name": name, "source": [src], "destination": [dst],
                      "service": ["https" if i % 2 else "tcp-8080"], "application": [], "action": "allow" if i % 10 else "deny",
                      "enable": "disabled" if i % 25 == 0 else "enabled", "log": "1", "comment": "",
                      "from_zone": "", "to_zone": ""})
        if with_hits:
            hits[rid] = 0 if i % 13 == 0 else i * 3
    return {"device": {"display": fw, "tree": fw.lower(), "brand": brand, "ip": "10.0.0.%d" % (seed + 1), "group": group},
            "fetched_at": "%s 07:00:00" % day, "rules": rules, "objects": objects,
            "services": {"https": ["tcp/443/*"], "tcp-8080": ["tcp/8080/*"]}, "hits": hits, "unused": {}, "warnings": []}


def _example_snapshot(day):
    """The examples from the requirements: DC-CORE-FW-01 / 10.10.10.10 -> 172.16.10.10 TCP-443 / RFC251007622."""
    rules = [
        {"id": "R1", "num": "1", "name": "RFC251007622_APP_TO_DB", "source": ["H_10.10.10.10"], "destination": ["H_172.16.10.10"],
         "service": ["TCP-443"], "action": "allow", "enable": "enabled", "comment": "", "from_zone": "app", "to_zone": "db"},
        {"id": "R2", "num": "2", "name": "BROAD_APP_NET", "source": ["NET_10.10.0.0_16"], "destination": ["H_172.16.10.10"],
         "service": ["TCP-443", "TCP-8443"], "action": "allow", "enable": "enabled", "comment": "RFC251007999", "from_zone": "", "to_zone": ""},
        {"id": "R3", "num": "3", "name": "ANY_TO_WEB", "source": ["any"], "destination": ["H_172.16.10.10"], "service": ["any"],
         "action": "allow", "enable": "enabled", "comment": "", "from_zone": "", "to_zone": ""},
        {"id": "R4", "num": "4", "name": "LEGACY_GROUP", "source": ["GRP_UNKNOWN"], "destination": ["H_172.16.10.10"],
         "service": ["TCP-443"], "action": "allow", "enable": "enabled", "comment": "", "from_zone": "", "to_zone": ""},
        {"id": "R5", "num": "5", "name": "OLD_DENY", "source": ["H_10.10.10.10"], "destination": ["H_172.16.20.20"],
         "service": ["UDP-53"], "action": "deny", "enable": "disabled", "comment": "", "from_zone": "", "to_zone": ""},
    ]
    objects = {"H_10.10.10.10": ["10.10.10.10"], "H_172.16.10.10": ["172.16.10.10"], "NET_10.10.0.0_16": ["10.10.0.0/16"],
               "H_172.16.20.20": ["172.16.20.20"]}
    services = {"TCP-443": ["tcp/443/*"], "TCP-8443": ["tcp/8443/*"], "UDP-53": ["udp/53/*"]}
    return {"device": {"display": "DC-CORE-FW-01", "tree": "dc_core_fw_01", "brand": "Palo Alto Networks", "ip": "10.0.0.1",
                       "group": "DC Core"}, "fetched_at": "%s 07:00:00" % day, "rules": rules, "objects": objects,
            "services": services, "hits": {"R1": 150, "R2": 0, "R3": 9000}, "unused": {"R2": "2026-02-01"}, "warnings": []}


def run_selftest(core_mod=None):
    import shutil
    import tempfile
    import zipfile
    import xml.etree.ElementTree as ET
    if core_mod is not None:
        set_core(core_mod)
    C = core()
    lines, fails = [], []

    def check(label, cond, detail=""):
        lines.append("%s %s%s" % ("PASS" if cond else "FAIL", label, (" - " + str(detail)) if (detail and not cond) else ""))
        if not cond:
            fails.append(label)

    tmp = tempfile.mkdtemp(prefix="fwaudit_intel_test_")
    try:
        root = os.path.join(tmp, "snapshots")
        for day, snaps in (("2026-11-26", [_example_snapshot("2026-11-26")]),
                           ("2026-11-27", [_example_snapshot("2026-11-27"), _fake_snapshot("DR-CORE-FW-02", "Palo Alto Networks", "DR Core", 40, "2026-11-27", seed=3)])):
            os.makedirs(os.path.join(root, day), exist_ok=True)
            for sn in snaps:
                with open(os.path.join(root, day, sn["device"]["display"] + ".json"), "w", encoding="utf-8") as f:
                    json.dump(sn, f)
        # a router synced before firewall-only filtering (old snapshot: no 'kind'), and a group classified by the connector
        rtr = _fake_snapshot("BR-RTR-01", "Cisco router", "Branch", 5, "2026-11-27", seed=5)
        grp = _fake_snapshot("CORE-PARENT", "Palo Alto Networks", "DC Core", 5, "2026-11-27", seed=6)
        grp["device"]["kind"], grp["device"]["kind_reason"] = "group", "AlgoSec group / parent of 2 firewall(s)"
        for sn in (rtr, grp):
            with open(os.path.join(root, "2026-11-27", sn["device"]["display"] + ".json"), "w", encoding="utf-8") as f:
                json.dump(sn, f)
        idx = RuleIndex.from_snapshots(root)
        check("firewalls only: router and group snapshots not indexed, listed with the reason",
              "BR-RTR-01" not in idx.firewalls and "CORE-PARENT" not in idx.firewalls
              and sorted(n for n, _w in idx.excluded_non_firewall) == ["BR-RTR-01", "CORE-PARENT"], idx.excluded_non_firewall)
        check("index keeps the latest snapshot per firewall", len(idx.firewalls) == 2 and
              idx.firewalls["DC-CORE-FW-01"]["snapshot_at"].startswith("2026-11-27") and len(idx.rules) == 45, (len(idx.firewalls), len(idx.rules)))
        by = lambda res: dict((r["Rule ID"], r) for r in res["results"])
        r1 = search_index(idx, {"src": "10.10.10.10"})
        b1 = by(r1)
        check("example 1: source IP across all firewalls", set(b1) == {"R1", "R2", "R5"}, sorted(b1))
        check("exact vs broader-object match distinguished", "Exact" in b1["R1"]["Match Type"] and "broader" in b1["R2"]["Match Type"],
              (b1["R1"]["Match Type"], b1["R2"]["Match Type"]))
        check("unresolved object -> not verifiable, not hidden", [x["Rule ID"] for x in r1["not_verifiable"]] == ["R4"]
              and "Unresolved" in r1["not_verifiable"][0]["Match Reason"], r1["not_verifiable"])
        r1a = search_index(idx, {"src": "10.10.10.10", "include_any": True})
        check("ANY rules only with 'include ANY', labelled ANY", "R3" in by(r1a) and by(r1a)["R3"]["Match Type"] == "Source: ANY" and "R3" not in b1)
        r2 = search_index(idx, {"dst": "172.16.10.10", "port": "443", "protocol": "TCP"})
        b2 = by(r2)
        check("example 2: destination + port 443 + TCP (R3 ANY excluded, R5 UDP excluded)", set(b2) == {"R1", "R2", "R4"}
              and b2["R1"]["Port"] == "443" and b2["R1"]["Protocol"] == "TCP" and b2["R2"]["Port"] == "443, 8443", sorted(b2))
        check("unresolved source object does not block a destination search", "R4" in set(by(search_index(idx, {"dst": "172.16.10.10"}))))
        r2u = search_index(idx, {"src": "10.10.10.10", "dst": "172.16.10.10"})
        check("unresolved object -> 'not verifiable' list (AND)", [x["Rule ID"] for x in r2u["not_verifiable"]] == ["R4"], r2u["not_verifiable"])
        r3 = search_index(idx, {"rfc": "RFC251007622"})
        check("example 3: RFC from rule name evidence", [x["Rule ID"] for x in r3["results"]] == ["R1"] and "RFC251007622" in r3["results"][0]["RFC"])
        r3b = search_index(idx, {"rfc": "251007999"})
        check("RFC found in rule description too", [x["Rule ID"] for x in r3b["results"]] == ["R2"])
        check("unknown RFC -> no invented association", search_index(idx, {"rfc": "999999999"})["total"] == 0)
        r4 = search_index(idx, {"firewalls": ["DC-CORE-FW-01"], "src": "10.10.10.10", "dst": "172.16.10.10", "service": "TCP-443"})
        b4 = by(r4)
        check("example 4: firewall + source + destination + service (broader rule labelled)", set(b4) == {"R1", "R2"}
              and "Exact" in b4["R1"]["Match Type"] and "broader" in b4["R2"]["Match Type"], [(k, v["Match Type"]) for k, v in b4.items()])
        r4e = search_index(idx, {"firewalls": ["DC-CORE-FW-01"], "src": "10.10.10.10", "dst": "172.16.10.10", "service": "TCP-443", "exact": True})
        check("example 4 with exact match: only the exact rule", [x["Rule ID"] for x in r4e["results"]] == ["R1"], [x["Rule ID"] for x in r4e["results"]])
        r5 = search_index(idx, {"src": "10.10.0.0/16"})
        b5 = by(r5)
        check("CIDR search: host rules inside the subnet, equal subnet = exact",
              "Within searched range" in b5["R1"]["Match Type"] and "Exact" in b5["R2"]["Match Type"], (b5.get("R1", {}).get("Match Type"), b5.get("R2", {}).get("Match Type")))
        r6 = search_index(idx, {"firewalls": ["DC-CORE-FW-01"], "rule_name": "OLD*", "action": "Allow", "op": "OR"})
        check("OR combines filters", set(by(r6)) == {"R1", "R2", "R3", "R4", "R5"}, sorted(by(r6)))
        r7 = search_index(idx, {"firewalls": ["DC-CORE-FW-01"], "zero_hit": True})
        check("zero-hit uses evidence only; missing hits are not zero",
              [x["Rule ID"] for x in r7["results"]] == ["R2"] and set(x["Rule ID"] for x in r7["not_verifiable"]) == {"R4", "R5"},
              ([x["Rule ID"] for x in r7["results"]], [x["Rule ID"] for x in r7["not_verifiable"]]))
        check("missing values shown as N/A", by(search_index(idx, {"rule_id": "R4"}))["R4"]["Hit Count"] == NA)
        r8 = search_index(idx, {"dcdr": "DR", "enabled": "Disabled"})
        check("DC/DR + disabled filters", r8["total"] == 2 and all(x["Firewall Name"] == "DR-CORE-FW-02" for x in r8["results"]), r8["total"])
        try:
            search_index(idx, {"src": "10.10.10.999"})
            check("invalid IP rejected", False)
        except ValueError:
            check("invalid IP rejected", True)
        # AlgoSec live results merge
        live = {"at": "2026-11-28 10:00:00", "total": 2, "capped": False, "query": "SOURCE == 10.10.10.10", "records": [
            {"fw": "DC-CORE-FW-01", "tree": "dc_core_fw_01", "brand": "Palo Alto", "rule_id": "R1", "num": "1", "name": "RFC251007622_APP_TO_DB",
             "source": ["H_10.10.10.10"], "destination": ["H_172.16.10.10"], "service": ["TCP-443"], "action": "allow", "enable": "enabled",
             "criteria": [("Src. Address", ["H_10.10.10.10"])]},
            {"fw": "NEW-FW", "tree": "new_fw", "brand": "Fortinet", "rule_id": "9", "num": "9", "name": "X", "source": ["any"],
             "destination": ["d"], "service": ["any"], "action": "accept", "enable": "enabled", "criteria": [("Src. Address", ["Any"])]}]}
        mg = merge_algosec_results(live, idx, {"src": "10.10.10.10"})
        bm = dict((x["Rule ID"], x) for x in mg["results"])
        check("AlgoSec results enriched from index (hits, RFC) with source label", bm["R1"]["Hit Count"] == 150 and "RFC251007622" in bm["R1"]["RFC"]
              and "AlgoSec live search" in bm["R1"]["Data Source"] and bm["9"]["Hit Count"] == NA and bm["9"]["Match Type"] == "Match: ANY", bm)
        mg2 = merge_algosec_results(live, idx, {"src": "10.10.10.10", "port": "443"})
        check("port filter on AlgoSec results applied from index; unknown firewall -> not verifiable",
              [x["Rule ID"] for x in mg2["results"]] == ["R1"] and [x["Rule ID"] for x in mg2["not_verifiable"]] == ["9"], mg2["not_verifiable"])
        capped = merge_algosec_results(dict(live, total=5000, capped=True), idx, {})
        check("5,000 cap flagged", capped["capped"] is True)
        # evidence + history
        dbp = os.path.join(tmp, "hist.db")
        conn = sqlite3.connect(dbp)
        conn.execute("CREATE TABLE audit_runs (id INTEGER PRIMARY KEY, run_time TEXT)")
        conn.execute("CREATE TABLE rule_snapshots (id INTEGER PRIMARY KEY, run_id INTEGER, tab TEXT, rule_name TEXT, rfcs TEXT, status TEXT, pir_cause TEXT)")
        conn.execute("INSERT INTO audit_runs VALUES (1, '2026-11-20 10:00:00')")
        conn.execute("INSERT INTO rule_snapshots VALUES (1, 1, ?, 'RFC251007622_APP_TO_DB', 'RFC251007622', 'NO', 'No Issue')",
                     (idx.firewalls["DC-CORE-FW-01"]["tab"],))
        conn.commit()
        conn.close()
        hist = audit_history_by_rule(dbp)
        rfcdir = os.path.join(tmp, "rfc")
        os.makedirs(rfcdir)
        open(os.path.join(rfcdir, "RFC_251007622.xlsx"), "wb").close()
        ev = rfc_evidence(r3["results"][0], hist, rfc_sheets_available(rfcdir))
        check("RFC evidence: name + sheet + PolicyPulse audit verdict", len(ev) == 3 and "PIR ISSUE = NO" in ev[2] and "present" in ev[1], ev)
        # saved searches/history
        ss = SearchStore(os.path.join(tmp, "search.json"))
        ss.save_search("DB flows", {"dst": "172.16.10.10", "port": "443", "dst_set": object()})
        ss.add_history({"src": "10.10.10.10"}, "PolicyPulse index", 3, "ganesh")
        ss2 = SearchStore(os.path.join(tmp, "search.json"))
        check("saved searches + history persist (no parsed objects stored)", ss2.data["saved"]["DB flows"] == {"dst": "172.16.10.10", "port": "443"}
              and ss2.data["history"][0]["count"] == 3)
        # exports
        px = export_results(r1, os.path.join(tmp, "s.xlsx"), "ganesh")
        z = zipfile.ZipFile(px)
        for n in z.namelist():
            if n.endswith(".xml"):
                ET.fromstring(z.read(n))
        wb = C.XlsxBook(px)
        hdr = [C.clean(x) for x in wb.rows("Results")[0]]
        wb.close()
        check("Excel export with the required columns", hdr[:15] == RESULT_COLUMNS, hdr[:15])
        pc = export_results(r1, os.path.join(tmp, "s.csv"))
        check("CSV export", open(pc, encoding="utf-8-sig").readline().startswith("Firewall Name,Firewall Type"))
        # dashboard reconciliation
        opt = {"DC-CORE-FW-01": {"at": "20261128_090000", "items": [
            {"firewall": "DC-CORE-FW-01", "category": "Risky Rules", "rule_id": "R3", "rule_name": "ANY_TO_WEB", "recommendation": "Restrict"},
            {"firewall": "DC-CORE-FW-01", "category": "Covered / Shadowed", "rule_id": "R4", "rule_name": "LEGACY_GROUP", "recommendation": "Remove"},
            {"firewall": "DC-CORE-FW-01", "category": "Unused Rules", "rule_id": "R2", "rule_name": "BROAD_APP_NET", "recommendation": "Review"},
            {"firewall": "DC-CORE-FW-01", "category": "Unattached Objects", "object": "OLD_HOST", "recommendation": "Delete"}]}}
        reviews = {"items": {"DC-CORE-FW-01|R2|Unused Rules": {"status": "Approved", "by": "ganesh", "at": "x"}}}
        dash = compute_dashboard(idx, opt, {}, reviews)
        mm = dash["metrics"]
        check("dashboard cards reconcile with drill-down rows", all(v["value"] in (None, len(v["rows"])) for v in mm.values()))
        check("dashboard totals = index", mm["rules"]["value"] == 45 and mm["firewalls"]["value"] == 2
              and mm["enabled"]["value"] + mm["disabled"]["value"] == 45, (mm["rules"]["value"], mm["enabled"]["value"], mm["disabled"]["value"]))
        exp_zero = sum(1 for r in idx.rules if r["hits"] == 0)
        check("zero-hit card = zero-hit search", mm["zero_hit"]["value"] == exp_zero == search_index(idx, {"zero_hit": True})["total"],
              (mm["zero_hit"]["value"], exp_zero))
        check("AlgoSec-only metrics come from optimization runs", mm["risky"]["value"] == 1 and mm["shadowed"]["value"] == 1
              and mm["unused_objects"]["value"] == 1 and mm["needs_opt"]["value"] == 2, {k: mm[k]["value"] for k in ("risky", "shadowed", "needs_opt")})
        check("pending reviews include never-reviewed proposals", mm["pending_reviews"]["value"] == 3 and mm["approved"]["value"] == 1,
              (mm["pending_reviews"]["value"], mm["approved"]["value"]))
        dash_dr = compute_dashboard(idx, opt, {}, reviews, {"dcdr": "DR"})
        check("dashboard scope filter (DR only)", dash_dr["metrics"]["rules"]["value"] == 40 and dash_dr["metrics"]["risky"]["available"] is False)
        dash0 = compute_dashboard(RuleIndex(), {}, {}, {})
        check("empty data -> metrics unavailable, not zero-faked", dash0["metrics"]["zero_hit"]["available"] is False and dash0["metrics"]["risky"]["value"] is None)
        tr = snapshot_trend(root)
        check("policy growth trend from stored snapshots", tr == [("2026-11-26", 5), ("2026-11-27", 45)], tr)
        pd = export_dashboard(dash, os.path.join(tmp, "dash.xlsx"), "ganesh")
        check("dashboard export", os.path.isfile(pd))
        # scale
        big = RuleIndex()
        t0 = time.time()
        for k in range(14):
            big.add_snapshot(_fake_snapshot("FW%02d" % k, "Palo Alto Networks", "DC Core" if k % 2 else "DR Core", 5000, "2026-11-27", seed=k))
        t_build = time.time() - t0
        t0 = time.time()
        rb = search_index(big, {"dst": "172.16.5.0/24", "port": "443", "protocol": "TCP"})
        t_search = time.time() - t0
        check("70,000-rule index builds and searches (build %.1fs, search %.2fs)" % (t_build, t_search),
              len(big.rules) == 70000 and rb["total"] > 0 and t_search < 15, (t_build, t_search, rb["total"]))
        rn = rfc_numbers("*CRQ000000008837-1* RFC565643234_2 CRQ0000000088371 RFC5656432341")
        check("references: RFC and CRQ found in a rule name (boundary-aware: a 13-digit CRQ / 10-digit RFC is not matched), CRQ "
              "labelled as CRQ", rn == ["565643234", "CRQ000000008837"] and [ref_label(x) for x in rn] == ["RFC565643234", "CRQ000000008837"], rn)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    lines.append("INTEL SELFTEST %s (%d failed)" % ("FAILED" if fails else "PASSED", len(fails)))
    return not fails, lines


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1 and sys.argv[1] == "selftest":
        ok, ls = run_selftest()
        print("\n".join(ls))
        sys.exit(0 if ok else 1)
    print("usage: python fwaudit_intel.py selftest")
    sys.exit(2)
