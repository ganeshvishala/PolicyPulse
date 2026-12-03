#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
PolicyPulse - Audit Results manual review workflow and FINAL DAILY REPORT generator.

Two mandatory manual reviews before the Daily Report goes to the bank team:
  A. PIR ISSUE Deviations  - automated PIR ISSUE = YES   -> Genuine PIR Issue (YES) / False Positive (NO) /
                                                             No Change Required (YES)
  B. Pending to Review     - automated PIR ISSUE = REVIEW -> PIR = YES / PIR = NO

Integrity rules (bank compliance):
  * the automated audit result, its WHY evidence and the audit input files are never changed - every manual decision
    lives in its own store (fwaudit_manual_reviews.json) next to the frozen original result;
  * a finding is one record, keyed by report date + rule fingerprint (what the rule does), so the same finding can
    never be counted twice (HA copies, the same rule read twice, a rule in both categories);
  * only a SAVED decision counts as reviewed - opening a finding does not; IN REVIEW is an explicit step;
  * every status change is appended to the record's history; a changed decision keeps the previous one;
  * if a re-run changes a finding's automated result, its old decision is not reused (kept in history, re-review);
  * the FINAL DAILY REPORT is only labelled FINAL when nothing is outstanding; otherwise it can only be exported
    as a DRAFT review-progress report marked 'FINAL DAILY REPORT - REVIEW INCOMPLETE'.

Read-only towards firewalls and AlgoSec: nothing here changes a rule, an RFC or an audit input.

CLI:  python fwaudit_review.py selftest
"""
from __future__ import print_function

import collections
import copy
import datetime
import importlib.util
import json
import os
import sys

MODULE_VERSION = "1.0.0"
STORE_FILE = "fwaudit_manual_reviews.json"

ST_NOT = "NOT REVIEWED"
ST_IN = "IN REVIEW"
ST_YES = "REVIEWED – PIR YES"
ST_NO = "REVIEWED – PIR NO"
STATUSES = (ST_NOT, ST_IN, ST_YES, ST_NO)

CAT_DEV = "PIR Deviation"
CAT_PEND = "Pending Review"
CAT_AUTO = "No manual review required"

DEC_GENUINE = "Genuine PIR Issue"
DEC_FP = "False Positive"
DEC_NOCHANGE = "No Change Required"
DEC_YES = "PIR = YES"
DEC_NO = "PIR = NO"
DECISIONS = {CAT_DEV: (DEC_GENUINE, DEC_FP, DEC_NOCHANGE), CAT_PEND: (DEC_YES, DEC_NO)}
DECISION_FINAL = {DEC_GENUINE: "YES", DEC_FP: "NO", DEC_NOCHANGE: "YES", DEC_YES: "YES", DEC_NO: "NO"}

CLS_GENUINE = "Genuine PIR Issue"
CLS_FP = "False Positive – corrected YES to NO"
CLS_PEND_YES = "Pending Review – confirmed YES"
CLS_PEND_NO = "Pending Review – confirmed NO"
CLS_AUTO_NO = "Compliant (automated PIR NO)"
CLS_AUTO_NA = "Not compared (automated N/A)"
CLS_OUT = "OUTSTANDING – NOT REVIEWED"

BANNER_READY = "FINAL DAILY REPORT – READY FOR EXPORT"
BANNER_INCOMPLETE = "FINAL DAILY REPORT – REVIEW INCOMPLETE"

FINAL_COLUMNS = ["S.No", "Firewall Name", "Firewall Vendor", "Firewall Tab / Device Group", "Rule Name", "Change Type", "Action",
                 "RFC Number", "Source", "Destination", "Service/Port", "Original PIR Result", "Manual Review Category",
                 "Manual Review Decision", "Final PIR Result", "Final Classification", "Review Status", "Review Comments",
                 "Reviewer", "Review Date", "Risky Rule", "Risky Ports", "Asset Owner", "Expiry", "Confidence",
                 "Original PIR Detail", "Occurrences", "Evidence Reference", "Finding ID"]
DEV_COLUMNS = ["Finding ID", "Firewall Name", "Firewall Vendor", "Firewall Tab / Device Group", "Rule Name", "RFC Number", "Source IP",
               "Destination IP", "Service/Port", "Original PIR Result", "PIR Deviation Details", "WHY Evidence", "Confidence",
               "Review Status", "Manual Review Decision", "Final PIR Result", "Reviewer Comments", "Reviewer", "Review Date"]
PEND_COLUMNS = ["Finding ID", "Firewall Name", "Rule Name", "RFC Number", "Source", "Destination", "Service/Port",
                "Original PIR Result", "Reason for Pending Review", "Evidence", "Manual Review Status", "Final PIR Decision",
                "Reviewer Comments", "Reviewer", "Review Date"]
HISTORY_COLUMNS = ["Finding ID", "Rule Name", "When", "By", "Action", "Status Before", "Status After", "Decision Before",
                   "Decision After", "Final Before", "Final After", "Comment"]

_CORE = {"mod": None}
VENDORS = {"PA": "Palo Alto Networks", "CP": "Check Point", "FG": "Fortinet", "FTD": "Cisco FTD", "ASA": "Cisco ASA"}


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
    spec = importlib.util.spec_from_file_location(name + "_review", p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def _now():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def fmt_dt(s):
    """Stored 'YYYY-MM-DD HH:MM:SS' -> 'DD-MM-YYYY HH:MM' (one date format in every sheet)."""
    try:
        return datetime.datetime.strptime(str(s)[:19], "%Y-%m-%d %H:%M:%S").strftime("%d-%m-%Y %H:%M")
    except ValueError:
        return str(s or "")


def session_id(ctx):
    d = getattr(ctx, "report_date", None)
    return d.strftime("%Y-%m-%d") if hasattr(d, "strftime") else str(d or "undated")


# ------------------------------------------------------------------ findings from an audit
def automated_status(v):
    """The automated PIR result - before any reviewer override (Verdict.tool_status keeps it)."""
    return getattr(v, "tool_status", None) or v.status


def _why_text(C, r, v, limit=None):
    try:
        steps = C.explain_verdict(r, v)
    except Exception as e:                      # evidence must never break the review list
        return "(WHY not available: %s)" % e
    out = ["[%s] %s: %s" % (b, a, c) for a, b, c in steps]
    return "\n".join(out[:limit] if limit else out)


def findings_from_ctx(ctx):
    """One finding per unique rule fingerprint (duplicates combined, occurrences kept), in rule order.
    A finding whose occurrences disagree takes the most severe automated result (YES > REVIEW > NO > N/A)."""
    C = core()
    order = {"YES": 0, "REVIEW": 1, "NO": 2, "N/A": 3}
    by_key = collections.OrderedDict()
    for r in ctx.rules:
        v = ctx.verdicts[r.uid]
        fp = getattr(v, "fingerprint", "") or C.rule_fingerprint(r)
        key = fp
        orig = automated_status(v)
        f = by_key.get(key)
        if f is None:
            fw = C.device_from_filename(os.path.basename(r.file or "")) or r.tab
            try:
                rec = C.smax_record(ctx.smax, r, ctx.cfg)
            except Exception:
                rec = None
            exp = (rec.get("expiry") or "Permanent") if rec else ""
            if hasattr(exp, "strftime"):
                exp = exp.strftime("%d-%m-%Y")
            owners = getattr(ctx, "owners", {}) or {}
            f = {"key": key, "uids": [r.uid], "rule": r, "verdict": v, "original": orig,
                 "firewall": fw, "vendor": VENDORS.get(getattr(r, "layout", ""), getattr(r, "layout", "") or ""),
                 "tab": r.tab, "name": r.name, "change_type": r.change_type, "action": r.action,
                 "rfc": ", ".join(C.ref_label(n) if hasattr(C, "ref_label") else "RFC" + n for n in r.chain),
                 "src": r.src.summary(12) if r.src else ", ".join(r.src_unresolved) or "",
                 "dst": r.dst.summary(12) if r.dst else ", ".join(r.dst_unresolved) or "",
                 "svc": r.ports.fmt() or ", ".join(r.svc_tokens) or ("any" if r.any_service else ""),
                 "detail": v.detail + ((" " + " ".join(v.notes)) if v.notes else ""),
                 "cause": "" if orig == "NO" else (v.pir_cause or ""),
                 "confidence": v.confidence or "", "risky": "YES" if v.risky_rule else "NO",
                 "risky_ports": ", ".join(v.risky_ports), "owner": (owners.get(r.uid) or ("", ""))[0], "expiry": str(exp),
                 "evidence": "%s | tab %s row %s" % (os.path.basename(r.file or ""), r.tab, r.file_row),
                 "override": (v.override or {}).get("final_status", "") if getattr(v, "override", None) else ""}
            by_key[key] = f
        else:
            f["uids"].append(r.uid)
            if order.get(orig, 9) < order.get(f["original"], 9):
                f["original"], f["verdict"], f["rule"] = orig, v, r
    out = []
    for f in by_key.values():
        f["category"] = CAT_DEV if f["original"] == "YES" else (CAT_PEND if f["original"] == "REVIEW" else CAT_AUTO)
        f["why"] = _why_text(C, f["rule"], f["verdict"])
        out.append(f)
    return out


# ------------------------------------------------------------------ the review store
class ReviewError(Exception):
    pass


class ReviewStore(object):
    """Manual review decisions, persisted after every change (atomic write). One session per report date."""

    def __init__(self, path):
        self.path = path
        self.data = {"version": 1, "note": "PolicyPulse manual review decisions. Original automated PIR results are kept "
                     "in 'original' and are never changed; every change is in 'history'.", "sessions": {}}
        if path and os.path.isfile(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    d = json.load(f)
            except ValueError as e:
                raise ReviewError("Review file %s is not valid JSON (%s). It was not changed." % (path, e))
            if not isinstance(d, dict) or not isinstance(d.get("sessions"), dict):
                raise ReviewError("Review file %s has no 'sessions'. It was not changed." % path)
            self.data = d
        self.sid = None

    def save(self):
        if not self.path:
            return
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.data, f, indent=2, ensure_ascii=False)
        os.replace(tmp, self.path)

    def session(self):
        return self.data["sessions"].setdefault(self.sid, {"created": _now(), "records": {}})

    def records(self):
        return self.session()["records"]

    def record(self, key):
        rec = self.records().get(key)
        if rec is None:
            raise ReviewError("No review record for finding %s" % key)
        return rec

    @staticmethod
    def _hist(rec, by, action, before, comment=""):
        rec.setdefault("history", []).append({
            "at": _now(), "by": by or "", "action": action,
            "status_before": before.get("status"), "status_after": rec.get("status"),
            "decision_before": before.get("decision"), "decision_after": rec.get("decision"),
            "final_before": before.get("final"), "final_after": rec.get("final"), "comment": comment or ""})

    def sync(self, ctx, findings=None):
        """Attach this audit's findings to the session. New -> NOT REVIEWED records. A record whose automated result
        changed since it was reviewed is reset to NOT REVIEWED (previous decision kept in history)."""
        self.sid = session_id(ctx)
        findings = findings if findings is not None else findings_from_ctx(ctx)
        recs = self.records()
        live = set()
        changed = False
        for f in findings:
            if f["category"] == CAT_AUTO:
                continue
            live.add(f["key"])
            rec = recs.get(f["key"])
            if rec is None:
                recs[f["key"]] = {"key": f["key"], "category": f["category"], "original": f["original"],
                                  "rule": f["name"], "tab": f["tab"], "firewall": f["firewall"], "rfc": f["rfc"],
                                  "evidence": f["evidence"], "status": ST_NOT, "decision": "", "final": "",
                                  "reviewer": "", "reviewed_at": "", "comment": "", "active": True, "history": [],
                                  "created": _now()}
                changed = True
                continue
            if rec.get("original") != f["original"]:
                before = dict(rec)
                rec.update({"original": f["original"], "category": f["category"], "status": ST_NOT, "decision": "",
                            "final": "", "reviewer": "", "reviewed_at": "", "comment": ""})
                self._hist(rec, "PolicyPulse", "RESET - automated result changed %s -> %s; previous decision kept in history"
                           % (before.get("original"), f["original"]), before)
                changed = True
            if not rec.get("active", True):
                rec["active"] = True
                changed = True
        for k, rec in recs.items():
            if k not in live and rec.get("active", True):
                rec["active"] = False
                changed = True
        if changed:
            self.save()
        return findings

    def set_in_review(self, key, by, comment=""):
        rec = self.record(key)
        if rec["status"] in (ST_YES, ST_NO):
            raise ReviewError("This finding already has a saved decision (%s). Change the decision instead." % rec["status"])
        before = dict(rec)
        rec["status"] = ST_IN
        if comment:
            rec["comment"] = comment.strip()
        self._hist(rec, by, "IN REVIEW", before, comment)
        self.save()
        return rec

    def decide(self, key, decision, comment, by):
        """Save a manual decision. Comments are required for a False Positive (why the tool was wrong) and for every
        Pending Review decision. Changing an earlier decision keeps it in the history."""
        rec = self.record(key)
        allowed = DECISIONS.get(rec["category"], ())
        if decision not in allowed:
            raise ReviewError("'%s' is not a decision for a %s finding (allowed: %s)" % (decision, rec["category"], ", ".join(allowed)))
        comment = (comment or "").strip()
        if (decision == DEC_FP or rec["category"] == CAT_PEND) and not comment:
            raise ReviewError("A comment is required: %s" % (
                "record why the automated PIR finding is incorrect" if decision == DEC_FP else "record what was verified"))
        if not (by or "").strip():
            raise ReviewError("The reviewer identity is required (set the Operator User ID).")
        before = dict(rec)
        final = DECISION_FINAL[decision]
        rec.update({"decision": decision, "final": final, "status": ST_YES if final == "YES" else ST_NO,
                    "reviewer": by.strip(), "reviewed_at": _now(), "comment": comment})
        action = "DECISION CHANGED" if before.get("status") in (ST_YES, ST_NO) else "DECISION SAVED"
        self._hist(rec, by, action, before, comment)
        self.save()
        return rec


# ------------------------------------------------------------------ summary / validation / final dataset
def final_of(f, rec):
    """(final PIR, classification, review status) for one finding."""
    if f["category"] == CAT_AUTO:
        return f["original"], (CLS_AUTO_NO if f["original"] == "NO" else CLS_AUTO_NA), "Not required"
    if not rec or rec.get("status") not in (ST_YES, ST_NO):
        return "PENDING", CLS_OUT, (rec or {}).get("status") or ST_NOT
    fin = rec["final"]
    if f["category"] == CAT_DEV:
        cls = CLS_FP if fin == "NO" else CLS_GENUINE
    else:
        cls = CLS_PEND_YES if fin == "YES" else CLS_PEND_NO
    return fin, cls, rec["status"]


def summarize(findings, store):
    recs = store.records()
    c = collections.Counter()
    for f in findings:
        rec = recs.get(f["key"])
        fin, cls, st = final_of(f, rec)
        if f["category"] == CAT_DEV:
            c["dev_total"] += 1
            if st in (ST_YES, ST_NO):
                c["dev_reviewed"] += 1
                c["dev_genuine" if fin == "YES" else "dev_fp"] += 1
                if rec.get("decision") == DEC_NOCHANGE:
                    c["dev_nochange"] += 1
        elif f["category"] == CAT_PEND:
            c["pend_total"] += 1
            if st in (ST_YES, ST_NO):
                c["pend_reviewed"] += 1
                c["pend_yes" if fin == "YES" else "pend_no"] += 1
        if fin == "PENDING":
            c["outstanding"] += 1
            if st == ST_IN:
                c["in_review"] += 1
        elif fin == "YES":
            c["final_yes"] += 1
        elif fin == "NO":
            c["final_no"] += 1
        else:
            c["final_na"] += 1
        c["unique"] += 1
        c["rows"] += len(f["uids"])
    return c


SUMMARY_ROWS = [("Total unique findings (rules)", "unique"), ("Total PIR deviation findings (original PIR YES)", "dev_total"),
                ("PIR deviations manually reviewed", "dev_reviewed"), ("Genuine PIR issues retained as YES", "dev_genuine"),
                ("   of which 'No Change Required'", "dev_nochange"), ("False positives corrected from YES to NO", "dev_fp"),
                ("Total Pending to Review", "pend_total"), ("Pending items manually reviewed", "pend_reviewed"),
                ("Pending items confirmed YES", "pend_yes"), ("Pending items confirmed NO", "pend_no"),
                ("Outstanding unreviewed items", "outstanding"), ("   of which IN REVIEW", "in_review"),
                ("Total final PIR YES", "final_yes"), ("Total final PIR NO", "final_no"), ("Not compared (N/A)", "final_na")]


def validate(findings, store):
    """-> {"ready": bool, "banner": str, "outstanding": [finding], "problems": [str], "summary": Counter}"""
    recs = store.records()
    problems, outstanding = [], []
    keys = [f["key"] for f in findings]
    if len(keys) != len(set(keys)):
        problems.append("duplicate findings in the dataset")
    for f in findings:
        if f["category"] == CAT_AUTO:
            continue
        rec = recs.get(f["key"])
        if rec is None:
            problems.append("no review record for %s (%s)" % (f["name"], f["key"]))
            outstanding.append(f)
            continue
        if rec.get("original") != f["original"]:
            problems.append("original result of %s differs from the review record" % f["name"])
        if rec.get("status") not in (ST_YES, ST_NO):
            outstanding.append(f)
        elif rec.get("final") not in ("YES", "NO") or DECISION_FINAL.get(rec.get("decision")) != rec.get("final"):
            problems.append("decision and final result do not agree for %s" % f["name"])
    s = summarize(findings, store)
    if s["dev_reviewed"] != s["dev_genuine"] + s["dev_fp"] or s["pend_reviewed"] != s["pend_yes"] + s["pend_no"]:
        problems.append("summary counts do not reconcile")
    if s["final_yes"] + s["final_no"] + s["final_na"] + s["outstanding"] != s["unique"]:
        problems.append("final counts do not add up to the unique findings")
    ready = not outstanding and not problems
    return {"ready": ready, "banner": BANNER_READY if ready else "%s – %d outstanding item(s)%s" % (
        BANNER_INCOMPLETE, len(outstanding), ("; %d problem(s)" % len(problems)) if problems else ""),
        "outstanding": outstanding, "problems": problems, "summary": s}


def final_rows(findings, store):
    recs = store.records()
    rows = []
    for i, f in enumerate(findings, 1):
        rec = recs.get(f["key"]) or {}
        fin, cls, st = final_of(f, rec)
        rows.append([i, f["firewall"], f["vendor"], f["tab"], f["name"], f["change_type"], f["action"], f["rfc"], f["src"], f["dst"],
                     f["svc"], f["original"], f["category"], rec.get("decision", "") or ("" if f["category"] == CAT_AUTO else "-"),
                     fin, cls, ("Reviewed" if st in (ST_YES, ST_NO) else ("Pending (%s)" % st if fin == "PENDING" else st)),
                     rec.get("comment", ""), rec.get("reviewer", ""), fmt_dt(rec.get("reviewed_at", "")), f["risky"], f["risky_ports"],
                     f["owner"], f["expiry"], f["confidence"], f["detail"], len(f["uids"]), f["evidence"], f["key"]])
    return rows


# ------------------------------------------------------------------ Excel
def write_final_report(ctx, findings, store, path, operator="", allow_draft=False):
    """The bank-submission workbook. Raises ReviewError if the review is incomplete and allow_draft is False.
    A draft is labelled REVIEW INCOMPLETE on every sheet and never FINAL."""
    C = core()
    val = validate(findings, store)
    if not val["ready"] and not allow_draft:
        raise ReviewError("%s. Export the review-progress (draft) report instead." % val["banner"])
    final = val["ready"]
    label = "FINAL DAILY REPORT" if final else "%s (DRAFT – NOT FOR SUBMISSION)" % BANNER_INCOMPLETE
    rd = ctx.report_date.strftime("%d-%m-%Y") if hasattr(ctx.report_date, "strftime") else str(ctx.report_date)
    meta = ["Report date %s | Generated %s by %s | PolicyPulse manual review v%s" % (
        rd, datetime.datetime.now().strftime("%d-%m-%Y %H:%M"), operator or "(operator not set)", MODULE_VERSION),
        "Original automated PIR results are preserved in 'Original PIR Result'; 'Final PIR Result' is the manually verified result."]
    recs = store.records()
    bk = C.Book()
    ws = bk.sheet("Final Daily Report")
    C.title_block(ws, "DXC Technology — %s" % label, meta)
    rows = final_rows(findings, store)
    st_idx = (FINAL_COLUMNS.index("Original PIR Result") + 1, FINAL_COLUMNS.index("Final PIR Result") + 1)
    C.table(ws, 5, FINAL_COLUMNS, rows or [["(no rules in this audit)"] + [""] * (len(FINAL_COLUMNS) - 1)],
            [6, 22, 16, 18, 26, 11, 9, 16, 30, 30, 22, 11, 16, 20, 11, 30, 16, 40, 14, 16, 9, 14, 20, 12, 11, 60, 10, 36, 26],
            status_cols=st_idx, center_cols=(1,) + st_idx)
    wd = bk.sheet("PIR Deviations Review")
    C.title_block(wd, "PIR ISSUE Deviations – manual cross-verification", [label])
    drows = []
    for f in findings:
        if f["category"] != CAT_DEV:
            continue
        rec = recs.get(f["key"]) or {}
        fin, _cls, st = final_of(f, rec)
        drows.append([f["key"], f["firewall"], f["vendor"], f["tab"], f["name"], f["rfc"], f["src"], f["dst"], f["svc"], f["original"],
                      f["detail"], f["why"], f["confidence"], st, rec.get("decision", ""), fin, rec.get("comment", ""),
                      rec.get("reviewer", ""), fmt_dt(rec.get("reviewed_at", ""))])
    C.table(wd, 4, DEV_COLUMNS, drows or [["(no PIR deviations)"] + [""] * (len(DEV_COLUMNS) - 1)],
            [26, 22, 16, 18, 26, 16, 30, 30, 22, 11, 50, 70, 11, 20, 20, 11, 40, 14, 16],
            status_cols=(10, 16), center_cols=(10, 16))
    wp = bk.sheet("Pending Review Details")
    C.title_block(wp, "Pending to Review – manual firewall / RFC verification", [label])
    prows = []
    for f in findings:
        if f["category"] != CAT_PEND:
            continue
        rec = recs.get(f["key"]) or {}
        fin, _cls, st = final_of(f, rec)
        prows.append([f["key"], f["firewall"], f["name"], f["rfc"], f["src"], f["dst"], f["svc"], f["original"],
                      f["cause"] or f["detail"][:200], f["why"], st, fin, rec.get("comment", ""), rec.get("reviewer", ""),
                      fmt_dt(rec.get("reviewed_at", ""))])
    C.table(wp, 4, PEND_COLUMNS, prows or [["(no pending items)"] + [""] * (len(PEND_COLUMNS) - 1)],
            [26, 22, 26, 16, 30, 30, 22, 11, 40, 70, 20, 11, 40, 14, 16], status_cols=(8, 12), center_cols=(8, 12))
    wsum = bk.sheet("Review Summary")
    C.title_block(wsum, "Review Summary – %s" % ("READY FOR EXPORT" if final else "REVIEW INCOMPLETE"), [val["banner"]] + meta[:1])
    s = val["summary"]
    srows = [[lbl, s[k]] for lbl, k in SUMMARY_ROWS]
    last = C.table(wsum, 5, ["Metric", "Count"], srows, [52, 12], center_cols=(2,), freeze=False, filt=False)
    r0 = (last or (5 + len(srows))) + 2
    chk = [["All PIR ISSUE deviations reviewed", "YES" if s["dev_reviewed"] == s["dev_total"] else "NO"],
           ["All Pending to Review items reviewed", "YES" if s["pend_reviewed"] == s["pend_total"] else "NO"],
           ["No duplicate findings", "YES" if "duplicate findings in the dataset" not in val["problems"] else "NO"],
           ["Summary counts reconcile with the records", "YES" if not [p for p in val["problems"] if "count" in p] else "NO"],
           ["Original automated results preserved", "YES"],
           ["Outstanding items", str(len(val["outstanding"]))]]
    C.table(wsum, r0, ["Completion check", "Result"], chk + [["Problem", p] for p in val["problems"]], [52, 40],
            freeze=False, filt=False)
    wh = bk.sheet("Review History")
    hrows = []
    for f in findings:
        rec = recs.get(f["key"])
        for h in (rec or {}).get("history", []):
            hrows.append([f["key"], f["name"], fmt_dt(h.get("at")), h.get("by"), h.get("action"), h.get("status_before") or "",
                          h.get("status_after") or "", h.get("decision_before") or "", h.get("decision_after") or "",
                          h.get("final_before") or "", h.get("final_after") or "", h.get("comment") or ""])
    C.table(wh, 1, HISTORY_COLUMNS, hrows or [["(no review actions)"] + [""] * (len(HISTORY_COLUMNS) - 1)],
            [26, 26, 16, 14, 30, 20, 20, 20, 20, 11, 11, 50])
    bk.save(path)
    return path


def final_map(findings, store):
    """{rule uid: final PIR} for every rule row - the reviewed result, 'PENDING' while outstanding, else the automated one."""
    recs = store.records()
    out = {}
    for f in findings:
        fin, _cls, _st = final_of(f, recs.get(f["key"]))
        for uid in f["uids"]:
            out[uid] = fin
    return out


def build_final_ctx(ctx, findings, store):
    """A COPY of the audit with every reviewed finding's verdict set to the FINAL manual result, so the existing report
    writers (Daily Consolidated, RFC Audit Report, Compliance, HTML summary, management PDF) produce the final results.
    The automated result stays in tool_status ('Tool verdict (before review)'); the manual decision is recorded as the
    review (reason / comment / reviewer) and in the notes. The audit's own verdicts are never modified."""
    C = core()
    val = validate(findings, store)
    if not val["ready"]:
        raise ReviewError(val["banner"])
    recs = store.records()
    c2 = copy.copy(ctx)
    c2.verdicts = dict(ctx.verdicts)
    for f in findings:
        rec = recs.get(f["key"])
        if f["category"] == CAT_AUTO or not rec:
            continue
        for uid in f["uids"]:
            v0 = ctx.verdicts[uid]
            v2 = copy.copy(v0)
            v2.notes = list(v0.notes) + ["Manual review: automated %s -> final %s (%s, by %s at %s)%s." % (
                f["original"], rec["final"], rec["decision"], rec["reviewer"], fmt_dt(rec["reviewed_at"]),
                (": " + rec["comment"]) if rec.get("comment") else "")]
            v2.tool_status = automated_status(v0)
            v2.status = rec["final"]
            v2.override = {"final_status": rec["final"], "reason": "Manual review: %s" % rec["decision"],
                           "comment": rec.get("comment", ""), "by": rec["reviewer"], "approved_by": "",
                           "at": rec["reviewed_at"], "state": "manual review", "source": "fwaudit_review"}
            if rec["final"] == "NO":
                v2.pir_cause = ""
            c2.verdicts[uid] = v2
    for fn, attr in (("evaluate_rfcs", "rfc_results"), ("find_unexpected", "unexpected")):
        try:
            if fn == "evaluate_rfcs":
                setattr(c2, attr, C.evaluate_rfcs(c2.sheets, c2.rules, c2.verdicts))
            else:
                setattr(c2, attr, C.find_unexpected(c2.rules, c2.verdicts))
        except Exception:
            pass
    try:
        c2.status = C.overall_status(c2)
    except Exception:
        st = collections.Counter(c2.verdicts[r.uid].status for r in c2.rules)
        c2.status = "ATTENTION REQUIRED" if st["YES"] else "PASS"
    c2.final_review = {"reviewed": True, "summary": dict(val["summary"])}
    return c2


def write_existing_format_daily(ctx, findings, store, path):
    """The existing Daily Consolidated layout (write_daily, unchanged), with PIR ISSUE set to the FINAL manually reviewed
    result. Only for a complete review. Works on copies: the audit's own verdicts are not touched."""
    return core().write_daily(build_final_ctx(ctx, findings, store), path)


def _sha256(p):
    import hashlib
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def export_submission_package(ctx, findings, store, folder, operator=""):
    """FINAL submission package: every PolicyPulse report regenerated from the FINAL manually reviewed results, in one
    new folder, plus a manifest with SHA-256 checksums. Refused unless the review is complete. Original audit outputs
    are not touched (the folder is new; an existing folder name gets a numbered suffix)."""
    C = core()
    val = validate(findings, store)
    if not val["ready"]:
        raise ReviewError(val["banner"])
    fctx = build_final_ctx(ctx, findings, store)
    rd = ctx.report_date.strftime("%d-%m-%Y") if hasattr(ctx.report_date, "strftime") else "report"
    base = folder
    n = 2
    while os.path.exists(folder):
        folder = "%s_%d" % (base, n)
        n += 1
    os.makedirs(folder)
    made, failed = [], []

    def out(name, fn):
        p = os.path.join(folder, name)
        try:
            fn(p)
            if os.path.isfile(p):
                made.append(p)
            else:
                failed.append((name, "not written"))
        except Exception as e:           # one optional report must not stop the submission set
            failed.append((name, "%s: %s" % (type(e).__name__, e)))
    out("Daily_Consolidated_FINAL_%s.xlsx" % rd, lambda p: C.write_daily(fctx, p))
    out("PolicyPulse_FINAL_Daily_Report_%s.xlsx" % rd, lambda p: write_final_report(ctx, findings, store, p, operator))
    out("RFC_Audit_Report_FINAL_%s.xlsx" % rd, lambda p: C.write_audit(fctx, p))
    out("Compliance_Audit_Report_FINAL_%s.xlsx" % rd, lambda p: C.export_compliance_xlsx(fctx, p, "all"))
    out("Compliance_Audit_Report_FINAL_%s.html" % rd, lambda p: C.export_compliance_html(fctx, p, "all"))
    out("PolicyPulse_Summary_FINAL_%s.html" % rd, lambda p: C.export_html_summary(fctx, p))
    out("Management_Report_FINAL_%s.pdf" % rd, lambda p: C.export_management_pdf(fctx, p))
    s = val["summary"]
    lines = ["PolicyPulse FINAL submission package", "=" * 40,
             "Report date      : %s" % rd,
             "Generated        : %s" % datetime.datetime.now().strftime("%d-%m-%Y %H:%M:%S"),
             "Generated by     : %s" % (operator or "(operator not set)"),
             "Review status    : %s" % val["banner"],
             "Overall (final)  : %s" % fctx.status, "",
             "Final results (unique findings): PIR YES %d | PIR NO %d | N/A %d | outstanding %d" % (
                 s["final_yes"], s["final_no"], s["final_na"], s["outstanding"]),
             "PIR deviations %d: genuine %d (no change %d), false positives corrected %d" % (
                 s["dev_total"], s["dev_genuine"], s["dev_nochange"], s["dev_fp"]),
             "Pending to review %d: confirmed YES %d, confirmed NO %d" % (s["pend_total"], s["pend_yes"], s["pend_no"]), "",
             "Every report below was generated from the FINAL manually reviewed results. The automated result of each",
             "reviewed rule is kept ('Original PIR Result' / 'Tool verdict (before review)'). The original audit outputs",
             "were not modified.", "", "Files (SHA-256):"]
    lines += ["  %s  %s" % (_sha256(p), os.path.basename(p)) for p in made]
    if failed:
        lines += ["", "Not generated:"] + ["  %s - %s" % x for x in failed]
    mp = os.path.join(folder, "SUBMISSION_MANIFEST.txt")
    with open(mp, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    return {"folder": folder, "files": made, "failed": failed, "manifest": mp, "status": fctx.status}


# ------------------------------------------------------------------ GUI (tabs inside the Audit Results page)
def build_review_ui(nb, api):
    """Adds 'A – PIR ISSUE Deviations', 'B – Pending to Review' and 'Final Daily Report' tabs to the Audit Results
    notebook. api: root, get_ctx(), user(), require_role(roles, label), toast(title, msg, kind), save_path(initialfile),
    open_path(p), store_path(), make_sortable(tree, cols), px(n), UI (colour dict)."""
    import tkinter as tk
    from tkinter import ttk, messagebox
    C = core()
    UI = api["UI"]
    px = api.get("px") or (lambda n: n)
    st = {"store": None, "ctx_id": None, "findings": [], "by_key": {}, "error": ""}
    STATUS_BG = {ST_NOT: "#FEE2E2", ST_IN: "#FEF3C7", ST_YES: "#FDE2E2", ST_NO: "#DCFCE7"}

    def ensure():
        ctx = api["get_ctx"]()
        if ctx is None:
            st.update(store=None, ctx_id=None, findings=[], by_key={})
            return None
        if st["ctx_id"] != id(ctx) or st["store"] is None:
            try:
                store = ReviewStore(api["store_path"]())
                fnd = store.sync(ctx)
            except (ReviewError, OSError) as e:
                st.update(store=None, error=str(e))
                messagebox.showerror("Manual review", str(e))
                return None
            st.update(store=store, ctx_id=id(ctx), findings=fnd, by_key=dict((f["key"], f) for f in fnd), error="")
        return ctx

    banner_vars = []

    def make_list(title, category, cols, row_of):
        fr = tk.Frame(nb, bg=UI["bg"])
        nb.add(fr, text=title)
        bar = tk.Frame(fr, bg="#FFFFFF", padx=8, pady=6)
        bar.pack(fill="x")
        tk.Label(bar, text="Status:", bg="#FFFFFF", font=("Segoe UI", 8, "bold")).pack(side="left")
        fv = tk.StringVar(value="All")
        cb = ttk.Combobox(bar, textvariable=fv, values=["All", "Outstanding"] + list(STATUSES), state="readonly", width=22)
        cb.pack(side="left", padx=(3, 8))
        sv = tk.StringVar(value="")
        ent = ttk.Entry(bar, textvariable=sv, width=22)
        ent.pack(side="left", padx=3)
        cnt = tk.StringVar(value="")
        tree_fr = tk.Frame(fr, bg="#FFFFFF")
        tv = ttk.Treeview(tree_fr, columns=cols, show="headings")
        for c in cols:
            tv.heading(c, text=c)
            tv.column(c, width=px(150 if c not in ("Review Status", "Original PIR", "Final PIR", "Confidence") else 110), anchor="w")
        api["make_sortable"](tv, cols)
        for s_, bg in STATUS_BG.items():
            tv.tag_configure(s_, background=bg)
        ys = ttk.Scrollbar(tree_fr, orient="vertical", command=tv.yview)
        xs = ttk.Scrollbar(tree_fr, orient="horizontal", command=tv.xview)
        tv.configure(yscrollcommand=ys.set, xscrollcommand=xs.set)
        ys.pack(side="right", fill="y")
        xs.pack(side="bottom", fill="x")
        tv.pack(side="left", fill="both", expand=True)
        ban = tk.StringVar(value="")
        banner_vars.append(ban)
        tk.Label(fr, textvariable=ban, bg="#0B1220", fg="#FFFFFF", font=("Segoe UI", 9, "bold"), anchor="w", padx=10,
                 pady=4).pack(fill="x")
        tree_fr.pack(fill="both", expand=True)

        def fill(*_):
            for i in tv.get_children():
                tv.delete(i)
            if ensure() is None:
                cnt.set("Run an audit (or load one) first.")
                return
            recs = st["store"].records()
            want, q = fv.get(), sv.get().strip().lower()
            n_all = n = 0
            for f in st["findings"]:
                if f["category"] != category:
                    continue
                n_all += 1
                rec = recs.get(f["key"]) or {}
                s_ = rec.get("status", ST_NOT)
                if want == "Outstanding" and s_ in (ST_YES, ST_NO):
                    continue
                if want not in ("All", "Outstanding") and s_ != want:
                    continue
                vals = row_of(f, rec)
                if q and not any(q in str(x).lower() for x in vals):
                    continue
                tv.insert("", "end", iid=f["key"], values=vals, tags=(s_,))
                n += 1
            done = sum(1 for f in st["findings"] if f["category"] == category
                       and (recs.get(f["key"]) or {}).get("status") in (ST_YES, ST_NO))
            cnt.set("Showing %d of %d  |  reviewed %d, outstanding %d" % (n, n_all, done, n_all - done))
            refresh_banner()

        def selected():
            sel = tv.selection()
            return sel[0] if sel else None

        def mark_in_review():
            k = selected()
            if not k or ensure() is None:
                return
            try:
                st["store"].set_in_review(k, api["user"]())
            except ReviewError as e:
                messagebox.showwarning("Mark In Review", str(e))
                return
            refresh_all()

        ttk.Button(bar, text="Search", command=fill).pack(side="left", padx=3)
        ttk.Button(bar, text="Clear", command=lambda: (fv.set("All"), sv.set(""), fill())).pack(side="left", padx=2)
        tk.Label(bar, textvariable=cnt, bg="#FFFFFF", fg="#1E3A8A", font=("Segoe UI", 8, "bold")).pack(side="left", padx=10)
        ttk.Button(bar, text="Open Finding…", style="DXC.TButton", command=lambda: selected() and open_finding(selected())).pack(side="right", padx=3)
        ttk.Button(bar, text="Mark In Review", command=mark_in_review).pack(side="right", padx=3)
        cb.bind("<<ComboboxSelected>>", fill)
        ent.bind("<Return>", fill)
        tv.bind("<Double-1>", lambda _e: selected() and open_finding(selected()))
        return fill

    def dev_row(f, rec):
        fin, _c, s_ = final_of(f, rec)
        return (f["firewall"], f["vendor"], f["tab"], f["name"], f["rfc"], f["src"], f["dst"], f["svc"], f["original"],
                f["detail"][:300], f["why"].split("\n")[0][:200] if f["why"] else "", f["confidence"], s_, rec.get("decision", ""),
                "" if fin == "PENDING" else fin, rec.get("comment", ""), rec.get("reviewer", ""), fmt_dt(rec.get("reviewed_at", "")))

    def pend_row(f, rec):
        fin, _c, s_ = final_of(f, rec)
        return (f["firewall"], f["name"], f["rfc"], f["src"], f["dst"], f["svc"], f["original"], f["cause"] or f["detail"][:200],
                f["detail"][:300], s_, "" if fin == "PENDING" else fin, rec.get("comment", ""), rec.get("reviewer", ""),
                fmt_dt(rec.get("reviewed_at", "")))

    fill_dev = make_list("A – PIR ISSUE Deviations", CAT_DEV,
                         ("Firewall Name", "Firewall Vendor", "Tab / Device Group", "Rule Name", "RFC Number", "Source IP",
                          "Destination IP", "Service/Port", "Original PIR", "PIR Deviation Details", "WHY Evidence", "Confidence",
                          "Review Status", "Manual Review Decision", "Final PIR", "Reviewer Comments", "Reviewer", "Review Date"), dev_row)
    fill_pend = make_list("B – Pending to Review", CAT_PEND,
                          ("Firewall Name", "Rule Name", "RFC Number", "Source", "Destination", "Service/Port", "Original PIR",
                           "Reason for Pending Review", "Evidence", "Review Status", "Final PIR", "Reviewer Comments", "Reviewer",
                           "Review Date"), pend_row)

    # ---- Final Daily Report tab
    fr_s = tk.Frame(nb, bg=UI["bg"])
    nb.add(fr_s, text="Final Daily Report")
    top = tk.Frame(fr_s, bg="#FFFFFF", padx=10, pady=8)
    top.pack(fill="x")
    sum_ban = tk.Label(top, text="", font=("Segoe UI", 12, "bold"), anchor="w", padx=10, pady=6)
    sum_ban.pack(fill="x")
    btns = tk.Frame(top, bg="#FFFFFF")
    btns.pack(fill="x", pady=(6, 0))
    mid = tk.Frame(fr_s, bg=UI["bg"])
    mid.pack(fill="both", expand=True, pady=6)
    mt = ttk.Treeview(mid, columns=("Metric", "Count"), show="headings", height=16)
    mt.heading("Metric", text="Metric")
    mt.heading("Count", text="Count")
    mt.column("Metric", width=px(330), anchor="w")
    mt.column("Count", width=px(80), anchor="center")
    mt.pack(side="left", fill="y", padx=(0, 6))
    pcols = ("S.No", "Firewall Name", "Rule Name", "RFC Number", "Original PIR Result", "Manual Review Category", "Final PIR Result",
             "Final Classification", "Review Status", "Reviewer", "Review Date")
    pv_fr = tk.Frame(mid, bg="#FFFFFF")
    pv_fr.pack(side="left", fill="both", expand=True)
    pv = ttk.Treeview(pv_fr, columns=pcols, show="headings")
    for c in pcols:
        pv.heading(c, text=c)
        pv.column(c, width=px(60 if c == "S.No" else 130), anchor="w")
    api["make_sortable"](pv, pcols)
    pv.tag_configure("YES", background="#FEE2E2")
    pv.tag_configure("NO", background="#DCFCE7")
    pv.tag_configure("PENDING", background="#FEF3C7")
    pys = ttk.Scrollbar(pv_fr, orient="vertical", command=pv.yview)
    pv.configure(yscrollcommand=pys.set)
    pys.pack(side="right", fill="y")
    pv.pack(side="left", fill="both", expand=True)

    def refresh_banner():
        if ensure() is None:
            txt, ok = "Run an audit first – no findings to review.", False
        else:
            val = validate(st["findings"], st["store"])
            txt, ok = val["banner"], val["ready"]
        for bv in banner_vars:
            bv.set("  " + txt)
        sum_ban.configure(text=txt, bg=UI["ok_soft"] if ok else UI["bad_soft"], fg=UI["ok"] if ok else UI["bad"])
        exp_btn.configure(state="normal" if ok else "disabled")

    def fill_summary(*_):
        for t in (mt, pv):
            for i in t.get_children():
                t.delete(i)
        refresh_banner()
        if ensure() is None:
            return
        val = validate(st["findings"], st["store"])
        for lbl, k in SUMMARY_ROWS:
            mt.insert("", "end", values=(lbl, val["summary"][k]))
        for p_ in val["problems"]:
            mt.insert("", "end", values=("PROBLEM: " + p_, ""))
        idx = dict((c, FINAL_COLUMNS.index(c)) for c in pcols)
        for row in final_rows(st["findings"], st["store"]):
            pv.insert("", "end", values=[row[idx[c]] for c in pcols], tags=(row[idx["Final PIR Result"]],))

    def export(final):
        ctx = ensure()
        if ctx is None:
            return
        val = validate(st["findings"], st["store"])
        if final and not val["ready"]:
            messagebox.showwarning("Final Daily Report", val["banner"])
            return
        rd = ctx.report_date.strftime("%d-%m-%Y") if hasattr(ctx.report_date, "strftime") else "report"
        if final:
            d_ = api["ask_dir"]("Choose where to create the FINAL submission folder")
            if not d_:
                return
            try:
                res = export_submission_package(ctx, st["findings"], st["store"],
                                                os.path.join(d_, "PolicyPulse_FINAL_Submission_%s" % rd), api["user"]())
            except (ReviewError, OSError) as e:
                messagebox.showerror("Export failed", str(e))
                return
            api["toast"]("FINAL submission package saved", os.path.basename(res["folder"]), "ok")
            messagebox.showinfo("FINAL submission package", "All reports were generated from the FINAL manually reviewed "
                                "results (overall: %s):\n\n%s\n\nFolder:\n%s%s" % (
                                    res["status"], "\n".join("  • " + os.path.basename(p) for p in res["files"] + [res["manifest"]]),
                                    res["folder"], ("\n\nNot generated:\n" + "\n".join("  • %s – %s" % x for x in res["failed"]))
                                    if res["failed"] else ""))
            api["open_path"](res["folder"])
            return
        p_ = api["save_path"]("PolicyPulse_Review_Progress_DRAFT_%s.xlsx" % rd)
        if not p_:
            return
        try:
            write_final_report(ctx, st["findings"], st["store"], p_, api["user"](), allow_draft=True)
        except (ReviewError, OSError) as e:
            messagebox.showerror("Export failed", str(e))
            return
        api["toast"]("Review progress (DRAFT) saved", os.path.basename(p_), "ok")
        messagebox.showinfo("Exported", "Saved:\n%s" % p_)
        api["open_path"](p_)

    exp_btn = ttk.Button(btns, text="EXPORT FINAL DAILY REPORT", style="DXC.TButton", command=lambda: export(True), state="disabled")
    exp_btn.pack(side="left")
    ttk.Button(btns, text="Export Review Progress (draft)", command=lambda: export(False)).pack(side="left", padx=8)
    ttk.Button(btns, text="Refresh", command=lambda: refresh_all()).pack(side="left")
    tk.Label(btns, text="FINAL export (all reports with the final results + manifest) is enabled only when every PIR deviation "
                        "and pending item has a saved decision.",
             bg="#FFFFFF", fg=UI["muted"], font=("Segoe UI", 8)).pack(side="left", padx=12)

    def refresh_all():
        fill_dev()
        fill_pend()
        fill_summary()
        if api.get("on_change"):
            try:
                api["on_change"]()
            except Exception:
                pass

    def current_final_map():
        if ensure() is None:
            return {}
        return final_map(st["findings"], st["store"])

    # ---- finding window
    def open_finding(key):
        ctx = ensure()
        f = st["by_key"].get(key)
        if ctx is None or f is None:
            return
        recs = st["store"].records()
        rec = recs.get(key) or {}
        r, v = f["rule"], f["verdict"]
        win = tk.Toplevel(api["root"])
        win.title("Manual review — %s" % f["name"])
        win.geometry("%dx%d" % (px(980), px(720)))
        win.configure(bg=UI["bg"])
        win.transient(api["root"])
        win.bind("<Escape>", lambda _e: win.destroy())
        head = tk.Frame(win, bg=UI["card"], padx=16, pady=10)
        head.pack(fill="x")
        tk.Label(head, text="%s  •  %s  •  %s  •  %s" % (f["category"], f["firewall"], f["vendor"] or "-", f["tab"]),
                 bg=UI["card"], fg=UI["muted"], font=("Segoe UI", 8, "bold")).pack(anchor="w")
        tk.Label(head, text=f["name"], bg=UI["card"], fg=UI["ink"], font=("Segoe UI", 14, "bold")).pack(anchor="w")
        state_var = tk.StringVar()

        def state_text():
            rr = st["store"].records().get(key) or {}
            fin, _c, s_ = final_of(f, rr)
            return ("Original automated PIR: %s   |   Manual decision: %s   |   Final PIR: %s   |   Status: %s   |   %s"
                    % (f["original"], rr.get("decision") or "-", "-" if fin == "PENDING" else fin, s_,
                       ("by %s at %s" % (rr.get("reviewer"), fmt_dt(rr.get("reviewed_at")))) if rr.get("reviewer") else "not reviewed"))
        state_var.set(state_text())
        tk.Label(head, textvariable=state_var, bg=UI["card"], fg=UI["primary"], font=("Segoe UI", 9, "bold")).pack(anchor="w", pady=(4, 0))
        facts = tk.Frame(win, bg=UI["bg"], padx=12, pady=6)
        facts.pack(fill="x")
        for i, (k_, val_) in enumerate((("Source", f["src"]), ("Destination", f["dst"]), ("Service/Port", f["svc"]),
                                        ("RFC", f["rfc"] or "none"), ("Confidence", f["confidence"] or "-"),
                                        ("Evidence reference", f["evidence"]), ("Occurrences", len(f["uids"])),
                                        ("Existing override", f["override"] or "none"))):
            cell = tk.Frame(facts, bg=UI["card"], padx=8, pady=4, highlightthickness=1, highlightbackground=UI["border"])
            cell.grid(row=i // 4, column=i % 4, sticky="nsew", padx=3, pady=3)
            facts.columnconfigure(i % 4, weight=1)
            tk.Label(cell, text=k_.upper(), bg=UI["card"], fg=UI["faint"], font=("Segoe UI", 7, "bold")).pack(anchor="w")
            tk.Label(cell, text=str(val_), bg=UI["card"], fg=UI["ink"], font=("Segoe UI", 9), wraplength=px(210),
                     justify="left").pack(anchor="w")
        dec = tk.Frame(win, bg=UI["card"], padx=14, pady=8, highlightthickness=1, highlightbackground=UI["border"])
        dec.pack(fill="x", side="bottom", padx=12, pady=8)
        body = ttk.Notebook(win)
        body.pack(fill="both", expand=True, padx=12)

        def text_tab(title, content):
            fr = tk.Frame(body, bg=UI["card"])
            body.add(fr, text=title)
            tx = tk.Text(fr, wrap="word", font=("Segoe UI", 9), relief="flat", padx=10, pady=8)
            sc = ttk.Scrollbar(fr, orient="vertical", command=tx.yview)
            tx.configure(yscrollcommand=sc.set)
            sc.pack(side="right", fill="y")
            tx.pack(fill="both", expand=True)
            tx.insert("end", content)
            tx.configure(state="disabled")
            return tx
        text_tab("Original Evidence (WHY)", "PIR deviation details\n%s\n\nWHY — step by step\n%s%s" % (
            f["detail"] or "-", f["why"] or "-", ("\n\nConfidence basis\n" + v.confidence_why) if v.confidence_why else ""))
        rfc_lines = []
        for n in r.chain:
            sh = ctx.sheets.get(n)
            if sh is None:
                rfc_lines.append("%s: sheet NOT FOUND in the RFC folder" % C.ref_label(n))
                continue
            rfc_lines.append("%s  (%s)" % (C.ref_label(n), os.path.basename(getattr(sh, "path", "") or getattr(sh, "file", "") or "")))
            used = set(sr for rn, sr in v.lines_used if rn == n) if v.lines_used and isinstance(v.lines_used[0], tuple) else set()
            for ln in sh.lines:
                rfc_lines.append("  %s row %s%s  src %s  ->  dst %s  ports %s%s" % (
                    "►" if ln.sr in used else " ", ln.sr, (" (Sr %s)" % ln.sr_value) if getattr(ln, "sr_value", "") not in ("", None, ln.sr) else "",
                    ln.src.summary(6) if ln.src else "-", ln.dst.summary(6) if ln.dst else "-", ln.ports.fmt() if ln.ports else "-",
                    ("  [%s]" % ln.op) if getattr(ln, "op", "") else ""))
        text_tab("RFC Details", "\n".join(rfc_lines) or "No RFC number on this rule.\n► = line used by the automated check")
        td = next((t for t in ctx.tabs if t.name == r.tab), None)
        hdrs = list(td.headers) if td is not None else []
        raw = "\n".join("%-22s %s" % (str(h) + ":", C.clean(val_).strip()) for h, val_ in zip(hdrs, r.values) if C.clean(val_).strip())
        text_tab("Firewall Rule", "%s\n\nFile: %s   row %s\n\n%s" % (f["name"], r.file, r.file_row, raw or "(raw cells not available)"))
        hist_tx = text_tab("Review History", "")

        def fill_hist():
            hist_tx.configure(state="normal")
            hist_tx.delete("1.0", "end")
            for h in (st["store"].records().get(key) or {}).get("history", []):
                hist_tx.insert("end", "%s  %s  %s: %s -> %s  final %s -> %s  %s\n" % (
                    fmt_dt(h.get("at")), h.get("by") or "", h.get("action"), h.get("status_before") or "-", h.get("status_after") or "-",
                    h.get("final_before") or "-", h.get("final_after") or "-", ("“%s”" % h["comment"]) if h.get("comment") else ""))
            hist_tx.configure(state="disabled")
        fill_hist()
        tk.Label(dec, text="Manual decision", bg=UI["card"], fg=UI["ink"], font=("Segoe UI", 10, "bold")).grid(row=0, column=0, sticky="w")
        dv = tk.StringVar(value=rec.get("decision", ""))
        hints = {DEC_GENUINE: "confirmed unauthorized → FINAL PIR = YES", DEC_FP: "tool was wrong → FINAL PIR = NO (reason required)",
                 DEC_NOCHANGE: "original finding correct → stays YES", DEC_YES: "FINAL PIR = YES", DEC_NO: "FINAL PIR = NO"}
        for i, d_ in enumerate(DECISIONS[f["category"]]):
            ttk.Radiobutton(dec, text="%s  (%s)" % (d_, hints[d_]), variable=dv, value=d_).grid(row=1 + i, column=0, sticky="w")
        tk.Label(dec, text="Reviewer comments%s" % (" (required)" if f["category"] == CAT_PEND else " (required for False Positive)"),
                 bg=UI["card"]).grid(row=0, column=1, sticky="w", padx=(18, 0))
        cbox = tk.Text(dec, height=4, width=60, wrap="word", font=("Segoe UI", 9))
        cbox.grid(row=1, column=1, rowspan=3, sticky="nsew", padx=(18, 0))
        cbox.insert("1.0", rec.get("comment", ""))
        dec.columnconfigure(1, weight=1)
        bb = tk.Frame(dec, bg=UI["card"])
        bb.grid(row=4, column=0, columnspan=2, sticky="e", pady=(8, 0))

        def save():
            if not api["require_role"](("Admin", "Analyst"), "Manual PIR review"):
                return
            d_ = dv.get()
            if not d_:
                messagebox.showwarning("Decision needed", "Select a decision first.", parent=win)
                return
            com = cbox.get("1.0", "end").strip()
            fin_new = DECISION_FINAL[d_]
            if not messagebox.askyesno("Confirm manual decision", "Rule: %s\nOriginal automated PIR: %s\nDecision: %s\nFINAL PIR: %s\n\n"
                                       "The original result and evidence stay unchanged. Save this decision?" % (
                                           f["name"], f["original"], d_, fin_new), parent=win):
                return
            try:
                st["store"].decide(key, d_, com, api["user"]())
            except (ReviewError, OSError) as e:
                messagebox.showwarning("Not saved", str(e), parent=win)
                return
            state_var.set(state_text())
            fill_hist()
            refresh_all()
            api["toast"]("Review saved", "%s → FINAL PIR %s" % (f["name"], fin_new), "ok")

        def in_review():
            try:
                st["store"].set_in_review(key, api["user"](), cbox.get("1.0", "end").strip())
            except (ReviewError, OSError) as e:
                messagebox.showwarning("Mark In Review", str(e), parent=win)
                return
            state_var.set(state_text())
            fill_hist()
            refresh_all()

        ttk.Button(bb, text="Close (Esc)", command=win.destroy).pack(side="right")
        ttk.Button(bb, text="Save Review (Mark as Reviewed)", style="DXC.TButton", command=save).pack(side="right", padx=8)
        ttk.Button(bb, text="Mark In Review", command=in_review).pack(side="right")

    def on_tab(_e=None):
        try:
            cur = nb.tab(nb.select(), "text")
        except tk.TclError:
            return
        if cur in ("A – PIR ISSUE Deviations", "B – Pending to Review", "Final Daily Report"):
            refresh_all()
    nb.bind("<<NotebookTabChanged>>", on_tab, add="+")
    return {"refresh": refresh_all, "open_finding": open_finding, "state": st, "final_map": current_final_map}


# ------------------------------------------------------------------ self-test (14 mandatory scenarios)
def _build_audit(C, base, name, rules, rfc_rows):
    """RFC port sheet + AlgoSec change report -> run_audit (the real engine Offline / Online Run Audit use)."""
    H = C.CONFIG["layout_headers"]["PA"]
    d = os.path.join(base, name)
    for sub in ("a", "r", "o"):
        os.makedirs(os.path.join(d, sub), exist_ok=True)
    bk = C.Book()
    ws = bk.sheet("Port Sheet")
    for c, h in enumerate(("Sr. No.", "Source IP Address", "Destination IP Address", "Destination Port", "Port Type"), 1):
        ws.raw(1, c, h)
    for i, row in enumerate(rfc_rows, 2):
        for c, val in enumerate(row, 1):
            ws.raw(i, c, val)
    bk.save(os.path.join(d, "r", "RFC_900000555.xlsx"))
    bk = C.Book()
    g = bk.sheet("GENERAL")
    g.raw(3, 1, "Total Number of Changes")
    g.raw(3, 2, str(len(rules)))
    ws = bk.sheet("RULES")
    for c, h in enumerate(H, 1):
        ws.raw(2, c, h)
    for r_i, dd in enumerate(rules, 3):
        v = dict.fromkeys(H, "")
        v.update({"Change Type": "Added\n ", "Change Time": "Nov 05, 2026 06:10:00\n ", "Action": "allow\n ", "Enable": "enabled\n "})
        v.update(dict((k, val + "\n ") for k, val in dd.items()))
        for c, h in enumerate(H, 1):
            ws.raw(r_i, c, v[h])
    bk.save(os.path.join(d, "a", "DC_Core_-_Changes_Summary_Report_Nov_05_2026_-_Nov_05_2026.xlsx"))
    ctx, _o = C.run_audit([os.path.join(d, "a")], os.path.join(d, "r"), os.path.join(d, "o"), C.load_config(), record_job=False)
    return ctx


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
        print("%s %s%s" % ("PASS" if cond else "FAIL", label, ("  -> %s" % (detail,)) if (detail and not cond) else ""))

    tmp = tempfile.mkdtemp(prefix="fwaudit_review_test_")
    prev_cat = getattr(C, "SERVICE_CATALOG_DIR", None)
    C.SERVICE_CATALOG_DIR = tmp
    try:
        S, D = "H:\n10.1.1.10", "D:\n10.2.2.20"
        rules = [
            {"Name": "RFC900000555_dev1", "Source": S, "Destination": D, "Service": "tcp/8443"},       # YES (genuine)
            {"Name": "RFC900000555_dev2", "Source": S, "Destination": D, "Service": "tcp/9443"},       # YES (false positive)
            {"Name": "RFC900000555_dev3", "Source": S, "Destination": D, "Service": "tcp/7443"},       # YES (no change)
            {"Name": "RFC900000555_pend1", "Source": S, "Destination": D, "Service": "app_custom_obj"},  # REVIEW -> YES
            {"Name": "RFC900000555_pend2", "Source": S, "Destination": D, "Service": "app_other_obj"},   # REVIEW -> NO
            {"Name": "RFC900000555_pend3", "Source": S, "Destination": D, "Service": "app_third_obj"},   # REVIEW, left open
            {"Name": "RFC900000555_ok", "Source": S, "Destination": D, "Service": "tcp/443"},          # NO (no review)
            {"Name": "RFC900000555_dev1", "Source": S, "Destination": D, "Service": "tcp/8443"},       # duplicate of dev1
        ]
        ctx = _build_audit(C, tmp, "a1", rules, [(1, "10.1.1.10", "10.2.2.20", "443", "TCP")])
        orig_status = dict((r.uid, (ctx.verdicts[r.uid].status, ctx.verdicts[r.uid].detail)) for r in ctx.rules)
        fnd = findings_from_ctx(ctx)
        by = dict((f["name"], f) for f in fnd)
        cats = dict((n, f["category"]) for n, f in by.items())
        check("Setup: real audit gives 3 PIR deviations, 3 pending, 1 compliant (engine results, not stubs)",
              [cats.get("RFC900000555_dev%d" % i) for i in (1, 2, 3)] == [CAT_DEV] * 3
              and [cats.get("RFC900000555_pend%d" % i) for i in (1, 2, 3)] == [CAT_PEND] * 3 and cats.get("RFC900000555_ok") == CAT_AUTO, cats)
        check("Scenario 9: duplicate finding (same rule twice) is ONE record with 2 occurrences - never counted twice",
              len(fnd) == 7 and len(by["RFC900000555_dev1"]["uids"]) == 2 and len(ctx.rules) == 8)
        sp = os.path.join(tmp, STORE_FILE)
        st = ReviewStore(sp)
        st.sync(ctx, fnd)
        k = dict((n, f["key"]) for n, f in by.items())
        v0 = validate(fnd, st)
        check("Nothing reviewed yet: banner REVIEW INCOMPLETE with the exact outstanding count (6)",
              not v0["ready"] and v0["banner"].startswith(BANNER_INCOMPLETE) and len(v0["outstanding"]) == 6, v0["banner"])
        st.set_in_review(k["RFC900000555_dev1"], "alice", "checking RFC")
        check("Opening / IN REVIEW is not a decision: still outstanding, no final result",
              final_of(by["RFC900000555_dev1"], st.records()[k["RFC900000555_dev1"]])[0] == "PENDING"
              and len(validate(fnd, st)["outstanding"]) == 6)
        st.decide(k["RFC900000555_dev1"], DEC_GENUINE, "", "alice")
        check("Scenario 1: PIR deviation confirmed genuine -> FINAL YES, REVIEWED – PIR YES, reviewer + time recorded",
              st.records()[k["RFC900000555_dev1"]]["final"] == "YES" and st.records()[k["RFC900000555_dev1"]]["status"] == ST_YES
              and st.records()[k["RFC900000555_dev1"]]["reviewer"] == "alice" and st.records()[k["RFC900000555_dev1"]]["reviewed_at"])
        try:
            st.decide(k["RFC900000555_dev2"], DEC_FP, "", "alice")
            fp_blocked = False
        except ReviewError:
            fp_blocked = True
        st.decide(k["RFC900000555_dev2"], DEC_FP, "tcp/9443 approved in RFC 900000556 (checked with RFC owner)", "alice")
        rec2 = st.records()[k["RFC900000555_dev2"]]
        check("Scenario 2: false positive -> ORIGINAL YES kept, FINAL NO, reason mandatory (empty comment refused)",
              fp_blocked and rec2["original"] == "YES" and rec2["final"] == "NO" and rec2["status"] == ST_NO and "9443" in rec2["comment"])
        st.decide(k["RFC900000555_dev3"], DEC_NOCHANGE, "", "alice")
        check("Scenario 3: no change required -> stays YES, decision recorded as 'No Change Required'",
              st.records()[k["RFC900000555_dev3"]]["final"] == "YES" and st.records()[k["RFC900000555_dev3"]]["decision"] == DEC_NOCHANGE)
        try:
            st.decide(k["RFC900000555_pend1"], DEC_FP, "x", "bob")
            wrong_dec = False
        except ReviewError:
            wrong_dec = True
        st.decide(k["RFC900000555_pend1"], DEC_YES, "object app_custom_obj = tcp/6000 on the firewall, not in the RFC", "bob")
        check("Scenario 4: pending item confirmed YES (a deviation-only decision is refused for a pending item)",
              wrong_dec and st.records()[k["RFC900000555_pend1"]]["final"] == "YES")
        st.decide(k["RFC900000555_pend2"], DEC_NO, "object app_other_obj = tcp/443, approved in the RFC", "bob")
        check("Scenario 5: pending item confirmed NO -> REVIEWED – PIR NO", st.records()[k["RFC900000555_pend2"]]["status"] == ST_NO)
        v6 = validate(fnd, st)
        try:
            write_final_report(ctx, fnd, st, os.path.join(tmp, "blocked.xlsx"), "bob")
            blocked = False
        except ReviewError:
            blocked = True
        check("Scenario 6 / 11: one item unreviewed -> REVIEW INCOMPLETE (1 outstanding), FINAL export blocked",
              not v6["ready"] and len(v6["outstanding"]) == 1 and v6["outstanding"][0]["name"] == "RFC900000555_pend3" and blocked
              and not os.path.exists(os.path.join(tmp, "blocked.xlsx")), v6["banner"])
        dp = write_final_report(ctx, fnd, st, os.path.join(tmp, "draft.xlsx"), "bob", allow_draft=True)
        wb = C.XlsxBook(dp)
        draft_title = " ".join(C.clean(x) for x in wb.rows("Final Daily Report")[0])
        wb.close()
        check("Draft progress report allowed but labelled REVIEW INCOMPLETE (DRAFT), never FINAL",
              BANNER_INCOMPLETE in draft_title and "DRAFT" in draft_title)
        st2 = ReviewStore(sp)                                  # Scenario 7: new session (app restarted)
        st2.sync(ctx, findings_from_ctx(ctx))
        kept = all(st2.records()[k[n]]["status"] in (ST_YES, ST_NO) for n in ("RFC900000555_dev1", "RFC900000555_dev2",
                                                                             "RFC900000555_dev3", "RFC900000555_pend1", "RFC900000555_pend2"))
        st2.decide(k["RFC900000555_pend3"], DEC_NO, "verified on firewall: object = tcp/443", "carol")
        check("Scenario 7: decisions survive a restart; the last item reviewed in a second session by another reviewer",
              kept and st2.records()[k["RFC900000555_pend3"]]["reviewer"] == "carol")
        st2.decide(k["RFC900000555_pend3"], DEC_YES, "re-checked: object also opens tcp/444 - not approved", "carol")
        h = st2.records()[k["RFC900000555_pend3"]]["history"]
        check("Scenario 8: changed decision -> latest YES used, previous NO kept in the history (DECISION CHANGED)",
              st2.records()[k["RFC900000555_pend3"]]["final"] == "YES" and h[-1]["action"] == "DECISION CHANGED"
              and h[-1]["final_before"] == "NO" and h[-1]["final_after"] == "YES" and h[-2]["action"] == "DECISION SAVED")
        fnd2 = findings_from_ctx(ctx)
        v10 = validate(fnd2, st2)
        s = v10["summary"]
        check("Scenario 12: counts reconcile from unique records (dev 3: genuine 2 / FP 1; pending 3: YES 2 / NO 1; final YES 4, "
              "NO 3 = FP + pending NO + 1 compliant; 7 unique from 8 rule rows)",
              v10["ready"] and (s["dev_total"], s["dev_genuine"], s["dev_fp"], s["pend_total"], s["pend_yes"], s["pend_no"],
                                s["final_yes"], s["final_no"], s["outstanding"], s["unique"], s["rows"]) == (3, 2, 1, 3, 2, 1, 4, 3, 0, 7, 8), dict(s))
        fp_ = write_final_report(ctx, fnd2, st2, os.path.join(tmp, "final.xlsx"), "carol")
        wb = C.XlsxBook(fp_)
        names = wb.names()
        main = wb.rows("Final Daily Report")
        summ = wb.rows("Review Summary")
        wb.close()
        hdr_i = next(i for i, r in enumerate(main) if C.clean(r[0]) == "S.No")
        hdr = [C.clean(x) for x in main[hdr_i]]
        data = [dict(zip(hdr, [C.clean(x) for x in r])) for r in main[hdr_i + 1:] if C.clean(r[0])]
        rowd = dict((d_["Rule Name"], d_) for d_ in data)
        check("Scenario 10: FINAL report generated - sheets Final Daily Report (first), PIR Deviations Review, Pending Review Details, "
              "Review Summary; title says FINAL DAILY REPORT", names[:4] == ["Final Daily Report", "PIR Deviations Review",
                                                                               "Pending Review Details", "Review Summary"]
              and "FINAL DAILY REPORT" in " ".join(C.clean(x) for x in main[0]) and "INCOMPLETE" not in " ".join(C.clean(x) for x in main[0]), names)
        check("Scenario 13: export holds the latest saved decisions (pend3 = YES after the change; FP shown as corrected to NO)",
              rowd["RFC900000555_pend3"]["Final PIR Result"] == "YES" and rowd["RFC900000555_dev2"]["Final PIR Result"] == "NO"
              and rowd["RFC900000555_dev2"]["Final Classification"] == CLS_FP and rowd["RFC900000555_dev2"]["Original PIR Result"] == "YES"
              and rowd["RFC900000555_dev1"]["Final Classification"] == CLS_GENUINE and rowd["RFC900000555_pend2"]["Final Classification"] == CLS_PEND_NO)
        check("Final report: no duplicate rows (7 unique rows, duplicate shown as Occurrences = 2), required columns present",
              len(data) == 7 and rowd["RFC900000555_dev1"]["Occurrences"] == "2" and set(FINAL_COLUMNS) <= set(hdr))
        flat = dict((C.clean(r[0]), C.clean(r[1])) for r in summ if len(r) > 1)
        check("Review Summary sheet matches the reconciled counts", flat.get("Total final PIR YES") == "4"
              and flat.get("False positives corrected from YES to NO") == "1" and flat.get("Outstanding unreviewed items") == "0")
        check("Scenario 14: original automated PIR results and WHY evidence unchanged after all manual corrections",
              all((ctx.verdicts[r.uid].status, ctx.verdicts[r.uid].detail) == orig_status[r.uid] for r in ctx.rules))
        dp2 = write_existing_format_daily(ctx, fnd2, st2, os.path.join(tmp, "daily_final.xlsx"))
        wb = C.XlsxBook(dp2)
        tabs = [n for n in wb.names() if n != "Summary"]
        drows = []
        for tn in tabs:
            rr = wb.rows(tn)
            drows = drows + (rr if not drows else rr[1:])
        wb.close()
        dh = [C.clean(x) for x in drows[0]]
        dd = dict((C.clean(r[dh.index("Name")]).strip(), C.clean(r[dh.index("PIR ISSUE")]).strip()) for r in drows[1:]
                  if len(r) > dh.index("PIR ISSUE"))
        check("Existing Daily Report layout kept (write_daily), PIR ISSUE = final result (FP -> NO, pending3 -> YES); audit verdicts untouched",
              dd.get("RFC900000555_dev2") == "NO" and dd.get("RFC900000555_pend3") == "YES" and dd.get("RFC900000555_ok") == "NO"
              and all(ctx.verdicts[r.uid].status == orig_status[r.uid][0] for r in ctx.rules), (tabs, len(drows), dd))
        # FINAL submission package: every report regenerated from the final results
        try:
            export_submission_package(ctx, fnd2[:], ReviewStore(None), os.path.join(tmp, "nosub"))
            sub_blocked = False
        except ReviewError:
            sub_blocked = True
        st_inc = ReviewStore(None)
        st_inc.sync(ctx, fnd2)
        try:
            export_submission_package(ctx, fnd2, st_inc, os.path.join(tmp, "nosub2"))
            sub_blocked2 = False
        except ReviewError:
            sub_blocked2 = True
        check("Submission package refused while the review is incomplete (no folder created)",
              sub_blocked and sub_blocked2 and not os.path.exists(os.path.join(tmp, "nosub2")))
        sub = export_submission_package(ctx, fnd2, st2, os.path.join(tmp, "PolicyPulse_FINAL_Submission"), "carol")
        names_ = sorted(os.path.basename(p) for p in sub["files"])
        want_ = ["Compliance_Audit_Report_FINAL_", "Daily_Consolidated_FINAL_", "Management_Report_FINAL_", "PolicyPulse_FINAL_Daily_Report_",
                 "PolicyPulse_Summary_FINAL_", "RFC_Audit_Report_FINAL_"]
        check("Submission package: Daily Consolidated, Final Daily Report, RFC Audit Report, Compliance (xlsx+html), HTML summary, "
              "management PDF + manifest - all generated", all(any(n.startswith(w) for n in names_) for w in want_) and not sub["failed"]
              and len([n for n in names_ if n.startswith("Compliance_Audit_Report_FINAL_")]) == 2, (names_, sub["failed"]))
        man = open(sub["manifest"], encoding="utf-8").read()
        check("Manifest: final counts + SHA-256 of every file (checksums match the files)",
              "PIR YES 4 | PIR NO 3" in man and all(_sha256(p) in man for p in sub["files"]))
        ap = [p for p in sub["files"] if os.path.basename(p).startswith("RFC_Audit_Report_FINAL_")][0]
        wb = C.XlsxBook(ap)
        found = {}
        for sn in wb.names():
            rows_ = wb.rows(sn)
            for hi_, hr in enumerate(rows_[:6]):
                hc = [C.clean(x).strip() for x in hr]
                if "Tool verdict (before review)" in hc and "Rule" in " ".join(hc):
                    ni = next(i for i, h in enumerate(hc) if h in ("Rule name", "Rule Name", "Rule"))
                    pi = hc.index("PIR ISSUE") if "PIR ISSUE" in hc else None
                    ti = hc.index("Tool verdict (before review)")
                    ri = hc.index("Override reason") if "Override reason" in hc else None
                    for rr in rows_[hi_ + 1:]:
                        if len(rr) > ti and C.clean(rr[ni]).strip():
                            found[C.clean(rr[ni]).strip()] = (C.clean(rr[pi]).strip() if pi is not None else "", C.clean(rr[ti]).strip(),
                                                               C.clean(rr[ri]).strip() if ri is not None else "")
        wb.close()
        check("RFC Audit Report FINAL: PIR = final result, 'Tool verdict (before review)' = automated, manual decision as the review reason",
              found.get("RFC900000555_dev2", ("",))[0] == "NO" and found.get("RFC900000555_dev2", ("", ""))[1] == "YES"
              and "Manual review: False Positive" in found.get("RFC900000555_dev2", ("", "", ""))[2]
              and found.get("RFC900000555_pend3", ("",))[0] == "YES" and found.get("RFC900000555_pend3", ("", ""))[1] == "REVIEW", found)
        hp = [p for p in sub["files"] if os.path.basename(p).startswith("PolicyPulse_Summary_FINAL_")][0]
        check("HTML summary FINAL generated from final results (no REVIEW left in the final verdicts)",
              os.path.getsize(hp) > 500 and all(build_final_ctx(ctx, fnd2, st2).verdicts[r.uid].status != "REVIEW" for r in ctx.rules))
        sub2 = export_submission_package(ctx, fnd2, st2, os.path.join(tmp, "PolicyPulse_FINAL_Submission"), "carol")
        check("A second export never overwrites the first package (new folder with a suffix)",
              sub2["folder"].endswith("_2") and os.path.isfile(sub["manifest"]))
        check("Original audit still unchanged after building every final report",
              all((ctx.verdicts[r.uid].status, ctx.verdicts[r.uid].detail) == orig_status[r.uid] for r in ctx.rules)
              and all(ctx.verdicts[r.uid].override is None for r in ctx.rules))
        fm = final_map(fnd2, st2)
        check("final_map gives the Final PIR per rule row (both duplicate rows of dev1 = YES; compliant = NO)",
              sorted(fm[u] for u in by["RFC900000555_dev1"]["uids"]) == ["YES", "YES"] and fm[by["RFC900000555_ok"]["uids"][0]] == "NO")
        # re-run with a changed automated result -> old decision not reused
        rules_b = [dict(x) for x in rules]
        ctx_b = _build_audit(C, tmp, "a2", rules_b, [(1, "10.1.1.10", "10.2.2.20", "443, 9443", "TCP")])
        ctx_b.report_date = ctx.report_date
        fb = findings_from_ctx(ctx_b)
        st3 = ReviewStore(sp)
        st3.sync(ctx_b, fb)
        rec_fp = st3.records()[k["RFC900000555_dev2"]]
        check("Re-run changes a finding's automated result (now NO): old decision not reused, record inactive, history kept",
              not rec_fp.get("active") and rec_fp["final"] == "NO" and rec_fp["history"])
        raw = json.load(open(sp, encoding="utf-8"))
        check("Review store persisted as JSON with the original result next to every decision",
              all("original" in r_ and "history" in r_ for r_ in raw["sessions"][session_id(ctx)]["records"].values()))
    finally:
        C.SERVICE_CATALOG_DIR = prev_cat
        shutil.rmtree(tmp, ignore_errors=True)
    failed = [l for l, ok in results if not ok]
    print("MANUAL REVIEW SELFTEST %s (%d checks, %d failed)" % ("PASSED" if not failed else "FAILED", len(results), len(failed)))
    return not failed


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "selftest":
        sys.exit(0 if run_selftest() else 1)
    print("usage: python fwaudit_review.py selftest")
