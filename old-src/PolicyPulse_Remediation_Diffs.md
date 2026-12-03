# PolicyPulse — final engineering remediation: exact code changes

Unified diffs of every file changed for the four upgrades (before → after). `-` lines were removed, `+` lines were added. Files not listed were not changed.


| File | Status | Lines |
|---|---|---|
| `fwaudit_algosec.py` | changed | +632 / -117 |
| `fwaudit_mock.py` | changed | +167 / -5 |
| `fwaudit_233.py` | changed | +202 / -53 |
| `fwaudit_ops.py` | changed | +37 / -1 |
| `fwaudit_tightening.py` | changed | +3 / -0 |
| `fwaudit_auto.py` | unchanged | +0 / -0 |
| `fwaudit_intel.py` | unchanged | +0 / -0 |
| `fwaudit_analysis.py` | unchanged | +0 / -0 |


## fwaudit_algosec.py  (+632 / -117 lines)

```diff
--- a/fwaudit_algosec.py
+++ b/fwaudit_algosec.py
@@ -40,4 +40,5 @@
 import getpass
 import glob
+import hashlib
 import importlib.util
 import json
@@ -123,4 +124,7 @@
     "low_hit_threshold": 10,              # rules with fewer hits are 'low-hit'
     "fireflow_modify_template": "145: Rule Modification Request",
+    # rule paging request parameters - unknown for the real server; verify with the API schema dump at the Bank
+    "rules_paging": {"mode": "auto", "page_param": "", "size_param": "", "first_page": None, "offset_param": "", "count_param": ""},
+    "probe_max_age_hours": 24,          # an older API probe never stops a new session from trying an endpoint
     "endpoints": {},
 }
@@ -136,5 +140,34 @@
 
 def _redact(url):
-    return re.sub(r"(session=)[^&]+", r"\1***", url)
+    """URL for messages/logs: credentials in the authority removed and every query value masked
+    (parameter names are kept for troubleshooting; values such as device names, dates or session ids are not)."""
+    u = re.sub(r"(?i)^([a-z][a-z0-9+.-]*://)[^/@\s]*@", r"\1***@", str(url or ""))
+    if "?" in u:
+        base, q = u.split("?", 1)
+        q = re.sub(r"([^&=]+)=[^&]*", r"\1=***", q)
+        u = base + "?" + q
+    return u
+
+
+_SECRET_PATTERNS = [
+    (re.compile(r"(?i)\b(authorization|proxy-authorization)\s*[:=]\s*(basic|bearer|digest|negotiate|ntlm)?\s*[^\s,;]+"), r"\1: ***"),
+    (re.compile(r"(?i)\b(basic|bearer|digest)\s+[A-Za-z0-9._~+/=-]{6,}"), r"\1 ***"),
+    (re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*"), "***"),                       # JWT
+    (re.compile(r"(?i)([a-z][a-z0-9+.-]*://)[^/@\s:]+:[^/@\s]*@"), r"\1***@"),                                # user:pass@host
+    (re.compile(r"(?i)\b(phpsessid|jsessionid|sessionid|session_id|session|sid|token|access_token|refresh_token|api[_-]?key|"
+                r"apikey|secret|password|passwd|pwd|pass|cookie|set-cookie|csrf[_-]?token|x-auth-token)\b(\s*[=:]\s*|\"\s*:\s*\")"
+                r"[^\s;&,\"']+"), r"\1=***"),
+    (re.compile(r"(?i)\b(user(name)?|login|uid|account)\s*[=:]\s*([^\s;&,\"']+)(?=[\s;&,\"']+(password|passwd|pwd|pass)\b)"), r"\1=***"),
+    (re.compile(r"(?<![A-Za-z0-9])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9])"), "***"),                          # long encoded blobs
+]
+
+
+def redact_secrets(text):
+    """Remove credentials, session values, tokens and encoded secrets from any text (logs, events, dialogs)."""
+    t = str(text or "")
+    t = re.sub(r"(?i)\bhttps?://[^\s\"'<>]+", lambda m: _redact(m.group(0)), t)
+    for rx, rep in _SECRET_PATTERNS:
+        t = rx.sub(rep, t)
+    return t
 
 
@@ -153,4 +186,30 @@
     txt = str(raw or "")
     title = ""
+    st = txt.strip()
+    if st[:1] in ("{", "["):                      # JSON error body: keep only the human-readable message fields
+        try:
+            obj = json.loads(st)
+            msgs = []
+
+            def pick(o, depth=0):
+                if depth > 4:
+                    return
+                if isinstance(o, dict):
+                    for k in ("message", "error", "errorMessage", "error_description", "description", "detail", "reason", "title"):
+                        if isinstance(o.get(k), str) and o[k].strip():
+                            msgs.append(o[k].strip())
+                        elif isinstance(o.get(k), (dict, list)):
+                            pick(o[k], depth + 1)
+                    for k in ("errors", "messages"):
+                        if isinstance(o.get(k), list):
+                            for x in o[k][:3]:
+                                pick(x if isinstance(x, dict) else {"message": str(x)}, depth + 1)
+                elif isinstance(o, list):
+                    for x in o[:3]:
+                        pick(x, depth + 1)
+            pick(obj)
+            txt = "; ".join(dict.fromkeys(msgs)) or "(error body without a message field)"
+        except ValueError:
+            pass
     if re.search(r"<\s*(html|head|body|title|h1|p|pre|div|br)\b", txt, re.I):
         m = re.search(r"<title[^>]*>(.*?)</title>", txt, re.I | re.S)
@@ -174,6 +233,5 @@
             keep.append(ln.strip())
     out = " ".join(keep)
-    out = re.sub(r"(?i)(phpsessid|jsessionid|session(id)?|token|access_token|auth|password|cookie)\s*[=:]\s*[^\s;&,\"']+", r"\1=***", out)
-    out = re.sub(r"(?i)bearer\s+[A-Za-z0-9._\-]+", "Bearer ***", out)
+    out = redact_secrets(out)
     out = re.sub(r"<[^>]*$", "", out)                  # dangling tag fragment
     out = re.sub(r"\s+", " ", out).strip()
@@ -184,4 +242,14 @@
         out = (cut if len(cut) > limit * 0.6 else out[:limit]).rstrip(" ,;:-") + " …"
     return out or "(no details)"
+
+
+# Rule paging request parameters. Unknown for the real server until checked with the schema dump:
+# leave empty to accept only parameters the server itself proves by echoing them (see AlgoSecClient.rules).
+RULES_PAGING_DEFAULTS = {"mode": "auto", "page_param": "", "size_param": "", "first_page": None, "offset_param": "", "count_param": ""}
+
+
+def _page_fingerprint(rules):
+    ids = [str(x.get("ruleId", x.get("rule_id", x.get("ruleNum", "")))) if isinstance(x, dict) else str(x) for x in rules]
+    return hashlib.sha256("\n".join(ids).encode("utf-8", "replace")).hexdigest() if ids else "empty"
 
 
@@ -252,4 +320,7 @@
             self.ctx = None
         self.calls = 0
+        self.rules_paging = {}
+        self.last_rules_info = None
+        self.export_denied = ""          # set when exportChanges answered 403 in THIS session
 
     # -- low level ---------------------------------------------------------
@@ -501,50 +572,125 @@
 
     def rules(self, entity, progress=None):
-        """All rules of one firewall. The first request is the documented one (no paging parameters).
-        Further pages are requested ONLY if the server's own answer advertises paging
-        (page-based: totalPages/pageNumber|page/pageSize|size; offset-based: offset/total[/count]),
-        using the parameter names the server reported. The rule count is checked against
-        totalElements/total so no rule is silently dropped."""
+        """All rules of one firewall, with a completeness check.
+
+        The first request is the documented one (no paging parameters). Whether the real
+        /afa/api/v1/rules endpoint pages - and with which REQUEST parameters - is NOT documented
+        for this installation, so nothing is guessed:
+          * further pages are requested only if the answer advertises paging (totalPages > 1, or
+            offset + total), and only with a request parameter that is either configured
+            (algosec.rules_paging) or proven, i.e. the server echoes the requested page/offset
+            back in the same field of every following answer;
+          * each page is validated: echoed number, not empty, not a repeat of an earlier page,
+            no duplicate rule ids across pages, final count == totalElements/total;
+          * any failure raises AlgoSecError - an incomplete rulebase is never returned as complete.
+        self.last_rules_info records how completeness was established ('verified' or not)."""
         log = progress or self.log
+        cfg = dict(RULES_PAGING_DEFAULTS)
+        cfg.update(getattr(self, "rules_paging", None) or {})
         q = {"entity": entity, "entityType": "FIREWALL"}
         r = self._request("rules", query=q)
-        out = []
-        self._collect_rules(r, out)
+        if not isinstance(r, (list, dict)):
+            raise AlgoSecError("%s: unexpected rules answer (%s, not a JSON list or object)." % (entity, type(r).__name__))
+        if isinstance(r, dict) and not any(k in r for k in ("rules", "content", "ruleId", "ruleNum")):
+            raise AlgoSecError("%s: unexpected rules answer structure (fields: %s)." % (
+                entity, ", ".join(sorted(set(_mask_key(k) for k in r)))[:160] or "none"))
+        out, seen_pages = [], []
+        n0 = self._collect_rules(r, out)
+        seen_pages.append(_page_fingerprint(out))
         meta = r if isinstance(r, dict) else {}
         expected = _int_or_none(meta.get("totalElements", meta.get("total")))
         pages = _int_or_none(meta.get("totalPages"))
+        info = {"entity": entity, "paged": False, "pages_reported": pages, "pages_received": 1, "expected": expected,
+                "received": 0, "verified": False, "status": "", "notes": []}
+        more = (pages or 1) > 1 or (expected is not None and n0 < expected)
+        if more and str(cfg.get("mode")).lower() == "off":
+            raise AlgoSecError("%s: AlgoSec reports more rules than one answer holds (%s), but rule paging is switched off "
+                               "(algosec.rules_paging.mode = off). The rulebase would be incomplete." % (
+                                   entity, ("%d pages" % pages) if pages else ("%d of %d rules" % (n0, expected))))
+
+        def take(rr, label):
+            if not isinstance(rr, (list, dict)):
+                raise AlgoSecError("%s: unexpected answer for %s." % (entity, label))
+            a = len(out)
+            got = self._collect_rules(rr, out)
+            if not got:
+                raise AlgoSecError("%s: %s came back empty - the rule list would be incomplete (%d rules so far)." % (entity, label, len(out)))
+            fp = _page_fingerprint(out[a:])
+            if fp in seen_pages:
+                raise AlgoSecError("%s: %s repeated an earlier page - the server did not honour the paging parameter; "
+                                   "rule list would contain duplicates." % (entity, label))
+            seen_pages.append(fp)
+            info["pages_received"] += 1
+            return got
+
         if pages and pages > 1:
-            pkey = "pageNumber" if "pageNumber" in meta else ("page" if "page" in meta else ("currPageNumber" if "currPageNumber" in meta else "pageNumber"))
-            if pkey == "currPageNumber":
-                pkey = "pageNumber"
-            skey = "pageSize" if "pageSize" in meta else ("size" if "size" in meta else None)
-            start = _int_or_none(meta.get(pkey, meta.get("currPageNumber"))) or 0
-            for p in range(start + 1, start + pages):
-                qq = dict(q, **{pkey: p})
-                if skey and meta.get(skey):
-                    qq[skey] = meta[skey]
-                got = self._collect_rules(self._request("rules", query=qq), out)
-                if p % 5 == 0 or p == start + pages - 1:
-                    log("%s: rules page %d/%d (%d rules so far)" % (entity, p - start + 1, pages, len(out)))
-                if not got:
-                    break
-        elif "offset" in meta and expected is not None and len(out) < expected:
-            ckey = "count" if "count" in meta else ("limit" if "limit" in meta else None)
+            info["paged"] = True
+            echo = next((f for f in ("pageNumber", "page", "currPageNumber") if f in meta), None)
+            param = cfg.get("page_param") or (echo if echo in ("pageNumber", "page") else "")
+            if not param:
+                raise AlgoSecError("%s: AlgoSec answered page 1 of %d but did not say which request parameter selects a page "
+                                   "(no pageNumber/page field). Set algosec.rules_paging.page_param after checking the API "
+                                   "schema dump - PolicyPulse does not guess." % (entity, pages))
+            size_param = cfg.get("size_param") or next((f for f in ("pageSize", "size") if f in meta), "")
+            size_val = meta.get(size_param) if size_param in meta else None
+            cur = _int_or_none(meta.get(echo)) if echo else None
+            if cur is None:
+                cur = _int_or_none(cfg.get("first_page"))
+            if cur is None:
+                raise AlgoSecError("%s: cannot tell whether AlgoSec numbers pages from 0 or 1 (no page number in the answer). "
+                                   "Set algosec.rules_paging.first_page." % entity)
+            for i in range(1, pages):
+                want = cur + i
+                qq = dict(q, **{param: want})
+                if size_param and size_val:
+                    qq[size_param] = size_val
+                rr = self._request("rules", query=qq)
+                if isinstance(rr, dict) and echo and echo in rr and _int_or_none(rr.get(echo)) != want:
+                    raise AlgoSecError("%s: asked for rules page %d but AlgoSec answered page %s - the paging parameter '%s' is "
+                                       "not honoured." % (entity, want, rr.get(echo), param))
+                take(rr, "rules page %d/%d" % (i + 1, pages))
+                if (i + 1) % 5 == 0 or i == pages - 1:
+                    log("%s: rules page %d/%d (%d rules so far)" % (entity, i + 1, pages, len(out)))
+        elif "offset" in meta and expected is not None and n0 < expected:
+            info["paged"] = True
+            oparam = cfg.get("offset_param") or "offset"           # 'offset' is echoed in every answer (validated below)
+            cparam = cfg.get("count_param") or next((f for f in ("count", "limit") if f in meta), "")
             while len(out) < expected:
-                qq = dict(q, offset=len(out))
-                if ckey and meta.get(ckey):
-                    qq[ckey] = meta[ckey]
-                got = self._collect_rules(self._request("rules", query=qq), out)
-                if not got:
-                    break
-                if len(out) % 10000 < got:
+                want = len(out)
+                qq = dict(q, **{oparam: want})
+                if cparam and meta.get(cparam):
+                    qq[cparam] = meta[cparam]
+                rr = self._request("rules", query=qq)
+                if isinstance(rr, dict) and "offset" in rr and _int_or_none(rr.get("offset")) != want:
+                    raise AlgoSecError("%s: asked for rules from offset %d but AlgoSec answered offset %s - the offset parameter "
+                                       "is not honoured." % (entity, want, rr.get("offset")))
+                take(rr, "rules from offset %d" % want)
+                if info["pages_received"] % 10 == 0:
                     log("%s: rules %d/%d" % (entity, len(out), expected))
+        elif "offset" in meta and expected is None:
+            info["notes"].append("offset paging fields present but no total - completeness not verifiable")
+        info["received"] = len(out)
         if expected is not None and len(out) != expected:
-            raise AlgoSecError("%s: rule list incomplete - AlgoSec reported %d rule(s) but %d were received "
-                               "(paging did not return every page)." % (entity, expected, len(out)))
-        ids = [str(x.get("ruleId", x.get("rule_id", ""))) for x in out if isinstance(x, dict)]
-        dup = len(ids) - len(set(i for i in ids if i)) - ids.count("")
-        if dup > 0:
-            log("%s: WARNING %d duplicate rule id(s) across pages." % (entity, dup))
+            raise AlgoSecError("%s: rule list incomplete - AlgoSec reported %d rule(s) but %d were received." % (entity, expected, len(out)))
+        seen, dups = set(), []
+        for x in out:
+            rid = str(x.get("ruleId", x.get("rule_id", ""))) if isinstance(x, dict) else ""
+            if rid and rid in seen:
+                dups.append(rid)
+            seen.add(rid)
+        if dups and info["paged"]:
+            raise AlgoSecError("%s: %d duplicate rule id(s) across pages (first: %s) - the pages overlap, so the rule list is "
+                               "not reliable." % (entity, len(dups), dups[0]))
+        if dups:
+            info["notes"].append("%d duplicate rule id(s) in the AlgoSec answer" % len(dups))
+            log("%s: WARNING %d duplicate rule id(s) in the answer." % (entity, len(dups)))
+        if expected is not None:
+            info["verified"] = True
+            info["status"] = "complete - %d rule(s) verified against the AlgoSec total" % expected
+        elif info["paged"]:
+            info["status"] = "all %d page(s) received - AlgoSec sent no rule total, count not verifiable" % info["pages_received"]
+        else:
+            info["status"] = "single answer - AlgoSec sent no rule total, completeness not verifiable"
+        self.last_rules_info = info
         return out
 
@@ -856,7 +1002,9 @@
 
 def client_from_settings(s, log=None, allow_http=False):
-    return AlgoSecClient(s["base_url"], verify_tls=bool(s.get("verify_tls", True)), ca_file=s.get("ca_file") or "",
-                         timeout=s.get("timeout") or 120, endpoints=s.get("endpoints") or {},
-                         allow_http=allow_http, log=log)
+    cl = AlgoSecClient(s["base_url"], verify_tls=bool(s.get("verify_tls", True)), ca_file=s.get("ca_file") or "",
+                       timeout=s.get("timeout") or 120, endpoints=s.get("endpoints") or {},
+                       allow_http=allow_http, log=log)
+    cl.rules_paging = dict(s.get("rules_paging") or {})
+    return cl
 
 
@@ -977,5 +1125,7 @@
     t0 = time.time()
     raw_rules = client.rules(dev["display"], progress=log)
+    rinfo = dict(getattr(client, "last_rules_info", None) or {"status": "unknown", "verified": False, "notes": []})
     rules = [norm_rule(r) for r in raw_rules]
+    del raw_rules
     objs = client.network_objects(dev["display"])
     try:
@@ -985,4 +1135,7 @@
         svcs = {}
     hits, unused, warnings = {}, {}, []
+    if not rinfo.get("verified"):
+        warnings.append("rule count not verifiable: %s" % rinfo.get("status", "unknown"))
+    warnings.extend(rinfo.get("notes") or [])
     if s.get("fetch_hits", True):
         try:
@@ -1009,4 +1162,6 @@
         "unused": unused,
         "warnings": warnings,
+        "rules_completeness": {"verified": bool(rinfo.get("verified")), "status": rinfo.get("status", "unknown"),
+                               "pages": rinfo.get("pages_received"), "expected": rinfo.get("expected")},
         "connector": CONNECTOR_VERSION,
     }
@@ -1080,7 +1235,8 @@
 
 
-def write_change_report(old, new, diff, path, when_old, when_new):
+def write_change_report(old, new, diff, path, when_old, when_new, meta=None):
     """AlgoSec 'Changes Summary' compatible workbook (RULES sheet, PA layout)
-    so the core PIR audit can read it unchanged."""
+    so the core PIR audit can read it unchanged. meta: extra label/value rows for the
+    GENERAL sheet (requested period, compared dates, comparison method, warning)."""
     C = core()
     H = list(C.CONFIG["layout_headers"]["PA"])
@@ -1095,4 +1251,7 @@
     gen.put(4, 1, "Compared snapshots")
     gen.put(4, 2, "%s -> %s" % (old["fetched_at"], new["fetched_at"]))
+    for i, (k, v) in enumerate((meta or {}).items(), 5):
+        gen.put(i, 1, k)
+        gen.put(i, 2, v, C.sty(bold=True, color="9C0006", fill="FFC7CE") if (k == "Warning" and v not in ("", "-")) else None)
     ws = bk.sheet("RULES")
     for ci, h in enumerate(H, 1):
@@ -1662,16 +1821,36 @@
 
 
-def _export_unavailable_by_probe(root):
-    """Reason text if the latest saved API probe found exportChanges unavailable, else ''."""
-    probes = sorted(glob.glob(os.path.join(root, "algosec_api_probe_*.json")))
-    if not probes:
-        return ""
-    try:
-        with open(probes[-1], "r", encoding="utf-8") as f:
-            ec = ((json.load(f).get("checks") or {}).get("export_changes")) or {}
-    except (OSError, ValueError):
-        return ""
-    if ec and not ec.get("ok"):
-        return "API probe %s: %s" % (os.path.basename(probes[-1])[18:33], clean_error_text(ec.get("error") or "not available", 80))
+def fingerprint_id(text):
+    """Non-reversible id (server URL, account name) - stored instead of the value itself."""
+    return hashlib.sha256(("policypulse|" + str(text or "").strip().lower()).encode("utf-8")).hexdigest()[:16]
+
+
+def _export_unavailable_by_probe(root, client=None, max_age_hours=24, now=None):
+    """Reason text if a RECENT saved API probe for the SAME server and account found exportChanges denied
+    (HTTP 403/404), else ''. Stale, other-server/account, legacy (no id/time) and malformed probe files are
+    ignored, so a new session or account always gets to try the endpoint itself."""
+    now = now or datetime.datetime.now()
+    want_srv = fingerprint_id(client.base) if client is not None else None
+    want_acc = fingerprint_id(client.username) if client is not None else None
+    for p in sorted(glob.glob(os.path.join(root, "algosec_api_probe_*.json")), reverse=True):
+        try:
+            with open(p, "r", encoding="utf-8") as f:
+                d = json.load(f)
+            at = datetime.datetime.strptime(str(d.get("probed_at", ""))[:19], "%Y-%m-%dT%H:%M:%S")
+        except (OSError, ValueError, AttributeError, TypeError):
+            continue                                   # malformed or legacy probe file: not trusted
+        if not (datetime.timedelta(0) <= now - at <= datetime.timedelta(hours=float(max_age_hours))):
+            continue                                   # stale (or clock in the future): not current permissions
+        if client is not None and (d.get("server_id") != want_srv or d.get("account_id") != want_acc):
+            continue                                   # different server or account
+        ec = (d.get("checks") or {}).get("export_changes") if isinstance(d.get("checks"), dict) else None
+        if not isinstance(ec, dict):
+            continue
+        if ec.get("ok"):
+            return ""
+        err = str(ec.get("error") or "")
+        if re.search(r"HTTP 40[34]", err):
+            return "API probe of %s (same server and account): %s" % (at.strftime("%Y-%m-%d %H:%M"), clean_error_text(err, 80))
+        return ""                                      # failed for another reason (timeout ...): try live
     return ""
 
@@ -1681,4 +1860,16 @@
     snaps = [p for p in snaps if os.path.isfile(p)]
     return (snaps[-2], snaps[-1]) if len(snaps) >= 2 else (None, None)
+
+
+def _snap_tag(path):
+    return os.path.basename(os.path.dirname(path)) if path else ""
+
+
+class OutOfRange(AlgoSecError):
+    """Stored snapshots for the requested period are missing; another pair exists (needs operator confirmation)."""
+
+    def __init__(self, msg, candidate):
+        AlgoSecError.__init__(self, msg)
+        self.candidate = candidate
 
 
@@ -1692,11 +1883,21 @@
 
 
+COMPARISON_LABELS = {"algosec": "AlgoSec Changes Summary report",
+                     "exact": "EXACT DATES - snapshots of the day before and the last day of the requested period",
+                     "period": "REQUESTED PERIOD - closest stored snapshots bounding the period (dates shown)",
+                     "out_of_range": "OUT-OF-RANGE FALLBACK - snapshots outside the requested period (operator confirmed)"}
+
+
 def extract_changes(client, s, devices, date_from, date_to, per_day=True, source="algosec",
-                    base_dir=None, progress=None):
+                    base_dir=None, progress=None, allow_out_of_range=False):
     """Changes for the chosen firewalls and dates, written as Changes Summary
     workbooks in one folder (ready for the PIR audit).
-    source='algosec'  : AlgoSec's own report via exportChanges (admin API)
-    source='snapshots': compare this tool's stored snapshots (works for any user,
-                        only for days that were synced)."""
+    source='algosec'  : AlgoSec's own report via exportChanges (admin API); a 403/404 (now, earlier in
+                        this session, or in a recent probe of the same server/account) falls back to snapshots
+    source='snapshots': compare this tool's stored snapshots (works for any user, only for days that were synced)
+    Snapshot comparisons never silently leave the requested period: when no stored snapshots bound it,
+    the latest available pair is only RETURNED as a candidate (result['out_of_range'], 'needs_confirmation');
+    it is used only when the caller passes allow_out_of_range=True after the operator confirmed it, and is
+    then labelled OUT-OF-RANGE FALLBACK with the real dates in the file name, the report and the index."""
     C = core()
     log = progress or (client.log if client else (lambda m: None))
@@ -1710,8 +1911,12 @@
     periods = [(d, d) for d in days] if per_day else [(a, b)]
     tz = s.get("time_zone") or "Asia/Kolkata"
-    files, errors = [], []
-    # exportChanges is admin-only on AlgoSec. If the last API probe already found it unavailable, or it
-    # answers 403/404 now, fall back to this tool's stored snapshots instead of failing.
-    fb = {"reason": _export_unavailable_by_probe(root) if source == "algosec" else "", "logged": False, "lock": threading.Lock()}
+    files, errors, oor = [], [], []
+    # exportChanges is admin-only on AlgoSec. Prefer this session's own result, then a recent probe of the same
+    # server/account; otherwise try it. A real 403/404 switches to the read-only snapshot fallback.
+    first_reason = ""
+    if source == "algosec" and client is not None:
+        first_reason = getattr(client, "export_denied", "") or _export_unavailable_by_probe(
+            root, client, float(s.get("probe_max_age_hours") or 24))
+    fb = {"reason": first_reason, "logged": False, "lock": threading.Lock()}
 
     def _fallback(reason):
@@ -1719,4 +1924,6 @@
             if not fb["reason"]:
                 fb["reason"] = reason
+            if client is not None and reason.startswith("HTTP 403"):
+                client.export_denied = reason
             if not fb["logged"]:
                 fb["logged"] = True
@@ -1726,17 +1933,20 @@
         old_p = _snapshot_before(root, dev["display"], str(p0), inclusive=False)
         new_p = _snapshot_before(root, dev["display"], str(p1), inclusive=True)
-        how = "dates"
-        if not old_p or not new_p or old_p == new_p:
-            if source == "algosec":          # fallback: latest saved snapshot vs the previous saved one
-                old_p, new_p = _latest_two_snapshots(root, dev["display"])
-                how = "latest"
-            if not old_p or not new_p or old_p == new_p:
-                raise AlgoSecError("no stored snapshots before %s and on/before %s - sync on those days first" % (p0, p1))
-        return old_p, new_p, how
+        if old_p and new_p and old_p != new_p:
+            exact = _snap_tag(old_p) == str(p0 - datetime.timedelta(days=1)) and _snap_tag(new_p) == str(p1)
+            return old_p, new_p, "exact" if exact else "period"
+        c_old, c_new = _latest_two_snapshots(root, dev["display"])
+        if not c_old:
+            raise AlgoSecError("no stored snapshots before %s and on/before %s - sync on those days first" % (p0, p1))
+        cand = (_snap_tag(c_old), _snap_tag(c_new))
+        if not allow_out_of_range:
+            raise OutOfRange("no stored snapshots bound the requested period %s..%s; the latest stored pair is %s -> %s "
+                             "(outside the requested period) - needs operator confirmation" % (p0, p1, cand[0], cand[1]), cand)
+        return c_old, c_new, "out_of_range"
 
     def one(dev, p0, p1):
         base_name = "%s_-_Changes_Summary_Report_%s_-_%s" % (safe_name(dev["display"]), p0.strftime("%b_%d_%Y"), p1.strftime("%b_%d_%Y"))
         rec = {"device": dev["display"], "tree": dev["tree"], "from": str(p0), "to": str(p1), "method": "", "path": "",
-               "rule_changes": "", "note": ""}
+               "rule_changes": "", "note": "", "comparison": "", "compared_from": "", "compared_to": ""}
         use_snapshots = source != "algosec"
         if source == "algosec" and not fb["reason"]:
@@ -1746,5 +1956,5 @@
                 with open(path, "wb") as f:
                     f.write(raw)
-                rec.update(method="AlgoSec report", path=path)
+                rec.update(method=COMPARISON_LABELS["algosec"], path=path, comparison="algosec", compared_from=str(p0), compared_to=str(p1))
             except AuthError as e:
                 if "HTTP 403" not in str(e):
@@ -1762,5 +1972,5 @@
             use_snapshots = True
         if use_snapshots:
-            old_p, new_p, how = snapshot_pair(dev, p0, p1)
+            old_p, new_p, kind = snapshot_pair(dev, p0, p1)
             with open(old_p, "r", encoding="utf-8") as f:
                 old = json.load(f)
@@ -1770,14 +1980,25 @@
             d_old = datetime.datetime.strptime(old["fetched_at"][:19], "%Y-%m-%d %H:%M:%S")
             d_new = datetime.datetime.strptime(new["fetched_at"][:19], "%Y-%m-%d %H:%M:%S")
+            t_old, t_new = _snap_tag(old_p), _snap_tag(new_p)
+            if kind == "out_of_range":       # file named by the dates actually compared, never by the requested ones
+                ao, an = datetime.datetime.strptime(t_old, "%Y-%m-%d"), datetime.datetime.strptime(t_new, "%Y-%m-%d")
+                base_name = "%s_-_Changes_Summary_Report_%s_-_%s" % (safe_name(dev["display"]), ao.strftime("%b_%d_%Y"), an.strftime("%b_%d_%Y"))
+            method = "Snapshot compare %s -> %s | %s | requested %s..%s" % (t_old, t_new, COMPARISON_LABELS[kind], p0, p1)
+            if source == "algosec":
+                method += " | FALLBACK: exportChanges restricted"
+            warn = ("WARNING: compared snapshots %s -> %s lie OUTSIDE the requested period %s..%s (operator confirmed)."
+                    % (t_old, t_new, p0, p1)) if kind == "out_of_range" else ""
             path = os.path.join(folder, base_name + ".xlsx")
-            write_change_report(old, new, diff, path, d_old, d_new)
-            method = "Snapshot compare (%s -> %s)" % (old["fetched_at"][:10], new["fetched_at"][:10])
-            if source == "algosec":
-                method += " - FALLBACK: exportChanges restricted" + (", latest two saved snapshots" if how == "latest" else "")
-            rec.update(method=method, path=path)
+            write_change_report(old, new, diff, path, d_old, d_new, meta={
+                "Requested period": "%s to %s" % (p0, p1), "Compared snapshots (dates)": "%s -> %s" % (t_old, t_new),
+                "Comparison method": COMPARISON_LABELS[kind] + (" (exportChanges restricted)" if source == "algosec" else ""),
+                "Warning": warn or "-"})
+            rec.update(method=method, path=path, comparison=kind, compared_from=t_old, compared_to=t_new)
+            if warn:
+                rec["note"] = warn
         try:
             rep = C.read_report(path)
             rec["rule_changes"] = rep.counts.get("rules", "")
-            rec["note"] = "; ".join(rep.warnings[:2])
+            rec["note"] = "; ".join(x for x in [rec["note"]] + list(rep.warnings[:2]) if x)
         except Exception as e:
             rec["note"] = "saved, but not readable as a Changes Summary report: %s" % str(e)[:160]
@@ -1794,5 +2015,8 @@
                 r = fut.result()
                 files.append(r)
-                log("%s %s..%s: %s rule change(s)" % (dev["display"], p0, p1, r["rule_changes"]))
+                log("%s %s..%s: %s rule change(s) [%s]" % (dev["display"], p0, p1, r["rule_changes"], r["comparison"]))
+            except OutOfRange as e:
+                oor.append({"device": dev["display"], "requested": (str(p0), str(p1)), "candidate": e.candidate})
+                errors.append([dev["display"], str(p0), str(p1), "Needs confirmation: %s" % str(e)[:260]])
             except AuthError as e:
                 errors.append([dev["display"], str(p0), str(p1), "Not allowed: %s" % str(e)[:200]])
@@ -1807,4 +2031,9 @@
         hint = (FALLBACK_NOTICE + ". Changes were computed from stored snapshots (%s)." % fb["reason"][:120]
                 + ((" " + hint) if hint else ""))
+    if oor:
+        hint = (hint + " " if hint else "") + ("%d firewall/period(s) have no stored snapshots inside the requested period; a comparison "
+                                              "of other dates needs your confirmation." % len(oor))
+    if any(r["comparison"] == "out_of_range" for r in files):
+        hint = (hint + " " if hint else "") + "Some reports compare snapshots OUTSIDE the requested period (marked OUT-OF-RANGE FALLBACK)."
     bk = C.Book()
     ws = bk.sheet("Changes Index")
@@ -1812,7 +2041,9 @@
         "Source: %s | %d report(s) | %d failed" % ("AlgoSec official Changes Summary" if source == "algosec" else "stored snapshots", len(files), len(errors)),
         "Folder: %s" % folder] + ([hint] if hint else []))
-    C.table(ws, 5, ["Firewall", "From", "To", "Rule Changes", "Method", "File", "Note"],
-            [[r["device"], r["from"], r["to"], r["rule_changes"], r["method"], os.path.basename(r["path"]), r["note"]] for r in files]
-            or [["(none)", "", "", "", "", "", ""]], [28, 11, 11, 12, 30, 60, 50], center_cols=(2, 3, 4))
+    C.table(ws, 5, ["Firewall", "Requested From", "Requested To", "Compared From", "Compared To", "Comparison", "Rule Changes", "Method",
+                    "File", "Note"],
+            [[r["device"], r["from"], r["to"], r["compared_from"], r["compared_to"], r["comparison"], r["rule_changes"], r["method"],
+              os.path.basename(r["path"]), r["note"]] for r in files]
+            or [["(none)", "", "", "", "", "", "", "", "", ""]], [28, 12, 12, 12, 12, 14, 12, 60, 60, 50], center_cols=(2, 3, 4, 5, 7))
     if errors:
         C.table(bk.sheet("Failed"), 1, ["Firewall", "From", "To", "Reason"], errors, [28, 11, 11, 110])
@@ -1820,5 +2051,5 @@
     bk.save(index)
     return {"folder": folder, "files": files, "errors": errors, "index": index, "hint": hint, "from": str(a), "to": str(b),
-            "fallback": fb["reason"]}
+            "fallback": fb["reason"], "out_of_range": oor, "needs_confirmation": bool(oor)}
 
 
@@ -1957,7 +2188,24 @@
 
 
+# Endpoints each inspection queries (all read-only; the POST ones are search / count / simulation queries)
+PROBE_ENDPOINT_KEYS = ("devices", "allowed_devices", "rules", "network_objects", "services", "hit_count", "unused", "covered", "permissive",
+                       "disabled", "risky", "journal", "reports", "adv_search", "groups", "export_changes")
+SCHEMA_ENDPOINT_KEYS = ("devices", "allowed_devices", "rules", "network_objects", "services", "hit_count", "unused", "covered", "risky",
+                        "permissive", "groups", "query", "routing")
+
+
+def _probe_err(e):
+    """Error text kept in a probe file: no server address (scheme+host -> <server>), no query values, cleaned."""
+    return clean_error_text(re.sub(r"(?i)\bhttps?://[^/\s]+", "<server>", _redact(str(e))), 240)
+
+
 def run_probe(client, s, base_dir=None, device=None, progress=None):
     log = progress or client.log
-    res = {"connector": CONNECTOR_VERSION, "server": client.base, "at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M"), "checks": {}}
+    now_ = datetime.datetime.now()
+    # no URL, user name, password or session is stored - only non-reversible ids so a later run can tell
+    # whether this probe belongs to the same server and account, and when it was taken
+    res = {"connector": CONNECTOR_VERSION, "server": "<redacted>", "server_id": fingerprint_id(client.base),
+           "account_id": fingerprint_id(client.username), "probed_at": now_.strftime("%Y-%m-%dT%H:%M:%S"),
+           "at": now_.strftime("%Y-%m-%d %H:%M"), "checks": {}}
     devs = []
     try:
@@ -1996,5 +2244,5 @@
                 res["checks"][key] = {"ok": True, "shape": _shape(fn())}
             except AlgoSecError as e:
-                res["checks"][key] = {"ok": False, "error": _redact(str(e))[:240]}
+                res["checks"][key] = {"ok": False, "error": _probe_err(e)}
             log("Probe %-16s %s" % (key, "OK" if res["checks"][key]["ok"] else "not available"))
         try:
@@ -2010,5 +2258,5 @@
             res["checks"]["export_changes"] = info
         except AlgoSecError as e:
-            res["checks"]["export_changes"] = {"ok": False, "error": _redact(str(e))[:240]}
+            res["checks"]["export_changes"] = {"ok": False, "error": _probe_err(e)}
         log("Probe %-16s %s" % ("export_changes", "OK" if res["checks"]["export_changes"]["ok"] else "not available"))
     root = _data_root(s, base_dir)
@@ -2027,13 +2275,34 @@
 PAGINATION_KEYS = ("totalPages", "currPageNumber", "currPageElements", "pageNumber", "pageSize", "page", "size", "totalElements",
                    "total", "offset", "count", "limit", "next", "nextPage", "previous", "last", "first", "hasMore", "cursor")
-_SENSITIVE_KEY = re.compile(r"(session|token|cookie|password|passwd|secret|auth|credential|key$)", re.I)
+_SENSITIVE_KEY = re.compile(r"(session|token|cookie|password|passwd|passphrase|secret|auth|credential|apikey|api_key|private|"
+                            r"(^|_)key$|Key$)", re.I)
 _IPV4 = r"(?:\d{1,3}\.){3}\d{1,3}"
+# A key is kept only if it looks like an API field name: camelCase / snake_case letters (digits only inside, e.g.
+# 'ipv4Address'), not ending in a digit, <= 40 chars. Everything else (object / host / firewall / user names, IPs,
+# ids, FQDNs, e-mail, MAC ...) used as a dictionary key is replaced by '<dynamic-key>'.
+_FIELD_KEY = re.compile(r"^[a-z][a-zA-Z0-9]{0,39}$|^[a-z][a-z0-9]*(_[a-z][a-z0-9]*){1,6}$")
+KNOWN_UPPER_FIELDS = frozenset(["SessionID", "IPAddress", "ID", "URL"])   # documented AlgoSec/REST field names that start upper-case
+MAP_MIN_KEYS = 8                                                           # dicts with >= this many keys, mostly non-field -> a map
+
+
+def count_bucket(n):
+    """Exact sizes can describe the Bank's environment (rule / device counts) - only a coarse range is kept."""
+    try:
+        n = int(n)
+    except (TypeError, ValueError):
+        return "unknown"
+    for lim, lab in ((0, "0"), (1, "1"), (10, "2-10"), (100, "11-100"), (1000, "101-1000"), (10000, "1001-10000")):
+        if n <= lim:
+            return lab
+    return ">10000"
 
 
 def _mask_str(key, v):
-    """Never return the value - only a type tag."""
+    """Never return the value - only a type tag (tags carry no part of the value)."""
     t = v.strip()
     if _SENSITIVE_KEY.search(str(key or "")):
         return "<redacted>"
+    if not t:
+        return "<empty>"
     if re.fullmatch(_IPV4, t):
         return "<ipv4>"
@@ -2042,6 +2311,10 @@
     if re.fullmatch(_IPV4 + r"\s*-\s*" + _IPV4, t):
         return "<ipv4-range>"
-    if ":" in t and re.fullmatch(r"[0-9a-fA-F:]+(/\d{1,3})?", t) and t.count(":") >= 2:
+    if ":" in t and re.fullmatch(r"[0-9a-fA-F:]+(/\d{1,3})?", t) and t.count(":") >= 2 and not re.fullmatch(r"([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", t):
         return "<ipv6>"
+    if re.fullmatch(r"([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}|[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}", t):
+        return "<mac>"
+    if re.fullmatch(r"[^@\s]+@[^@\s]+\.[A-Za-z]{2,}", t):
+        return "<email>"
     if re.fullmatch(r"\d{4}-\d{2}-\d{2}([ T]\d{2}:\d{2}(:\d{2})?(\.\d+)?Z?)?", t) or re.fullmatch(r"[A-Z][a-z]{2}-\d{2}-\d{4}( \d{2}:\d{2})?", t):
         return "<datetime>"
@@ -2052,26 +2325,50 @@
     if re.fullmatch(r"(tcp|udp|icmp|any)(/[\d*\-]+)?(/\*)?", t, re.I):
         return "<service-def>"
-    if t.startswith(("/", "http")):
+    if re.match(r"^[a-z][a-z0-9+.-]*://", t, re.I) or t.startswith("/"):
         return "<url>"
-    return "<str len=%d>" % len(t)
+    if re.fullmatch(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*", t) or re.fullmatch(r"[A-Za-z0-9+/=_-]{32,}", t):
+        return "<token>"
+    if re.fullmatch(r"(?=.*\.)[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63})+", t) and re.search(r"[A-Za-z]", t):
+        return "<fqdn>"
+    n = len(t)
+    return "<str short>" if n <= 12 else ("<str medium>" if n <= 64 else "<str long>")
+
+
+def _key_is_field(k):
+    ks = str(k)
+    return ks in KNOWN_UPPER_FIELDS or (bool(_FIELD_KEY.match(ks)) and (not ks[-1].isdigit() or bool(re.search(r"(?i)ipv[46]$", ks))))
 
 
 def _mask_key(k):
     ks = str(k)
-    if re.fullmatch(_IPV4 + r"(/\d{1,2})?", ks):
-        return "<ipv4-key>"
-    return ks
+    return ks if _key_is_field(ks) else "<dynamic-key>"
 
 
 def sanitized_schema(v, key=None, depth=0, max_items=5):
-    """JSON value -> structure with exact key names and types, all values masked."""
+    """JSON value -> structure with API field names and types; every value, every dynamic key and every exact
+    size is masked. Sub-trees under credential-like keys are not described at all."""
     if depth > 12:
         return {"type": "…"}
+    if key is not None and _SENSITIVE_KEY.search(str(key)) and isinstance(v, (dict, list)):
+        return {"type": "redacted"}
     if isinstance(v, dict):
-        return {"type": "object", "keys": dict((_mask_key(k), sanitized_schema(x, k, depth + 1, max_items)) for k, x in v.items())}
+        keys = list(v.keys())
+        dyn = [k for k in keys if not _key_is_field(k)]
+        as_map = len(keys) >= MAP_MIN_KEYS and len(dyn) * 2 >= len(keys)
+        out, dyn_items = {}, []
+        for k, x in v.items():
+            if as_map or not _key_is_field(k):
+                if len(dyn_items) < max_items:
+                    dyn_items.append(sanitized_schema(x, None, depth + 1, max_items))
+                continue
+            out[str(k)] = sanitized_schema(x, k, depth + 1, max_items)
+        if dyn_items or (as_map and keys):
+            out["<dynamic-key>"] = dict(_merge_schemas(dyn_items) if dyn_items else {"type": "unknown"},
+                                         dynamic_key_count=count_bucket(len(keys) if as_map else len(dyn)))
+        return {"type": "map" if as_map else "object", "keys": out}
     if isinstance(v, list):
         items = [sanitized_schema(x, key, depth + 1, max_items) for x in v[:max_items]]
         merged = _merge_schemas(items) if items else {"type": "unknown (empty list)"}
-        return {"type": "array", "length": len(v), "items": merged}
+        return {"type": "array", "length": count_bucket(len(v)), "items": merged}
     if isinstance(v, bool):
         return {"type": "boolean"}
@@ -2098,5 +2395,5 @@
             tags = set(str(out.get("example", "")).split("|")) | {str(it.get("example", ""))}
             out["example"] = "|".join(sorted(t for t in tags if t))
-        elif it.get("type") == "object":
+        elif it.get("type") in ("object", "map"):
             for k, sv in (it.get("keys") or {}).items():
                 if k not in out["keys"]:
@@ -2116,5 +2413,5 @@
         for k, v in obj.items():
             if isinstance(v, dict):
-                sub = dict(("%s.%s" % (k, kk), t) for kk, t in _pagination_of(v).items())
+                sub = dict(("%s.%s" % (_mask_key(k), kk), t) for kk, t in _pagination_of(v).items())
                 found.update(sub)
         return found
@@ -2153,17 +2450,19 @@
     out = {"schema_version": SCHEMA_VERSION, "connector": CONNECTOR_VERSION, "source": source_label,
            "generated_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "server": "<redacted>",
-           "device_used": "<redacted>", "device_count": len(devs),
-           "redaction": "All string values replaced by type tags (<ipv4>, <str len=N>, ...); numbers by their type. "
-                        "Key names, nesting, list lengths and paging fields are exact.", "endpoints": {}}
+           "device_used": "<redacted>", "device_count": count_bucket(len(devs)),
+           "redaction": "No values are exported. Strings -> type tags (<ipv4>, <fqdn>, <email>, <str short> ...), numbers -> type, "
+                        "dynamic dictionary keys (object/host/firewall/user names, ids) -> <dynamic-key>, credential sub-trees -> redacted, "
+                        "list lengths / counts / sizes -> ranges. Documented API field names, nesting and paging fields are kept.",
+           "endpoints": {}}
     for key, pv, q, body in calls:
         method, path = client.endpoints.get(key, ("?", "?"))
-        rec = {"method": method, "path_template": path}
+        rec = {"method": method, "path_template": path if str(path).startswith("/") else "<custom endpoint>"}
         try:
             st_, ct_, raw_, _u = client._raw(key, pv or None, q, body=body, _relogin=True)
-            rec.update(http_status=st_, content_type=(ct_ or "").split(";")[0][:60], bytes=len(raw_))
+            rec.update(http_status=st_, content_type=(ct_ or "").split(";")[0][:60], bytes=count_bucket(len(raw_)))
             try:
                 obj = json.loads(raw_.decode("utf-8", "replace")) if raw_ else None
                 rec["top_level"] = "array" if isinstance(obj, list) else ("object" if isinstance(obj, dict) else type(obj).__name__)
-                rec["top_level_keys"] = sorted(_mask_key(k) for k in obj.keys()) if isinstance(obj, dict) else []
+                rec["top_level_keys"] = sorted(set(_mask_key(k) for k in obj.keys())) if isinstance(obj, dict) else []
                 rec["pagination"] = _pagination_of(obj)
                 rec["schema"] = sanitized_schema(obj)
@@ -2315,4 +2614,147 @@
     check("schema diff: type change, missing/extra keys and paging differences found", len(dd) >= 4
           and any(d[1] == "type" for d in dd) and any(d[1] == "pagination" for d in dd), dd)
+
+    # --- schema dump leakage fixtures (synthetic values only) ---
+    leak = {
+        "devices": [{"name": "fw-dc-core-01.bank.example", "displayName": "DC-CORE-FW-01", "hostName": "core01.int.example",
+                     "ip": "10.20.30.40", "ipv6": "2001:db8:abcd::17", "range": "10.1.0.0 - 10.1.255.255", "net": "192.0.2.0/24",
+                     "owner": "jane.doe@bank.example", "user": "svc_algosec_ro", "mac": "00:1A:2B:3C:4D:5E",
+                     "url": "https://algosec.int.example/afa/api/v1/devices?session=abc", "sessionId": "SESS-123456",
+                     "token": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.sig", "password": "Sup3rS3cret!", "credentials": {"user": "u1", "pass": "p1"},
+                     "apiKey": "AKIAEXAMPLEKEY1234567890", "comment": "Approved by John Smith for the payments VIP"}],
+        "objects": dict(("GRP_PAYMENT_SRV_%02d" % i, ["10.9.%d.10" % i]) for i in range(12)),
+        "byHost": {"fw-dc-core-01": {"rules": 12}, "10.20.30.40": {"rules": 3}, "DC_CORE_FW": {"rules": 1}},
+        "SessionID": "abc123", "totalElements": 65000, "totalPages": 65}
+    lsch = sanitized_schema(leak)
+    ltxt = json.dumps(lsch)
+    secrets = ["fw-dc-core-01", "bank.example", "DC-CORE-FW-01", "core01", "10.20.30.40", "2001:db8", "10.1.0.0", "192.0.2.0",
+               "jane.doe", "svc_algosec_ro", "00:1A:2B", "algosec.int", "SESS-123456", "eyJhbGci", "Sup3rS3cret", "u1", "p1",
+               "AKIAEXAMPLE", "John Smith", "GRP_PAYMENT", "10.9.", "DC_CORE_FW", "abc123", "65000"]
+    check("schema: no firewall/host/FQDN/IPv4/IPv6/range/e-mail/user/MAC/object name/URL/session/token/password/key/comment leaks",
+          not [x for x in secrets if x in ltxt], [x for x in secrets if x in ltxt])
+    dkeys = lsch["keys"]["devices"]["items"]["keys"]
+    check("schema: documented field names kept with their types", all(k in dkeys for k in ("name", "displayName", "hostName", "ip", "ipv6",
+                                                                                         "owner", "mac", "url", "comment"))
+          and "SessionID" in lsch["keys"] and "totalPages" in lsch["keys"])
+    check("schema: value tags detected (fqdn, ipv4, ipv6, range, cidr, email, mac, url, token)",
+          all(t in ltxt for t in ("<fqdn>", "<ipv4>", "<ipv6>", "<ipv4-range>", "<ipv4-cidr>", "<email>", "<mac>", "<url>", "<redacted>")), ltxt[:400])
+    check("schema: credential sub-trees not described", dkeys["credentials"] == {"type": "redacted"})
+    check("schema: dynamic dictionary keys (object / host / firewall names, IPs) masked; maps detected",
+          lsch["keys"]["objects"]["type"] == "map" and list(lsch["keys"]["objects"]["keys"]) == ["<dynamic-key>"]
+          and set(lsch["keys"]["byHost"]["keys"]) == {"<dynamic-key>"})
+    check("schema: exact sizes replaced by ranges", lsch["keys"]["devices"]["length"] == "1" and count_bucket(65000) == ">10000"
+          and count_bucket(5000) == "1001-10000")
+    lsch2 = sanitized_schema(dict(leak, devices=[dict(leak["devices"][0], name="other-fw.example", ip="172.16.0.1")]))
+    check("schema diff still works after masking: same structure -> no differences", compare_schema_dumps(
+        {"endpoints": {"x": {"http_status": 200, "pagination": {}, "schema": lsch}}},
+        {"endpoints": {"x": {"http_status": 200, "pagination": {}, "schema": lsch2}}}) == [])
+
+    # --- error / log leakage fixtures ---
+    leaks = {
+        "json body": b'{"status":false,"message":"Access denied for user","trace":"java.lang.Exception at x.y(Z.java:1)",'
+                     b'"headers":{"Authorization":"Bearer abc.def.ghi"},"debug":{"session":"S1"}}',
+        "bearer": "Request failed: Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.c2lnbmF0dXJl",
+        "basic": "proxy said Proxy-Authorization: Basic dXNlcjpwYXNzd29yZA==",
+        "cookie": "Set-Cookie: JSESSIONID=ABCDEF0123456789; HttpOnly",
+        "session in url": "HTTP 500 from https://algosec.int.example/fa/server/x?session=S3CR3TSESSION&entity=DC-FW",
+        "user:pass url": "Cannot reach https://svc_user:P%40ssw0rd@algosec.int.example/afa",
+        "user/pass pair": "login username=svc_algosec password=Winter2026! rejected",
+        "encoded": "token blob " + "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9w" * 2,
+        "api key": "api_key=AKIA1234567890ABCD failed",
+    }
+    bad = ["eyJhbGci", "dXNlcjpw", "ABCDEF0123456789", "S3CR3TSESSION", "DC-FW", "P%40ssw0rd", "svc_user", "Winter2026",
+           "svc_algosec", "QUJDREVG", "AKIA1234", "abc.def.ghi", "Z.java", "S1\""]
+    for name, raw_ in leaks.items():
+        ce_ = clean_error_text(raw_)
+        rs_ = redact_secrets(raw_ if isinstance(raw_, str) else raw_.decode())
+        check("error/log redaction (%s): nothing sensitive in the dialog text or the log text" % name,
+              not [x for x in bad if x in ce_] and not [x for x in bad if x in rs_ and name != "json body"], (ce_, rs_[:160]))
+    check("error text keeps the useful part (JSON message, host for troubleshooting)",
+          clean_error_text(leaks["json body"]) == "Access denied for user" and "algosec.int.example" in clean_error_text(leaks["session in url"]))
+    check("URL redaction keeps parameter names, masks values", _redact("https://h/p?session=1&entity=FW") == "https://h/p?session=***&entity=***")
+
+    # --- rule pagination: every structure, never an incomplete rulebase reported as complete ---
+    class _Pg(AlgoSecClient):
+        def __init__(self, total=2500, size=1000, style="page", first=0, fault=None, echo="pageNumber", totals=True, param="pageNumber"):
+            AlgoSecClient.__init__(self, "http://127.0.0.1:1")
+            self.total, self.size, self.style, self.first, self.fault = total, size, style, first, fault
+            self.echo, self.totals, self.param, self.calls_q = echo, totals, param, []
+
+        def _request(self, key, path_vars=None, query=None, body=None, form=None, _relogin=True):
+            q = dict(query or {})
+            self.calls_q.append(q)
+            if self.fault == "string":
+                return "unexpected"
+            if self.fault == "nokeys":
+                return {"status": True, "data": 1}
+            if self.style == "page":
+                p = int(q.get(self.param, self.first))
+                idx = p - self.first
+                if self.fault == "repeat" and idx == 1:
+                    idx = 0
+                if self.fault == "ignore":
+                    idx, p = 0, self.first
+                lo = idx * self.size
+                ids = list(range(lo, min(lo + self.size, self.total)))
+                if self.fault == "missing" and idx == 1:
+                    ids = []
+                if self.fault == "dup" and idx == 1:
+                    ids = [ids[0] - 1] + ids[1:]
+                resp = {"totalPages": (self.total + self.size - 1) // self.size, "content": [{"name": "t", "rules": [
+                    {"ruleId": "R%d" % i, "ruleNum": str(i + 1)} for i in ids]}]}
+                if self.echo:
+                    resp[self.echo] = p
+                if self.totals:
+                    resp["totalElements"] = self.total + (100 if self.fault == "wrongtotal" else 0)
+                resp["pageSize"] = self.size
+                return resp
+            off = int(q.get("offset", 0))
+            return {"offset": off, "count": self.size, "total": self.total,
+                    "rules": [{"ruleId": "R%d" % i} for i in range(off, min(off + self.size, self.total))]}
+
+    def pg_try(**kw):
+        cfg_ = kw.pop("cfg", None)
+        c_ = _Pg(**kw)
+        if cfg_:
+            c_.rules_paging = cfg_
+        try:
+            r_ = c_.rules("FW")
+            return ("ok", r_, c_.last_rules_info, c_.calls_q)
+        except AlgoSecError as e:
+            return ("err", str(e), None, c_.calls_q)
+    r = pg_try()
+    check("paging: zero-based pages, order kept, verified", r[0] == "ok" and len(r[1]) == 2500 and r[1][0]["ruleId"] == "R0"
+          and r[1][-1]["ruleId"] == "R2499" and r[2]["verified"] and [q.get("pageNumber") for q in r[3]] == [None, 1, 2], r[2])
+    r = pg_try(first=1)
+    check("paging: one-based pages (server says page 1 first)", r[0] == "ok" and len(r[1]) == 2500 and [q.get("pageNumber") for q in r[3]] == [None, 2, 3])
+    r = pg_try(style="offset")
+    check("paging: offset-based", r[0] == "ok" and len(r[1]) == 2500 and r[2]["verified"])
+    r = pg_try(fault="missing")
+    check("paging: missing (empty) page detected", r[0] == "err" and "empty" in r[1], r[1])
+    r = pg_try(fault="repeat")
+    check("paging: repeated page detected", r[0] == "err" and "repeated" in r[1], r[1])
+    r = pg_try(fault="ignore", echo=None, cfg={"page_param": "pageNumber", "first_page": 0})
+    check("paging: server ignoring the page parameter detected (repeated page)", r[0] == "err" and "repeated" in r[1], r[1])
+    r = pg_try(fault="dup")
+    check("paging: duplicate rule ids across pages detected", r[0] == "err" and "duplicate" in r[1], r[1])
+    r = pg_try(fault="wrongtotal")
+    check("paging: incorrect total count detected", r[0] == "err" and "incomplete" in r[1], r[1])
+    r = pg_try(totals=False)
+    check("paging: no total -> all pages read but NOT claimed verified", r[0] == "ok" and len(r[1]) == 2500 and not r[2]["verified"]
+          and "not verifiable" in r[2]["status"], r[2])
+    r = pg_try(echo=None)
+    check("paging: request parameter unknown (not echoed, not configured) -> stop, no guessing", r[0] == "err" and "does not guess" in r[1], r[1])
+    r = pg_try(echo=None, param="pg", cfg={"page_param": "pg", "first_page": 1}, first=1)
+    check("paging: configured parameter names used", r[0] == "ok" and len(r[1]) == 2500 and [q.get("pg") for q in r[3]] == [None, 2, 3])
+    r = pg_try(cfg={"mode": "off"})
+    check("paging switched off but server has more pages -> error, not a partial rulebase", r[0] == "err" and "switched off" in r[1], r[1])
+    r = pg_try(fault="string")
+    check("paging: non-JSON-object answer rejected", r[0] == "err" and "unexpected" in r[1])
+    r = pg_try(fault="nokeys")
+    check("paging: answer without rules/content rejected", r[0] == "err" and "unexpected" in r[1])
+    one = _Pg(total=3)
+    one._request = lambda *a, **k: [{"name": "t", "rules": [{"ruleId": "a"}, {"ruleId": "b"}]}]
+    check("unpaged list without total: returned, completeness marked NOT verifiable", len(one.rules("FW")) == 2
+          and not one.last_rules_info["verified"] and "not verifiable" in one.last_rules_info["status"])
 
     srv, st = _mock_server()
@@ -2408,17 +2850,90 @@
             check("link to another host refused", True)
         st["export_mode"] = "forbidden"
-        ex3 = extract_changes(cl, s, devs, "2026-11-25", "2026-11-25", source="algosec")
+        # stored snapshots exist for 2026-11-26 and 2026-11-27 only
+        ex3 = extract_changes(cl, s, devs, "2026-11-27", "2026-11-27", source="algosec")
+        f3 = (ex3["files"] or [{}])[0]
         check("non-admin (403): automatic fallback to snapshot diff with a clear notice", ex3["files"] and not ex3["errors"]
               and ex3["fallback"].startswith("HTTP 403") and FALLBACK_NOTICE in ex3["hint"]
-              and "FALLBACK" in ex3["files"][0]["method"] and "http://" not in ex3["fallback"], ex3)
-        calls_before = len(st["export_calls"])
+              and "FALLBACK" in f3.get("method", "") and "http://" not in ex3["fallback"], ex3)
+        check("fallback for the requested day uses EXACT-date snapshots (2026-11-26 -> 2026-11-27) and says so",
+              f3.get("comparison") == "exact" and (f3.get("compared_from"), f3.get("compared_to")) == ("2026-11-26", "2026-11-27")
+              and "EXACT DATES" in f3.get("method", ""), f3)
+        ex3b = extract_changes(cl, s, devs, "2026-11-25", "2026-11-25", source="algosec")
+        check("requested period without stored snapshots: NO silent substitution - nothing written, candidate dates offered",
+              not ex3b["files"] and ex3b["needs_confirmation"] and ex3b["out_of_range"][0]["candidate"] == ("2026-11-26", "2026-11-27")
+              and "Needs confirmation" in ex3b["errors"][0][3], ex3b)
+        ex3c = extract_changes(cl, s, devs, "2026-11-25", "2026-11-25", source="algosec", allow_out_of_range=True)
+        f3c = (ex3c["files"] or [{}])[0]
+        gen = C.XlsxBook(f3c["path"]).rows("GENERAL") if f3c.get("path") else []
+        gtxt = " ".join(C.clean(c) for r in gen for c in r)
+        check("operator-confirmed out-of-range comparison is labelled, named by the real dates, warns in the report",
+              f3c.get("comparison") == "out_of_range" and "OUT-OF-RANGE FALLBACK" in f3c.get("method", "")
+              and "Nov_26_2026_-_Nov_27_2026" in os.path.basename(f3c.get("path", "")) and "OUTSIDE the requested period" in gtxt
+              and "2026-11-25 to 2026-11-25" in gtxt and "OUT-OF-RANGE" in ex3c["hint"], (f3c, gtxt[:300]))
+        idx = C.XlsxBook(ex3c["index"]).rows("Changes Index")
+        check("changes index shows requested vs compared dates and the method", any("Compared From" in C.clean(c) for r in idx for c in r)
+              and any(C.clean(c) == "out_of_range" for r in idx for c in r))
+        os.makedirs(os.path.join(tmp, "no_rfc"), exist_ok=True)
+        ctx_o, outs_o = C.run_audit([ex3c["folder"]], os.path.join(tmp, "no_rfc"), os.path.join(tmp, "aud_oor"), C.load_config(), record_job=False)
+        check("PIR audit still reads the change report with the extra GENERAL rows", len(ctx_o.rules) == 3, len(ctx_o.rules))
+        # --- probe freshness: only a recent probe of the SAME server+account may skip exportChanges ---
         root_ = _data_root(s)
-        with open(os.path.join(root_, "algosec_api_probe_20991231_235959.json"), "w", encoding="utf-8") as f:
-            json.dump({"checks": {"export_changes": {"ok": False, "error": "HTTP 403 from <url>: Non-admin user"}}}, f)
         st["export_mode"] = "file"
-        ex4 = extract_changes(cl, s, devs, "2026-11-25", "2026-11-25", source="algosec")
-        check("probe marked exportChanges unavailable -> snapshot diff without calling it", ex4["files"] and ex4["fallback"].startswith("API probe")
-              and len(st["export_calls"]) == calls_before, (ex4["fallback"], len(st["export_calls"]) - calls_before))
-        os.remove(os.path.join(root_, "algosec_api_probe_20991231_235959.json"))
+        cl2 = client_from_settings(s, allow_http=True)
+        cl2.login("api_ro", "s3cret")
+        logins_before += 1                      # this deliberate sign-in is not a re-login
+
+        def probe(name, **kw):
+            d = {"server_id": fingerprint_id(cl2.base), "account_id": fingerprint_id("api_ro"),
+                 "probed_at": datetime.datetime.now().strftime("%Y-%m-%dT%H:%M:%S"),
+                 "checks": {"export_changes": {"ok": False, "error": "HTTP 403 from <url>: Non-admin user"}}}
+            d.update(kw)
+            p = os.path.join(root_, "algosec_api_probe_%s.json" % name)
+            with open(p, "w", encoding="utf-8") as f:
+                f.write(d if isinstance(d, str) else json.dumps(d))
+            return p
+
+        def calls_for(**kw):
+            n0 = len(st["export_calls"])
+            r_ = extract_changes(cl2, s, devs, "2026-11-27", "2026-11-27", source="algosec")
+            return len(st["export_calls"]) - n0, r_
+        pf = probe("20991231_000001")
+        n, r_ = calls_for()
+        check("fresh probe, same server+account, 403 -> exportChanges not called, snapshot fallback", n == 0 and r_["fallback"].startswith("API probe")
+              and r_["files"], (n, r_["fallback"]))
+        os.remove(pf)
+        pf = probe("20991231_000002", probed_at=(datetime.datetime.now() - datetime.timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%S"))
+        n, r_ = calls_for()
+        check("stale probe (3 days) ignored -> exportChanges tried in the new session", n == 1 and not r_["fallback"], (n, r_["fallback"]))
+        os.remove(pf)
+        pf = probe("20991231_000003", server_id=fingerprint_id("https://other-algosec.example"))
+        n, r_ = calls_for()
+        check("probe of a different server ignored -> exportChanges tried", n == 1 and not r_["fallback"], n)
+        os.remove(pf)
+        pf = probe("20991231_000004", account_id=fingerprint_id("someone-else"))
+        n, r_ = calls_for()
+        check("probe of a different account ignored -> exportChanges tried", n == 1, n)
+        os.remove(pf)
+        pf = os.path.join(root_, "algosec_api_probe_20991231_000005.json")
+        with open(pf, "w", encoding="utf-8") as f:
+            f.write("{ not json")
+        p2 = probe("20991231_000006", probed_at="")
+        n, r_ = calls_for()
+        check("malformed / legacy probe files ignored -> exportChanges tried", n == 1, n)
+        os.remove(pf)
+        os.remove(p2)
+        st["export_mode"] = "forbidden"
+        n1, r1 = calls_for()
+        n2, r2 = calls_for()
+        check("403 in THIS session: first call tries, later calls reuse the session result (no repeated 403s)",
+              n1 == 1 and n2 == 0 and r1["fallback"].startswith("HTTP 403") and r2["fallback"].startswith("HTTP 403"), (n1, n2))
+        pdata = json.load(open(run_probe(cl2, s)["path"], encoding="utf-8"))
+        ptxt = json.dumps(pdata)
+        check("probe file stores ids + time, not the server URL, user name, password or session", "127.0.0.1" not in ptxt and "api_ro" not in ptxt
+              and "s3cret" not in ptxt and (cl2.session_id or "x") not in ptxt and pdata.get("server_id") == fingerprint_id(cl2.base)
+              and pdata.get("probed_at"), [k for k in pdata])
+        for p_ in glob.glob(os.path.join(root_, "algosec_api_probe_*.json")):
+            os.remove(p_)
+        cl2.logout()
         st["export_mode"] = "forbidden"
         check("403 on admin-only endpoint does not trigger re-login loops", st["logins"] == logins_before, st["logins"] - logins_before)
```


## fwaudit_mock.py  (+167 / -5 lines)

```diff
--- a/fwaudit_mock.py
+++ b/fwaudit_mock.py
@@ -663,10 +663,20 @@
             rs = [] if empty else self._rules(d["name"])
             if sc == "massive_rulebase" and len(rs) > RULES_PAGE_SIZE:
-                # paged answer: the server advertises its paging, the client follows it
-                p = int((q.get("pageNumber") or [0])[0] or 0)
+                # paged answer: the server advertises its paging, the client follows it.
+                # state['rules_fault'] simulates broken paging: missing_page / duplicate_page / one_based / wrong_total
+                fault = st.get("rules_fault") or ""
+                base = 1 if fault == "one_based" else 0
+                p = int((q.get("pageNumber") or [base])[0] or base)
                 size = int((q.get("pageSize") or [RULES_PAGE_SIZE])[0] or RULES_PAGE_SIZE)
+                idx = p - base
                 st["rules_pages"] = st.get("rules_pages", 0) + 1
+                chunk = rs[idx * size:(idx + 1) * size]
+                if fault == "missing_page" and idx == 2:
+                    chunk = []
+                if fault == "duplicate_page" and idx == 2:
+                    chunk = rs[1 * size:2 * size]
+                total = len(rs) + (7 if fault == "wrong_total" else 0)
                 return self._send(h, 200, {"totalPages": (len(rs) + size - 1) // size, "pageNumber": p, "pageSize": size,
-                                           "totalElements": len(rs), "content": [{"name": d["name"], "rules": rs[p * size:(p + 1) * size]}]})
+                                           "totalElements": total, "content": [{"name": d["name"], "rules": chunk}]})
             return self._send(h, 200, [{"name": d["name"], "rules": rs}])
         if p == "/fa/server/network_objects/read":
@@ -1624,10 +1634,19 @@
         prov.set_scenario("readonly_account")
         logs = []
-        ex = conn.extract_changes(c, s_, [dc], y, y, source="algosec", base_dir=tmp, progress=logs.append)
+        td_ = datetime.date.today()
+        ex = conn.extract_changes(c, s_, [dc], td_, td_, source="algosec", base_dir=tmp, progress=logs.append)
         check("read-only account: exportChanges 403 -> changes computed from local snapshots, no errors",
               ex["files"] and not ex["errors"] and ex["fallback"].startswith("HTTP 403") and "FALLBACK" in ex["files"][0]["method"]
               and ex["files"][0]["rule_changes"] not in ("", None, 0), ex)
+        check("read-only account: exact requested day compared (yesterday -> today snapshots), labelled EXACT",
+              ex["files"][0]["comparison"] == "exact" and ex["files"][0]["compared_from"] == str(y) and ex["files"][0]["compared_to"] == str(td_))
         check("read-only account: clear status notice logged once", sum(1 for l in logs if conn.FALLBACK_NOTICE in l) == 1
               and conn.FALLBACK_NOTICE in ex["hint"], logs)
+        ex_o = conn.extract_changes(c, s_, [dc], y, y, source="algosec", base_dir=tmp)
+        check("read-only account: a period without stored snapshots is NOT silently replaced - confirmation requested",
+              not ex_o["files"] and ex_o["needs_confirmation"] and ex_o["out_of_range"][0]["candidate"] == (str(y), str(td_)), ex_o)
+        ex_c = conn.extract_changes(c, s_, [dc], y, y, source="algosec", base_dir=tmp, allow_out_of_range=True)
+        check("read-only account: confirmed out-of-range comparison labelled with the real dates",
+              ex_c["files"] and ex_c["files"][0]["comparison"] == "out_of_range" and "OUT-OF-RANGE" in ex_c["files"][0]["method"], ex_c)
         rfc_dir = os.path.join(tmp, "rfc_sheets")
         os.makedirs(rfc_dir)
@@ -1677,5 +1696,20 @@
         check("massive rulebase: rule order preserved", [r["num"] for r in snap["rules"][:3]] == ["1", "2", "3"] and snap["rules"][-1]["num"] == "65000")
         check("massive rulebase: progress reported while paging", sum(1 for l in logs if "rules page" in l) >= 10, logs[:3])
-        check("massive rulebase: memory bounded (peak %.0f MB < 600 MB incl. simulator), time %.0f s < 120 s" % (peak, el), peak < 600 and el < 120)
+        check("massive rulebase: completeness verified against the server total", snap["rules_completeness"]["verified"]
+              and snap["rules_completeness"]["pages"] == 65, snap["rules_completeness"])
+        check("massive rulebase: traced Python allocations during the fetch %.0f MB < 600 MB (client + in-process simulator; NOT total "
+              "process memory - see 'python fwaudit_mock.py benchmark'), time %.0f s < 120 s" % (peak, el), peak < 600 and el < 120)
+        for fault, want in (("missing_page", "empty"), ("duplicate_page", "repeated"), ("wrong_total", "incomplete")):
+            prov.server.state["rules_fault"] = fault
+            try:
+                c.rules("SIM-DC-MASSIVE-FW-01")
+                got = "accepted"
+            except conn.AlgoSecError as e:
+                got = str(e)
+            check("paging through the real connector: %s detected, rulebase not accepted" % fault, want in got, got[:160])
+        prov.server.state["rules_fault"] = "one_based"
+        r1b = c.rules("SIM-DC-MASSIVE-FW-01")
+        check("paging through the real connector: one-based pages read completely", len(r1b) == 65000 and c.last_rules_info["verified"])
+        prov.server.state["rules_fault"] = ""
 
         # ---- upgrade 4: proxy HTML error page is cleaned before it reaches the UI
@@ -1701,6 +1735,134 @@
 
 
+# ------------------------------------------------------------------ benchmark
+def process_memory(pid=None):
+    """(current, peak) working set in MB of a process (Windows: psapi; elsewhere: own peak RSS only)."""
+    if os.name == "nt":
+        import ctypes
+        from ctypes import wintypes
+
+        class PMC(ctypes.Structure):
+            _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD), ("PeakWorkingSetSize", ctypes.c_size_t),
+                        ("WorkingSetSize", ctypes.c_size_t), ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
+                        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
+                        ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t)]
+        k32, psapi = ctypes.windll.kernel32, ctypes.windll.psapi
+        k32.OpenProcess.restype = wintypes.HANDLE
+        psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD]
+        k32.CloseHandle.argtypes = [wintypes.HANDLE]
+        h = k32.OpenProcess(0x1000 | 0x0010, False, int(pid if pid is not None else os.getpid()))
+        if not h:
+            return (None, None)
+        pmc = PMC()
+        pmc.cb = ctypes.sizeof(PMC)
+        ok = psapi.GetProcessMemoryInfo(h, ctypes.byref(pmc), pmc.cb)
+        k32.CloseHandle(h)
+        return (pmc.WorkingSetSize / 1e6, pmc.PeakWorkingSetSize / 1e6) if ok else (None, None)
+    try:
+        import resource
+        return (None, resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1e3)
+    except Exception:
+        return (None, None)
+
+
+def serve(scenario, seed=7):
+    """Run the simulator alone in this process (used by the benchmark so its memory is not counted as the app's)."""
+    import tracemalloc
+    tracemalloc.start()
+    t0 = time.time()
+    conn = _load_sibling("fwaudit_algosec")
+    prov = MockAlgoSecProvider(conn, scenario=scenario, seed=seed)
+    url = prov.start()
+    gen_cur, gen_peak = tracemalloc.get_traced_memory()
+    tracemalloc.stop()
+    cur, peak = process_memory()
+    print(json.dumps({"url": url, "dataset_seconds": round(time.time() - t0, 2), "dataset_traced_mb": round(gen_cur / 1e6, 1),
+                      "dataset_traced_peak_mb": round(gen_peak / 1e6, 1), "server_ws_mb": cur, "server_peak_ws_mb": peak}), flush=True)
+    try:
+        sys.stdin.read()            # runs until the parent closes stdin
+    finally:
+        prov.stop()
+
+
+def run_benchmark(sizes=("large", "massive_rulebase")):
+    """Stage-by-stage memory/time for the 5,000-rule (single answer) and 65,000-rule (65 pages) firewalls.
+    The simulator runs in its own process, so client numbers are the application's own."""
+    import subprocess
+    import tracemalloc
+    import gc
+    conn = _load_sibling("fwaudit_algosec")
+    C = conn.core()
+    out = []
+    for sc in sizes:
+        srv = subprocess.Popen([sys.executable, "-I", os.path.abspath(__file__), "serve", sc], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
+                               text=True)
+        try:
+            info = json.loads(srv.stdout.readline())
+            prov_user, prov_pw = MOCK_USER, MOCK_PASSWORD
+            s = dict(conn.DEFAULT_SETTINGS, base_url=info["url"], verify_tls=False, timeout=120)
+            cl = conn.client_from_settings(s)
+            cl.login(prov_user, prov_pw)
+            dev = [d for d in cl.devices() if d["display"] in ("SIM-DC-BIG-FW-01", "SIM-DC-MASSIVE-FW-01")][0]
+            gc.collect()
+            base_cur, _bp = process_memory()
+            row = {"scenario": sc, "firewall": dev["display"], "dataset": info}
+            t_all = time.time()
+            tracemalloc.start()
+            t0 = time.time()
+            raw = cl.rules(dev["display"])
+            a_cur, a_peak = tracemalloc.get_traced_memory()
+            row["api_response"] = {"rules": len(raw), "pages": cl.last_rules_info["pages_received"], "verified": cl.last_rules_info["verified"],
+                                   "seconds": round(time.time() - t0, 2), "retained_mb": round(a_cur / 1e6, 1), "peak_mb": round(a_peak / 1e6, 1)}
+            tracemalloc.reset_peak()
+            t0 = time.time()
+            norm = [conn.norm_rule(r) for r in raw]
+            n_cur, n_peak = tracemalloc.get_traced_memory()
+            row["normalization"] = {"seconds": round(time.time() - t0, 2), "added_mb": round((n_cur - a_cur) / 1e6, 1),
+                                    "peak_mb": round(n_peak / 1e6, 1)}
+            del raw, norm
+            gc.collect()
+            tracemalloc.reset_peak()
+            c0, _p0 = tracemalloc.get_traced_memory()
+            t0 = time.time()
+            snap = conn.fetch_device(cl, dev, s, log=lambda m: None)
+            f_cur, f_peak = tracemalloc.get_traced_memory()
+            js = json.dumps(snap)
+            row["final_snapshot"] = {"seconds": round(time.time() - t0, 2), "retained_mb": round((f_cur - c0) / 1e6, 1),
+                                     "peak_during_fetch_mb": round(f_peak / 1e6, 1), "json_mb": round(len(js) / 1e6, 1),
+                                     "completeness": snap["rules_completeness"]["status"]}
+            del js
+            tracemalloc.reset_peak()
+            import tempfile
+            t0 = time.time()
+            p = os.path.join(tempfile.mkdtemp(prefix="pp_bench_"), "rulebase.xlsx")
+            conn.write_rulebase(snap, p)
+            w_cur, w_peak = tracemalloc.get_traced_memory()
+            row["rulebase_workbook"] = {"seconds": round(time.time() - t0, 2), "peak_mb": round(w_peak / 1e6, 1),
+                                        "file_mb": round(os.path.getsize(p) / 1e6, 1)}
+            os.remove(p)
+            tracemalloc.stop()
+            cur, peak = process_memory()
+            scur, speak = process_memory(srv.pid)
+            row["process"] = {"client_ws_before_mb": base_cur, "client_ws_mb": cur, "client_peak_ws_mb": peak,
+                              "server_ws_mb": scur, "server_peak_ws_mb": speak}
+            row["total_seconds"] = round(time.time() - t_all, 1)
+            del snap
+            cl.logout()
+            out.append(row)
+        finally:
+            srv.stdin.close()
+            srv.wait(timeout=60)
+    return out
+
+
 if __name__ == "__main__":
     if len(sys.argv) > 1 and sys.argv[1] == "selftest":
         sys.exit(0 if run_selftest() else 1)
+    if len(sys.argv) > 2 and sys.argv[1] == "serve":
+        serve(sys.argv[2])
+        sys.exit(0)
+    if len(sys.argv) > 1 and sys.argv[1] == "benchmark":
+        res = run_benchmark()
+        print(json.dumps(res, indent=1))
+        sys.exit(0)
     print(__doc__)
```


## fwaudit_233.py  (+202 / -53 lines)

```diff
--- a/fwaudit_233.py
+++ b/fwaudit_233.py
@@ -4434,6 +4434,30 @@
 
 
+_SECRET_TEXT_RX = [
+    (re.compile(r"(?i)\b(authorization|proxy-authorization)\s*[:=]\s*(basic|bearer|digest|negotiate|ntlm)?\s*[^\s,;]+"), r"\1: ***"),
+    (re.compile(r"(?i)\b(basic|bearer|digest)\s+[A-Za-z0-9._~+/=-]{6,}"), r"\1 ***"),
+    (re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*"), "***"),
+    (re.compile(r"(?i)([a-z][a-z0-9+.-]*://)[^/@\s:]+:[^/@\s]*@"), r"\1***@"),
+    (re.compile(r"(?i)\b(phpsessid|jsessionid|sessionid|session_id|session|sid|token|access_token|refresh_token|api[_-]?key|apikey|"
+                r"secret|password|passwd|pwd|pass|cookie|set-cookie|csrf[_-]?token|x-auth-token)\b(\s*[=:]\s*|\"\s*:\s*\")[^\s;&,\"']+"), r"\1=***"),
+    (re.compile(r"(?i)\b(user(name)?|login|uid|account)\s*[=:]\s*([^\s;&,\"']+)(?=[\s;&,\"']+(password|passwd|pwd|pass)\b)"), r"\1=***"),
+    (re.compile(r"(?<![A-Za-z0-9])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9])"), "***"),
+]
+
+
+def redact_event_text(text):
+    """Credentials, session values, tokens and query-string values removed before text is persisted or shown."""
+    t = str(text or "")
+    t = re.sub(r"(?i)(\bhttps?://[^\s\"'<>?]+)\?([^\s\"'<>]*)",
+               lambda m: m.group(1) + "?" + re.sub(r"([^&=]+)=[^&]*", r"\1=***", m.group(2)), t)
+    for rx, rep in _SECRET_TEXT_RX:
+        t = rx.sub(rep, t)
+    return t
+
+
 def record_system_event(user_name, role, category, action, outcome="SUCCESS", detail="", db_path=None):
-    """Record login, feature usage, config change, or error event into offline SQLite system_logs."""
+    """Record login, feature usage, config change, or error event into offline SQLite system_logs.
+    The detail text is redacted (credentials / session values / tokens) before it is stored."""
+    detail = redact_event_text(detail)
     try:
         path = db_path or os.path.join(tool_dir(), "fwaudit_history.db")
@@ -10432,17 +10456,45 @@
     SIM_TAG = "[SIMULATED ALGOSEC DATA - OFFLINE DEVELOPMENT MODE]"
 
-    class _SimCore(object):
-        """Core seen by the companion modules in offline development mode: identical,
-        except that every report title is stamped as SIMULATED."""
-        SIMULATED = True
-
-        def __init__(self, real):
+    _prov_tls = threading.local()   # per-thread data-provenance label for the export being written
+
+    class _ProvCore(object):
+        """Core seen by the companion modules: identical, except that report titles carry the data provenance.
+        Default: SIMULATED in offline development mode, nothing extra in real mode. An export of imported or
+        mixed data sets a label for its own thread only (see _provenance), so no shared state is swapped and
+        modules working in other threads are not affected."""
+
+        def __init__(self, real, simulated):
             self.__dict__["_real"] = real
+            self.__dict__["SIMULATED"] = bool(simulated)
 
         def __getattr__(self, name):
             return getattr(self.__dict__["_real"], name)
 
+        @property
+        def PROVENANCE(self):
+            lab_ = getattr(_prov_tls, "label", None)
+            return lab_ or ("SIMULATED ALGOSEC DATA - OFFLINE DEVELOPMENT MODE (not real Bank firewall data)" if self.SIMULATED else None)
+
         def title_block(self, ws, title, lines=()):
-            return self.__dict__["_real"].title_block(ws, "%s  %s" % (SIM_TAG, title), lines)
+            lab_ = getattr(_prov_tls, "label", None)
+            tag_ = ("[%s]" % lab_) if lab_ else (SIM_TAG if self.SIMULATED else "")
+            return self.__dict__["_real"].title_block(ws, ("%s  %s" % (tag_, title)) if tag_ else title, lines)
+
+    def _SimCore(real):
+        return _ProvCore(real, True)
+
+    class _provenance(object):
+        """with _provenance('IMPORTED DATA'): ... -> exports written in this thread carry that label."""
+
+        def __init__(self, label):
+            self.label, self.prev = label, None
+
+        def __enter__(self):
+            self.prev = getattr(_prov_tls, "label", None)
+            _prov_tls.label = self.label or None
+            return self
+
+        def __exit__(self, *_):
+            _prov_tls.label = self.prev
 
     def _ui_error_text(msg, limit=600):
@@ -10464,5 +10516,5 @@
             keep.append(ln.rstrip())
         t = "\n".join(x for x in keep if x.strip())
-        t = re.sub(r"(?i)(phpsessid|jsessionid|session(id)?|token|cookie|password)\s*[=:]\s*[^\s;&,\"']+", r"\1=***", t)
+        t = redact_event_text(t)
         t = re.sub(r"[ \t]{2,}", " ", t).strip()
         if len(t) > limit:
@@ -10470,7 +10522,26 @@
         return t or "An error occurred (details in the log file)."
 
+    class _RedactLogFilter(logging.Filter):
+        """Diagnostic log redaction: no credentials, session values or tokens reach fwaudit.log."""
+
+        def filter(self, record):
+            try:
+                msg_ = record.getMessage()
+                if record.exc_info and not record.exc_text:
+                    record.exc_text = logging.Formatter().formatException(record.exc_info)
+                if record.exc_text:
+                    record.exc_text = redact_event_text(record.exc_text)
+                record.msg, record.args = redact_event_text(msg_), None
+            except Exception:
+                pass
+            return True
+
+    _fw_logger = logging.getLogger("fwaudit")
+    if not any(isinstance(f_, _RedactLogFilter) for f_ in _fw_logger.filters):
+        _fw_logger.addFilter(_RedactLogFilter())
+
     def _core_for_modules(real_core):
         run_mode["real_core"] = real_core
-        return _SimCore(real_core) if run_mode["mode"] == "mock" else real_core
+        return _ProvCore(real_core, run_mode["mode"] == "mock")
 
     def _register_module(mod_, core_):
@@ -13653,5 +13724,5 @@
         if rc_ is not None:
             for m_ in run_mode["modules"]:
-                m_.set_core(_SimCore(rc_) if mock_ else rc_)
+                m_.set_core(_ProvCore(rc_, mock_))
         try:                                 # defined later in run_gui; resolved at call time
             in_state["index"] = None
@@ -13806,5 +13877,5 @@
 
     def _as_log(msg):
-        as_q.put(("log", msg))
+        as_q.put(("log", redact_event_text(msg)))
 
     def _as_settings():
@@ -13964,5 +14035,5 @@
                    "Searching AlgoSec for %d IP(s)…" % len(ips_))
 
-    def _as_changes():
+    def _as_changes(allow_oor=False):
         m_, cl_ = as_state["mod"], as_state["client"]
         devs_ = _as_selected_devices()
@@ -13989,5 +14060,5 @@
         _as_thread(lambda: ("changes", m_.extract_changes(cl_ if src_ == "algosec" else None, _as_settings(), devs_, d_a, d_b,
                                                           per_day=bool(v_chg_perday.get()), source=src_,
-                                                          base_dir=tool_dir(), progress=_as_log)),
+                                                          base_dir=tool_dir(), progress=_as_log, allow_out_of_range=allow_oor)),
                    "Extracting changes %s → %s for %d firewall(s)…" % (d_a, d_b, len(devs_)))
 
@@ -14000,4 +14071,6 @@
     def _as_probe():
         m_, cl_ = as_state["mod"], as_state["client"]
+        if not _confirm_inspection("Probe API", m_.PROBE_ENDPOINT_KEYS):
+            return
         sel_ = _as_selected_devices()
         _as_thread(lambda: ("probe", m_.run_probe(cl_, _as_settings(), base_dir=tool_dir(),
@@ -14005,6 +14078,21 @@
                    "Probing AlgoSec API…")
 
+    def _confirm_inspection(kind_, keys_):
+        """API inspection runs only when an authorised operator starts it and has seen what will be queried."""
+        cl_ = as_state.get("client")
+        if cl_ is None:
+            return False
+        if run_mode["mode"] == "real" and not _require_role(("Admin", "Analyst"), kind_):
+            return False
+        lines_ = ["%-5s %s" % tuple(cl_.endpoints.get(k_, ("?", k_))) for k_ in keys_]
+        return messagebox.askyesno(kind_, "%s will send these READ-ONLY requests to %s:\n\n%s\n\nNo firewall configuration is changed, "
+                                   "no rule is deployed and no credentials are exported. Continue?" % (
+                                       kind_, "the SIMULATED AlgoSec on this computer" if getattr(cl_, "simulated", False)
+                                       else "the AlgoSec server", "\n".join(lines_)))
+
     def _as_schema_dump():
         m_, cl_ = as_state["mod"], as_state["client"]
+        if not _confirm_inspection("Export Sanitized Schema Dump", m_.SCHEMA_ENDPOINT_KEYS):
+            return
         sel_ = _as_selected_devices()
         lab_ = "SIMULATED" if getattr(cl_, "simulated", False) else "REAL"
@@ -14158,4 +14246,13 @@
                 elif what_ == "changes":
                     c_ = pl_[1]
+                    if c_.get("needs_confirmation"):
+                        oor_ = c_["out_of_range"]
+                        if messagebox.askyesno("Snapshots outside the requested period", "No stored snapshots bound the requested period "
+                                               "for %d firewall/period(s):\n\n%s\n\nCompare the available snapshots instead? Reports are marked "
+                                               "OUT-OF-RANGE FALLBACK with the real dates." % (len(oor_), "\n".join(
+                                                   "%s: requested %s..%s, available %s -> %s" % (o_["device"], o_["requested"][0], o_["requested"][1],
+                                                                                                 o_["candidate"][0], o_["candidate"][1]) for o_ in oor_[:12]))):
+                            root.after(50, lambda: _as_changes(True))
+                            continue
                     if c_.get("fallback"):
                         _as_log("NOTICE: " + c_["hint"])
@@ -14298,9 +14395,10 @@
                 else:
                     lab_, msg_ = pl_
+                    msg_ = _ui_error_text(msg_)          # sanitize BEFORE it is persisted or shown
                     if pg_state["on_prog"]:
                         pg_state["on_prog"](0, 0, "Failed")
                     record_system_event(_ov_user() or "Operator", get_user_role(_ov_user() or ""), "Error",
                                         (busy_page or "ALGOSEC").upper(), "FAILED", msg_[:300])
-                    messagebox.showerror(lab_, _ui_error_text(msg_))
+                    messagebox.showerror(lab_, msg_)
         except queue.Empty:
             pass
@@ -14510,11 +14608,28 @@
         return out_
 
-    def _save_path(default_name, source="algosec"):
-        """source='algosec': data from the active AlgoSec provider (SIMULATED_ prefix in offline mode);
-        source='uploaded': data from files the user uploaded -> UPLOADED_FILE_ prefix, never SIMULATED_."""
-        if source == "uploaded":
-            default_name = default_name if default_name.startswith("UPLOADED_FILE_") else "UPLOADED_FILE_" + default_name
-        else:
+    # data provenance (same values as fwaudit_ops; kept here so no page needs an extra module just for labels)
+    PROV_SIMULATED, PROV_IMPORTED, PROV_LIVE = "SIMULATED DATA", "IMPORTED DATA", "LIVE ALGOSEC DATA"
+
+    def _prov_label(parts):
+        ps_ = sorted(set(p_ for p_ in parts if p_))
+        return "" if not ps_ else (ps_[0] if len(ps_) == 1 else "MIXED SOURCES: " + " + ".join(ps_))
+
+    def _prov_prefix(label):
+        if not label:
+            return ""
+        if label.startswith("MIXED"):
+            return "MIXED_SOURCES_"
+        return {PROV_IMPORTED: "UPLOADED_FILE_", PROV_SIMULATED: "SIMULATED_", PROV_LIVE: ""}.get(label, "")
+
+    def _mode_provenance():
+        return PROV_SIMULATED if run_mode["mode"] == "mock" else PROV_LIVE
+
+    def _save_path(default_name, prefix=None):
+        """prefix=None: data from the active AlgoSec provider (SIMULATED_ in offline mode).
+        prefix='UPLOADED_FILE_' / 'MIXED_SOURCES_' / '': name chosen from the data's own provenance."""
+        if prefix is None:
             default_name = _sim_name(default_name)
+        elif prefix and not default_name.startswith(prefix):
+            default_name = prefix + default_name
         d_ = _rv_paths()["exports"]
         os.makedirs(d_, exist_ok=True)
@@ -15042,5 +15157,6 @@
             store_, trail_ = _rv_store()
             store_.apply(rs_)
-            rt_state.update(raw=raw_, results=rs_, summaries=sms_)
+            rt_state.update(raw=raw_, results=rs_, summaries=sms_, provenance=_prov_label(
+                ([_mode_provenance()] if cl_ is not None else []) + ([PROV_IMPORTED] if imp_ else [])))
             snap_ = T_.save_run_snapshot(os.path.join(_as_data_root(), "tightening", "runs"), "tightening", raw_, rs_, _ov_user())
             for sm_ in sms_:
@@ -15089,10 +15205,12 @@
 
     def _rt_export_custom():
-        p_ = _save_path("PolicyPulse_Rule_Tightening_%s.xlsx" % _stamp())
+        label_ = rt_state.get("provenance") or _mode_provenance()
+        p_ = _save_path("PolicyPulse_Rule_Tightening_%s.xlsx" % _stamp(), prefix=_prov_prefix(label_))
         if not p_:
             return
         T_ = _tight_module()
         store_, trail_ = _rv_store()
-        T_.write_tightening_custom(rt_state["results"], rt_state["summaries"], p_, _ov_user(), trail_)
+        with _provenance(label_ if label_ != _mode_provenance() else None):
+            T_.write_tightening_custom(rt_state["results"], rt_state["summaries"], p_, _ov_user(), trail_)
         toast("PolicyPulse report saved", os.path.basename(p_), "ok", action=("Open report", lambda: _open_path(p_)))
 
@@ -16736,4 +16854,11 @@
         uploads_ = list(ri_state["uploads"])
         scope_ = list(ri_state["scope"])
+        # provenance of each input, decided independently: uploaded file -> IMPORTED; stored snapshots -> the provider's
+        # (SIMULATED offline / LIVE at the Bank); change-report audit -> online (provider) or offline Run Audit files (IMPORTED)
+        parts_ = [PROV_IMPORTED if ev_mode == "upload" else _mode_provenance()]
+        if audit_:
+            ctx_now = last_ctx_holder.get("ctx")
+            parts_.append(_mode_provenance() if (ctx_now is not None and ctx_now is last_ctx_holder.get("online_ctx")) else PROV_IMPORTED)
+        prov_label = _prov_label(parts_)
 
         def work(prog):
@@ -16758,5 +16883,5 @@
             v_["problems"] = problems_
             prog(3, 3, "Done")
-            return v_, {"policy": pol_, "audit": audit_lab}
+            return v_, {"policy": pol_, "audit": audit_lab, "provenance": prov_label}
 
         def done(r_):
@@ -16789,19 +16914,13 @@
         if not v_:
             return
-        uploaded_ = str((ri_state.get("sources") or {}).get("policy", "")).startswith("uploaded")
-        p_ = _save_path("PolicyPulse_RFC_PIR_Report_%s.xlsx" % _stamp(), source="uploaded" if uploaded_ else "algosec")
+        O_ = _ops_module()
+        src_ = dict(ri_state.get("sources") or {})
+        label_ = src_.get("provenance") or _mode_provenance()
+        p_ = _save_path("PolicyPulse_RFC_PIR_Report_%s.xlsx" % _stamp(), prefix=_prov_prefix(label_))
         if p_:
-            O_ = _ops_module()
-            rc_ = run_mode.get("real_core")
-            if uploaded_ and run_mode["mode"] == "mock" and rc_ is not None:
-                # evidence came from the user's own files: write it without the SIMULATED title stamp
-                O_.set_core(rc_)
-                try:
-                    O_.export_rfc_report(v_, p_, _ov_user(), ri_state.get("sources"))
-                finally:
-                    O_.set_core(_SimCore(rc_))
-            else:
-                O_.export_rfc_report(v_, p_, _ov_user(), ri_state.get("sources"))
-            _rv_store()[1].add("export_rfc_report", _ov_user(), "", "", {"path": p_, "evidence": "uploaded" if uploaded_ else run_mode["mode"]})
+            # provenance label for THIS thread only - no shared module state is swapped
+            with _provenance(label_):
+                O_.export_rfc_report(v_, p_, _ov_user(), src_)
+            _rv_store()[1].add("export_rfc_report", _ov_user(), "", "", {"path": p_, "provenance": label_})
             toast("PIR report saved", os.path.basename(p_), "ok", action=("Open", lambda: _open_path(p_)))
 
@@ -17766,20 +17885,49 @@
         out_dir_ = os.path.join(_as_data_root(), "online_audit", "%s_to_%s_%s" % (min(d0_, d1_), max(d0_, d1_), _stamp()))
 
-        def work(prog):
-            prog(0, 2, "Pulling changes from AlgoSec for %d firewall(s)" % len(devs_))
-            ex_ = m_.extract_changes(cl_, s_, devs_, d0_, d1_, per_day=per_, source=src_, base_dir=tool_dir(),
-                                     progress=lambda t_: (_as_log(t_), prog(0, 2, t_)))
-            if not ex_["files"]:
-                raise AuditError("No change reports could be pulled from AlgoSec. %s %s" % (
-                    ex_.get("hint") or "", "; ".join("%s %s..%s: %s" % tuple(e_) for e_ in ex_["errors"][:4])))
-            prog(1, 2, "Running the PIR audit (same engine as Run Audit)")
-            ctx_, outs_ = run_audit([ex_["folder"]], rfc_, out_dir_, load_config(), None,
-                                    progress=lambda t_: prog(1, 2, t_), smax_path=smax_ or None, operator=op_)
-            outs_ = _sim_rename_outputs(outs_)
-            prog(2, 2, "Done")
-            return ex_, ctx_, outs_
+        def make_work(allow_oor, use_existing):
+            def work(prog):
+                prog(0, 2, "Pulling changes from AlgoSec for %d firewall(s)" % len(devs_))
+                if use_existing is not None:
+                    ex_ = use_existing
+                else:
+                    ex_ = m_.extract_changes(cl_, s_, devs_, d0_, d1_, per_day=per_, source=src_, base_dir=tool_dir(),
+                                             progress=lambda t_: (_as_log(t_), prog(0, 2, t_)), allow_out_of_range=allow_oor)
+                    if ex_.get("needs_confirmation") and not allow_oor:
+                        return ("confirm", ex_)          # never substitute other dates silently - ask the operator
+                if not ex_["files"]:
+                    raise AuditError("No change reports could be pulled from AlgoSec. %s %s" % (
+                        ex_.get("hint") or "", "; ".join("%s %s..%s: %s" % tuple(e_) for e_ in ex_["errors"][:4])))
+                prog(1, 2, "Running the PIR audit (same engine as Run Audit)")
+                ctx_, outs_ = run_audit([ex_["folder"]], rfc_, out_dir_, load_config(), None,
+                                        progress=lambda t_: prog(1, 2, t_), smax_path=smax_ or None, operator=op_)
+                outs_ = _sim_rename_outputs(outs_)
+                prog(2, 2, "Done")
+                return ex_, ctx_, outs_
+            return work
+
+        def done_or_confirm(r_):
+            if isinstance(r_, tuple) and len(r_) == 2 and r_[0] == "confirm":
+                ex_ = r_[1]
+                lines_ = ["%s: requested %s..%s, stored snapshots available %s -> %s" % (
+                    o_["device"], o_["requested"][0], o_["requested"][1], o_["candidate"][0], o_["candidate"][1]) for o_ in ex_["out_of_range"][:12]]
+                if messagebox.askyesno("Snapshots outside the requested period",
+                                       "No stored snapshots bound the requested period for %d firewall/period(s):\n\n%s\n\n"
+                                       "Compare the available snapshots instead? The reports will be marked OUT-OF-RANGE FALLBACK "
+                                       "with the real dates.\n\nNo = audit only the firewalls that have data for the requested period."
+                                       % (len(ex_["out_of_range"]), "\n".join(lines_))):
+                    record_system_event(_ov_user() or "Operator", get_user_role(_ov_user() or ""), "Feature", "OUT_OF_RANGE_CONFIRMED",
+                                        "SUCCESS", "%d firewall/period(s)" % len(ex_["out_of_range"]))
+                    _pg_run("onaudit", make_work(True, None), done_or_confirm, "Online Run Audit (confirmed dates)…",
+                            lambda i, n, t: oa_prog.set(t))
+                elif ex_["files"]:
+                    _pg_run("onaudit", make_work(False, ex_), done_or_confirm, "Online Run Audit…", lambda i, n, t: oa_prog.set(t))
+                else:
+                    oa_prog.set("Not audited: no stored snapshots inside the requested period %s..%s (out-of-range comparison declined)."
+                                % (d0_, d1_))
+                return
+            _oa_done(r_)
 
         oa_state["last_args"] = {"rfc": rfc_, "smax": smax_, "op": op_, "devs": devs_, "src": src_, "out_root": out_dir_}
-        _pg_run("onaudit", work, lambda r_: _oa_done(r_), "Online Run Audit…", lambda i, n, t: oa_prog.set(t))
+        _pg_run("onaudit", make_work(False, None), done_or_confirm, "Online Run Audit…", lambda i, n, t: oa_prog.set(t))
 
     def _oa_done(r_):
@@ -18013,4 +18161,5 @@
             return
         _apply_ctx_to_gui(r_[1], r_[2])
+        last_ctx_holder["online_ctx"] = r_[1]           # provenance: this audit came from AlgoSec (simulated or live)
         select_page("results")
 
```


## fwaudit_ops.py  (+37 / -1 lines)

```diff
--- a/fwaudit_ops.py
+++ b/fwaudit_ops.py
@@ -472,4 +472,26 @@
 
 
+PROV_SIMULATED = "SIMULATED DATA"
+PROV_IMPORTED = "IMPORTED DATA"
+PROV_LIVE = "LIVE ALGOSEC DATA"
+
+
+def provenance_label(parts):
+    """Provenance of a result built from several inputs: one source -> its label; several -> MIXED SOURCES."""
+    ps = sorted(set(p for p in parts if p))
+    if not ps:
+        return ""
+    return ps[0] if len(ps) == 1 else "MIXED SOURCES: " + " + ".join(ps)
+
+
+def provenance_prefix(label):
+    """File-name prefix: never calls imported or live data 'simulated', never calls imported data 'live'."""
+    if not label:
+        return ""
+    if label.startswith("MIXED"):
+        return "MIXED_SOURCES_"
+    return {PROV_IMPORTED: "UPLOADED_FILE_", PROV_SIMULATED: "SIMULATED_", PROV_LIVE: ""}.get(label, "")
+
+
 def export_rfc_report(v, path, by="", sources=None):
     """Post-implementation review (PIR) workbook: RFC-wise, line-wise, firewall-wise, DC/DR, no-evidence."""
@@ -481,5 +503,6 @@
         "Generated %s by %s. Verification by actual flow coverage of each RFC line - never by rule-name similarity." % (_now(), by or "operator"),
         "Policy evidence: %s (%s) | Scope: %s" % ((sources or {}).get("policy", "stored AlgoSec snapshots"), v["index_freshness"], ", ".join(v["scope"])[:200]),
-        "Change-report evidence: %s" % ((sources or {}).get("audit") or "none (run an audit on Run Audit to add PIR verdicts)")])
+        "Change-report evidence: %s" % ((sources or {}).get("audit") or "none (run an audit on Run Audit to add PIR verdicts)")]
+        + (["Data provenance: %s" % sources["provenance"]] if (sources or {}).get("provenance") else []))
     C.table(ws, 6, ["Status", "RFCs"], [[k, c.get(k, 0)] for k in (ST_OK, ST_PART, ST_NONE, ST_SRC, ST_DST, ST_PORT, ST_FW, ST_DUP, ST_MAN)],
             [34, 10], center_cols=(2,))
@@ -775,4 +798,17 @@
         px = export_xfw(cf, [dc_], os.path.join(tmp, "x.xlsx"), "ganesh")
         check("cross-firewall export", os.path.isfile(px))
+        # ---- data provenance --------------------------------------------------
+        check("provenance: single sources keep their own label / prefix", provenance_label([PROV_IMPORTED]) == PROV_IMPORTED
+              and provenance_prefix(PROV_IMPORTED) == "UPLOADED_FILE_" and provenance_prefix(PROV_SIMULATED) == "SIMULATED_"
+              and provenance_prefix(PROV_LIVE) == "")
+        mixed = provenance_label([PROV_SIMULATED, PROV_IMPORTED, PROV_SIMULATED])
+        check("provenance: mixed sources named as mixed, never as live or simulated-only", mixed.startswith("MIXED SOURCES")
+              and PROV_IMPORTED in mixed and PROV_SIMULATED in mixed and provenance_prefix(mixed) == "MIXED_SOURCES_"
+              and provenance_label([PROV_IMPORTED, PROV_LIVE]).startswith("MIXED"))
+        pp = export_rfc_report(v, os.path.join(tmp, "prov.xlsx"), "tester", {"policy": "uploaded rulebase(s): x.xlsx", "provenance": PROV_IMPORTED})
+        wbp = C.XlsxBook(pp)
+        ptxt = " ".join(C.clean(c) for r in wbp.rows("Summary")[:6] for c in r)
+        wbp.close()
+        check("provenance written into the PIR report", "Data provenance: IMPORTED DATA" in ptxt, ptxt[:200])
     finally:
         shutil.rmtree(tmp, ignore_errors=True)
```


## fwaudit_tightening.py  (+3 / -0 lines)

```diff
--- a/fwaudit_tightening.py
+++ b/fwaudit_tightening.py
@@ -702,4 +702,7 @@
     """'SIMULATED ...' when PolicyPulse runs in offline development mode (set by the GUI on the core proxy)."""
     C = core()
+    prov = getattr(C, "PROVENANCE", None)          # per-export provenance label (imported / mixed / simulated)
+    if prov:
+        return prov
     if getattr(C, "SIMULATED", False):
         return "SIMULATED ALGOSEC DATA - OFFLINE DEVELOPMENT MODE (not real Bank firewall data)"
```
