# PolicyPulse — read-only Bank validation upgrades: exact code changes

Unified diffs of every file changed for the four upgrades (before → after). `-` lines were removed, `+` lines were added. Files not listed were not changed.


| File | Status | Lines |
|---|---|---|
| `fwaudit_algosec.py` | changed | +474 / -22 |
| `fwaudit_mock.py` | changed | +119 / -7 |
| `fwaudit_233.py` | changed | +73 / -7 |
| `fwaudit_ops.py` | unchanged | +0 / -0 |
| `fwaudit_tightening.py` | unchanged | +0 / -0 |


## fwaudit_algosec.py  (+474 / -22 lines)

```diff
--- a/fwaudit_algosec.py
+++ b/fwaudit_algosec.py
@@ -137,4 +137,58 @@
 def _redact(url):
     return re.sub(r"(session=)[^&]+", r"\1***", url)
+
+
+ERROR_TEXT_LIMIT = 240
+_HDR_LINE = re.compile(r"^\s*(via|x-[\w-]+|set-cookie|cookie|server|proxy-[\w-]+|forwarded|authorization|www-authenticate|"
+                       r"content-[\w-]+|connection|date|age|cache-control|pragma|transfer-encoding|keep-alive)\s*:", re.I)
+_STACK_LINE = re.compile(r"^\s*(traceback \(most recent call last\)|file \".+\", line \d+|at [\w$.<>]+\(.*\)|"
+                         r"\.\.\. \d+ more|caused by:|[\w.]+(exception|error)(:|$)|#\d+ \S+\(|\s{2,}\S+\.(py|java|php):\d+)", re.I)
+
+
+def clean_error_text(raw, limit=ERROR_TEXT_LIMIT):
+    """Server error body -> short, safe text: no HTML tags, no proxy/HTTP headers, no stack traces,
+    no session ids / cookies / tokens; truncated at a word boundary."""
+    if isinstance(raw, (bytes, bytearray)):
+        raw = raw.decode("utf-8", "replace")
+    txt = str(raw or "")
+    title = ""
+    if re.search(r"<\s*(html|head|body|title|h1|p|pre|div|br)\b", txt, re.I):
+        m = re.search(r"<title[^>]*>(.*?)</title>", txt, re.I | re.S)
+        title = re.sub(r"\s+", " ", m.group(1)).strip() if m else ""
+        txt = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", txt, flags=re.I | re.S)
+        txt = re.sub(r"<br\s*/?>|</p>|</h\d>|</div>|</pre>|</li>|</tr>", "\n", txt, flags=re.I)
+        txt = re.sub(r"<[^>]+>", " ", txt)
+        txt = re.sub(r"&nbsp;", " ", txt)
+        txt = re.sub(r"&lt;", "<", txt)
+        txt = re.sub(r"&gt;", ">", txt)
+        txt = re.sub(r"&amp;", "&", txt)
+    keep, in_stack = [], False
+    for ln in txt.splitlines():
+        if _HDR_LINE.match(ln):
+            continue
+        if _STACK_LINE.match(ln) or (in_stack and (ln.startswith((" ", "\t")) or not ln.strip())):
+            in_stack = True
+            continue
+        in_stack = False
+        if ln.strip():
+            keep.append(ln.strip())
+    out = " ".join(keep)
+    out = re.sub(r"(?i)(phpsessid|jsessionid|session(id)?|token|access_token|auth|password|cookie)\s*[=:]\s*[^\s;&,\"']+", r"\1=***", out)
+    out = re.sub(r"(?i)bearer\s+[A-Za-z0-9._\-]+", "Bearer ***", out)
+    out = re.sub(r"<[^>]*$", "", out)                  # dangling tag fragment
+    out = re.sub(r"\s+", " ", out).strip()
+    if title and title.lower() not in out.lower():
+        out = (title + " - " + out) if out else title
+    if len(out) > limit:
+        cut = out[:limit].rsplit(" ", 1)[0]
+        out = (cut if len(cut) > limit * 0.6 else out[:limit]).rstrip(" ,;:-") + " …"
+    return out or "(no details)"
+
+
+def _int_or_none(v):
+    try:
+        return int(str(v).strip())
+    except (TypeError, ValueError):
+        return None
 
 
@@ -278,5 +332,5 @@
                     time.sleep(1.5 * (attempt + 1))
                     continue
-                msg = raw[:400].decode("utf-8", "replace")
+                msg = clean_error_text(raw[:8000])
                 if status == 404 and not url_override and not _alt_tried:
                     alt = self._try_alternates(key, path_vars, query, body, form, _relogin, accept)
@@ -306,5 +360,5 @@
             out = json.loads(raw.decode("utf-8", "replace"))
         except ValueError:
-            snippet = raw[:200].decode("utf-8", "replace")
+            snippet = clean_error_text(raw[:8000], 160)
             raise AlgoSecError("Non-JSON answer from %s (HTTP %s): %s" % (_redact(url), status, snippet))
         if isinstance(out, dict) and out.get("status") is False and key not in ("login",):
@@ -433,12 +487,64 @@
         return out
 
-    def rules(self, entity):
-        r = self._request("rules", query={"entity": entity, "entityType": "FIREWALL"})
-        out = []
-        for dev in r if isinstance(r, list) else [r]:
+    @staticmethod
+    def _collect_rules(r, out):
+        """Rules from one response: [{'rules': [...]}], {'rules': [...]}, {'content': [...]}, or a bare rule list."""
+        n0 = len(out)
+        items = r if isinstance(r, list) else ((r.get("content") if isinstance(r.get("content"), list) else [r])
+                                               if isinstance(r, dict) else [])
+        for dev in items:
             if isinstance(dev, dict) and "rules" in dev:
                 out.extend(dev.get("rules") or [])
             elif isinstance(dev, dict) and ("ruleId" in dev or "ruleNum" in dev):
                 out.append(dev)
+        return len(out) - n0
+
+    def rules(self, entity, progress=None):
+        """All rules of one firewall. The first request is the documented one (no paging parameters).
+        Further pages are requested ONLY if the server's own answer advertises paging
+        (page-based: totalPages/pageNumber|page/pageSize|size; offset-based: offset/total[/count]),
+        using the parameter names the server reported. The rule count is checked against
+        totalElements/total so no rule is silently dropped."""
+        log = progress or self.log
+        q = {"entity": entity, "entityType": "FIREWALL"}
+        r = self._request("rules", query=q)
+        out = []
+        self._collect_rules(r, out)
+        meta = r if isinstance(r, dict) else {}
+        expected = _int_or_none(meta.get("totalElements", meta.get("total")))
+        pages = _int_or_none(meta.get("totalPages"))
+        if pages and pages > 1:
+            pkey = "pageNumber" if "pageNumber" in meta else ("page" if "page" in meta else ("currPageNumber" if "currPageNumber" in meta else "pageNumber"))
+            if pkey == "currPageNumber":
+                pkey = "pageNumber"
+            skey = "pageSize" if "pageSize" in meta else ("size" if "size" in meta else None)
+            start = _int_or_none(meta.get(pkey, meta.get("currPageNumber"))) or 0
+            for p in range(start + 1, start + pages):
+                qq = dict(q, **{pkey: p})
+                if skey and meta.get(skey):
+                    qq[skey] = meta[skey]
+                got = self._collect_rules(self._request("rules", query=qq), out)
+                if p % 5 == 0 or p == start + pages - 1:
+                    log("%s: rules page %d/%d (%d rules so far)" % (entity, p - start + 1, pages, len(out)))
+                if not got:
+                    break
+        elif "offset" in meta and expected is not None and len(out) < expected:
+            ckey = "count" if "count" in meta else ("limit" if "limit" in meta else None)
+            while len(out) < expected:
+                qq = dict(q, offset=len(out))
+                if ckey and meta.get(ckey):
+                    qq[ckey] = meta[ckey]
+                got = self._collect_rules(self._request("rules", query=qq), out)
+                if not got:
+                    break
+                if len(out) % 10000 < got:
+                    log("%s: rules %d/%d" % (entity, len(out), expected))
+        if expected is not None and len(out) != expected:
+            raise AlgoSecError("%s: rule list incomplete - AlgoSec reported %d rule(s) but %d were received "
+                               "(paging did not return every page)." % (entity, expected, len(out)))
+        ids = [str(x.get("ruleId", x.get("rule_id", ""))) for x in out if isinstance(x, dict)]
+        dup = len(ids) - len(set(i for i in ids if i)) - ids.count("")
+        if dup > 0:
+            log("%s: WARNING %d duplicate rule id(s) across pages." % (entity, dup))
         return out
 
@@ -870,5 +976,5 @@
     log = log or client.log
     t0 = time.time()
-    raw_rules = client.rules(dev["display"])
+    raw_rules = client.rules(dev["display"], progress=log)
     rules = [norm_rule(r) for r in raw_rules]
     objs = client.network_objects(dev["display"])
@@ -1553,4 +1659,28 @@
 
 
+FALLBACK_NOTICE = "exportChanges restricted for read-only account — falling back to local snapshot diff"
+
+
+def _export_unavailable_by_probe(root):
+    """Reason text if the latest saved API probe found exportChanges unavailable, else ''."""
+    probes = sorted(glob.glob(os.path.join(root, "algosec_api_probe_*.json")))
+    if not probes:
+        return ""
+    try:
+        with open(probes[-1], "r", encoding="utf-8") as f:
+            ec = ((json.load(f).get("checks") or {}).get("export_changes")) or {}
+    except (OSError, ValueError):
+        return ""
+    if ec and not ec.get("ok"):
+        return "API probe %s: %s" % (os.path.basename(probes[-1])[18:33], clean_error_text(ec.get("error") or "not available", 80))
+    return ""
+
+
+def _latest_two_snapshots(root, display):
+    snaps = [os.path.join(root, "snapshots", t, safe_name(display) + ".json") for t in snapshot_dates({"data_dir": root})]
+    snaps = [p for p in snaps if os.path.isfile(p)]
+    return (snaps[-2], snaps[-1]) if len(snaps) >= 2 else (None, None)
+
+
 def _snapshot_before(root, display, tag, inclusive):
     for t in reversed(snapshot_dates({"data_dir": root})):
@@ -1581,4 +1711,27 @@
     tz = s.get("time_zone") or "Asia/Kolkata"
     files, errors = [], []
+    # exportChanges is admin-only on AlgoSec. If the last API probe already found it unavailable, or it
+    # answers 403/404 now, fall back to this tool's stored snapshots instead of failing.
+    fb = {"reason": _export_unavailable_by_probe(root) if source == "algosec" else "", "logged": False, "lock": threading.Lock()}
+
+    def _fallback(reason):
+        with fb["lock"]:
+            if not fb["reason"]:
+                fb["reason"] = reason
+            if not fb["logged"]:
+                fb["logged"] = True
+                log(FALLBACK_NOTICE + " (%s)" % fb["reason"][:120])
+
+    def snapshot_pair(dev, p0, p1):
+        old_p = _snapshot_before(root, dev["display"], str(p0), inclusive=False)
+        new_p = _snapshot_before(root, dev["display"], str(p1), inclusive=True)
+        how = "dates"
+        if not old_p or not new_p or old_p == new_p:
+            if source == "algosec":          # fallback: latest saved snapshot vs the previous saved one
+                old_p, new_p = _latest_two_snapshots(root, dev["display"])
+                how = "latest"
+            if not old_p or not new_p or old_p == new_p:
+                raise AlgoSecError("no stored snapshots before %s and on/before %s - sync on those days first" % (p0, p1))
+        return old_p, new_p, how
 
     def one(dev, p0, p1):
@@ -1586,15 +1739,28 @@
         rec = {"device": dev["display"], "tree": dev["tree"], "from": str(p0), "to": str(p1), "method": "", "path": "",
                "rule_changes": "", "note": ""}
-        if source == "algosec":
-            raw, ext = client.export_changes(dev["tree"], _day_ms(p0), _day_ms(p1), tz)
-            path = os.path.join(folder, base_name + ext)
-            with open(path, "wb") as f:
-                f.write(raw)
-            rec.update(method="AlgoSec report", path=path)
-        else:
-            old_p = _snapshot_before(root, dev["display"], str(p0), inclusive=False)
-            new_p = _snapshot_before(root, dev["display"], str(p1), inclusive=True)
-            if not old_p or not new_p or old_p == new_p:
-                raise AlgoSecError("no stored snapshots before %s and on/before %s - sync on those days first" % (p0, p1))
+        use_snapshots = source != "algosec"
+        if source == "algosec" and not fb["reason"]:
+            try:
+                raw, ext = client.export_changes(dev["tree"], _day_ms(p0), _day_ms(p1), tz)
+                path = os.path.join(folder, base_name + ext)
+                with open(path, "wb") as f:
+                    f.write(raw)
+                rec.update(method="AlgoSec report", path=path)
+            except AuthError as e:
+                if "HTTP 403" not in str(e):
+                    raise
+                m_ = re.search(r"HTTP 403 from \S+: (.*)$", str(e), re.S)
+                _fallback("HTTP 403 from exportChanges: %s" % clean_error_text(m_.group(1) if m_ else "permission denied", 90))
+                use_snapshots = True
+            except AlgoSecError as e:
+                if "HTTP 404" not in str(e):
+                    raise
+                _fallback("exportChanges not available on this server (HTTP 404)")
+                use_snapshots = True
+        elif source == "algosec":
+            _fallback(fb["reason"])
+            use_snapshots = True
+        if use_snapshots:
+            old_p, new_p, how = snapshot_pair(dev, p0, p1)
             with open(old_p, "r", encoding="utf-8") as f:
                 old = json.load(f)
@@ -1606,5 +1772,8 @@
             path = os.path.join(folder, base_name + ".xlsx")
             write_change_report(old, new, diff, path, d_old, d_new)
-            rec.update(method="Snapshot compare (%s -> %s)" % (old["fetched_at"][:10], new["fetched_at"][:10]), path=path)
+            method = "Snapshot compare (%s -> %s)" % (old["fetched_at"][:10], new["fetched_at"][:10])
+            if source == "algosec":
+                method += " - FALLBACK: exportChanges restricted" + (", latest two saved snapshots" if how == "latest" else "")
+            rec.update(method=method, path=path)
         try:
             rep = C.read_report(path)
@@ -1635,4 +1804,7 @@
         hint = ("exportChanges is admin-only on AlgoSec. Ask for the admin flag on the API user, or use "
                 "'Compare my snapshots' (needs a daily sync on those days).")
+    if fb["reason"]:
+        hint = (FALLBACK_NOTICE + ". Changes were computed from stored snapshots (%s)." % fb["reason"][:120]
+                + ((" " + hint) if hint else ""))
     bk = C.Book()
     ws = bk.sheet("Changes Index")
@@ -1647,5 +1819,6 @@
     index = os.path.join(root, "changes_by_date", "Changes_Index_%s_to_%s%s.xlsx" % (a, b, "" if source == "algosec" else "_snapshots"))
     bk.save(index)
-    return {"folder": folder, "files": files, "errors": errors, "index": index, "hint": hint, "from": str(a), "to": str(b)}
+    return {"folder": folder, "files": files, "errors": errors, "index": index, "hint": hint, "from": str(a), "to": str(b),
+            "fallback": fb["reason"]}
 
 
@@ -1849,4 +2022,208 @@
 
 # =========================================================================
+# Sanitized schema / payload recorder (compare the simulator with the real server)
+# =========================================================================
+SCHEMA_VERSION = 1
+PAGINATION_KEYS = ("totalPages", "currPageNumber", "currPageElements", "pageNumber", "pageSize", "page", "size", "totalElements",
+                   "total", "offset", "count", "limit", "next", "nextPage", "previous", "last", "first", "hasMore", "cursor")
+_SENSITIVE_KEY = re.compile(r"(session|token|cookie|password|passwd|secret|auth|credential|key$)", re.I)
+_IPV4 = r"(?:\d{1,3}\.){3}\d{1,3}"
+
+
+def _mask_str(key, v):
+    """Never return the value - only a type tag."""
+    t = v.strip()
+    if _SENSITIVE_KEY.search(str(key or "")):
+        return "<redacted>"
+    if re.fullmatch(_IPV4, t):
+        return "<ipv4>"
+    if re.fullmatch(_IPV4 + r"/\d{1,2}", t):
+        return "<ipv4-cidr>"
+    if re.fullmatch(_IPV4 + r"\s*-\s*" + _IPV4, t):
+        return "<ipv4-range>"
+    if ":" in t and re.fullmatch(r"[0-9a-fA-F:]+(/\d{1,3})?", t) and t.count(":") >= 2:
+        return "<ipv6>"
+    if re.fullmatch(r"\d{4}-\d{2}-\d{2}([ T]\d{2}:\d{2}(:\d{2})?(\.\d+)?Z?)?", t) or re.fullmatch(r"[A-Z][a-z]{2}-\d{2}-\d{4}( \d{2}:\d{2})?", t):
+        return "<datetime>"
+    if re.fullmatch(r"\d{12,13}", t):
+        return "<epoch-ms>"
+    if re.fullmatch(r"-?\d+", t):
+        return "<int-string>"
+    if re.fullmatch(r"(tcp|udp|icmp|any)(/[\d*\-]+)?(/\*)?", t, re.I):
+        return "<service-def>"
+    if t.startswith(("/", "http")):
+        return "<url>"
+    return "<str len=%d>" % len(t)
+
+
+def _mask_key(k):
+    ks = str(k)
+    if re.fullmatch(_IPV4 + r"(/\d{1,2})?", ks):
+        return "<ipv4-key>"
+    return ks
+
+
+def sanitized_schema(v, key=None, depth=0, max_items=5):
+    """JSON value -> structure with exact key names and types, all values masked."""
+    if depth > 12:
+        return {"type": "…"}
+    if isinstance(v, dict):
+        return {"type": "object", "keys": dict((_mask_key(k), sanitized_schema(x, k, depth + 1, max_items)) for k, x in v.items())}
+    if isinstance(v, list):
+        items = [sanitized_schema(x, key, depth + 1, max_items) for x in v[:max_items]]
+        merged = _merge_schemas(items) if items else {"type": "unknown (empty list)"}
+        return {"type": "array", "length": len(v), "items": merged}
+    if isinstance(v, bool):
+        return {"type": "boolean"}
+    if isinstance(v, int):
+        return {"type": "integer"}
+    if isinstance(v, float):
+        return {"type": "number"}
+    if v is None:
+        return {"type": "null"}
+    return {"type": "string", "example": _mask_str(key, str(v))}
+
+
+def _merge_schemas(items):
+    out = None
+    for it in items:
+        if out is None:
+            out = json.loads(json.dumps(it))
+            continue
+        if out.get("type") != it.get("type"):
+            types = set(str(out.get("type")).split("|")) | {str(it.get("type"))}
+            out = {"type": "|".join(sorted(types))}
+            continue
+        if it.get("type") == "string":
+            tags = set(str(out.get("example", "")).split("|")) | {str(it.get("example", ""))}
+            out["example"] = "|".join(sorted(t for t in tags if t))
+        elif it.get("type") == "object":
+            for k, sv in (it.get("keys") or {}).items():
+                if k not in out["keys"]:
+                    out["keys"][k] = sv
+                    sv.setdefault("optional", True)
+            for k in out["keys"]:
+                if k not in (it.get("keys") or {}):
+                    out["keys"][k]["optional"] = True
+        elif it.get("type") == "array":
+            out["items"] = _merge_schemas([out.get("items") or {}, it.get("items") or {}])
+    return out or {}
+
+
+def _pagination_of(obj):
+    if isinstance(obj, dict):
+        found = dict((k, type(obj[k]).__name__) for k in PAGINATION_KEYS if k in obj)
+        for k, v in obj.items():
+            if isinstance(v, dict):
+                sub = dict(("%s.%s" % (k, kk), t) for kk, t in _pagination_of(v).items())
+                found.update(sub)
+        return found
+    return {}
+
+
+def schema_dump(client, s, base_dir=None, device=None, source_label="REAL", progress=None):
+    """Record HTTP status, top-level keys, nested field types and paging structure of every probed
+    endpoint. All values are masked (IPs, names, comments, hostnames, tokens) - only key names and
+    types are kept. Saved as JSON in the active data folder."""
+    log = progress or client.log
+    devs = []
+    try:
+        devs = client.devices()
+    except AlgoSecError as e:
+        log("Schema dump: device list not available (%s)" % clean_error_text(str(e), 100))
+    d = device or (devs[0] if devs else None)
+    tree, disp = (d["tree"], d["display"]) if d else ("<none>", "<none>")
+    calls = [
+        ("devices", {}, None, None),
+        ("allowed_devices", {}, {"domain": 0}, None),
+        ("rules", {}, {"entity": disp, "entityType": "FIREWALL"}, None),
+        ("network_objects", {}, {"entity": disp, "entityType": "device", "size": 5, "page": 1}, None),
+        ("services", {}, {"entity": disp, "entityType": "FIREWALL", "page": 0, "size": 5}, None),
+        ("hit_count", {}, None, {"deviceTreeName": tree, "latestReport": True, "pageSize": 5, "page": 0}),
+        ("unused", {"device": tree}, {"pageNumber": 0, "pageSize": 5}, None),
+        ("covered", {"device": tree}, {"pageNumber": 0, "pageSize": 5}, None),
+        ("risky", {}, {"entity": disp, "entityType": "FIREWALL", "responseType": "json"}, None),
+        ("permissive", {"device": tree}, {"pageNumber": 0, "pageSize": 5, "includeAllRuleInfo": "true"}, None),
+        ("groups", {}, None, None),
+        ("query", {}, {"resolveFqdn": "false", "includeRulesZones": "true", "includeDevicesPaths": "true"},
+         {"queryInput": [{"source": ["10.0.0.1"], "destination": ["10.0.0.2"], "service": ["tcp/443"], "user": ["any"],
+                          "application": ["any"]}], "queryTarget": ""}),
+        ("routing", {}, None, {"source": "10.0.0.1", "destination": "10.0.0.2"}),
+    ]
+    out = {"schema_version": SCHEMA_VERSION, "connector": CONNECTOR_VERSION, "source": source_label,
+           "generated_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "server": "<redacted>",
+           "device_used": "<redacted>", "device_count": len(devs),
+           "redaction": "All string values replaced by type tags (<ipv4>, <str len=N>, ...); numbers by their type. "
+                        "Key names, nesting, list lengths and paging fields are exact.", "endpoints": {}}
+    for key, pv, q, body in calls:
+        method, path = client.endpoints.get(key, ("?", "?"))
+        rec = {"method": method, "path_template": path}
+        try:
+            st_, ct_, raw_, _u = client._raw(key, pv or None, q, body=body, _relogin=True)
+            rec.update(http_status=st_, content_type=(ct_ or "").split(";")[0][:60], bytes=len(raw_))
+            try:
+                obj = json.loads(raw_.decode("utf-8", "replace")) if raw_ else None
+                rec["top_level"] = "array" if isinstance(obj, list) else ("object" if isinstance(obj, dict) else type(obj).__name__)
+                rec["top_level_keys"] = sorted(_mask_key(k) for k in obj.keys()) if isinstance(obj, dict) else []
+                rec["pagination"] = _pagination_of(obj)
+                rec["schema"] = sanitized_schema(obj)
+            except ValueError:
+                rec["top_level"] = "non-JSON"
+            rec["ok"] = True
+        except AlgoSecError as e:
+            m = re.search(r"HTTP (\d{3})", str(e))
+            rec.update(ok=False, http_status=int(m.group(1)) if m else None, error_class=type(e).__name__,
+                       error=("HTTP %s" % m.group(1)) if m else "no HTTP answer (timeout / connection / TLS)")
+        out["endpoints"][key] = rec
+        log("Schema %-16s %s" % (key, ("HTTP %s" % rec.get("http_status")) if rec.get("ok") else rec.get("error")))
+    root = _data_root(s, base_dir)
+    os.makedirs(root, exist_ok=True)
+    path = os.path.join(root, "AlgoSec_Schema_Dump_%s_%s.json" % (source_label, datetime.datetime.now().strftime("%Y%m%d_%H%M%S")))
+    with open(path, "w", encoding="utf-8") as f:
+        json.dump(out, f, indent=2, sort_keys=True)
+    return {"path": path, "endpoints": len(out["endpoints"]), "ok": sorted(k for k, v in out["endpoints"].items() if v.get("ok")),
+            "failed": sorted(k for k, v in out["endpoints"].items() if not v.get("ok"))}
+
+
+def compare_schema_dumps(a, b):
+    """Differences between two schema dumps (e.g. SIMULATED vs REAL): endpoints, status, keys, types, paging."""
+    if isinstance(a, str):
+        with open(a, "r", encoding="utf-8") as f:
+            a = json.load(f)
+    if isinstance(b, str):
+        with open(b, "r", encoding="utf-8") as f:
+            b = json.load(f)
+    diffs = []
+
+    def walk(x, y, path):
+        tx, ty = (x or {}).get("type"), (y or {}).get("type")
+        if x is None or y is None:
+            diffs.append((path, "only in " + ("A" if y is None else "B"), tx or ty))
+            return
+        if tx != ty:
+            diffs.append((path, "type", "%s vs %s" % (tx, ty)))
+            return
+        if tx == "object":
+            kx, ky = x.get("keys") or {}, y.get("keys") or {}
+            for k in sorted(set(kx) | set(ky)):
+                walk(kx.get(k), ky.get(k), path + "." + k)
+        elif tx == "array":
+            walk(x.get("items"), y.get("items"), path + "[]")
+    ea, eb = a.get("endpoints") or {}, b.get("endpoints") or {}
+    for ep in sorted(set(ea) | set(eb)):
+        x, y = ea.get(ep), eb.get(ep)
+        if x is None or y is None:
+            diffs.append((ep, "endpoint only in " + ("A" if y is None else "B"), ""))
+            continue
+        if x.get("http_status") != y.get("http_status"):
+            diffs.append((ep, "http_status", "%s vs %s" % (x.get("http_status"), y.get("http_status"))))
+        if x.get("pagination") != y.get("pagination"):
+            diffs.append((ep, "pagination", "%s vs %s" % (x.get("pagination"), y.get("pagination"))))
+        if x.get("schema") or y.get("schema"):
+            walk(x.get("schema"), y.get("schema"), ep)
+    return diffs
+
+
+# =========================================================================
 # Offline self-test against a local mock AlgoSec
 # =========================================================================
@@ -1876,4 +2253,66 @@
         if not cond:
             fails.append(label)
+
+    # --- error-text hardening (no server needed) ---
+    proxy_page = (b"<html><head><title>502 Bad Gateway</title></head><body><h1>Bad Gateway</h1><p>The proxy server received an "
+                  b"invalid response from an upstream server.</p><pre>Traceback (most recent call last):\n  File \"/opt/app/x.py\", line 10, in f\n"
+                  b"ValueError: boom\n\tat com.algosec.api.Rules.get(Rules.java:42)\n</pre>\nVia: 1.1 proxy01.bank.internal\n"
+                  b"X-Forwarded-For: 10.9.8.7\nSet-Cookie: PHPSESSID=abc123def; path=/\nsession=xyz789 token=SECRET1</body></html>")
+    ce = clean_error_text(proxy_page)
+    check("error text: HTML tags stripped, title kept", "<" not in ce and ">" not in ce and "502 Bad Gateway" in ce, ce)
+    check("error text: no stack trace, no proxy headers, no cookies/tokens", not any(x in ce for x in (
+        "Traceback", "Rules.java", "x.py", "proxy01", "10.9.8.7", "abc123def", "xyz789", "SECRET1", "Set-Cookie", "Via:")), ce)
+    check("error text: truncated cleanly", len(clean_error_text("word " * 500)) <= ERROR_TEXT_LIMIT + 2
+          and clean_error_text("word " * 500).endswith("…"))
+
+    # --- rule pagination driven by the server's own paging fields (stub client, no server) ---
+    class _PagedStub(AlgoSecClient):
+        def __init__(self, total, size, style, drop_page=None):
+            AlgoSecClient.__init__(self, "http://127.0.0.1:1")
+            self.total, self.size, self.style, self.drop_page, self.calls_q = total, size, style, drop_page, []
+
+        def _request(self, key, path_vars=None, query=None, body=None, form=None, _relogin=True):
+            q = dict(query or {})
+            self.calls_q.append(q)
+            if self.style == "page":
+                p = int(q.get("pageNumber", 0))
+                lo = p * self.size
+                chunk = [] if p == self.drop_page else [{"ruleId": "R%d" % i, "ruleNum": str(i)} for i in range(lo, min(lo + self.size, self.total))]
+                return {"totalPages": (self.total + self.size - 1) // self.size, "pageNumber": p, "pageSize": self.size,
+                        "totalElements": self.total, "content": [{"name": "t", "rules": chunk}]}
+            off = int(q.get("offset", 0))
+            return {"offset": off, "count": self.size, "total": self.total,
+                    "rules": [{"ruleId": "R%d" % i, "ruleNum": str(i)} for i in range(off, min(off + self.size, self.total))]}
+    st1 = _PagedStub(2500, 1000, "page")
+    r1 = st1.rules("FW")
+    check("paging (page-based): all rules, in order, page params as reported", len(r1) == 2500 and r1[-1]["ruleId"] == "R2499"
+          and [q.get("pageNumber") for q in st1.calls_q] == [None, 1, 2] and st1.calls_q[1].get("pageSize") == 1000, len(r1))
+    st2 = _PagedStub(2500, 1000, "offset")
+    check("paging (offset-based): all rules", len(st2.rules("FW")) == 2500 and [q.get("offset") for q in st2.calls_q] == [None, 1000, 2000])
+    try:
+        _PagedStub(2500, 1000, "page", drop_page=1).rules("FW")
+        ok = False
+    except AlgoSecError as e:
+        ok = "incomplete" in str(e)
+    check("paging: a missing page is detected (rule count vs totalElements), never silently dropped", ok)
+    check("paging: unpaged list answer unchanged", AlgoSecClient._collect_rules([{"name": "t", "rules": [{"ruleId": "a"}, {"ruleId": "b"}]}], []) == 2)
+
+    # --- sanitized schema (no server needed) ---
+    sample = {"totalPages": 3, "pageNumber": 0, "content": [{"ruleId": "R1", "source": ["10.1.1.5", "10.0.0.0/8"], "comment": "Approved by J. Smith",
+                                                             "hits": 12, "enabled": True, "device": "fw-bank-dc-01.bank.internal",
+                                                             "range": "10.1.0.0 - 10.1.1.4", "lastUse": "2026-11-25 12:00"}],
+              "SessionID": "abc123", "10.9.9.9": {"x": 1}}
+    sch = json.dumps(sanitized_schema(sample))
+    check("schema: key names and types kept", all(k in sch for k in ('"ruleId"', '"source"', '"comment"', '"hits"', '"integer"', '"boolean"', '"array"')))
+    check("schema: IPs / names / comments / hostnames / tokens masked", not any(x in sch for x in (
+        "10.1.1.5", "10.0.0.0", "J. Smith", "bank.internal", "abc123", "10.9.9.9", "2026-11-25")) and "<ipv4>" in sch and "<ipv4-cidr>" in sch
+          and "<ipv4-range>" in sch and "<redacted>" in sch and "<datetime>" in sch, sch[:300])
+    check("schema: pagination fields detected", _pagination_of(sample) == {"totalPages": "int", "pageNumber": "int"})
+    da = {"endpoints": {"rules": {"http_status": 200, "pagination": {}, "schema": sanitized_schema({"a": 1, "b": "x"})}}}
+    db = {"endpoints": {"rules": {"http_status": 200, "pagination": {"totalPages": "int"}, "schema": sanitized_schema({"a": "1", "c": [1]})}},
+          "x": {}}
+    dd = compare_schema_dumps(da, db)
+    check("schema diff: type change, missing/extra keys and paging differences found", len(dd) >= 4
+          and any(d[1] == "type" for d in dd) and any(d[1] == "pagination" for d in dd), dd)
 
     srv, st = _mock_server()
@@ -1970,5 +2409,17 @@
         st["export_mode"] = "forbidden"
         ex3 = extract_changes(cl, s, devs, "2026-11-25", "2026-11-25", source="algosec")
-        check("non-admin: clear hint, no crash", not ex3["files"] and "admin-only" in ex3["hint"], ex3)
+        check("non-admin (403): automatic fallback to snapshot diff with a clear notice", ex3["files"] and not ex3["errors"]
+              and ex3["fallback"].startswith("HTTP 403") and FALLBACK_NOTICE in ex3["hint"]
+              and "FALLBACK" in ex3["files"][0]["method"] and "http://" not in ex3["fallback"], ex3)
+        calls_before = len(st["export_calls"])
+        root_ = _data_root(s)
+        with open(os.path.join(root_, "algosec_api_probe_20991231_235959.json"), "w", encoding="utf-8") as f:
+            json.dump({"checks": {"export_changes": {"ok": False, "error": "HTTP 403 from <url>: Non-admin user"}}}, f)
+        st["export_mode"] = "file"
+        ex4 = extract_changes(cl, s, devs, "2026-11-25", "2026-11-25", source="algosec")
+        check("probe marked exportChanges unavailable -> snapshot diff without calling it", ex4["files"] and ex4["fallback"].startswith("API probe")
+              and len(st["export_calls"]) == calls_before, (ex4["fallback"], len(st["export_calls"]) - calls_before))
+        os.remove(os.path.join(root_, "algosec_api_probe_20991231_235959.json"))
+        st["export_mode"] = "forbidden"
         check("403 on admin-only endpoint does not trigger re-login loops", st["logins"] == logins_before, st["logins"] - logins_before)
         # --- changes by date from stored snapshots (works for non-admin users) ---
@@ -2164,5 +2615,6 @@
                       ("changes", "download AlgoSec change reports for a date range"),
                       ("tighten", "unused IP ranges / ports per rule + FireFlow DRAFTS"),
-                      ("probe", "check which API endpoints work (shapes only, no data)")):
+                      ("probe", "check which API endpoints work (shapes only, no data)"),
+                      ("schema-dump", "sanitized JSON schema of every probed endpoint (no values) for mock-vs-real comparison")):
         sp = sub.add_parser(name, help=hlp)
         sp.add_argument("--server")
```


## fwaudit_mock.py  (+119 / -7 lines)

```diff
--- a/fwaudit_mock.py
+++ b/fwaudit_mock.py
@@ -66,4 +66,7 @@
     ("unsupported_rules", "Negated, IPv6, application-only, user-based and unresolved-object rules"),
     ("large", "Adds a firewall with 5,000 rules"),
+    ("massive_rulebase", "Adds a firewall with 65,000 rules served in pages of 1,000"),
+    ("readonly_account", "Read-only API user: exportChanges answers HTTP 403, everything else works"),
+    ("proxy_error_html", "Data endpoints answer HTTP 502 with a proxy HTML page (headers, stack trace, cookie)"),
 ])
 
@@ -123,4 +126,6 @@
 ]
 BIG_DEVICE = ("sim_dc_big_fw01", "SIM-DC-BIG-FW-01", "Palo Alto Networks", "10.255.0.99", "PA-7080", "DC Big", "core", 5000, "ok")
+MASSIVE_DEVICE = ("sim_dc_massive_fw01", "SIM-DC-MASSIVE-FW-01", "Palo Alto Networks", "10.255.0.98", "PA-7080", "DC Massive", "core", 65000, "ok")
+RULES_PAGE_SIZE = 1000
 
 
@@ -137,5 +142,5 @@
     """Deterministic synthetic AlgoSec data (same seed -> same data)."""
 
-    def __init__(self, seed=7, now=None, large=False, unsupported=False):
+    def __init__(self, seed=7, now=None, large=False, unsupported=False, massive=False):
         self.now = now or datetime.datetime.now().replace(second=0, microsecond=0)
         self.rng = random.Random(seed)
@@ -147,5 +152,6 @@
         self.usage_cond = {}
         self.unattached = {}
-        devs = list(DEVICES) + ([BIG_DEVICE] if large else [])
+        devs = list(DEVICES) + ([BIG_DEVICE] if large else []) + ([MASSIVE_DEVICE] if massive else [])
+        self._rules_cache = {}
         for tree, disp, brand, ip, model, group, prof, n, cond in devs:
             self.devices.append({"name": tree, "display_name": disp, "brand_name": brand, "host_name": ip, "nodeType": "FIREWALL",
@@ -304,4 +310,10 @@
     # -- versions (simulated daily changes) --------------------------------
     def rules_for(self, tree, version=1):
+        key = (tree, version)
+        if key not in self._rules_cache:
+            self._rules_cache[key] = self._rules_for(tree, version)
+        return self._rules_cache[key]
+
+    def _rules_for(self, tree, version=1):
         rules = json.loads(json.dumps(self.base_rules.get(tree) or []))
         for v in range(2, max(1, version) + 1):
@@ -417,5 +429,5 @@
 
 
-DEVICE_INDEX = dict((d[0], i) for i, d in enumerate(DEVICES + [BIG_DEVICE]))
+DEVICE_INDEX = dict((d[0], i) for i, d in enumerate(DEVICES + [BIG_DEVICE, MASSIVE_DEVICE]))
 
 
@@ -479,10 +491,11 @@
     def _build(self):
         sc = self.state["scenario"]
-        self.data = Dataset(self.seed, large=(sc == "large"), unsupported=(sc == "unsupported_rules"))
+        self.data = Dataset(self.seed, large=(sc == "large"), unsupported=(sc == "unsupported_rules"), massive=(sc == "massive_rulebase"))
 
     def set_scenario(self, name):
         if name not in SCENARIOS:
             raise ValueError("unknown scenario %r" % name)
-        rebuild = name in ("large", "unsupported_rules") or self.state["scenario"] in ("large", "unsupported_rules")
+        special = ("large", "unsupported_rules", "massive_rulebase")
+        rebuild = name in special or self.state["scenario"] in special
         self.state["scenario"] = name
         if rebuild:
@@ -549,6 +562,7 @@
 
     def _rules(self, tree):
-        rs = self.data.rules_for(tree, self.state["version"])
+        rs = self.data.rules_for(tree, self.state["version"])          # cached: copy before changing anything
         if self.state["scenario"] == "missing_fields":
+            rs = json.loads(json.dumps(rs))
             for i, x in enumerate(rs):
                 if i % 3 == 0:
@@ -603,4 +617,11 @@
         if sc == "malformed_json" and not inventory:
             return self._send(h, 200, b'{"status": true, "data": [ {"ruleId": "R-1", ', "application/json")
+        if sc == "proxy_error_html" and not inventory:
+            page = ("<html><head><title>502 Bad Gateway</title></head><body><h1>Bad Gateway</h1><p>The proxy server received an invalid "
+                    "response from an upstream server (SIMULATED).</p><pre>Traceback (most recent call last):\n  File \"/opt/afa/api.py\", "
+                    "line 88, in handle\nRuntimeError: upstream reset\n\tat com.algosec.afa.RulesService.get(RulesService.java:211)\n</pre>\n"
+                    "Via: 1.1 sim-proxy01.example.internal\nX-Forwarded-For: 10.9.8.7\nSet-Cookie: PHPSESSID=simcookie123; path=/\n"
+                    "</body></html>").encode()
+            return self._send(h, 502, page, "text/html")
         if sc == "permission_denied" and not inventory:
             return self._send(h, 403, {"status": False, "message": "Access denied: insufficient privileges for this API (SIMULATED)"})
@@ -640,5 +661,13 @@
             if d is None:
                 return self._send(h, 404, {"status": False, "message": "Entity %s not found (SIMULATED)" % ent})
-            return self._send(h, 200, [{"name": d["name"], "rules": [] if empty else self._rules(d["name"])}])
+            rs = [] if empty else self._rules(d["name"])
+            if sc == "massive_rulebase" and len(rs) > RULES_PAGE_SIZE:
+                # paged answer: the server advertises its paging, the client follows it
+                p = int((q.get("pageNumber") or [0])[0] or 0)
+                size = int((q.get("pageSize") or [RULES_PAGE_SIZE])[0] or RULES_PAGE_SIZE)
+                st["rules_pages"] = st.get("rules_pages", 0) + 1
+                return self._send(h, 200, {"totalPages": (len(rs) + size - 1) // size, "pageNumber": p, "pageSize": size,
+                                           "totalElements": len(rs), "content": [{"name": d["name"], "rules": rs[p * size:(p + 1) * size]}]})
+            return self._send(h, 200, [{"name": d["name"], "rules": rs}])
         if p == "/fa/server/network_objects/read":
             d = self._dev((q.get("entity") or [""])[0])
@@ -742,4 +771,6 @@
             if dv is None:
                 return self._send(h, 404, {"error": "Device not found"})
+            if sc == "readonly_account":
+                return self._send(h, 403, {"status": False, "message": "Non-admin user is not permitted to export changes (SIMULATED)"})
             return self._send(h, 200, self._change_report(dv), "application/vnd.ms-excel")
         if p in ("/afa/api/v1/query", "/afa/api/v1/query/"):
@@ -1581,4 +1612,85 @@
               and stc.get("Different ports for the same flow", 0) >= 1, stc)
         check("no real network: simulator bound to 127.0.0.1 only", prov.url.startswith("http://127.0.0.1:"))
+
+        # ---- upgrade 1: read-only account -> exportChanges 403 -> automatic snapshot-diff fallback
+        prov.set_scenario("normal")
+        c, s_ = client(timeout=30)
+        c.login(*prov.credentials())
+        dc = [d for d in c.devices() if d["display"] == "SIM-DC-CORE-FW-01"][0]
+        y = datetime.date.today() - datetime.timedelta(days=1)
+        conn.run_daily(c, s_, devices=[dc], base_dir=tmp, now=datetime.datetime.combine(y, datetime.time(7, 0)))
+        prov.advance_day()
+        conn.run_daily(c, s_, devices=[dc], base_dir=tmp)
+        prov.set_scenario("readonly_account")
+        logs = []
+        ex = conn.extract_changes(c, s_, [dc], y, y, source="algosec", base_dir=tmp, progress=logs.append)
+        check("read-only account: exportChanges 403 -> changes computed from local snapshots, no errors",
+              ex["files"] and not ex["errors"] and ex["fallback"].startswith("HTTP 403") and "FALLBACK" in ex["files"][0]["method"]
+              and ex["files"][0]["rule_changes"] not in ("", None, 0), ex)
+        check("read-only account: clear status notice logged once", sum(1 for l in logs if conn.FALLBACK_NOTICE in l) == 1
+              and conn.FALLBACK_NOTICE in ex["hint"], logs)
+        rfc_dir = os.path.join(tmp, "rfc_sheets")
+        os.makedirs(rfc_dir)
+        C._sample(rfc_dir)
+        for pth in [x for x in os.listdir(rfc_dir) if "Changes_Summary" in x]:
+            os.remove(os.path.join(rfc_dir, pth))
+        ctx_a, outs_a = C.run_audit([ex["folder"]], rfc_dir, os.path.join(tmp, "online_audit"), C.load_config(), record_job=False)
+        check("Online Run Audit completes on the fallback change report (same PIR engine)", len(ctx_a.rules) > 0 and outs_a
+              and all(os.path.isfile(p) for p in outs_a), (len(ctx_a.rules), ctx_a.status))
+
+        # ---- upgrade 2: sanitized schema dump
+        prov.set_scenario("normal")
+        sd = conn.schema_dump(c, s_, base_dir=tmp, source_label="SIMULATED")
+        txt = open(sd["path"], encoding="utf-8").read()
+        dump = json.loads(txt)
+        eps = dump["endpoints"]
+        check("schema dump: all 13 probed endpoints recorded with HTTP status", len(eps) == 13 and all(v.get("http_status") for v in eps.values())
+              and not sd["failed"], sd)
+        check("schema dump: exact key names kept (rules, objects, hit-count, unused, risky, tightenPermissive, traffic)",
+              all(k in txt for k in ('"tightenDevicePermissiveRules"', '"trafficBreakdown"', '"entitiesReponses"', '"unusedRulesPerDevice"',
+                                     '"riskyRules"', '"queryResult"', '"ruleIds"', '"ipaddresses"')))
+        check("schema dump: pagination structure captured", eps["permissive"]["pagination"].get("totalPages") == "int"
+              and eps["network_objects"]["pagination"].get("currPageNumber") == "int")
+        check("schema dump: no IP address, firewall name, hostname, comment or session value leaked",
+              not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", txt) and "SIM-" not in txt and "sim_" not in txt and "sim-session" not in txt
+              and "access" not in txt.lower().replace("accessed", "") and dump["server"] == "<redacted>" and "<ipv4" in txt, re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", txt)[:3])
+        check("schema dump: saved in the active data folder", os.path.dirname(sd["path"]) == conn._data_root(s_, tmp))
+        check("schema diff: identical dumps -> no differences", conn.compare_schema_dumps(sd["path"], sd["path"]) == [])
+
+        # ---- upgrade 3: 65,000 rules over paged responses
+        import tracemalloc
+        prov.set_scenario("massive_rulebase")
+        prov.server.state["rules_pages"] = 0
+        c, s_ = client(timeout=60)
+        c.login(*prov.credentials())
+        mdev = [d for d in c.devices() if d["display"] == "SIM-DC-MASSIVE-FW-01"][0]
+        logs = []
+        tracemalloc.start()
+        t0 = time.time()
+        snap = conn.fetch_device(c, mdev, s_, log=logs.append)
+        el = time.time() - t0
+        peak = tracemalloc.get_traced_memory()[1] / 1e6
+        tracemalloc.stop()
+        ids = [r["id"] for r in snap["rules"]]
+        check("massive rulebase: 65,000 rules received over 65 pages of 1,000, none dropped or duplicated",
+              len(ids) == 65000 and len(set(ids)) == 65000 and prov.server.state["rules_pages"] == 65, (len(ids), prov.server.state["rules_pages"]))
+        check("massive rulebase: rule order preserved", [r["num"] for r in snap["rules"][:3]] == ["1", "2", "3"] and snap["rules"][-1]["num"] == "65000")
+        check("massive rulebase: progress reported while paging", sum(1 for l in logs if "rules page" in l) >= 10, logs[:3])
+        check("massive rulebase: memory bounded (peak %.0f MB < 600 MB incl. simulator), time %.0f s < 120 s" % (peak, el), peak < 600 and el < 120)
+
+        # ---- upgrade 4: proxy HTML error page is cleaned before it reaches the UI
+        prov.set_scenario("proxy_error_html")
+        c, s_ = client()
+        c.login(*prov.credentials())
+        try:
+            c.rules("SIM-DC-CORE-FW-01")
+            msg = ""
+        except conn.AlgoSecError as e:
+            msg = str(e)
+        check("proxy HTML error: message keeps status/title, strips tags, stack trace, headers, cookie",
+              "502" in msg and "Bad Gateway" in msg and not any(x in msg for x in ("<", "Traceback", "RulesService.java", "api.py",
+                                                                                   "simcookie123", "10.9.8.7", "sim-proxy01", "Via:")), msg)
+        check("proxy HTML error: message length bounded", 0 < len(msg) < 420, len(msg))
+        prov.set_scenario("normal")
     finally:
         prov.stop()
```


## fwaudit_233.py  (+73 / -7 lines)

```diff
--- a/fwaudit_233.py
+++ b/fwaudit_233.py
@@ -10446,4 +10446,28 @@
             return self.__dict__["_real"].title_block(ws, "%s  %s" % (SIM_TAG, title), lines)
 
+    def _ui_error_text(msg, limit=600):
+        """Text shown in error dialogs: no HTML tags, no proxy/HTTP headers, no stack traces, no session values;
+        cut at a clean boundary. The full technical detail stays in the log file only."""
+        t = str(msg or "")
+        t = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", t, flags=re.I | re.S)
+        t = re.sub(r"<br\s*/?>|</p>|</h\d>|</div>|</pre>", "\n", t, flags=re.I)
+        t = re.sub(r"<[^>]{0,400}>", " ", t)
+        keep, stack = [], False
+        for ln in t.splitlines():
+            if re.match(r"^\s*(via|x-[\w-]+|set-cookie|cookie|server|proxy-[\w-]+|forwarded|authorization)\s*:", ln, re.I):
+                continue
+            if re.match(r"^\s*(traceback \(most recent call last\)|file \".+\", line \d+|at [\w$.<>]+\(.*\)|caused by:)", ln, re.I) or (
+                    stack and (ln.startswith((" ", "\t")) or not ln.strip())):
+                stack = True
+                continue
+            stack = False
+            keep.append(ln.rstrip())
+        t = "\n".join(x for x in keep if x.strip())
+        t = re.sub(r"(?i)(phpsessid|jsessionid|session(id)?|token|cookie|password)\s*[=:]\s*[^\s;&,\"']+", r"\1=***", t)
+        t = re.sub(r"[ \t]{2,}", " ", t).strip()
+        if len(t) > limit:
+            t = t[:limit].rsplit(" ", 1)[0].rstrip(" ,;:-") + " …"
+        return t or "An error occurred (details in the log file)."
+
     def _core_for_modules(real_core):
         run_mode["real_core"] = real_core
@@ -13547,4 +13571,6 @@
     as_probe_btn = ttk.Button(as_btns, text="🩺 Probe API", state="disabled")
     as_probe_btn.pack(side="left", padx=6)
+    as_schema_btn = ttk.Button(as_btns, text="Export Sanitized Schema Dump", state="disabled")
+    as_schema_btn.pack(side="left")
     v_as_status = tk.StringVar(value="○ Not connected. The password is never saved.")
     as_status_lbl = tk.Label(con_in, textvariable=v_as_status, bg=UI["card"], fg=UI["muted"], font=("Segoe UI", 9, "bold"),
@@ -13837,5 +13863,5 @@
         as_state["busy"] = on
         st_ = "disabled" if on or as_state["client"] is None else "normal"
-        for b_ in (as_daily_btn, as_opt_btn, as_ip_btn, as_tight_btn, as_chg_btn, as_probe_btn):
+        for b_ in (as_daily_btn, as_opt_btn, as_ip_btn, as_tight_btn, as_chg_btn, as_probe_btn, as_schema_btn):
             b_.configure(state=st_)
         as_conn_btn.configure(state="disabled" if on else "normal")
@@ -13979,4 +14005,12 @@
                    "Probing AlgoSec API…")
 
+    def _as_schema_dump():
+        m_, cl_ = as_state["mod"], as_state["client"]
+        sel_ = _as_selected_devices()
+        lab_ = "SIMULATED" if getattr(cl_, "simulated", False) else "REAL"
+        _as_thread(lambda: ("schema", m_.schema_dump(cl_, _as_settings(), base_dir=tool_dir(), device=sel_[0] if len(sel_) == 1 else None,
+                                                     source_label=lab_, progress=_as_log)),
+                   "Recording sanitized API schema…")
+
     def _as_sel_changed(_e=None):
         n_sel, n_all = len(as_tree.selection()), len(as_tree.get_children())
@@ -14034,4 +14068,5 @@
     as_tight_btn.configure(command=_as_tighten)
     as_probe_btn.configure(command=_as_probe)
+    as_schema_btn.configure(command=_as_schema_dump)
     as_to_dec.configure(command=_as_to_decom)
     as_to_opt.configure(command=_as_to_opt)
@@ -14054,4 +14089,5 @@
                     _as_set_busy(False)
                     lab_, msg_ = pl_
+                    msg_ = _ui_error_text(msg_)
                     v_as_status.set("✕ " + msg_.split("\n")[0][:220])
                     as_status_lbl.configure(fg=UI["bad"])
@@ -14122,4 +14158,6 @@
                 elif what_ == "changes":
                     c_ = pl_[1]
+                    if c_.get("fallback"):
+                        _as_log("NOTICE: " + c_["hint"])
                     n_chg = sum(int(r["rule_changes"] or 0) for r in c_["files"] if str(r["rule_changes"]).isdigit())
                     record_system_event(_ov_user() or "Operator", get_user_role(_ov_user() or ""), "Feature", "ALGOSEC_CHANGES",
@@ -14149,4 +14187,13 @@
                           % (t_["rules"], t_["unused_ranges"], t_["draft_count"]), "warn" if t_["rules"] else "ok",
                           action=("Open tightening plan", lambda p=t_["path"]: _open_path(p)), ms=9000)
+                elif what_ == "schema":
+                    sd_ = pl_[1]
+                    _as_log("Sanitized schema dump (%d endpoints, values masked): %s" % (sd_["endpoints"], sd_["path"]))
+                    if sd_["failed"]:
+                        _as_log("Schema dump - endpoints without a usable answer: %s" % ", ".join(sd_["failed"]))
+                    record_system_event(_ov_user() or "Operator", get_user_role(_ov_user() or ""), "Feature", "ALGOSEC_SCHEMA_DUMP", "SUCCESS",
+                                        "%d endpoint(s), %d without answer" % (sd_["endpoints"], len(sd_["failed"])))
+                    toast("Sanitized schema dump saved", "%d endpoint(s); key names and types only — IPs, names, comments and tokens masked."
+                          % sd_["endpoints"], "ok", action=("Open file", lambda p=sd_["path"]: _open_path(p)), ms=9000)
                 elif what_ == "probe":
                     pr_ = pl_[1]
@@ -14255,5 +14302,5 @@
                     record_system_event(_ov_user() or "Operator", get_user_role(_ov_user() or ""), "Error",
                                         (busy_page or "ALGOSEC").upper(), "FAILED", msg_[:300])
-                    messagebox.showerror(lab_, msg_)
+                    messagebox.showerror(lab_, _ui_error_text(msg_))
         except queue.Empty:
             pass
@@ -14463,6 +14510,11 @@
         return out_
 
-    def _save_path(default_name):
-        default_name = _sim_name(default_name)
+    def _save_path(default_name, source="algosec"):
+        """source='algosec': data from the active AlgoSec provider (SIMULATED_ prefix in offline mode);
+        source='uploaded': data from files the user uploaded -> UPLOADED_FILE_ prefix, never SIMULATED_."""
+        if source == "uploaded":
+            default_name = default_name if default_name.startswith("UPLOADED_FILE_") else "UPLOADED_FILE_" + default_name
+        else:
+            default_name = _sim_name(default_name)
         d_ = _rv_paths()["exports"]
         os.makedirs(d_, exist_ok=True)
@@ -16737,8 +16789,19 @@
         if not v_:
             return
-        p_ = _save_path("PolicyPulse_RFC_PIR_Report_%s.xlsx" % _stamp())
+        uploaded_ = str((ri_state.get("sources") or {}).get("policy", "")).startswith("uploaded")
+        p_ = _save_path("PolicyPulse_RFC_PIR_Report_%s.xlsx" % _stamp(), source="uploaded" if uploaded_ else "algosec")
         if p_:
-            _ops_module().export_rfc_report(v_, p_, _ov_user(), ri_state.get("sources"))
-            _rv_store()[1].add("export_rfc_report", _ov_user(), "", "", {"path": p_})
+            O_ = _ops_module()
+            rc_ = run_mode.get("real_core")
+            if uploaded_ and run_mode["mode"] == "mock" and rc_ is not None:
+                # evidence came from the user's own files: write it without the SIMULATED title stamp
+                O_.set_core(rc_)
+                try:
+                    O_.export_rfc_report(v_, p_, _ov_user(), ri_state.get("sources"))
+                finally:
+                    O_.set_core(_SimCore(rc_))
+            else:
+                O_.export_rfc_report(v_, p_, _ov_user(), ri_state.get("sources"))
+            _rv_store()[1].add("export_rfc_report", _ov_user(), "", "", {"path": p_, "evidence": "uploaded" if uploaded_ else run_mode["mode"]})
             toast("PIR report saved", os.path.basename(p_), "ok", action=("Open", lambda: _open_path(p_)))
 
@@ -17759,4 +17822,7 @@
             _oa_fill_rfc(ctx_)
             oa_rerun.configure(state="normal")
+            if ex_.get("fallback"):
+                oa_prog.set(oa_prog.get() + "\nNOTICE: " + ex_["hint"])
+                _as_log("NOTICE: " + ex_["hint"])
             _rv_store()[1].add("online_run_audit", op_ or _ov_user() or "operator", "", "", {
                 "firewalls": [d_["display"] for d_ in devs_], "from": ex_["from"], "to": ex_["to"], "source": src_,
```
