"""fwaudit_algosec.py - AlgoSec ASMS / Firewall Analyzer live connector for
PolicyPulse (fwaudit).

Why a separate file: the core tool (fwaudit_*.py) is deliberately offline and
its self-test proves it imports no network module. Everything that talks to
AlgoSec lives here, uses only the Python standard library (urllib + ssl), and
is loaded by the GUI only when this file sits next to the tool.

What it does (all read-only - it never changes anything on AlgoSec):
  * login / logout                      POST /fa/server/connection/login|logout
  * device list                         GET  /afa/api/v1/devices  (admin)
                                        GET  /afa/api/v1/allowedDevices (others)
  * rules per device                    GET  /afa/api/v1/rules?entity=...
  * network objects -> IPs              GET  /fa/server/network_objects/read
  * service objects -> ports            GET  /afa/api/v1/network_services
  * hit counts / unused / covered / disabled / permissive / no-logging / risky
  * change journal (counts per device)  GET  /afa/api/v1/seikan/journal/...
  * rules advanced search (find by IP)  POST /afa/api/v1/rule/advancedsearch/full/...
Endpoint paths follow the ASMS A33.x API guide and can be overridden in the
config ("algosec": {"endpoints": {...}}) without code changes.

Outputs feed the existing engines unchanged:
  rulebase/<date>/<device>_-_Rulebase_<date>.xlsx   -> IP Decom, Rule Optimiser
  changes/<date>/<device>_-_Changes_Summary_...xlsx -> PIR audit (Run Audit)
  reviews/Daily_Firewall_Review_<date>.xlsx         -> people
  optimization/AlgoSec_Policy_Optimization_<date>.xlsx

CLI (password from ALGOSEC_PASSWORD or a hidden prompt; never written to disk):
  python fwaudit_algosec.py test     --server https://<algosec-server> --user <api-user>
  python fwaudit_algosec.py devices  --server ... --user ...
  python fwaudit_algosec.py daily    --server ... --user ... [--rfc FOLDER] [--devices a,b]
  python fwaudit_algosec.py optimize --server ... --user ...
  python fwaudit_algosec.py find-ip  --server ... --user ... 10.1.2.5 10.1.3.0/24
  python fwaudit_algosec.py selftest   (offline: runs against a local mock AlgoSec)
"""
import argparse
import collections
import concurrent.futures
import datetime
import getpass
import glob
import importlib.util
import json
import os
import re
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

CONNECTOR_VERSION = "1.0.0"

# key -> (HTTP method, path).  {placeholders} are URL-quoted path variables.
DEFAULT_ENDPOINTS = {
    "login": ("POST", "/fa/server/connection/login"),
    "logout": ("POST", "/fa/server/connection/logout"),
    "devices": ("GET", "/afa/api/v1/devices"),
    "allowed_devices": ("GET", "/afa/api/v1/allowedDevices"),
    "rules": ("GET", "/afa/api/v1/rules"),
    "network_objects": ("GET", "/fa/server/network_objects/read"),
    "services": ("GET", "/afa/api/v1/network_services"),
    "hit_count": ("POST", "/ms-policy-optimizations/api/v1/rules/hit-count"),
    "unused": ("GET", "/ms-policy-optimizations/api/v1/rules/unused/{device}"),
    "covered": ("GET", "/ms-policy-optimizations/api/v1/rules/covered/{device}"),
    "permissive": ("GET", "/ms-policy-optimizations/api/v1/rules/tightenPermissive/{device}"),
    "disabled": ("GET", "/afa/api/v1/rule/policy-optimization/{device}/disabledrules"),
    "no_logging": ("GET", "/afa/api/v1/rule/policy-optimization/{device}/withoutlogging"),
    "risky": ("GET", "/fa/server/risks/riskyRules"),
    "journal": ("GET", "/afa/api/v1/seikan/journal/{device}/interval/{start}/{end}"),
    "adv_search": ("POST", "/afa/api/v1/rule/advancedsearch/full/{tree}"),
    "query": ("POST", "/afa/api/v1/query"),
    # official AlgoSec "Changes Summary Report" for a date range (admin only)
    "export_changes": ("GET", "/afa/api/v1/device/exportChanges/xls"),
    "reports": ("GET", "/afa/api/v1/report/findAllReports"),
    "report_changes": ("GET", "/afa/api/v1/seikan/journal/report/{report}"),
    "unattached": ("GET", "/ms-policy-optimizations/api/v1/objects/unattached/{device}"),
    "consolidated": ("GET", "/ms-policy-optimizations/api/v1/rules/consolidated/{device}"),
    "special_case": ("GET", "/ms-policy-optimizations/api/v1/rules/specialCase/{device}"),
    "no_comment": ("GET", "/afa/api/v1/rule/policy-optimization/{device}/withoutcomment"),
    "groups": ("GET", "/afa/api/v1/groups"),                       # Early Availability
    "report_pdf": ("POST", "/afa/api/v1/seikan/report/{report}/export/pdf"),
    "routing": ("POST", "/afa/api/v1/query/routing"),
    "covered_csv": ("GET", "/afa/api/v1/rules/covered/csv/{report}"),
}

# Paths the API guide also shows for the same resource (tried on HTTP 404).
ENDPOINT_ALTS = {
    "consolidated": ["/afa/api/v1/rules/policy-optimization/consolidated/{device}"],
    "special_case": ["/afa/api/v1/rules/policy-optimization/specialCase/{device}"],
}

# AlgoSec report pages that hold the standard optimisation content
# (names from the 'Export a report to PDF' page of the API guide).
STANDARD_OPT_PAGES = ["optimize-policy", "optimize-policy.unused-rules", "optimize-policy.covered-rules",
                      "optimize-policy.special-case-rules", "optimize-policy.consolidate-rules",
                      "optimize-policy.disabled-rules", "optimize-policy.rules-without-logging",
                      "optimize-policy.rules-with-empty-comments", "optimize-policy.unused-objects-within-rules",
                      "optimize-policy.least-used-rules"]
STANDARD_TIGHTEN_PAGES = ["optimize-policy.unused-objects-within-rules", "optimize-policy.all-rules-ips-usage",
                          "optimize-policy.all-rules-usage", "optimize-policy.least-used-rules"]

DEFAULT_SETTINGS = {
    "base_url": "",                  # set at the Bank (never hardcoded)
    "username": "",
    "verify_tls": True,
    "ca_file": "",
    "timeout": 120,
    "workers": 4,
    "device_filter": [],          # name patterns (same syntax as tab patterns); empty = all
    "data_dir": "algosec_data",   # relative to the tool folder
    "fetch_hits": True,
    "fetch_unused": True,
    "fetch_journal": True,
    "adv_search_query": "SOURCE_DESTINATION == {ip}",   # documented column (AFA search rule fields)
    "adv_search_body_key": "searchQuery",
    "time_zone": "Asia/Kolkata",          # sent to exportChanges
    "min_log_days": 30,                   # tightening is only advised with this much log history
    "max_analysis_age_days": 7,           # AlgoSec analysis older than this = stale, no removals
    "max_log_gap_ratio": 0.25,            # >25% of the window without logs = inconclusive
    "low_hit_threshold": 10,              # rules with fewer hits are 'low-hit'
    "fireflow_modify_template": "145: Rule Modification Request",
    "endpoints": {},
}


class AlgoSecError(Exception):
    pass


class AuthError(AlgoSecError):
    pass


def _redact(url):
    return re.sub(r"(session=)[^&]+", r"\1***", url)


ERROR_TEXT_LIMIT = 240
_HDR_LINE = re.compile(r"^\s*(via|x-[\w-]+|set-cookie|cookie|server|proxy-[\w-]+|forwarded|authorization|www-authenticate|"
                       r"content-[\w-]+|connection|date|age|cache-control|pragma|transfer-encoding|keep-alive)\s*:", re.I)
_STACK_LINE = re.compile(r"^\s*(traceback \(most recent call last\)|file \".+\", line \d+|at [\w$.<>]+\(.*\)|"
                         r"\.\.\. \d+ more|caused by:|[\w.]+(exception|error)(:|$)|#\d+ \S+\(|\s{2,}\S+\.(py|java|php):\d+)", re.I)


def clean_error_text(raw, limit=ERROR_TEXT_LIMIT):
    """Server error body -> short, safe text: no HTML tags, no proxy/HTTP headers, no stack traces,
    no session ids / cookies / tokens; truncated at a word boundary."""
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8", "replace")
    txt = str(raw or "")
    title = ""
    if re.search(r"<\s*(html|head|body|title|h1|p|pre|div|br)\b", txt, re.I):
        m = re.search(r"<title[^>]*>(.*?)</title>", txt, re.I | re.S)
        title = re.sub(r"\s+", " ", m.group(1)).strip() if m else ""
        txt = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", txt, flags=re.I | re.S)
        txt = re.sub(r"<br\s*/?>|</p>|</h\d>|</div>|</pre>|</li>|</tr>", "\n", txt, flags=re.I)
        txt = re.sub(r"<[^>]+>", " ", txt)
        txt = re.sub(r"&nbsp;", " ", txt)
        txt = re.sub(r"&lt;", "<", txt)
        txt = re.sub(r"&gt;", ">", txt)
        txt = re.sub(r"&amp;", "&", txt)
    keep, in_stack = [], False
    for ln in txt.splitlines():
        if _HDR_LINE.match(ln):
            continue
        if _STACK_LINE.match(ln) or (in_stack and (ln.startswith((" ", "\t")) or not ln.strip())):
            in_stack = True
            continue
        in_stack = False
        if ln.strip():
            keep.append(ln.strip())
    out = " ".join(keep)
    out = re.sub(r"(?i)(phpsessid|jsessionid|session(id)?|token|access_token|auth|password|cookie)\s*[=:]\s*[^\s;&,\"']+", r"\1=***", out)
    out = re.sub(r"(?i)bearer\s+[A-Za-z0-9._\-]+", "Bearer ***", out)
    out = re.sub(r"<[^>]*$", "", out)                  # dangling tag fragment
    out = re.sub(r"\s+", " ", out).strip()
    if title and title.lower() not in out.lower():
        out = (title + " - " + out) if out else title
    if len(out) > limit:
        cut = out[:limit].rsplit(" ", 1)[0]
        out = (cut if len(cut) > limit * 0.6 else out[:limit]).rstrip(" ,;:-") + " …"
    return out or "(no details)"


def _int_or_none(v):
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None


def _prefix_alternates(path):
    for pre in ("/afa/api/v1/", "/ms-policy-optimizations/api/v1/", "/api/v1/"):
        if path.startswith(pre):
            rest = path[len(pre):]
            return [p + rest for p in ("/afa/api/v1/", "/ms-policy-optimizations/api/v1/", "/api/v1/") if p != pre]
    return []


def _as_list(v):
    if v is None:
        return []
    if isinstance(v, (list, tuple)):
        out = []
        for x in v:
            if isinstance(x, dict):
                x = (x.get("name") or x.get("canonizedName") or x.get("displayName") or x.get("value")
                     or json.dumps(x, sort_keys=True))
            out.append(str(x))
        return out
    return [str(v)]


# =========================================================================
# HTTP client
# =========================================================================
class AlgoSecClient(object):
    def __init__(self, base_url, verify_tls=True, ca_file="", timeout=120,
                 endpoints=None, allow_http=False, retries=2, log=None):
        u = urllib.parse.urlparse((base_url or "").strip().rstrip("/"))
        if u.scheme not in ("https", "http") or not u.netloc:
            raise AlgoSecError("Server URL must look like https://<algosec-server> (got %r)" % base_url)
        local = (u.hostname or "") in ("127.0.0.1", "localhost", "::1")
        if u.scheme == "http" and not (allow_http or local):
            raise AlgoSecError("Refusing plain http:// to a remote server; use https://")
        self.base = "%s://%s" % (u.scheme, u.netloc)
        self.timeout = float(timeout or 120)
        self.retries = int(retries)
        self.endpoints = dict(DEFAULT_ENDPOINTS)
        for k, v in (endpoints or {}).items():
            if isinstance(v, (list, tuple)) and len(v) == 2:
                self.endpoints[k] = (str(v[0]).upper(), str(v[1]))
            elif isinstance(v, str):
                self.endpoints[k] = (self.endpoints.get(k, ("GET", ""))[0], v)
        self.log = log or (lambda m: None)
        self.session_id = None
        self.username = ""
        self._pw = None
        self._lock = threading.Lock()
        if u.scheme == "https":
            if verify_tls:
                self.ctx = ssl.create_default_context(cafile=ca_file or None)
            else:
                self.ctx = ssl.create_default_context()
                self.ctx.check_hostname = False
                self.ctx.verify_mode = ssl.CERT_NONE
                self.log("WARNING: TLS certificate verification is OFF (insecure). Prefer a CA file.")
        else:
            self.ctx = None
        self.calls = 0

    # -- low level ---------------------------------------------------------
    def _url(self, key, path_vars=None, query=None):
        if key not in self.endpoints:
            raise AlgoSecError("Unknown endpoint %r" % key)
        method, path = self.endpoints[key]
        pv = dict((k, urllib.parse.quote(str(v), safe="")) for k, v in (path_vars or {}).items())
        path = path.format(**pv)
        q = [(k, v) for k, v in (query or {}).items() if v is not None]
        if path.startswith("/fa/server") and key not in ("login", "logout") and self.session_id:
            q.append(("session", self.session_id))
        url = self.base + path
        if q:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(q, doseq=True)
        return method, url

    def _request(self, key, path_vars=None, query=None, body=None, form=None, _relogin=True):
        status, _ct, raw, url = self._raw(key, path_vars, query, body, form, _relogin)
        return self._parse(key, status, raw, url)

    def _try_alternates(self, key, path_vars, query, body, form, _relogin, accept):
        """The API guide shows some resources under different prefixes
        (/afa/api/v1, /ms-policy-optimizations/api/v1, /api/v1). On a 404 try
        the documented alternatives once and remember the one that answers."""
        m0, p0 = self.endpoints[key]
        for alt in ENDPOINT_ALTS.get(key, []) + _prefix_alternates(p0):
            if alt == p0:
                continue
            self.endpoints[key] = (m0, alt)
            try:
                res = self._raw(key, path_vars, query, body, form, _relogin, None, accept, _alt_tried=True)
                self.log("Endpoint '%s' answered at %s (kept for this session)." % (key, alt))
                return res
            except AlgoSecError as e:
                if "HTTP 404" not in str(e):
                    self.endpoints[key] = (m0, p0)
                    raise
        self.endpoints[key] = (m0, p0)
        return None

    def _raw(self, key, path_vars=None, query=None, body=None, form=None, _relogin=True,
             url_override=None, accept="application/json", _alt_tried=False):
        """One HTTP call with retries and automatic re-login.
        Returns (status, content_type, raw_bytes, url)."""
        if url_override:
            method, url = "GET", url_override
        else:
            method, url = self._url(key, path_vars, query)
        headers = {"Accept": accept, "User-Agent": "fwaudit-algosec/%s" % CONNECTOR_VERSION}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        elif form is not None:
            data = urllib.parse.urlencode(form).encode("utf-8")
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        if self.session_id and key != "login":
            headers["Cookie"] = "PHPSESSID=%s" % self.session_id
        last = None
        for attempt in range(self.retries + 1):
            req = urllib.request.Request(url, data=data, headers=headers, method=method)
            try:
                self.calls += 1
                with urllib.request.urlopen(req, timeout=self.timeout, context=self.ctx) as resp:
                    raw = resp.read()
                    status = resp.status
                    ctype = resp.headers.get("Content-Type", "") or ""
                break
            except urllib.error.HTTPError as e:
                raw = e.read() if hasattr(e, "read") else b""
                status = e.code
                sess_issue = status == 401 or (status == 403 and re.search(
                    rb"session|login|authent|expired", raw[:400], re.I) is not None)
                if sess_issue and key != "login" and _relogin and self._pw is not None:
                    self.log("Session expired or rejected (%d); signing in again." % status)
                    self.login(self.username, self._pw, keep_password=True)
                    return self._raw(key, path_vars, query, body, form, False, url_override, accept, _alt_tried)
                if status in (429, 502, 503, 504) and attempt < self.retries:
                    time.sleep(1.5 * (attempt + 1))
                    continue
                msg = clean_error_text(raw[:8000])
                if status == 404 and not url_override and not _alt_tried:
                    alt = self._try_alternates(key, path_vars, query, body, form, _relogin, accept)
                    if alt is not None:
                        return alt
                if status in (401, 403):
                    raise AuthError("HTTP %d from %s: %s" % (status, _redact(url), msg))
                raise AlgoSecError("HTTP %d from %s %s: %s" % (status, method, _redact(url), msg))
            except (urllib.error.URLError, TimeoutError, ConnectionError, ssl.SSLError) as e:
                last = e
                if isinstance(getattr(e, "reason", None), ssl.SSLCertVerificationError) or isinstance(e, ssl.SSLError):
                    raise AlgoSecError(
                        "TLS certificate check failed for %s (%s). Give the AlgoSec/internal CA file in"
                        " Settings, or (not recommended) untick 'Verify TLS'." % (self.base, getattr(e, "reason", e)))
                if attempt < self.retries:
                    time.sleep(1.5 * (attempt + 1))
                    continue
                raise AlgoSecError("Cannot reach %s: %s" % (self.base, getattr(e, "reason", e)))
        else:  # pragma: no cover
            raise AlgoSecError("Request failed: %s" % last)
        return status, ctype, raw, url

    def _parse(self, key, status, raw, url):
        if not raw:
            return {}
        try:
            out = json.loads(raw.decode("utf-8", "replace"))
        except ValueError:
            snippet = clean_error_text(raw[:8000], 160)
            raise AlgoSecError("Non-JSON answer from %s (HTTP %s): %s" % (_redact(url), status, snippet))
        if isinstance(out, dict) and out.get("status") is False and key not in ("login",):
            raise AlgoSecError("%s: %s" % (key, out.get("message") or "AlgoSec returned status=false"))
        return out

    # -- session ---------------------------------------------------------------
    def login(self, username, password, keep_password=True):
        if not username or not password:
            raise AuthError("User name and password are required.")
        self.session_id = None
        try:
            r = self._request("login", body={"username": username, "password": password}, _relogin=False)
        except AuthError as e:
            raise AuthError(self._login_hint(str(e)))
        if not isinstance(r, dict) or not r.get("status") or not r.get("SessionID"):
            raise AuthError(self._login_hint((r or {}).get("message") or "login refused"))
        self.session_id = str(r["SessionID"])
        self.username = username
        self._pw = password if keep_password else None
        self.log("Signed in to %s as %s." % (self.base, username))
        return True

    @staticmethod
    def _login_hint(msg):
        hint = ("\n\nIf this is your Windows/AD account: AD/SSO users are often allowed in the Web UI but"
                " not on the REST API. Ask the AlgoSec admin for a local read-only API user (or to enable"
                " web-services access for your user).")
        return "AlgoSec login failed: %s%s" % (msg.strip(), hint)

    def logout(self):
        if not self.session_id:
            return
        try:
            self._request("logout", form={"session": self.session_id}, _relogin=False)
        except AlgoSecError:
            pass
        self.log("Signed out.")
        self.session_id = None
        self._pw = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.logout()

    # -- paging helpers ----------------------------------------------------
    def _spring_pages(self, key, path_vars, list_key, query=None, page_size=500, max_pages=5000):
        """pageNumber/pageSize (0-based) pages; list under list_key or 'content'."""
        out, page = [], 0
        while page < max_pages:
            q = dict(query or {})
            q.update({"pageNumber": page, "pageSize": page_size})
            r = self._request(key, path_vars, q)
            items = (r.get(list_key) if list_key else None) if isinstance(r, dict) else r
            if items is None and isinstance(r, dict):
                items = r.get("content")
            items = items or []
            out.extend(items)
            total = r.get("totalPages") if isinstance(r, dict) else None
            page += 1
            if not items or total is None or page >= int(total):
                break
        return out

    def _fa_pages(self, key, query, page_size=5000, max_pages=5000):
        """/fa/server style: page/size, 'entitiesReponses' (sic) list."""
        out, page, start = [], None, None
        while True:
            q = dict(query)
            q["size"] = page_size
            if page is not None:
                q["page"] = page
            r = self._request(key, query=q)
            ents = r.get("entitiesReponses") or r.get("entitiesResponses") or [] if isinstance(r, dict) else []
            got = 0
            for ent in ents:
                vals = ent.get("values") or []
                got += len(vals)
                out.extend(vals)
            total = int(r.get("totalPages") or 1) if isinstance(r, dict) else 1
            cur = r.get("currPageNumber") if isinstance(r, dict) else None
            if start is None:
                start = int(cur) if cur is not None else 1
                page = start
            page += 1
            if not got or (page - start) >= total or (page - start) >= max_pages:
                break
        return out

    # -- data endpoints ------------------------------------------------------
    def devices(self):
        raw = None
        try:
            raw = self._request("devices")
        except (AuthError, AlgoSecError) as e:
            self.log("Device list (admin API) not available (%s); trying allowedDevices." % str(e)[:80])
        if not raw:
            raw = self._request("allowed_devices", query={"domain": 0})
        out = []
        for d in raw if isinstance(raw, list) else (raw.get("devices") or []):
            if not isinstance(d, dict):
                continue
            tree = d.get("name") or d.get("treeName") or ""
            if not tree:
                continue
            ext = d.get("deviceExtendedInfo") if isinstance(d.get("deviceExtendedInfo"), dict) else {}
            out.append({
                "tree": str(tree),
                "display": str(d.get("display_name") or d.get("displayName") or tree),
                "brand": str(d.get("brand_name") or d.get("brandDisplayName") or d.get("brand") or ""),
                "ip": str(d.get("host_name") or d.get("deviceIp") or ""),
                "last_report": str(d.get("lastReportTime") or d.get("lastReport") or ""),
                "type": str(d.get("nodeType") or d.get("type") or ""),
                "parent": str(ext.get("superDisplayName") or ""),
                "group": "",
            })
        try:  # device groups: Early Availability API, optional
            gm = self.groups()
            for dv in out:
                g = gm.get(dv["tree"]) or gm.get(dv["display"]) or []
                dv["group"] = ", ".join(sorted(set(g)))
        except AlgoSecError:
            pass
        return out

    @staticmethod
    def _collect_rules(r, out):
        """Rules from one response: [{'rules': [...]}], {'rules': [...]}, {'content': [...]}, or a bare rule list."""
        n0 = len(out)
        items = r if isinstance(r, list) else ((r.get("content") if isinstance(r.get("content"), list) else [r])
                                               if isinstance(r, dict) else [])
        for dev in items:
            if isinstance(dev, dict) and "rules" in dev:
                out.extend(dev.get("rules") or [])
            elif isinstance(dev, dict) and ("ruleId" in dev or "ruleNum" in dev):
                out.append(dev)
        return len(out) - n0

    def rules(self, entity, progress=None):
        """All rules of one firewall. The first request is the documented one (no paging parameters).
        Further pages are requested ONLY if the server's own answer advertises paging
        (page-based: totalPages/pageNumber|page/pageSize|size; offset-based: offset/total[/count]),
        using the parameter names the server reported. The rule count is checked against
        totalElements/total so no rule is silently dropped."""
        log = progress or self.log
        q = {"entity": entity, "entityType": "FIREWALL"}
        r = self._request("rules", query=q)
        out = []
        self._collect_rules(r, out)
        meta = r if isinstance(r, dict) else {}
        expected = _int_or_none(meta.get("totalElements", meta.get("total")))
        pages = _int_or_none(meta.get("totalPages"))
        if pages and pages > 1:
            pkey = "pageNumber" if "pageNumber" in meta else ("page" if "page" in meta else ("currPageNumber" if "currPageNumber" in meta else "pageNumber"))
            if pkey == "currPageNumber":
                pkey = "pageNumber"
            skey = "pageSize" if "pageSize" in meta else ("size" if "size" in meta else None)
            start = _int_or_none(meta.get(pkey, meta.get("currPageNumber"))) or 0
            for p in range(start + 1, start + pages):
                qq = dict(q, **{pkey: p})
                if skey and meta.get(skey):
                    qq[skey] = meta[skey]
                got = self._collect_rules(self._request("rules", query=qq), out)
                if p % 5 == 0 or p == start + pages - 1:
                    log("%s: rules page %d/%d (%d rules so far)" % (entity, p - start + 1, pages, len(out)))
                if not got:
                    break
        elif "offset" in meta and expected is not None and len(out) < expected:
            ckey = "count" if "count" in meta else ("limit" if "limit" in meta else None)
            while len(out) < expected:
                qq = dict(q, offset=len(out))
                if ckey and meta.get(ckey):
                    qq[ckey] = meta[ckey]
                got = self._collect_rules(self._request("rules", query=qq), out)
                if not got:
                    break
                if len(out) % 10000 < got:
                    log("%s: rules %d/%d" % (entity, len(out), expected))
        if expected is not None and len(out) != expected:
            raise AlgoSecError("%s: rule list incomplete - AlgoSec reported %d rule(s) but %d were received "
                               "(paging did not return every page)." % (entity, expected, len(out)))
        ids = [str(x.get("ruleId", x.get("rule_id", ""))) for x in out if isinstance(x, dict)]
        dup = len(ids) - len(set(i for i in ids if i)) - ids.count("")
        if dup > 0:
            log("%s: WARNING %d duplicate rule id(s) across pages." % (entity, dup))
        return out

    def network_objects(self, entity):
        m = {}
        for v in self._fa_pages("network_objects", {"entity": entity, "entityType": "device"}):
            n = v.get("name")
            if n is not None:
                m[str(n)] = [str(x) for x in (v.get("ipaddresses") or [])]
        return m

    def services(self, entity):
        m, page, seen_pages = {}, 0, 0
        while seen_pages < 2000:
            r = self._request("services", query={"entity": entity, "entityType": "FIREWALL", "page": page, "size": 1000})
            ents = r.get("entitiesReponses") or r.get("entitiesResponses") or [] if isinstance(r, dict) else []
            got = 0
            for ent in ents:
                for v in ent.get("values") or []:
                    got += 1
                    m[str(v.get("name"))] = [str(x) for x in (v.get("serviceDefinitions") or [])]
            seen_pages += 1
            total = int(r.get("totalPages") or 1) if isinstance(r, dict) else 1
            page += 1
            if not got or seen_pages >= total:
                break
        return m

    def hit_counts(self, tree):
        r = self._request("hit_count", body={"deviceTreeName": tree, "latestReport": True,
                                              "pageSize": 1000000, "page": 0})
        data = (r or {}).get("data") or {}
        content = ((data.get("ruleIds") or {}).get("content")) or []
        return dict((str(x.get("ruleId")), int(x.get("count") or 0)) for x in content if x.get("ruleId") is not None)

    def unused(self, tree):
        out = []
        for blk in self._spring_pages("unused", {"device": tree}, "unusedRulesPerDevice"):
            out.extend(blk.get("unusedRules") or [])
        return out

    def covered(self, tree):
        out = []
        for blk in self._spring_pages("covered", {"device": tree}, "coveredRulesPerDevice"):
            out.extend(blk.get("coveredRules") or [])
        return out

    def permissive(self, tree):
        out = []
        for blk in self._spring_pages("permissive", {"device": tree}, "tightenDevicePermissiveRules"):
            out.extend(blk.get("tightenPermissiveRules") or [])
        return out

    def disabled(self, tree):
        return self._spring_pages("disabled", {"device": tree}, "content", {"ruleDisplayType": "BASIC"})

    def no_logging(self, tree):
        return self._spring_pages("no_logging", {"device": tree}, "content", {"ruleDisplayType": "BASIC"})

    def risky(self, entity):
        r = self._request("risky", query={"entity": entity, "entityType": "FIREWALL", "responseType": "json"})
        return (r or {}).get("riskyRules") or []

    def journal(self, tree, start_ts, end_ts):
        return self._request("journal", {"device": tree, "start": int(start_ts), "end": int(end_ts)})

    def search_rules(self, tree, query_text, include_any=False, include_containment=True, body_key="searchQuery",
                     exact=False):
        return self._request("adv_search", {"tree": tree},
                             {"includeAny": str(bool(include_any)).lower(),
                              "includeContainment": str(bool(include_containment)).lower(),
                              "exactMatch": str(bool(exact)).lower()},
                             body={body_key: query_text})

    def permissive_full(self, tree):
        """tightenPermissive items with metadata (log coverage) attached."""
        out, page = [], 0
        while page < 2000:
            r = self._request("permissive", {"device": tree}, {"pageNumber": page, "pageSize": 200, "includeAllRuleInfo": "true"})
            blocks = (r or {}).get("tightenDevicePermissiveRules") or []
            got = 0
            for b in blocks:
                meta = b.get("metadata") or {}
                for it in b.get("tightenPermissiveRules") or []:
                    it = dict(it)
                    it["_meta"] = meta
                    out.append(it)
                    got += 1
            page += 1
            if not got or page >= int((r or {}).get("totalPages") or 1):
                break
        return out

    def reports(self, tree, from_date=None):
        r = self._request("reports", query={"deviceName": tree, "fromDate": from_date})
        return r if isinstance(r, list) else (r or {}).get("reports") or []

    def report_changes(self, report_id):
        return self._request("report_changes", {"report": report_id}, {"pdfMode": "false"})

    _FILE_SIGS = (b"\xd0\xcf\x11\xe0", b"PK\x03\x04")

    def _looks_like_file(self, raw, ctype):
        head = raw[:512].lstrip().lower()
        if raw[:4] in self._FILE_SIGS:
            return True
        if b"<html" in head or b"<table" in head:
            return True
        return ("excel" in ctype.lower() or "octet-stream" in ctype.lower() or "spreadsheet" in ctype.lower())

    def _find_link(self, obj):
        """Find a download link in a JSON answer (key names are not documented)."""
        cands = []

        def walk(o, k=""):
            if isinstance(o, dict):
                for kk, vv in o.items():
                    walk(vv, kk)
            elif isinstance(o, list):
                for vv in o:
                    walk(vv, k)
            elif isinstance(o, str):
                s_ = o.strip()
                if re.match(r"^(https?://|/)\S+$", s_) and (
                        "download" in (k + s_).lower() or re.search(r"\.(xlsx?|zip)(\?|$)", s_, re.I)):
                    cands.append(s_)
        walk(obj)
        return cands[0] if cands else None

    def download_link(self, link):
        u = urllib.parse.urljoin(self.base + "/", link)
        if urllib.parse.urlparse(u).netloc != urllib.parse.urlparse(self.base).netloc:
            raise AlgoSecError("Refusing to download from another host: %s" % _redact(u))
        st_, ct_, raw_, _u = self._raw("export_changes", url_override=u, accept="*/*")
        return ct_, raw_

    def export_changes(self, tree, start_ms, end_ms, tz="Asia/Kolkata"):
        """AlgoSec's own Changes Summary report (.xls/.xlsx bytes) for a period.
        Returns (bytes, extension)."""
        st_, ct_, raw_, url_ = self._raw("export_changes", query={
            "deviceName": tree, "startTime": int(start_ms), "endTime": int(end_ms), "timeZone": tz}, accept="*/*")
        if not self._looks_like_file(raw_, ct_):
            obj = self._parse("export_changes", st_, raw_, url_)
            link = self._find_link(obj)
            if not link:
                keys = list(obj.keys())[:10] if isinstance(obj, dict) else type(obj).__name__
                raise AlgoSecError("exportChanges answered without a file or download link (keys: %s)" % keys)
            ct_, raw_ = self.download_link(link)
            if not self._looks_like_file(raw_, ct_):
                raise AlgoSecError("Download link did not return an Excel file (%s)" % ct_[:60])
        ext = ".xlsx" if raw_[:4] == b"PK\x03\x04" else ".xls"
        return raw_, ext

    # -- optimisation categories not covered above -----------------------
    def consolidated(self, tree):
        out = []
        for blk in self._spring_pages("consolidated", {"device": tree}, "content"):
            for grp in blk.get("consolidatedRuleDtoList") or []:
                out.append(grp)
        return out

    def special_case(self, tree):
        out = []
        for blk in self._spring_pages("special_case", {"device": tree}, "content"):
            out.extend(blk.get("specialCaseRulesList") or blk.get("SpecialCaseRuleList") or [])
        return out

    def no_comment(self, tree):
        return self._spring_pages("no_comment", {"device": tree}, "content", {"ruleDisplayType": "BASIC"})

    def unattached(self, tree):
        out, page = [], 0
        while page < 2000:
            r = self._request("unattached", {"device": tree}, {"pageNumber": page, "pageSize": 500}) or {}
            got = 0
            for kind, key in (("Unattached", "unattached"), ("Unattached (in group)", "unattachedContainedInGroup"),
                              ("Unattached (global)", "unattachedGlobalObjects")):
                for blk in r.get(key) or []:
                    for ob in blk.get("unattachedObjects") or []:
                        out.append({"kind": kind, "id": ob.get("id"), "name": ob.get("name"), "treeName": blk.get("treeName"),
                                    "reportId": blk.get("reportId")})
                        got += 1
            page += 1
            if not got or page >= int(r.get("totalPages") or 1):
                break
        return out

    def groups(self):
        """Device groups (Early Availability API). {device tree/display name: [group display names]}"""
        r = self._request("groups")
        m = collections.defaultdict(list)
        for g in r if isinstance(r, list) else []:
            gname = str(g.get("displayName") or g.get("name") or "")
            for fwx in g.get("firewalls") or []:
                for k in ((fwx.get("name"), fwx.get("displayName")) if isinstance(fwx, dict) else (fwx,)):
                    if k:
                        m[str(k)].append(gname)
        return dict(m)

    def latest_report_id(self, tree, days_back=60):
        frm = (datetime.date.today() - datetime.timedelta(days=days_back)).isoformat()
        reps = [x for x in self.reports(tree, frm) if str(x.get("status", "")).upper() == "COMPLETED"]

        def _when(x):
            try:
                return datetime.datetime.strptime(str(x.get("completed_on")), "%b-%d-%Y %H:%M")
            except ValueError:
                return datetime.datetime.min
        reps.sort(key=_when)
        return (str(reps[-1].get("report_id")), str(reps[-1].get("completed_on"))) if reps else (None, None)

    @staticmethod
    def _sig_ext(raw, default=".bin"):
        if raw[:4] == b"%PDF":
            return ".pdf"
        if raw[:4] == b"PK\x03\x04":
            return ".zip"
        return default

    def standard_report_pdf(self, report_id, pages):
        """AlgoSec's own report pages, unchanged (PDF, or zip of PDFs)."""
        q = {"expandedMode": "true", "isForPrint": "false"}
        body_variants = ([{"pageName": p} for p in pages], {"pagesToExportRequest": [{"pageName": p} for p in pages]})
        last = None
        for body in body_variants:  # the guide shows both body forms
            try:
                st_, ct_, raw_, url_ = self._raw("report_pdf", {"report": report_id}, q, body=body, accept="*/*")
            except AlgoSecError as e:
                last = e
                if "HTTP 400" in str(e):
                    continue
                raise
            if self._sig_ext(raw_, "") in (".pdf", ".zip"):
                return raw_, self._sig_ext(raw_)
            txt = raw_.decode("utf-8", "replace").strip().strip('"')
            try:
                obj = json.loads(raw_.decode("utf-8", "replace"))
                link = obj if isinstance(obj, str) else self._find_link(obj)
            except ValueError:
                link = txt if txt.startswith(("/", "http")) else None
            if not link:
                raise AlgoSecError("PDF export answered without a file link")
            _ct, data = self.download_link(link)
            ext = self._sig_ext(data, "")
            if not ext:
                raise AlgoSecError("PDF export link did not return a PDF/zip")
            return data, ext
        raise last or AlgoSecError("PDF export failed")

    def covered_csv(self, report_id):
        st_, ct_, raw_, url_ = self._raw("covered_csv", {"report": report_id}, accept="*/*")
        head = raw_[:200].lstrip()
        if head[:1] in (b"{", b"[", b'"'):
            obj = json.loads(raw_.decode("utf-8", "replace"))
            link = obj if isinstance(obj, str) else self._find_link(obj)
            if not link:
                raise AlgoSecError("covered-rules CSV answered without a download link")
            _ct, raw_ = self.download_link(link)
        return raw_

    def risky_csv(self, entity):
        r = self._request("risky", query={"entity": entity, "entityType": "FIREWALL", "responseType": "CSV"})
        txt = (r or {}).get("riskyRules") if isinstance(r, dict) else None
        if not isinstance(txt, str):
            raise AlgoSecError("risky-rules CSV not returned as text")
        return txt.encode("utf-8")


# =========================================================================
# Core (fwaudit) loader - the connector reuses the core xlsx writer/readers
# =========================================================================
_CORE = {"mod": None}


def set_core(mod):
    _CORE["mod"] = mod


def _is_core_file(p):
    """The core is the fwaudit*.py that defines the audit engine (not a companion module)."""
    try:
        with open(p, "r", encoding="utf-8", errors="ignore") as f:
            txt = f.read()
        return "\ndef run_audit(" in txt and "\ndef run_gui(" in txt
    except OSError:
        return False


def core():
    if _CORE["mod"] is not None:
        return _CORE["mod"]
    here = os.path.dirname(os.path.abspath(__file__))
    cands = [p for p in glob.glob(os.path.join(here, "fwaudit*.py")) if _is_core_file(p)]
    if not cands:
        raise AlgoSecError("fwaudit core (fwaudit*.py with the audit engine) not found next to %s" % __file__)
    cands.sort(key=os.path.getmtime, reverse=True)
    spec = importlib.util.spec_from_file_location("fwaudit_core", cands[0])
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    _CORE["mod"] = mod
    return mod


def settings_from_cfg(cfg):
    s = dict(DEFAULT_SETTINGS)
    s.update((cfg or {}).get("algosec") or {})
    return s


def client_from_settings(s, log=None, allow_http=False):
    return AlgoSecClient(s["base_url"], verify_tls=bool(s.get("verify_tls", True)), ca_file=s.get("ca_file") or "",
                         timeout=s.get("timeout") or 120, endpoints=s.get("endpoints") or {},
                         allow_http=allow_http, log=log)


# =========================================================================
# Normalising AlgoSec rules into fwaudit cells
# =========================================================================
_SAFE = re.compile(r'[<>:"/\\|?*\x00-\x1f]+')


def safe_name(s):
    return _SAFE.sub("_", str(s)).strip(" ._") or "device"


def norm_rule(r):
    rid = r.get("ruleId", r.get("rule_id", r.get("id", "")))
    name = r.get("ruleName") or r.get("name") or rid
    en = r.get("enable")
    if en is None:
        en = "enabled" if r.get("isEnabled", True) else "disabled"
    comment = r.get("comment")
    if isinstance(comment, list):
        comment = " ".join(str(x) for x in comment)
    doc = r.get("documentation")
    if isinstance(doc, dict):
        doc = doc.get("documentation") or ""
    return {
        "id": str(rid if rid is not None else ""),
        "num": str(r.get("ruleNum", r.get("ruleNumber", "")) or ""),
        "name": str(name or ""),
        "source": _as_list(r.get("source", r.get("sources"))),
        "destination": _as_list(r.get("destination", r.get("destinations"))),
        "service": _as_list(r.get("service", r.get("services"))),
        "application": _as_list(r.get("application", r.get("applications"))),
        "neg_src": bool(r.get("isNegateSource")),
        "neg_dst": bool(r.get("isNegateDestination")),
        "action": str(r.get("action") or ""),
        "enable": str(en),
        "log": str(r.get("log", "")),
        "comment": str(comment or doc or ""),
        "from_zone": str(r.get("sourceZone") or ""),
        "to_zone": str(r.get("destinationZone") or ""),
    }


def rule_key(r):
    return r["id"] or ("#%s|%s" % (r["num"], r["name"]))


_IPISH = re.compile(r"^[0-9a-fA-F:.\-/ ]+$")


def addr_tokens(names, objs, negate=False):
    """One token per object. Resolved objects use the 'NAME:' + IP-list pair
    form that the fwaudit address parser understands."""
    out = []
    for n in names:
        nl = n.strip().lower()
        if nl in ("any", "*", "any4", "all"):
            tok = "any"
        else:
            ips = objs.get(n)
            if ips:
                tok = "%s:\n%s" % (n, ", ".join(ips))
            else:
                tok = n  # IP literal or unresolved object name (reported as unresolved)
        if negate:
            tok = "! " + tok
        out.append(tok)
    return out


def _svc_def_to_token(d):
    d = d.strip()
    m = re.match(r"^(tcp|udp)/([\d\-]+|\*)(?:/.*)?$", d, re.I)
    if m:
        p = m.group(2)
        return "any" if p == "*" else "%s/%s" % (m.group(1).lower(), p)
    if re.match(r"^icmp\b", d, re.I):
        return "icmp"
    return None


def svc_tokens(names, svcs):
    out = []
    for n in names:
        nl = n.strip().lower()
        if nl in ("any", "*", "all"):
            out.append("any")
            continue
        defs = svcs.get(n)
        toks = [t for t in (_svc_def_to_token(x) for x in (defs or [])) if t]
        if toks:
            out.extend(toks)
        else:
            out.append(n)
    return out


def rendered(rule, objs, svcs):
    return {
        "source": addr_tokens(rule["source"], objs, rule["neg_src"]),
        "destination": addr_tokens(rule["destination"], objs, rule["neg_dst"]),
        "service": svc_tokens(rule["service"], svcs),
        "application": list(rule["application"]),
        "action": [rule["action"]],
        "enable": [rule["enable"]],
        "from_zone": [rule["from_zone"]] if rule["from_zone"] else [],
        "to_zone": [rule["to_zone"]] if rule["to_zone"] else [],
        "comment": [rule["comment"]] if rule["comment"] else [],
    }


# =========================================================================
# Fetch one device -> snapshot
# =========================================================================
def fetch_device(client, dev, s, log=None):
    log = log or client.log
    t0 = time.time()
    raw_rules = client.rules(dev["display"], progress=log)
    rules = [norm_rule(r) for r in raw_rules]
    objs = client.network_objects(dev["display"])
    try:
        svcs = client.services(dev["display"])
    except AlgoSecError as e:
        log("%s: service objects not available (%s); named services resolved locally." % (dev["display"], str(e)[:80]))
        svcs = {}
    hits, unused, warnings = {}, {}, []
    if s.get("fetch_hits", True):
        try:
            hits = client.hit_counts(dev["tree"])
        except AlgoSecError as e:
            warnings.append("hit counts unavailable: %s" % str(e)[:120])
    if s.get("fetch_unused", True):
        try:
            for u in client.unused(dev["tree"]):
                unused[str(u.get("ruleId"))] = str(u.get("lastUseDate") or "never")
        except AlgoSecError as e:
            warnings.append("unused-rules analysis unavailable: %s" % str(e)[:120])
    used_names = set()
    for r in rules:
        used_names.update(r["source"])
        used_names.update(r["destination"])
    snap = {
        "device": dev,
        "fetched_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "rules": rules,
        "objects": dict((k, v) for k, v in objs.items() if k in used_names),
        "services": dict((k, v) for k, v in svcs.items() if k in set(n for r in rules for n in r["service"])),
        "hits": hits,
        "unused": unused,
        "warnings": warnings,
        "connector": CONNECTOR_VERSION,
    }
    log("%s: %d rules, %d objects, %d hit counts (%.1fs)" % (dev["display"], len(rules), len(snap["objects"]), len(hits), time.time() - t0))
    return snap


# =========================================================================
# Writers (use the core's dependency-free xlsx writer)
# =========================================================================
RULEBASE_HEADERS = ["No.", "Name", "Rule ID", "From Zone", "Source", "To Zone", "Destination", "Service",
                    "Application", "Action", "Enable", "Hits", "Last Used", "Log", "Description"]


def write_rulebase(snap, path):
    C = core()
    bk = C.Book()
    ws = bk.sheet("RULEBASE")
    for ci, h in enumerate(RULEBASE_HEADERS, 1):
        ws.put(1, ci, h, C.sty(bold=True, fill="1F3864", color="FFFFFF"))
    hits, unused = snap.get("hits") or {}, snap.get("unused") or {}
    for ri, r in enumerate(snap["rules"], 2):
        rc = rendered(r, snap["objects"], snap["services"])
        h = hits.get(r["id"])
        if h is None and r["id"] in unused:
            h = 0
        row = [r["num"], r["name"], r["id"], "\n".join(rc["from_zone"]), "\n".join(rc["source"]),
               "\n".join(rc["to_zone"]), "\n".join(rc["destination"]), "\n".join(rc["service"]),
               "\n".join(rc["application"]), r["action"], r["enable"], "" if h is None else str(h),
               unused.get(r["id"], ""), r["log"], r["comment"]]
        for ci, v in enumerate(row, 1):
            ws.put(ri, ci, v)
    bk.save(path)
    return path


def _cell(tokens):
    return "\n".join(tokens) + "\n " if tokens else ""


def _marked(old, new):
    o, n = list(old), list(new)
    lines = []
    for t in n:
        lines.append(t if t in o else "+ " + t)
    for t in o:
        if t not in n:
            lines.append("- " + t)
    return "\n".join(lines) + "\n "


DIFF_FIELDS = ("source", "destination", "service", "application", "action", "enable", "from_zone", "to_zone", "comment")


def diff_snapshots(old, new):
    o = dict((rule_key(r), r) for r in old["rules"])
    n = dict((rule_key(r), r) for r in new["rules"])
    added = [n[k] for k in n if k not in o]
    removed = [o[k] for k in o if k not in n]
    edited = []
    for k in n:
        if k in o:
            ro = rendered(o[k], old["objects"], old["services"])
            rn = rendered(n[k], new["objects"], new["services"])
            ch = [f for f in DIFF_FIELDS if ro[f] != rn[f]]
            if o[k]["name"] != n[k]["name"]:
                ch.append("name")
            if ch:
                edited.append((o[k], n[k], ch, ro, rn))
    return {"added": added, "removed": removed, "edited": edited}


def write_change_report(old, new, diff, path, when_old, when_new):
    """AlgoSec 'Changes Summary' compatible workbook (RULES sheet, PA layout)
    so the core PIR audit can read it unchanged."""
    C = core()
    H = list(C.CONFIG["layout_headers"]["PA"])
    bk = C.Book()
    gen = bk.sheet("GENERAL")
    total = len(diff["added"]) + len(diff["removed"]) + len(diff["edited"])
    gen.put(1, 1, "Changes Summary (generated by fwaudit_algosec from AlgoSec API snapshots)")
    gen.put(2, 1, "Device")
    gen.put(2, 2, new["device"]["display"])
    gen.put(3, 1, "Total number of changes")
    gen.put(3, 2, total)
    gen.put(4, 1, "Compared snapshots")
    gen.put(4, 2, "%s -> %s" % (old["fetched_at"], new["fetched_at"]))
    ws = bk.sheet("RULES")
    for ci, h in enumerate(H, 1):
        ws.put(1, ci, h, C.sty(bold=True, fill="1F3864", color="FFFFFF"))
    ctime = when_new.strftime("%b %d, %Y %H:%M:%S")
    row = 2

    def put(ctype, rule, cells, name_cell=None):
        nonlocal row
        vals = dict.fromkeys(H, "")
        vals.update({
            "Change Type": ctype + "\n ", "Name": (name_cell or rule["name"]) + "\n ",
            "Change Time": ctime + "\n ", "Changed By": "AlgoSec API snapshot diff\n ",
        })
        vals.update(cells)
        for ci, h in enumerate(H, 1):
            ws.put(row, ci, vals.get(h, ""))
        row += 1

    def plain(r, snap):
        rc = rendered(r, snap["objects"], snap["services"])
        return {"Source": _cell(rc["source"]), "Destination": _cell(rc["destination"]),
                "Service": _cell(rc["service"]), "Application": _cell(rc["application"]),
                "Action": _cell(rc["action"]), "Enable": _cell(rc["enable"]),
                "From Zone": _cell(rc["from_zone"]), "To Zone": _cell(rc["to_zone"]),
                "Description": _cell(rc["comment"])}

    for r in diff["added"]:
        put("Added", r, plain(r, new))
    for r in diff["removed"]:
        put("Removed", r, plain(r, old))
    for ro_rule, rn_rule, ch, ro, rn in diff["edited"]:
        cells = {}
        for f, h in (("source", "Source"), ("destination", "Destination"), ("service", "Service"),
                     ("application", "Application"), ("action", "Action"), ("enable", "Enable"),
                     ("from_zone", "From Zone"), ("to_zone", "To Zone"), ("comment", "Description")):
            cells[h] = _marked(ro[f], rn[f]) if f in ch else _cell(rn[f])
        name_cell = rn_rule["name"] if "name" not in ch else "%s" % rn_rule["name"]
        put("Edited", rn_rule, cells, name_cell)
    bk.save(path)
    return path


def change_report_name(display, d_old, d_new):
    return "%s_-_Changes_Summary_Report_%s_-_%s.xlsx" % (
        safe_name(display), d_old.strftime("%b_%d_%Y"), d_new.strftime("%b_%d_%Y"))


# =========================================================================
# Orchestration
# =========================================================================
def _data_root(s, base=None):
    d = s.get("data_dir") or "algosec_data"
    if not os.path.isabs(d):
        d = os.path.join(base or os.path.dirname(os.path.abspath(__file__)), d)
    return d


def select_devices(devs, s, wanted=None):
    if wanted:
        w = set(x.strip().lower() for x in wanted if x.strip())
        return [d for d in devs if d["tree"].lower() in w or d["display"].lower() in w]
    pats = s.get("device_filter") or []
    if not pats:
        return list(devs)
    C = core()
    return [d for d in devs if any(C.pattern_matches(p, d["display"]) or C.pattern_matches(p, d["tree"]) for p in pats)]


def _latest_previous_snapshot(root, display, today_tag):
    snaps = sorted(glob.glob(os.path.join(root, "snapshots", "*", safe_name(display) + ".json")))
    prev = [p for p in snaps if os.path.basename(os.path.dirname(p)) < today_tag]
    return prev[-1] if prev else None


def run_daily(client, s, devices=None, base_dir=None, progress=None, rfc_folder=None, cfg=None, now=None):
    """Sync -> snapshot -> rulebase files -> diff vs last snapshot -> change
    reports -> Daily Firewall Review workbook (-> optional PIR audit)."""
    C = core()
    log = progress or client.log
    now = now or datetime.datetime.now()
    tag = now.strftime("%Y-%m-%d")
    root = _data_root(s, base_dir)
    dirs = dict((k, os.path.join(root, k, tag)) for k in ("snapshots", "rulebase", "changes"))
    for d in dirs.values():
        os.makedirs(d, exist_ok=True)
    os.makedirs(os.path.join(root, "reviews"), exist_ok=True)
    all_devs = client.devices()
    devs = devices if devices is not None else select_devices(all_devs, s)
    log("%d device(s) selected of %d on AlgoSec." % (len(devs), len(all_devs)))
    results, errors = [], []

    def one(dev):
        snap = fetch_device(client, dev, s, log)
        sp = os.path.join(dirs["snapshots"], safe_name(dev["display"]) + ".json")
        with open(sp, "w", encoding="utf-8") as f:
            json.dump(snap, f)
        rb = write_rulebase(snap, os.path.join(dirs["rulebase"], "%s_-_Rulebase_%s.xlsx" % (safe_name(dev["display"]), tag)))
        prev_p = _latest_previous_snapshot(root, dev["display"], tag)
        rec = {"device": dev, "rules": len(snap["rules"]), "rulebase": rb, "snapshot": sp,
               "enabled": sum(1 for r in snap["rules"] if not r["enable"].lower().startswith(("dis", "no", "false"))),
               "zero_hit": sum(1 for r in snap["rules"] if snap["hits"].get(r["id"]) == 0 or r["id"] in snap["unused"]),
               "warnings": snap["warnings"], "baseline": prev_p is None, "diff": None, "change_report": None,
               "journal": None}
        if prev_p:
            with open(prev_p, "r", encoding="utf-8") as f:
                old = json.load(f)
            diff = diff_snapshots(old, snap)
            rec["diff"] = diff
            rec["prev_at"] = old["fetched_at"]
            d_old = datetime.datetime.strptime(old["fetched_at"][:10], "%Y-%m-%d")
            rec["change_report"] = write_change_report(
                old, snap, diff, os.path.join(dirs["changes"], change_report_name(dev["display"], d_old, now)), d_old, now)
        if s.get("fetch_journal", True):
            try:
                j = client.journal(dev["tree"], time.mktime((now - datetime.timedelta(days=1)).timetuple()), time.mktime(now.timetuple()))
                rec["journal"] = {"total": j.get("totalNumberChanges"), "summary": j.get("summary"),
                                  "rules": ((j.get("changesStatus") or {}).get("ruleChanges") or {}).get("count")}
            except AlgoSecError as e:
                rec["warnings"].append("change journal unavailable: %s" % str(e)[:100])
        return rec

    workers = max(1, min(int(s.get("workers") or 4), 8))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = dict((ex.submit(one, d), d) for d in devs)
        for fut in concurrent.futures.as_completed(futs):
            d = futs[fut]
            try:
                results.append(fut.result())
            except Exception as e:  # keep going for the other firewalls
                errors.append((d, str(e)))
                log("ERROR %s: %s" % (d["display"], e))
    results.sort(key=lambda r: r["device"]["display"].lower())
    review = write_daily_review(results, errors, os.path.join(root, "reviews", "Daily_Firewall_Review_%s.xlsx" % tag), now, cfg)
    out = {"date": tag, "root": root, "dirs": dirs, "results": results, "errors": errors, "review": review,
           "baseline_only": all(r["baseline"] for r in results) if results else True, "audit": None}
    if rfc_folder and any(r["change_report"] for r in results):
        ctx, outs = C.run_audit([dirs["changes"]], rfc_folder, os.path.join(root, "audit", tag), cfg or C.load_config(),
                                operator=client.username or None)
        out["audit"] = {"status": ctx.status, "outputs": outs, "rules": len(ctx.rules),
                        "verdicts": dict(("%s|%s" % (r.name, r.change_type), ctx.verdicts[r.uid].status) for r in ctx.rules),
                        "folder": os.path.dirname(outs[0])}
        log("PIR audit on AlgoSec changes: %s (%d rules)" % (ctx.status, len(ctx.rules)))
    log("Daily review written: %s" % review)
    return out


def write_daily_review(results, errors, path, now, cfg=None):
    C = core()
    bk = C.Book()
    ws = bk.sheet("Summary")
    tot_add = sum(len(r["diff"]["added"]) for r in results if r["diff"])
    tot_rem = sum(len(r["diff"]["removed"]) for r in results if r["diff"])
    tot_ed = sum(len(r["diff"]["edited"]) for r in results if r["diff"])
    C.title_block(ws, "Daily Firewall Review - live from AlgoSec", [
        "Generated %s by fwaudit_algosec %s (read-only API)" % (now.strftime("%Y-%m-%d %H:%M"), CONNECTOR_VERSION),
        "Firewalls: %d synced, %d failed | Rule changes since last sync: %d added, %d removed, %d edited"
        % (len(results), len(errors), tot_add, tot_rem, tot_ed),
    ])
    rows = []
    for r in results:
        d = r["device"]
        tab = C._tab_for_device(d["display"], cfg or C.CONFIG)
        df = r["diff"]
        j = r["journal"] or {}
        rows.append([d["display"], tab, d["brand"], r["rules"], r["enabled"], r["rules"] - r["enabled"], r["zero_hit"],
                     "baseline (first sync)" if r["baseline"] else r.get("prev_at", ""),
                     len(df["added"]) if df else "", len(df["removed"]) if df else "", len(df["edited"]) if df else "",
                     j.get("total", ""), j.get("rules", ""), "; ".join(r["warnings"])])
    for d, e in errors:
        rows.append([d["display"], "", d["brand"], "", "", "", "", "FAILED", "", "", "", "", "", e[:300]])
    C.table(ws, 5, ["Firewall", "Tab", "Brand", "Rules", "Enabled", "Disabled", "Unused / 0-hit", "Compared With",
                    "Added", "Removed", "Edited", "AlgoSec Journal (24h)", "Journal Rule Changes", "Notes"],
            rows or [["(no firewalls)"] + [""] * 13],
            [30, 14, 16, 9, 9, 9, 12, 22, 8, 8, 8, 12, 12, 50], center_cols=(4, 5, 6, 7, 9, 10, 11, 12, 13))
    ws.fit = True
    ws2 = bk.sheet("Rule Changes")
    C.title_block(ws2, "Rule changes detected between AlgoSec snapshots", ["Edited rows show what was removed (-) and added (+)."])
    crow = []
    for r in results:
        if not r["diff"]:
            continue
        dn = r["device"]["display"]
        for x in r["diff"]["added"]:
            crow.append([dn, "Added", x["num"], x["name"], "all", "", "%s -> %s : %s" % (", ".join(x["source"])[:200], ", ".join(x["destination"])[:200], ", ".join(x["service"])[:120])])
        for x in r["diff"]["removed"]:
            crow.append([dn, "Removed", x["num"], x["name"], "all", "%s -> %s : %s" % (", ".join(x["source"])[:200], ", ".join(x["destination"])[:200], ", ".join(x["service"])[:120]), ""])
        for o, n, ch, ro, rn in r["diff"]["edited"]:
            for f in ch:
                if f == "name":
                    crow.append([dn, "Edited", n["num"], n["name"], "name", o["name"], n["name"]])
                    continue
                gone = [t.replace("\n", " ") for t in ro[f] if t not in rn[f]]
                new = [t.replace("\n", " ") for t in rn[f] if t not in ro[f]]
                crow.append([dn, "Edited", n["num"], n["name"], f, "; ".join(gone)[:400], "; ".join(new)[:400]])
    C.table(ws2, 4, ["Firewall", "Change", "Rule No.", "Rule Name", "Field", "Before (removed)", "After (added)"],
            crow or [["(no rule changes)", "", "", "", "", "", ""]], [26, 10, 9, 30, 14, 50, 50], center_cols=(2, 3))
    ws2.fit = True
    if errors:
        ws3 = bk.sheet("Errors")
        C.table(ws3, 1, ["Firewall", "Error"], [[d["display"], e] for d, e in errors], [30, 120])
    bk.save(path)
    return path


def run_optimization(client, s, devices, base_dir=None, progress=None, now=None):
    """AlgoSec's own policy-optimisation analytics for each device."""
    C = core()
    log = progress or client.log
    now = now or datetime.datetime.now()
    root = _data_root(s, base_dir)
    os.makedirs(os.path.join(root, "optimization"), exist_ok=True)
    cats = collections.OrderedDict([
        ("Unused", []), ("Covered (Shadowed)", []), ("Disabled", []), ("Over-Permissive", []),
        ("Without Logging", []), ("Risky", [])])
    errs = []

    def rtxt(x, *keys):
        for k in keys:
            if x.get(k) not in (None, ""):
                v = x.get(k)
                return ", ".join(_as_list(v)) if isinstance(v, list) else str(v)
        return ""

    for d in devs_iter(devices, log):
        dn, tree = d["display"], d["tree"]
        for cat, fn in (("Unused", lambda: client.unused(tree)), ("Covered (Shadowed)", lambda: client.covered(tree)),
                        ("Disabled", lambda: client.disabled(tree)), ("Over-Permissive", lambda: client.permissive(tree)),
                        ("Without Logging", lambda: client.no_logging(tree)), ("Risky", lambda: client.risky(dn))):
            try:
                items = fn()
            except AlgoSecError as e:
                errs.append([dn, cat, str(e)[:300]])
                continue
            for x in items:
                rd = x.get("ruleData") if isinstance(x.get("ruleData"), dict) else x
                extra = ""
                if cat == "Unused":
                    extra = "last used: %s" % (x.get("lastUseDate") or "never")
                elif cat == "Covered (Shadowed)":
                    extra = "covered by: " + ", ".join(str(c.get("ruleName") or c.get("ruleNumber") or c.get("ruleId")) for c in (x.get("coveredBy") or []))
                elif cat == "Over-Permissive":
                    extra = "used %s%% of allowed traffic" % (x.get("percentage", "?"))
                elif cat == "Risky":
                    extra = "; ".join("%s %s" % (k.get("severity", ""), k.get("title", "")) for k in (x.get("risks") or []))[:300]
                cats[cat].append([dn, rtxt(rd, "ruleNumber", "ruleNum"), rtxt(rd, "ruleName", "ruleId"),
                                  rtxt(rd, "sources", "source"), rtxt(rd, "destinations", "destination"),
                                  rtxt(rd, "services", "service"), rtxt(rd, "action"), extra])
        log("%s: optimisation data fetched." % dn)
    bk = C.Book()
    ws0 = bk.sheet("Summary")
    C.title_block(ws0, "AlgoSec Policy Optimization (live)", ["Generated %s - AlgoSec analytics from the latest completed reports." % now.strftime("%Y-%m-%d %H:%M")])
    C.table(ws0, 4, ["Category", "Rules"], [[k, len(v)] for k, v in cats.items()], [26, 10], center_cols=(2,))
    for cat, rows in cats.items():
        w = bk.sheet(cat[:31])
        C.table(w, 1, ["Firewall", "Rule No.", "Rule", "Source", "Destination", "Service", "Action", "AlgoSec detail"],
                rows or [["(none)", "", "", "", "", "", "", ""]], [26, 9, 26, 34, 34, 24, 10, 50], center_cols=(2,))
    if errs:
        C.table(bk.sheet("Not Available"), 1, ["Firewall", "Category", "Reason"], errs, [26, 22, 100])
    path = os.path.join(root, "optimization", "AlgoSec_Policy_Optimization_%s.xlsx" % now.strftime("%Y-%m-%d_%H%M"))
    bk.save(path)
    return {"path": path, "counts": dict((k, len(v)) for k, v in cats.items()), "errors": errs}


def _unused_with_meta(client, tree):
    items, meta = [], {}
    for blk in client._spring_pages("unused", {"device": tree}, "unusedRulesPerDevice"):
        items.extend(blk.get("unusedRules") or [])
        meta = blk.get("metadata") or meta
    return items, meta


OPT_CATEGORIES = ("Unused Rules", "Covered / Shadowed", "Redundant Special-Case", "Consolidation Candidates",
                  "Disabled Rules", "Rules Without Logging", "Rules With Empty Comments", "Over-Permissive Rules",
                  "Risky Rules", "Unattached Objects")


def fetch_optimization(client, s, dev, progress=None):
    """Everything AlgoSec documents for ONE firewall's optimisation, raw.
    Each category is fetched on its own; a category the device/version does
    not support is recorded in 'errors' instead of failing the whole run."""
    log = progress or client.log
    tree, disp = dev["tree"], dev["display"]
    out = {"device": dev, "fetched_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "rules": [],
           "hits": {}, "hits_available": False, "unused_meta": {}, "categories": collections.OrderedDict(),
           "errors": collections.OrderedDict(), "connector": CONNECTOR_VERSION}
    try:
        out["rules"] = [norm_rule(r) for r in client.rules(disp)]
    except AlgoSecError as e:
        out["errors"]["Rules"] = str(e)[:300]
    try:
        out["hits"] = client.hit_counts(tree)
        out["hits_available"] = True
    except AlgoSecError as e:
        out["errors"]["Hit Counts"] = str(e)[:300]
    jobs = [
        ("Unused Rules", lambda: _unused_with_meta(client, tree)),
        ("Covered / Shadowed", lambda: client.covered(tree)),
        ("Redundant Special-Case", lambda: client.special_case(tree)),
        ("Consolidation Candidates", lambda: client.consolidated(tree)),
        ("Disabled Rules", lambda: client.disabled(tree)),
        ("Rules Without Logging", lambda: client.no_logging(tree)),
        ("Rules With Empty Comments", lambda: client.no_comment(tree)),
        ("Over-Permissive Rules", lambda: client.permissive_full(tree)),
        ("Risky Rules", lambda: client.risky(disp)),
        ("Unattached Objects", lambda: client.unattached(tree)),
    ]
    for cat, fn in jobs:
        try:
            res = fn()
            if cat == "Unused Rules":
                res, out["unused_meta"] = res
            out["categories"][cat] = res
        except AlgoSecError as e:
            out["errors"][cat] = str(e)[:300]
    log("%s: optimisation data - %d categories available, %d not available"
        % (disp, len(out["categories"]), len(out["errors"])))
    return out


def fetch_tightening_data(client, s, dev, progress=None):
    """Rules + usage for ONE firewall: rule hit counts, last-use dates, and
    AlgoSec's per-object traffic breakdown (permissive-rules analysis)."""
    log = progress or client.log
    tree, disp = dev["tree"], dev["display"]
    out = {"device": dev, "fetched_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "rules": [],
           "objects": {}, "hits": None, "unused": None, "unused_meta": {}, "permissive": None, "errors": {},
           "connector": CONNECTOR_VERSION}
    out["rules"] = [norm_rule(r) for r in client.rules(disp)]   # mandatory: no rules, no analysis
    try:
        out["objects"] = client.network_objects(disp)
    except AlgoSecError as e:
        out["errors"]["Network objects"] = str(e)[:300]
    try:
        out["hits"] = client.hit_counts(tree)
    except AlgoSecError as e:
        out["errors"]["Rule hit counts"] = str(e)[:300]
    try:
        items, meta = _unused_with_meta(client, tree)
        out["unused"] = dict((str(u.get("ruleId")), str(u.get("lastUseDate") or "")) for u in items)
        out["unused_meta"] = meta
    except AlgoSecError as e:
        out["errors"]["Unused rules"] = str(e)[:300]
    try:
        out["permissive"] = client.permissive_full(tree)
    except AlgoSecError as e:
        out["errors"]["Per-object usage (permissive analysis)"] = str(e)[:300]
    log("%s: %d rules; hit counts %s; per-object usage %s" % (
        disp, len(out["rules"]), "yes" if out["hits"] is not None else "NO",
        ("%d rule(s)" % len(out["permissive"])) if out["permissive"] is not None else "NOT available"))
    return out


def download_standard(client, s, dev, folder, pages, kinds=("pdf", "covered_csv", "risky_csv"), progress=None):
    """AlgoSec's own files, saved byte-for-byte (nothing is re-formatted)."""
    log = progress or client.log
    os.makedirs(folder, exist_ok=True)
    tree, disp = dev["tree"], dev["display"]
    base = safe_name(disp)
    out = []
    rid, when = None, None
    try:
        rid, when = client.latest_report_id(tree)
    except AlgoSecError as e:
        out.append({"file": "", "what": "Latest report", "status": "Not available: %s" % str(e)[:200]})
    if rid is None and not out:
        out.append({"file": "", "what": "Latest report", "status": "No completed AlgoSec report found for this firewall"})
    jobs = []
    if rid and "pdf" in kinds:
        jobs.append(("AlgoSec report pages (PDF) %s" % rid, lambda: client.standard_report_pdf(rid, pages),
                     "%s_AlgoSec_%s" % (base, rid)))
    if rid and "covered_csv" in kinds:
        jobs.append(("Covered rules (AlgoSec CSV) %s" % rid, lambda: (client.covered_csv(rid), ".csv"),
                     "%s_AlgoSec_CoveredRules_%s" % (base, rid)))
    if "risky_csv" in kinds:
        jobs.append(("Risky rules (AlgoSec CSV)", lambda: (client.risky_csv(disp), ".csv"), "%s_AlgoSec_RiskyRules" % base))
    for what, fn, stem in jobs:
        try:
            data, ext = fn()
            p = os.path.join(folder, stem + ext)
            with open(p, "wb") as f:
                f.write(data)
            out.append({"file": p, "what": what, "status": "Downloaded unchanged (%d bytes)" % len(data)})
        except AlgoSecError as e:
            out.append({"file": "", "what": what, "status": "Not available: %s" % str(e)[:200]})
    log("%s: standard AlgoSec files - %d saved, %d not available" % (
        disp, sum(1 for x in out if x["file"]), sum(1 for x in out if not x["file"])))
    return {"report_id": rid, "report_completed": when, "files": out}


# =========================================================================
# Global Firewall Search (AFA "Rules Advanced Search - full")
# =========================================================================
# Column names from the API guide's "AFA search rule fields" (no-device list).
# Vendor-specific names differ (e.g. Check Point SERVICES / RULENUM); override
# in config "algosec": {"adv_search_fields": {...}} after checking the probe.
SEARCH_FIELDS = {"src": "SOURCE", "dst": "DESTINATION", "either": "SOURCE_DESTINATION", "service": "SERVICE",
                 "action": "ACTION", "rule_name": "NAME", "from_zone": "FROM", "to_zone": "TO",
                 "application": "APPLICATION", "enabled": "ENABLE"}
ADV_SEARCH_CAP = 5000          # documented default (ADV_SEARCH_MAX_RESULTS); no truncation flag is documented
_PLAIN = re.compile(r"^[A-Za-z0-9_.\-*]+$")


def _qv(v):
    """Quote a value as the guide says: values with spaces/special characters in \"...\"."""
    v = str(v).strip().replace('"', "")
    return v if _PLAIN.match(v) else '"%s"' % v


def build_search_query(filters, fields=None, op="AND"):
    """Filters AlgoSec can evaluate -> its query grammar. Returns (query, local_only_keys).
    Port / protocol / hit counts / RFC are not AlgoSec search columns: they are
    applied afterwards from the PolicyPulse index (and reported if unverifiable)."""
    f = dict(SEARCH_FIELDS)
    f.update(fields or {})
    clauses = []
    for key in ("src", "dst", "either", "service", "rule_name", "from_zone", "to_zone", "application"):
        val = filters.get(key)
        if not val:
            continue
        vals = [x for x in re.split(r"[,\s;]+", str(val)) if x] if key in ("src", "dst", "either") else [str(val)]
        parts = ["%s == %s" % (_qv(f[key]) if " " in f[key] else f[key], _qv(x)) for x in vals]
        clauses.append("(%s)" % " or ".join(parts) if len(parts) > 1 else parts[0])
    act = (filters.get("action") or "").lower()
    if act in ("allow", "deny"):
        vals = ("allow", "accept", "permit") if act == "allow" else ("deny", "drop", "reject")
        clauses.append("(%s)" % " or ".join("%s == %s" % (f["action"], v) for v in vals))
    joiner = " or " if str(op).upper() == "OR" else " and "
    if len(clauses) == 1:
        query = clauses[0]
    else:
        query = joiner.join("(%s)" % c if not c.startswith("(") else c for c in clauses)
    local = [k for k in ("port", "protocol", "min_hits", "max_hits", "zero_hit", "rfc", "enabled") if filters.get(k)]
    return query, local


def global_search(client, s, filters, trees=None, op="AND", exact=False, include_any=False, containment=True, progress=None):
    """AlgoSec live search. trees=None -> ALL_FIREWALLS in one call; otherwise
    one call per selected firewall (tree names, never display names)."""
    log = progress or client.log
    query, local = build_search_query(filters, s.get("adv_search_fields"), op)
    if not query:
        raise AlgoSecError("AlgoSec search needs at least one of: source, destination, service, rule name, action, zone or application. "
                           "Use the PolicyPulse index for port/protocol/RFC/hit-count-only searches.")
    scope = list(trees) if trees else ["ALL_FIREWALLS"]
    records, total, capped, per_tree = [], 0, False, {}
    for i, tree in enumerate(scope):
        r = client.search_rules(tree, query, include_any=include_any, include_containment=containment,
                                body_key=s.get("adv_search_body_key") or "searchQuery", exact=exact)
        t = int((r or {}).get("totalFoundRulesCount") or 0)
        total += t
        per_tree[tree] = t
        if t >= int(s.get("adv_search_cap") or ADV_SEARCH_CAP):
            capped = True
        for dv in (r or {}).get("devicesFoundBySearch") or []:
            info = dv.get("deviceInfo") or {}
            for fr in dv.get("foundRules") or []:
                ru = norm_rule(fr.get("rule") or {})
                doc = (fr.get("rule") or {}).get("documentation")
                records.append({"fw": str(info.get("displayName") or info.get("treeName") or tree),
                                "tree": str(info.get("treeName") or tree), "brand": str(info.get("brand") or ""),
                                "rule_id": ru["id"], "num": ru["num"], "name": ru["name"] if ru["name"] != ru["id"] else ru["id"],
                                "source": ru["source"], "destination": ru["destination"], "service": ru["service"],
                                "action": ru["action"], "enable": ru["enable"], "comment": ru["comment"] or (json.dumps(doc) if doc else ""),
                                "criteria": [(str(c.get("field")), _as_list(c.get("values"))) for c in fr.get("criteriaMatch") or []]})
        log("AlgoSec search %s: %d rule(s)" % (tree, t))
    return {"query": query, "records": records, "total": total, "capped": capped, "per_tree": per_tree,
            "scope": scope, "local_only": local, "at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "options": {"exact": exact, "include_any": include_any, "containment": containment, "op": op}}


# =========================================================================
# Traffic Simulation Query (AlgoSec's own engine - nothing is simulated here)
# =========================================================================
def _split_vals(v):
    if isinstance(v, (list, tuple)):
        return [str(x).strip() for x in v if str(x).strip()]
    return [x for x in re.split(r"[,\s;]+", str(v or "")) if x]


def traffic_query(client, s, sources, destinations, services, target="", application="any", user="any",
                  description="", with_route=True, progress=None):
    """POST /afa/api/v1/query (+ /query/routing for path and NAT).
    Returns {"query": raw, "routing": raw|None, "routing_error": str, "inputs": {...}, "at": ts}."""
    log = progress or client.log
    src, dst, svc = _split_vals(sources), _split_vals(destinations), _split_vals(services)
    if not src or not dst or not svc:
        raise AlgoSecError("Source, destination and service are required (e.g. 10.10.10.10 / 172.16.10.10 / tcp/443).")
    body = {"queryInput": [{"source": src, "destination": dst, "service": svc,
                            "user": _split_vals(user) or ["any"], "application": _split_vals(application) or ["any"]}],
            "queryTarget": target or ""}
    if description:
        body["queryDescription"] = description
    raw = client._request("query", query={"resolveFqdn": "false", "includeRulesZones": "true", "includeDevicesPaths": "true"},
                          body=body)
    route, route_err = None, ""
    if with_route:
        try:
            route = client._request("routing", body={"source": ",".join(src), "destination": ",".join(dst)})
        except AlgoSecError as e:
            route_err = str(e)[:300]
    log("Traffic query %s -> %s %s on %s: done" % (",".join(src), ",".join(dst), ",".join(svc), target or "entire network"))
    return {"query": raw, "routing": route, "routing_error": route_err, "at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "inputs": {"source": src, "destination": dst, "service": svc, "application": _split_vals(application) or ["any"],
                       "user": _split_vals(user) or ["any"], "target": target or "", "description": description or ""}}


def devs_iter(devices, log):
    for d in devices:
        yield d


def find_ips(client, s, ips, tree="ALL_FIREWALLS", base_dir=None, now=None):
    C = core()
    now = now or datetime.datetime.now()
    rows = []
    for ip in ips:
        q = s.get("adv_search_query") or DEFAULT_SETTINGS["adv_search_query"]
        r = client.search_rules(tree, q.format(ip=ip), include_any=False, include_containment=True,
                                body_key=s.get("adv_search_body_key") or "searchQuery")
        for dv in (r or {}).get("devicesFoundBySearch") or []:
            info = dv.get("deviceInfo") or {}
            for fr in dv.get("foundRules") or []:
                ru = fr.get("rule") or {}
                rows.append([ip, info.get("displayName") or info.get("treeName") or "", ru.get("ruleNum", ""),
                             ru.get("ruleId", ""), ", ".join(_as_list(ru.get("source"))), ", ".join(_as_list(ru.get("destination"))),
                             ", ".join(_as_list(ru.get("service"))), ru.get("action", ""), ru.get("enable", ""),
                             "; ".join("%s=%s" % (c.get("field"), ",".join(_as_list(c.get("values")))) for c in fr.get("criteriaMatch") or [])])
    root = _data_root(s, base_dir)
    os.makedirs(os.path.join(root, "ip_search"), exist_ok=True)
    bk = C.Book()
    ws = bk.sheet("Rules by IP")
    C.title_block(ws, "Rules referencing IPs (AlgoSec advanced search)", ["IPs: %s" % ", ".join(ips), "Includes objects that contain the IP (containment)."])
    C.table(ws, 4, ["Searched IP", "Firewall", "Rule No.", "Rule ID", "Source", "Destination", "Service", "Action", "Enabled", "Matched On"],
            rows or [["(no rules found)"] + [""] * 9], [16, 26, 8, 20, 34, 34, 22, 9, 9, 40], center_cols=(3,))
    path = os.path.join(root, "ip_search", "AlgoSec_IP_Search_%s.xlsx" % now.strftime("%Y-%m-%d_%H%M%S"))
    bk.save(path)
    return {"path": path, "rows": rows}


# =========================================================================
# Changes by date (official AlgoSec report, or compare stored snapshots)
# =========================================================================
def _day_ms(d):
    return int(time.mktime(datetime.datetime(d.year, d.month, d.day).timetuple()) * 1000)


def _as_date(x):
    if isinstance(x, datetime.datetime):
        return x.date()
    if isinstance(x, datetime.date):
        return x
    for f in ("%Y-%m-%d", "%d-%m-%Y", "%d/%m/%Y"):
        try:
            return datetime.datetime.strptime(str(x).strip(), f).date()
        except ValueError:
            continue
    raise AlgoSecError("Not a date: %r (use YYYY-MM-DD)" % (x,))


def snapshot_dates(s, base_dir=None):
    d = os.path.join(_data_root(s, base_dir), "snapshots")
    return sorted(x for x in (os.listdir(d) if os.path.isdir(d) else []) if re.match(r"^\d{4}-\d{2}-\d{2}$", x))


FALLBACK_NOTICE = "exportChanges restricted for read-only account — falling back to local snapshot diff"


def _export_unavailable_by_probe(root):
    """Reason text if the latest saved API probe found exportChanges unavailable, else ''."""
    probes = sorted(glob.glob(os.path.join(root, "algosec_api_probe_*.json")))
    if not probes:
        return ""
    try:
        with open(probes[-1], "r", encoding="utf-8") as f:
            ec = ((json.load(f).get("checks") or {}).get("export_changes")) or {}
    except (OSError, ValueError):
        return ""
    if ec and not ec.get("ok"):
        return "API probe %s: %s" % (os.path.basename(probes[-1])[18:33], clean_error_text(ec.get("error") or "not available", 80))
    return ""


def _latest_two_snapshots(root, display):
    snaps = [os.path.join(root, "snapshots", t, safe_name(display) + ".json") for t in snapshot_dates({"data_dir": root})]
    snaps = [p for p in snaps if os.path.isfile(p)]
    return (snaps[-2], snaps[-1]) if len(snaps) >= 2 else (None, None)


def _snapshot_before(root, display, tag, inclusive):
    for t in reversed(snapshot_dates({"data_dir": root})):
        if (t <= tag) if inclusive else (t < tag):
            p = os.path.join(root, "snapshots", t, safe_name(display) + ".json")
            if os.path.isfile(p):
                return p
    return None


def extract_changes(client, s, devices, date_from, date_to, per_day=True, source="algosec",
                    base_dir=None, progress=None):
    """Changes for the chosen firewalls and dates, written as Changes Summary
    workbooks in one folder (ready for the PIR audit).
    source='algosec'  : AlgoSec's own report via exportChanges (admin API)
    source='snapshots': compare this tool's stored snapshots (works for any user,
                        only for days that were synced)."""
    C = core()
    log = progress or (client.log if client else (lambda m: None))
    a, b = sorted((_as_date(date_from), _as_date(date_to)))
    if (b - a).days > 92:
        raise AlgoSecError("Choose at most 92 days at a time.")
    root = _data_root(s, base_dir)
    folder = os.path.join(root, "changes_by_date", "%s_to_%s%s" % (a, b, "" if source == "algosec" else "_snapshots"))
    os.makedirs(folder, exist_ok=True)
    days = [a + datetime.timedelta(days=i) for i in range((b - a).days + 1)]
    periods = [(d, d) for d in days] if per_day else [(a, b)]
    tz = s.get("time_zone") or "Asia/Kolkata"
    files, errors = [], []
    # exportChanges is admin-only on AlgoSec. If the last API probe already found it unavailable, or it
    # answers 403/404 now, fall back to this tool's stored snapshots instead of failing.
    fb = {"reason": _export_unavailable_by_probe(root) if source == "algosec" else "", "logged": False, "lock": threading.Lock()}

    def _fallback(reason):
        with fb["lock"]:
            if not fb["reason"]:
                fb["reason"] = reason
            if not fb["logged"]:
                fb["logged"] = True
                log(FALLBACK_NOTICE + " (%s)" % fb["reason"][:120])

    def snapshot_pair(dev, p0, p1):
        old_p = _snapshot_before(root, dev["display"], str(p0), inclusive=False)
        new_p = _snapshot_before(root, dev["display"], str(p1), inclusive=True)
        how = "dates"
        if not old_p or not new_p or old_p == new_p:
            if source == "algosec":          # fallback: latest saved snapshot vs the previous saved one
                old_p, new_p = _latest_two_snapshots(root, dev["display"])
                how = "latest"
            if not old_p or not new_p or old_p == new_p:
                raise AlgoSecError("no stored snapshots before %s and on/before %s - sync on those days first" % (p0, p1))
        return old_p, new_p, how

    def one(dev, p0, p1):
        base_name = "%s_-_Changes_Summary_Report_%s_-_%s" % (safe_name(dev["display"]), p0.strftime("%b_%d_%Y"), p1.strftime("%b_%d_%Y"))
        rec = {"device": dev["display"], "tree": dev["tree"], "from": str(p0), "to": str(p1), "method": "", "path": "",
               "rule_changes": "", "note": ""}
        use_snapshots = source != "algosec"
        if source == "algosec" and not fb["reason"]:
            try:
                raw, ext = client.export_changes(dev["tree"], _day_ms(p0), _day_ms(p1), tz)
                path = os.path.join(folder, base_name + ext)
                with open(path, "wb") as f:
                    f.write(raw)
                rec.update(method="AlgoSec report", path=path)
            except AuthError as e:
                if "HTTP 403" not in str(e):
                    raise
                m_ = re.search(r"HTTP 403 from \S+: (.*)$", str(e), re.S)
                _fallback("HTTP 403 from exportChanges: %s" % clean_error_text(m_.group(1) if m_ else "permission denied", 90))
                use_snapshots = True
            except AlgoSecError as e:
                if "HTTP 404" not in str(e):
                    raise
                _fallback("exportChanges not available on this server (HTTP 404)")
                use_snapshots = True
        elif source == "algosec":
            _fallback(fb["reason"])
            use_snapshots = True
        if use_snapshots:
            old_p, new_p, how = snapshot_pair(dev, p0, p1)
            with open(old_p, "r", encoding="utf-8") as f:
                old = json.load(f)
            with open(new_p, "r", encoding="utf-8") as f:
                new = json.load(f)
            diff = diff_snapshots(old, new)
            d_old = datetime.datetime.strptime(old["fetched_at"][:19], "%Y-%m-%d %H:%M:%S")
            d_new = datetime.datetime.strptime(new["fetched_at"][:19], "%Y-%m-%d %H:%M:%S")
            path = os.path.join(folder, base_name + ".xlsx")
            write_change_report(old, new, diff, path, d_old, d_new)
            method = "Snapshot compare (%s -> %s)" % (old["fetched_at"][:10], new["fetched_at"][:10])
            if source == "algosec":
                method += " - FALLBACK: exportChanges restricted" + (", latest two saved snapshots" if how == "latest" else "")
            rec.update(method=method, path=path)
        try:
            rep = C.read_report(path)
            rec["rule_changes"] = rep.counts.get("rules", "")
            rec["note"] = "; ".join(rep.warnings[:2])
        except Exception as e:
            rec["note"] = "saved, but not readable as a Changes Summary report: %s" % str(e)[:160]
        return rec

    tasks = [(d, p0, p1) for d in devices for (p0, p1) in periods]
    workers = max(1, min(int(s.get("workers") or 4), 6))
    log("Extracting changes: %d firewall(s) x %d period(s) = %d report(s) [%s]" % (len(devices), len(periods), len(tasks), source))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = dict((ex.submit(one, *t), t) for t in tasks)
        for fut in concurrent.futures.as_completed(futs):
            dev, p0, p1 = futs[fut]
            try:
                r = fut.result()
                files.append(r)
                log("%s %s..%s: %s rule change(s)" % (dev["display"], p0, p1, r["rule_changes"]))
            except AuthError as e:
                errors.append([dev["display"], str(p0), str(p1), "Not allowed: %s" % str(e)[:200]])
            except Exception as e:
                errors.append([dev["display"], str(p0), str(p1), str(e)[:300]])
    files.sort(key=lambda r: (r["device"].lower(), r["from"]))
    hint = ""
    if source == "algosec" and errors and not files and all("Not allowed" in e[3] or "403" in e[3] for e in errors):
        hint = ("exportChanges is admin-only on AlgoSec. Ask for the admin flag on the API user, or use "
                "'Compare my snapshots' (needs a daily sync on those days).")
    if fb["reason"]:
        hint = (FALLBACK_NOTICE + ". Changes were computed from stored snapshots (%s)." % fb["reason"][:120]
                + ((" " + hint) if hint else ""))
    bk = C.Book()
    ws = bk.sheet("Changes Index")
    C.title_block(ws, "Firewall changes %s to %s" % (a, b), [
        "Source: %s | %d report(s) | %d failed" % ("AlgoSec official Changes Summary" if source == "algosec" else "stored snapshots", len(files), len(errors)),
        "Folder: %s" % folder] + ([hint] if hint else []))
    C.table(ws, 5, ["Firewall", "From", "To", "Rule Changes", "Method", "File", "Note"],
            [[r["device"], r["from"], r["to"], r["rule_changes"], r["method"], os.path.basename(r["path"]), r["note"]] for r in files]
            or [["(none)", "", "", "", "", "", ""]], [28, 11, 11, 12, 30, 60, 50], center_cols=(2, 3, 4))
    if errors:
        C.table(bk.sheet("Failed"), 1, ["Firewall", "From", "To", "Reason"], errors, [28, 11, 11, 110])
    index = os.path.join(root, "changes_by_date", "Changes_Index_%s_to_%s%s.xlsx" % (a, b, "" if source == "algosec" else "_snapshots"))
    bk.save(index)
    return {"folder": folder, "files": files, "errors": errors, "index": index, "hint": hint, "from": str(a), "to": str(b),
            "fallback": fb["reason"]}


# =========================================================================
# Rule tightening: unused source/destination ranges and ports per rule
# =========================================================================
_FT = {"src": "Source", "source": "Source", "dst": "Destination", "destination": "Destination",
       "srv": "Service", "service": "Service"}
_FF_FIELD = {"Source": "source", "Destination": "destination", "Service": "service"}


def run_tightening(client, s, devices, base_dir=None, progress=None, now=None):
    """AlgoSec 'tighten permissive rules' analysis -> removal plan.
    Nothing is changed on AlgoSec: the FireFlow requests are written as
    DRAFT files for a person to review and submit."""
    C = core()
    log = progress or client.log
    now = now or datetime.datetime.now()
    min_days = int(s.get("min_log_days") or 30)
    plan, unused_rows, drafts, summary, errs = [], [], [], [], []
    for d in devices:
        try:
            items = client.permissive_full(d["tree"])
        except AlgoSecError as e:
            errs.append([d["display"], str(e)[:300]])
            log("%s: tightening data unavailable (%s)" % (d["display"], str(e)[:80]))
            continue
        n_tight = 0
        log_days_dev = ""
        for it in items:
            rd = it.get("ruleData") if isinstance(it.get("ruleData"), dict) else {}
            meta = it.get("_meta") or {}
            ld = meta.get("daysWithLogs", meta.get("totalLogDays"))
            log_days_dev = ld if ld is not None else log_days_dev
            try:
                enough = ld is not None and int(ld) >= min_days
            except (TypeError, ValueError):
                enough = False
            rid = str(rd.get("ruleId", ""))
            rnum = str(rd.get("ruleNumber", rd.get("ruleNum", "")))
            rname = str(rd.get("ruleName") or rid)
            cur = {"Source": _as_list(rd.get("sources", rd.get("source"))),
                   "Destination": _as_list(rd.get("destinations", rd.get("destination"))),
                   "Service": _as_list(rd.get("services", rd.get("service")))}
            tb_by, rc_by = collections.defaultdict(list), collections.defaultdict(list)
            for tb in it.get("trafficBreakdown") or []:
                tb_by[_FT.get(str(tb.get("fieldType", "")).lower(), str(tb.get("fieldType")))].append(tb)
            for rc in it.get("tightenPermissiveRuleRecommendations") or []:
                rc_by[_FT.get(str(rc.get("fieldType", "")).lower(), str(rc.get("fieldType")))].append(rc)
            actions = {}
            rule_has = False
            for f in ("Source", "Destination", "Service"):
                tbs, rcs = tb_by.get(f, []), rc_by.get(f, [])
                unused = [str(u) for tb in tbs for u in (tb.get("unused") or [])]
                if not unused and not rcs:
                    continue
                rule_has = True
                usage = sorted((u for tb in tbs for u in (tb.get("usage") or [])), key=lambda u: -int(u.get("count") or 0))
                used_txt = "; ".join("%s (%s hits, last %s)" % (u.get("name"), u.get("count"), u.get("date", "?")) for u in usage[:12])
                rec_defs = [str(x) for rc in rcs for x in _as_list(rc.get("definition"))]
                rec_op = "; ".join(sorted(set(str(rc.get("recommendationOperation", "")) for rc in rcs if rc.get("recommendationOperation"))))
                verdict = ("Tighten: remove unused ranges" if enough else
                           ("Review: only %s day(s) of logs (< %d)" % (ld, min_days) if ld is not None else "Review: log coverage unknown"))
                plan.append([d["display"], rnum, rname, f, ", ".join(cur[f])[:400], used_txt[:600] or "(no traffic seen)",
                             "; ".join(unused)[:600], ", ".join(rec_defs)[:400], rec_op, it.get("count", ""),
                             it.get("percentage", ""), it.get("lastUse", ""), ld if ld is not None else "", verdict])
                for u in unused:
                    unused_rows.append([d["display"], rnum, rname, f, u, verdict])
                if enough and rec_defs and cur[f]:
                    actions[_FF_FIELD[f]] = {"actions": [{"action": "remove", "item": x} for x in cur[f]] +
                                                        [{"action": "add", "item": x} for x in rec_defs]}
            if rule_has:
                n_tight += 1
            if actions and rid:
                drafts.append({
                    "_status": "DRAFT - NOT SUBMITTED. Review device name and ruleId before sending to FireFlow.",
                    "_firewall": d["display"], "_rule": rname,
                    "template": s.get("fireflow_modify_template") or "145: Rule Modification Request",
                    "fields": [{"name": "subject", "values": ["Tighten rule %s on %s - remove unused ranges (fwaudit)" % (rname, d["display"])]},
                               {"name": "devices", "values": [d["tree"]]}],
                    "requestActions": [dict({"ruleId": rid}, **actions)],
                })
        summary.append([d["display"], len(items), n_tight, log_days_dev,
                        "OK" if (log_days_dev not in ("", None) and int(log_days_dev or 0) >= min_days) else "Low/unknown log coverage"])
        log("%s: %d permissive rule(s), %d with removable ranges" % (d["display"], len(items), n_tight))
    root = _data_root(s, base_dir)
    os.makedirs(os.path.join(root, "tightening"), exist_ok=True)
    stamp = now.strftime("%Y-%m-%d_%H%M")
    bk = C.Book()
    ws = bk.sheet("Summary")
    C.title_block(ws, "Rule tightening - unused IPs and ports per rule (AlgoSec traffic analysis)", [
        "Generated %s. Ranges listed as unused had no traffic in AlgoSec's log window." % now.strftime("%Y-%m-%d %H:%M"),
        "Only rules with at least %d days of logs are marked 'Tighten'. Nothing was changed on AlgoSec." % min_days])
    C.table(ws, 5, ["Firewall", "Permissive Rules", "Rules With Removable Ranges", "Log Days", "Log Coverage"],
            summary or [["(none)", "", "", "", ""]], [30, 16, 24, 10, 26], center_cols=(2, 3, 4))
    C.table(bk.sheet("Tightening Plan"), 1, ["Firewall", "Rule No.", "Rule", "Field", "Current Objects", "Traffic Seen (top)",
                                             "Unused Ranges (remove)", "Recommended Definition", "AlgoSec Operation",
                                             "Rule Hits", "Rule Usage %", "Last Use", "Log Days", "Verdict"],
            plan or [["(no permissive rules found)"] + [""] * 13],
            [24, 8, 26, 11, 34, 46, 46, 34, 22, 9, 10, 16, 8, 30], center_cols=(2, 10, 11, 13))
    C.table(bk.sheet("Unused Ranges"), 1, ["Firewall", "Rule No.", "Rule", "Field", "Unused Range", "Verdict"],
            unused_rows or [["(none)", "", "", "", "", ""]], [24, 8, 26, 11, 30, 34], center_cols=(2,))
    C.table(bk.sheet("FireFlow Drafts"), 1, ["Firewall", "Rule", "Draft request (JSON) - NOT submitted"],
            [[x["_firewall"], x["_rule"], json.dumps(dict((k, v) for k, v in x.items() if not k.startswith("_")))] for x in drafts]
            or [["(no drafts: needs enough log days and an AlgoSec recommendation)", "", ""]], [24, 26, 140])
    if errs:
        C.table(bk.sheet("Not Available"), 1, ["Firewall", "Reason"], errs, [28, 120])
    path = os.path.join(root, "tightening", "AlgoSec_Rule_Tightening_%s.xlsx" % stamp)
    bk.save(path)
    dpath = os.path.join(root, "tightening", "FireFlow_Rule_Modification_DRAFTS_%s.json" % stamp)
    with open(dpath, "w", encoding="utf-8") as f:
        json.dump({"note": "Drafts only. Nothing was submitted to FireFlow.", "requests": drafts}, f, indent=2)
    return {"path": path, "drafts": dpath, "rules": len(plan), "draft_count": len(drafts), "errors": errs,
            "unused_ranges": len(unused_rows)}


# =========================================================================
# API probe: which endpoints work on THIS AlgoSec, and the response shapes
# (field names and types only - no values, safe to share for support)
# =========================================================================
_IPKEY = re.compile(r"^\d{1,3}(\.\d{1,3}){3}")


def _shape(o, depth=0):
    if depth > 6:
        return "..."
    if isinstance(o, dict):
        out = {}
        for k, v in list(o.items())[:60]:
            kk = "<key>" if (_IPKEY.match(str(k)) or len(str(k)) > 48) else str(k)
            out[kk] = _shape(v, depth + 1)
        return out
    if isinstance(o, list):
        return {"__list_len__": len(o), "__item__": _shape(o[0], depth + 1) if o else None}
    return type(o).__name__


def run_probe(client, s, base_dir=None, device=None, progress=None):
    log = progress or client.log
    res = {"connector": CONNECTOR_VERSION, "server": client.base, "at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M"), "checks": {}}
    devs = []
    try:
        devs = client.devices()
    except AlgoSecError as e:
        res["checks"]["devices"] = {"ok": False, "error": str(e)[:200]}
    d = device or (devs[0] if devs else None)
    res["device_count"] = len(devs)
    if d is None:
        log("Probe: no device visible; only login was checked.")
    else:
        tree, disp = d["tree"], d["display"]
        today = datetime.date.today()
        tests = [
            ("devices", lambda: client._request("devices")),
            ("allowed_devices", lambda: client._request("allowed_devices", query={"domain": 0})),
            ("rules", lambda: client._request("rules", query={"entity": disp, "entityType": "FIREWALL"})),
            ("network_objects", lambda: client._request("network_objects", query={"entity": disp, "entityType": "device", "size": 2, "page": 1})),
            ("services", lambda: client._request("services", query={"entity": disp, "entityType": "FIREWALL", "page": 0, "size": 2})),
            ("hit_count", lambda: client._request("hit_count", body={"deviceTreeName": tree, "latestReport": True, "pageSize": 2, "page": 0})),
            ("unused", lambda: client._request("unused", {"device": tree}, {"pageNumber": 0, "pageSize": 2})),
            ("covered", lambda: client._request("covered", {"device": tree}, {"pageNumber": 0, "pageSize": 2})),
            ("permissive", lambda: client._request("permissive", {"device": tree}, {"pageNumber": 0, "pageSize": 2})),
            ("disabled", lambda: client._request("disabled", {"device": tree}, {"pageNumber": 0, "pageSize": 2})),
            ("risky", lambda: client._request("risky", query={"entity": disp, "entityType": "FIREWALL", "responseType": "json"})),
            ("journal", lambda: client.journal(tree, time.time() - 86400, time.time())),
            ("reports", lambda: client._request("reports", query={"deviceName": tree, "fromDate": str(today - datetime.timedelta(days=7))})),
            ("adv_search_one_fw", lambda: client.search_rules(tree, "SOURCE == 10.0.0.1", include_any=False)),
            ("adv_search_all_fw", lambda: client.search_rules("ALL_FIREWALLS", "DESTINATION == 10.0.0.1", include_any=False)),
            ("adv_search_service", lambda: client.search_rules(tree, "SERVICE == tcp/443")),
            ("adv_search_cidr", lambda: client.search_rules(tree, 'SOURCE == "10.0.0.0/8"')),
            ("groups", lambda: client._request("groups")),
        ]
        for key, fn in tests:
            try:
                res["checks"][key] = {"ok": True, "shape": _shape(fn())}
            except AlgoSecError as e:
                res["checks"][key] = {"ok": False, "error": _redact(str(e))[:240]}
            log("Probe %-16s %s" % (key, "OK" if res["checks"][key]["ok"] else "not available"))
        try:
            y = today - datetime.timedelta(days=1)
            st_, ct_, raw_, _u = client._raw("export_changes", query={"deviceName": tree, "startTime": _day_ms(y), "endTime": _day_ms(y),
                                                                      "timeZone": s.get("time_zone") or "Asia/Kolkata"}, accept="*/*")
            info = {"ok": True, "http": st_, "content_type": ct_[:80], "bytes": len(raw_), "signature": raw_[:4].hex()}
            if not client._looks_like_file(raw_, ct_):
                try:
                    info["shape"] = _shape(json.loads(raw_.decode("utf-8", "replace")))
                except ValueError:
                    info["shape"] = "non-JSON"
            res["checks"]["export_changes"] = info
        except AlgoSecError as e:
            res["checks"]["export_changes"] = {"ok": False, "error": _redact(str(e))[:240]}
        log("Probe %-16s %s" % ("export_changes", "OK" if res["checks"]["export_changes"]["ok"] else "not available"))
    root = _data_root(s, base_dir)
    os.makedirs(root, exist_ok=True)
    path = os.path.join(root, "algosec_api_probe_%s.json" % datetime.datetime.now().strftime("%Y%m%d_%H%M%S"))
    with open(path, "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2)
    return {"path": path, "ok": sorted(k for k, v in res["checks"].items() if v.get("ok")),
            "failed": sorted(k for k, v in res["checks"].items() if not v.get("ok"))}


# =========================================================================
# Sanitized schema / payload recorder (compare the simulator with the real server)
# =========================================================================
SCHEMA_VERSION = 1
PAGINATION_KEYS = ("totalPages", "currPageNumber", "currPageElements", "pageNumber", "pageSize", "page", "size", "totalElements",
                   "total", "offset", "count", "limit", "next", "nextPage", "previous", "last", "first", "hasMore", "cursor")
_SENSITIVE_KEY = re.compile(r"(session|token|cookie|password|passwd|secret|auth|credential|key$)", re.I)
_IPV4 = r"(?:\d{1,3}\.){3}\d{1,3}"


def _mask_str(key, v):
    """Never return the value - only a type tag."""
    t = v.strip()
    if _SENSITIVE_KEY.search(str(key or "")):
        return "<redacted>"
    if re.fullmatch(_IPV4, t):
        return "<ipv4>"
    if re.fullmatch(_IPV4 + r"/\d{1,2}", t):
        return "<ipv4-cidr>"
    if re.fullmatch(_IPV4 + r"\s*-\s*" + _IPV4, t):
        return "<ipv4-range>"
    if ":" in t and re.fullmatch(r"[0-9a-fA-F:]+(/\d{1,3})?", t) and t.count(":") >= 2:
        return "<ipv6>"
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}([ T]\d{2}:\d{2}(:\d{2})?(\.\d+)?Z?)?", t) or re.fullmatch(r"[A-Z][a-z]{2}-\d{2}-\d{4}( \d{2}:\d{2})?", t):
        return "<datetime>"
    if re.fullmatch(r"\d{12,13}", t):
        return "<epoch-ms>"
    if re.fullmatch(r"-?\d+", t):
        return "<int-string>"
    if re.fullmatch(r"(tcp|udp|icmp|any)(/[\d*\-]+)?(/\*)?", t, re.I):
        return "<service-def>"
    if t.startswith(("/", "http")):
        return "<url>"
    return "<str len=%d>" % len(t)


def _mask_key(k):
    ks = str(k)
    if re.fullmatch(_IPV4 + r"(/\d{1,2})?", ks):
        return "<ipv4-key>"
    return ks


def sanitized_schema(v, key=None, depth=0, max_items=5):
    """JSON value -> structure with exact key names and types, all values masked."""
    if depth > 12:
        return {"type": "…"}
    if isinstance(v, dict):
        return {"type": "object", "keys": dict((_mask_key(k), sanitized_schema(x, k, depth + 1, max_items)) for k, x in v.items())}
    if isinstance(v, list):
        items = [sanitized_schema(x, key, depth + 1, max_items) for x in v[:max_items]]
        merged = _merge_schemas(items) if items else {"type": "unknown (empty list)"}
        return {"type": "array", "length": len(v), "items": merged}
    if isinstance(v, bool):
        return {"type": "boolean"}
    if isinstance(v, int):
        return {"type": "integer"}
    if isinstance(v, float):
        return {"type": "number"}
    if v is None:
        return {"type": "null"}
    return {"type": "string", "example": _mask_str(key, str(v))}


def _merge_schemas(items):
    out = None
    for it in items:
        if out is None:
            out = json.loads(json.dumps(it))
            continue
        if out.get("type") != it.get("type"):
            types = set(str(out.get("type")).split("|")) | {str(it.get("type"))}
            out = {"type": "|".join(sorted(types))}
            continue
        if it.get("type") == "string":
            tags = set(str(out.get("example", "")).split("|")) | {str(it.get("example", ""))}
            out["example"] = "|".join(sorted(t for t in tags if t))
        elif it.get("type") == "object":
            for k, sv in (it.get("keys") or {}).items():
                if k not in out["keys"]:
                    out["keys"][k] = sv
                    sv.setdefault("optional", True)
            for k in out["keys"]:
                if k not in (it.get("keys") or {}):
                    out["keys"][k]["optional"] = True
        elif it.get("type") == "array":
            out["items"] = _merge_schemas([out.get("items") or {}, it.get("items") or {}])
    return out or {}


def _pagination_of(obj):
    if isinstance(obj, dict):
        found = dict((k, type(obj[k]).__name__) for k in PAGINATION_KEYS if k in obj)
        for k, v in obj.items():
            if isinstance(v, dict):
                sub = dict(("%s.%s" % (k, kk), t) for kk, t in _pagination_of(v).items())
                found.update(sub)
        return found
    return {}


def schema_dump(client, s, base_dir=None, device=None, source_label="REAL", progress=None):
    """Record HTTP status, top-level keys, nested field types and paging structure of every probed
    endpoint. All values are masked (IPs, names, comments, hostnames, tokens) - only key names and
    types are kept. Saved as JSON in the active data folder."""
    log = progress or client.log
    devs = []
    try:
        devs = client.devices()
    except AlgoSecError as e:
        log("Schema dump: device list not available (%s)" % clean_error_text(str(e), 100))
    d = device or (devs[0] if devs else None)
    tree, disp = (d["tree"], d["display"]) if d else ("<none>", "<none>")
    calls = [
        ("devices", {}, None, None),
        ("allowed_devices", {}, {"domain": 0}, None),
        ("rules", {}, {"entity": disp, "entityType": "FIREWALL"}, None),
        ("network_objects", {}, {"entity": disp, "entityType": "device", "size": 5, "page": 1}, None),
        ("services", {}, {"entity": disp, "entityType": "FIREWALL", "page": 0, "size": 5}, None),
        ("hit_count", {}, None, {"deviceTreeName": tree, "latestReport": True, "pageSize": 5, "page": 0}),
        ("unused", {"device": tree}, {"pageNumber": 0, "pageSize": 5}, None),
        ("covered", {"device": tree}, {"pageNumber": 0, "pageSize": 5}, None),
        ("risky", {}, {"entity": disp, "entityType": "FIREWALL", "responseType": "json"}, None),
        ("permissive", {"device": tree}, {"pageNumber": 0, "pageSize": 5, "includeAllRuleInfo": "true"}, None),
        ("groups", {}, None, None),
        ("query", {}, {"resolveFqdn": "false", "includeRulesZones": "true", "includeDevicesPaths": "true"},
         {"queryInput": [{"source": ["10.0.0.1"], "destination": ["10.0.0.2"], "service": ["tcp/443"], "user": ["any"],
                          "application": ["any"]}], "queryTarget": ""}),
        ("routing", {}, None, {"source": "10.0.0.1", "destination": "10.0.0.2"}),
    ]
    out = {"schema_version": SCHEMA_VERSION, "connector": CONNECTOR_VERSION, "source": source_label,
           "generated_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "server": "<redacted>",
           "device_used": "<redacted>", "device_count": len(devs),
           "redaction": "All string values replaced by type tags (<ipv4>, <str len=N>, ...); numbers by their type. "
                        "Key names, nesting, list lengths and paging fields are exact.", "endpoints": {}}
    for key, pv, q, body in calls:
        method, path = client.endpoints.get(key, ("?", "?"))
        rec = {"method": method, "path_template": path}
        try:
            st_, ct_, raw_, _u = client._raw(key, pv or None, q, body=body, _relogin=True)
            rec.update(http_status=st_, content_type=(ct_ or "").split(";")[0][:60], bytes=len(raw_))
            try:
                obj = json.loads(raw_.decode("utf-8", "replace")) if raw_ else None
                rec["top_level"] = "array" if isinstance(obj, list) else ("object" if isinstance(obj, dict) else type(obj).__name__)
                rec["top_level_keys"] = sorted(_mask_key(k) for k in obj.keys()) if isinstance(obj, dict) else []
                rec["pagination"] = _pagination_of(obj)
                rec["schema"] = sanitized_schema(obj)
            except ValueError:
                rec["top_level"] = "non-JSON"
            rec["ok"] = True
        except AlgoSecError as e:
            m = re.search(r"HTTP (\d{3})", str(e))
            rec.update(ok=False, http_status=int(m.group(1)) if m else None, error_class=type(e).__name__,
                       error=("HTTP %s" % m.group(1)) if m else "no HTTP answer (timeout / connection / TLS)")
        out["endpoints"][key] = rec
        log("Schema %-16s %s" % (key, ("HTTP %s" % rec.get("http_status")) if rec.get("ok") else rec.get("error")))
    root = _data_root(s, base_dir)
    os.makedirs(root, exist_ok=True)
    path = os.path.join(root, "AlgoSec_Schema_Dump_%s_%s.json" % (source_label, datetime.datetime.now().strftime("%Y%m%d_%H%M%S")))
    with open(path, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2, sort_keys=True)
    return {"path": path, "endpoints": len(out["endpoints"]), "ok": sorted(k for k, v in out["endpoints"].items() if v.get("ok")),
            "failed": sorted(k for k, v in out["endpoints"].items() if not v.get("ok"))}


def compare_schema_dumps(a, b):
    """Differences between two schema dumps (e.g. SIMULATED vs REAL): endpoints, status, keys, types, paging."""
    if isinstance(a, str):
        with open(a, "r", encoding="utf-8") as f:
            a = json.load(f)
    if isinstance(b, str):
        with open(b, "r", encoding="utf-8") as f:
            b = json.load(f)
    diffs = []

    def walk(x, y, path):
        tx, ty = (x or {}).get("type"), (y or {}).get("type")
        if x is None or y is None:
            diffs.append((path, "only in " + ("A" if y is None else "B"), tx or ty))
            return
        if tx != ty:
            diffs.append((path, "type", "%s vs %s" % (tx, ty)))
            return
        if tx == "object":
            kx, ky = x.get("keys") or {}, y.get("keys") or {}
            for k in sorted(set(kx) | set(ky)):
                walk(kx.get(k), ky.get(k), path + "." + k)
        elif tx == "array":
            walk(x.get("items"), y.get("items"), path + "[]")
    ea, eb = a.get("endpoints") or {}, b.get("endpoints") or {}
    for ep in sorted(set(ea) | set(eb)):
        x, y = ea.get(ep), eb.get(ep)
        if x is None or y is None:
            diffs.append((ep, "endpoint only in " + ("A" if y is None else "B"), ""))
            continue
        if x.get("http_status") != y.get("http_status"):
            diffs.append((ep, "http_status", "%s vs %s" % (x.get("http_status"), y.get("http_status"))))
        if x.get("pagination") != y.get("pagination"):
            diffs.append((ep, "pagination", "%s vs %s" % (x.get("pagination"), y.get("pagination"))))
        if x.get("schema") or y.get("schema"):
            walk(x.get("schema"), y.get("schema"), ep)
    return diffs


# =========================================================================
# Offline self-test against a local mock AlgoSec
# =========================================================================
def _mock_server():
    """Test fixture for this module's self-test. The simulator lives in fwaudit_mock.py
    (MOCK provider), so no mock data or logic is part of the production connector."""
    p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fwaudit_mock.py")
    spec = importlib.util.spec_from_file_location("fwaudit_mock", p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    import types as _types
    # pass the helpers explicitly: this module is often loaded by file path (not registered in sys.modules)
    return m.simple_test_server(_types.SimpleNamespace(norm_rule=norm_rule, write_change_report=write_change_report,
                                                       diff_snapshots=diff_snapshots))


def run_selftest(core_mod=None):
    import shutil
    import tempfile
    if core_mod is not None:
        set_core(core_mod)
    C = core()
    lines, fails = [], []

    def check(label, cond, detail=""):
        lines.append("%s %s%s" % ("PASS" if cond else "FAIL", label, (" - " + str(detail)) if (detail and not cond) else ""))
        if not cond:
            fails.append(label)

    # --- error-text hardening (no server needed) ---
    proxy_page = (b"<html><head><title>502 Bad Gateway</title></head><body><h1>Bad Gateway</h1><p>The proxy server received an "
                  b"invalid response from an upstream server.</p><pre>Traceback (most recent call last):\n  File \"/opt/app/x.py\", line 10, in f\n"
                  b"ValueError: boom\n\tat com.algosec.api.Rules.get(Rules.java:42)\n</pre>\nVia: 1.1 proxy01.bank.internal\n"
                  b"X-Forwarded-For: 10.9.8.7\nSet-Cookie: PHPSESSID=abc123def; path=/\nsession=xyz789 token=SECRET1</body></html>")
    ce = clean_error_text(proxy_page)
    check("error text: HTML tags stripped, title kept", "<" not in ce and ">" not in ce and "502 Bad Gateway" in ce, ce)
    check("error text: no stack trace, no proxy headers, no cookies/tokens", not any(x in ce for x in (
        "Traceback", "Rules.java", "x.py", "proxy01", "10.9.8.7", "abc123def", "xyz789", "SECRET1", "Set-Cookie", "Via:")), ce)
    check("error text: truncated cleanly", len(clean_error_text("word " * 500)) <= ERROR_TEXT_LIMIT + 2
          and clean_error_text("word " * 500).endswith("…"))

    # --- rule pagination driven by the server's own paging fields (stub client, no server) ---
    class _PagedStub(AlgoSecClient):
        def __init__(self, total, size, style, drop_page=None):
            AlgoSecClient.__init__(self, "http://127.0.0.1:1")
            self.total, self.size, self.style, self.drop_page, self.calls_q = total, size, style, drop_page, []

        def _request(self, key, path_vars=None, query=None, body=None, form=None, _relogin=True):
            q = dict(query or {})
            self.calls_q.append(q)
            if self.style == "page":
                p = int(q.get("pageNumber", 0))
                lo = p * self.size
                chunk = [] if p == self.drop_page else [{"ruleId": "R%d" % i, "ruleNum": str(i)} for i in range(lo, min(lo + self.size, self.total))]
                return {"totalPages": (self.total + self.size - 1) // self.size, "pageNumber": p, "pageSize": self.size,
                        "totalElements": self.total, "content": [{"name": "t", "rules": chunk}]}
            off = int(q.get("offset", 0))
            return {"offset": off, "count": self.size, "total": self.total,
                    "rules": [{"ruleId": "R%d" % i, "ruleNum": str(i)} for i in range(off, min(off + self.size, self.total))]}
    st1 = _PagedStub(2500, 1000, "page")
    r1 = st1.rules("FW")
    check("paging (page-based): all rules, in order, page params as reported", len(r1) == 2500 and r1[-1]["ruleId"] == "R2499"
          and [q.get("pageNumber") for q in st1.calls_q] == [None, 1, 2] and st1.calls_q[1].get("pageSize") == 1000, len(r1))
    st2 = _PagedStub(2500, 1000, "offset")
    check("paging (offset-based): all rules", len(st2.rules("FW")) == 2500 and [q.get("offset") for q in st2.calls_q] == [None, 1000, 2000])
    try:
        _PagedStub(2500, 1000, "page", drop_page=1).rules("FW")
        ok = False
    except AlgoSecError as e:
        ok = "incomplete" in str(e)
    check("paging: a missing page is detected (rule count vs totalElements), never silently dropped", ok)
    check("paging: unpaged list answer unchanged", AlgoSecClient._collect_rules([{"name": "t", "rules": [{"ruleId": "a"}, {"ruleId": "b"}]}], []) == 2)

    # --- sanitized schema (no server needed) ---
    sample = {"totalPages": 3, "pageNumber": 0, "content": [{"ruleId": "R1", "source": ["10.1.1.5", "10.0.0.0/8"], "comment": "Approved by J. Smith",
                                                             "hits": 12, "enabled": True, "device": "fw-bank-dc-01.bank.internal",
                                                             "range": "10.1.0.0 - 10.1.1.4", "lastUse": "2026-11-25 12:00"}],
              "SessionID": "abc123", "10.9.9.9": {"x": 1}}
    sch = json.dumps(sanitized_schema(sample))
    check("schema: key names and types kept", all(k in sch for k in ('"ruleId"', '"source"', '"comment"', '"hits"', '"integer"', '"boolean"', '"array"')))
    check("schema: IPs / names / comments / hostnames / tokens masked", not any(x in sch for x in (
        "10.1.1.5", "10.0.0.0", "J. Smith", "bank.internal", "abc123", "10.9.9.9", "2026-11-25")) and "<ipv4>" in sch and "<ipv4-cidr>" in sch
          and "<ipv4-range>" in sch and "<redacted>" in sch and "<datetime>" in sch, sch[:300])
    check("schema: pagination fields detected", _pagination_of(sample) == {"totalPages": "int", "pageNumber": "int"})
    da = {"endpoints": {"rules": {"http_status": 200, "pagination": {}, "schema": sanitized_schema({"a": 1, "b": "x"})}}}
    db = {"endpoints": {"rules": {"http_status": 200, "pagination": {"totalPages": "int"}, "schema": sanitized_schema({"a": "1", "c": [1]})}},
          "x": {}}
    dd = compare_schema_dumps(da, db)
    check("schema diff: type change, missing/extra keys and paging differences found", len(dd) >= 4
          and any(d[1] == "type" for d in dd) and any(d[1] == "pagination" for d in dd), dd)

    srv, st = _mock_server()
    tmp = tempfile.mkdtemp(prefix="fwaudit_algosec_test_")
    try:
        url = "http://127.0.0.1:%d" % srv.server_address[1]
        s = dict(DEFAULT_SETTINGS, base_url=url, data_dir=os.path.join(tmp, "data"), workers=2)
        cl = client_from_settings(s)
        try:
            cl.login("api_ro", "wrong")
            check("wrong password rejected", False)
        except AuthError as e:
            check("wrong password rejected with API-user hint", "read-only API user" in str(e))
        try:
            AlgoSecClient("http://10.1.1.1")
            check("plain http to remote refused", False)
        except AlgoSecError:
            check("plain http to remote refused", True)
        cl.login("api_ro", "s3cret")
        devs = cl.devices()
        check("device list", len(devs) == 1 and devs[0]["display"] == "FW1" and devs[0]["tree"] == "fw1_tree")
        objs = cl.network_objects("FW1")
        check("network objects paged (2 pages)", objs.get("SRV_WEB") == ["10.2.1.10"] and "H_10.1.1.5" in objs)
        sv = cl.services("FW1")
        check("service objects resolved", sv.get("oracle") == ["tcp/1521/*"])
        st["expire_next"] = True
        r1 = cl.rules("FW1")
        check("expired session -> automatic re-login", len(r1) == 3 and st["logins"] >= 2)
        day1 = datetime.datetime(2026, 11, 26, 7, 0, 0)
        out1 = run_daily(cl, s, devices=devs, now=day1)
        check("day 1 = baseline (no change report)", out1["baseline_only"] and not out1["results"][0]["change_report"])
        rb = out1["results"][0]["rulebase"]
        rbr = C.read_rulebase_file(rb, C.CONFIG)
        by = dict((x["rule_name"], x) for x in rbr)
        check("rulebase readable by core (3 rules)", len(rbr) == 3, len(rbr))
        check("objects resolved to IPs in rulebase", by.get("RFC900000001", {}).get("dst") and by["RFC900000001"]["dst"].fmt() == "10.2.1.10",
              by.get("RFC900000001", {}).get("dst"))
        check("hit counts written (0-hit rule)", by.get("RFC900000003", {}).get("hits") == "0")
        opt = C.scan_rule_optimization([os.path.dirname(rb)], C.CONFIG)
        check("Rule Optimiser runs on synced rulebase", opt["total_rules"] == 3 and len(opt["cleanup"]) >= 2, opt["total_rules"])
        dec = C.scan_decommission_ips([os.path.dirname(rb)], "10.2.1.10", C.CONFIG)
        check("IP Decom finds rules for 10.2.1.10", bool(dec) and len(dec.get("hits") or dec.get("matches") or dec.get("rows") or []) >= 1, list(dec.keys())[:6] if isinstance(dec, dict) else dec)
        st["version"] = 2
        day2 = datetime.datetime(2026, 11, 27, 7, 0, 0)
        os.makedirs(os.path.join(tmp, "rfc"), exist_ok=True)
        C._sample(os.path.join(tmp, "rfc"))
        out2 = run_daily(cl, s, devices=devs, now=day2, rfc_folder=os.path.join(tmp, "rfc"), cfg=C.load_config())
        res = out2["results"][0]
        df = res["diff"]
        check("diff: 1 added, 1 removed, 1 edited",
              df and (len(df["added"]), len(df["removed"]), len(df["edited"])) == (1, 1, 1),
              df and (len(df["added"]), len(df["removed"]), len(df["edited"])))
        rep = C.read_report(res["change_report"])
        check("change report readable by PIR audit", rep.counts["rules"] == 3 and rep.checksum_ok is True, rep.counts)
        check("period parsed from report name", C.period_from_filename(os.path.basename(res["change_report"])) is not None)
        aud = out2["audit"]
        check("PIR audit ran on AlgoSec changes", aud is not None and aud["rules"] >= 2, aud)
        if aud:
            vd = aud["verdicts"]
            check("added rule with unapproved port 1521 flagged YES", vd.get("RFC900000002-1|Added") == "YES", vd)
            check("edited rule that added port 8443 flagged YES", vd.get("RFC900000001|Edited") == "YES", vd)
            check("removed rule not flagged (N/A)", vd.get("OLD_TEMP_RULE|Removed") == "N/A", vd)
        check("journal counts captured", (res["journal"] or {}).get("total") == 3)
        check("daily review workbook written", os.path.isfile(out2["review"]))
        op = run_optimization(cl, s, devs)
        check("AlgoSec optimisation workbook", os.path.isfile(op["path"]) and op["counts"]["Unused"] == 1
              and op["counts"]["Covered (Shadowed)"] == 1 and op["counts"]["Risky"] == 1, op["counts"])
        check("unsupported optimisation listed, not fatal", any(e[1] == "Over-Permissive" for e in op["errors"]))
        fi = find_ips(cl, s, ["10.1.2.5"])
        check("find rules by IP (advanced search)", len(fi["rows"]) == 1 and fi["rows"][0][1] == "FW1", fi["rows"])
        # --- changes by date: official AlgoSec report, per day ---
        logins_before = st["logins"]
        ex = extract_changes(cl, s, devs, "2026-11-25", "2026-11-26", per_day=True, source="algosec")
        check("official change report: one file per firewall per day", len(ex["files"]) == 2 and not ex["errors"], (len(ex["files"]), ex["errors"]))
        check("downloaded reports readable by PIR audit", all(r["rule_changes"] == 1 for r in ex["files"]), [r["rule_changes"] for r in ex["files"]])
        check("report names carry firewall + day (audit period)", all(C.period_from_filename(os.path.basename(r["path"])) for r in ex["files"])
              and C.device_from_filename(os.path.basename(ex["files"][0]["path"])) == "FW1")
        sms = sorted(int(x[0]) for x in st["export_calls"][-2:])  # parallel downloads: any order
        check("per-day start/end sent in ms, same value for a single day, time zone sent",
              len(sms) == 2 and sms[1] - sms[0] == 86400000 and all(c[0] == c[1] and c[2] == "Asia/Kolkata" for c in st["export_calls"][-2:]),
              st["export_calls"][-2:])
        check("index workbook outside the report folder", os.path.isfile(ex["index"]) and os.path.dirname(ex["index"]) != ex["folder"])
        ctx_md, _o = C.run_audit([ex["folder"]], os.path.join(tmp, "rfc"), os.path.join(tmp, "aud_md"), C.load_config(), record_job=False)
        tabs_md = [t.name for t in ctx_md.tabs if t.rows]
        check("audit merges per-day reports of one firewall into one tab", tabs_md == ["FW1"] and len(ctx_md.rules) == 2, (tabs_md, len(ctx_md.rules)))
        st["export_mode"] = "link"
        ex2 = extract_changes(cl, s, devs, "2026-11-20", "2026-11-26", per_day=False, source="algosec")
        check("download-link answer followed (same host only)", len(ex2["files"]) == 1 and ex2["files"][0]["rule_changes"] == 1, ex2["errors"])
        try:
            cl.download_link("https://evil.example.com/x.xlsx")
            check("link to another host refused", False)
        except AlgoSecError:
            check("link to another host refused", True)
        st["export_mode"] = "forbidden"
        ex3 = extract_changes(cl, s, devs, "2026-11-25", "2026-11-25", source="algosec")
        check("non-admin (403): automatic fallback to snapshot diff with a clear notice", ex3["files"] and not ex3["errors"]
              and ex3["fallback"].startswith("HTTP 403") and FALLBACK_NOTICE in ex3["hint"]
              and "FALLBACK" in ex3["files"][0]["method"] and "http://" not in ex3["fallback"], ex3)
        calls_before = len(st["export_calls"])
        root_ = _data_root(s)
        with open(os.path.join(root_, "algosec_api_probe_20991231_235959.json"), "w", encoding="utf-8") as f:
            json.dump({"checks": {"export_changes": {"ok": False, "error": "HTTP 403 from <url>: Non-admin user"}}}, f)
        st["export_mode"] = "file"
        ex4 = extract_changes(cl, s, devs, "2026-11-25", "2026-11-25", source="algosec")
        check("probe marked exportChanges unavailable -> snapshot diff without calling it", ex4["files"] and ex4["fallback"].startswith("API probe")
              and len(st["export_calls"]) == calls_before, (ex4["fallback"], len(st["export_calls"]) - calls_before))
        os.remove(os.path.join(root_, "algosec_api_probe_20991231_235959.json"))
        st["export_mode"] = "forbidden"
        check("403 on admin-only endpoint does not trigger re-login loops", st["logins"] == logins_before, st["logins"] - logins_before)
        # --- changes by date from stored snapshots (works for non-admin users) ---
        ex4 = extract_changes(None, s, devs, "2026-11-27", "2026-11-27", source="snapshots")
        check("snapshot compare for a chosen day", len(ex4["files"]) == 1 and ex4["files"][0]["rule_changes"] == 3, (ex4["files"], ex4["errors"]))
        ex5 = extract_changes(None, s, devs, "2026-11-20", "2026-11-20", source="snapshots")
        check("day without snapshots reported, not invented", not ex5["files"] and ex5["errors"], ex5["errors"])
        check("discover_reports picks up AlgoSec .xls downloads", (lambda p: (open(p, "wb").close(), p in C.discover_reports([os.path.dirname(p)]))[1])(
            os.path.join(ex["folder"], "X_-_Changes_Summary_Report_Nov_01_2026_-_Nov_01_2026.xls")))
        os.remove(os.path.join(ex["folder"], "X_-_Changes_Summary_Report_Nov_01_2026_-_Nov_01_2026.xls"))
        # --- rule tightening ---
        st["permissive_ok"] = True
        tg = run_tightening(cl, s, devs)
        check("tightening plan: unused source range + unused port", tg["rules"] == 2 and tg["unused_ranges"] == 3, tg)
        with open(tg["drafts"], encoding="utf-8") as f:
            dj = json.load(f)
        acts = dj["requests"][0]["requestActions"][0] if dj["requests"] else {}
        check("FireFlow draft removes broad objects and adds the used ones",
              acts.get("ruleId") == "RFC900000001"
              and {"action": "remove", "item": "NET_10.1.0.0_16"} in acts.get("source", {}).get("actions", [])
              and {"action": "add", "item": "10.1.1.5/32"} in acts.get("source", {}).get("actions", [])
              and {"action": "add", "item": "tcp/443"} in acts.get("service", {}).get("actions", []), acts)
        check("drafts are marked not submitted", "Nothing was submitted" in dj["note"])
        s_strict = dict(s, min_log_days=60)
        tg2 = run_tightening(cl, s_strict, devs)
        check("too few log days -> review only, no drafts", tg2["draft_count"] == 0 and tg2["rules"] == 2, tg2)
        # --- AlgoSec Optimization page data (one firewall) ---
        devs2 = cl.devices()
        check("inventory carries device group (EA groups API)", devs2[0]["group"] == "DC Firewalls", devs2[0])
        od = fetch_optimization(cl, s, devs2[0])
        need = {"Unused Rules", "Covered / Shadowed", "Redundant Special-Case", "Consolidation Candidates", "Disabled Rules",
                "Rules Without Logging", "Rules With Empty Comments", "Over-Permissive Rules", "Risky Rules", "Unattached Objects"}
        check("all documented optimisation categories fetched for the selected firewall", need <= set(od["categories"]),
              (sorted(od["categories"]), od["errors"]))
        check("documented alternate path used after 404 (consolidation)",
              cl.endpoints["consolidated"][1].startswith("/afa/api/v1/rules/policy-optimization/") and len(od["categories"]["Consolidation Candidates"]) == 1,
              cl.endpoints["consolidated"])
        st["permissive_ok"] = False
        od2 = fetch_optimization(cl, s, devs2[0])
        check("unsupported category reported, others still fetched", "Over-Permissive Rules" in od2["errors"]
              and "Unused Rules" in od2["categories"], od2["errors"])
        st["permissive_ok"] = True
        stdf = download_standard(cl, s, devs2[0], os.path.join(tmp, "std"), STANDARD_OPT_PAGES)
        files_ok = [x for x in stdf["files"] if x["file"]]
        check("standard AlgoSec files saved unchanged (PDF zip, covered CSV, risky CSV)", len(files_ok) == 3
              and stdf["report_id"] == "afa-77", stdf)
        check("PDF export asked for AlgoSec's optimisation pages", st.get("pdf_pages") == STANDARD_OPT_PAGES, st.get("pdf_pages"))
        zp = [x["file"] for x in files_ok if x["file"].endswith(".zip")]
        check("PDF/zip bytes identical to AlgoSec's", bool(zp) and open(zp[0], "rb").read()[:4] == b"PK\x03\x04")
        import importlib.util as _ilu
        _tp = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fwaudit_tightening.py")
        _sp = _ilu.spec_from_file_location("fwaudit_tightening_t", _tp)
        T = _ilu.module_from_spec(_sp)
        _sp.loader.exec_module(T)
        T.set_core(C)
        fnd, fsm = T.optimization_findings(od, s)
        fc = collections.Counter(f["category"] for f in fnd)
        check("optimisation findings built from live data", fc["Consolidation Candidates"] == 2 and fc["Redundant Special-Case"] == 1
              and fc["Rules With Empty Comments"] == 1 and fc["Unattached Objects"] == 1, dict(fc))
        # --- Rule Tightening page data (one firewall) ---
        td = fetch_tightening_data(cl, s, devs2[0])
        tres, tsm = T.analyze_tightening(td, s)
        tby = dict((r["rule_id"], r) for r in tres)
        t1 = tby.get("RFC900000001", {})
        src_obj = [o for o in t1.get("objects", []) if o["field"] == "Source"]
        check("live tightening: unused port removed; source without usage data kept",
              t1.get("kind") == T.KIND_TIGHTEN and t1["removed"]["Service"] == ["tcp-8443"]
              and t1["proposed"]["Source"] == t1["original"]["Source"]
              and src_obj and all(o["state"] == "No usage data" for o in src_obj), (t1.get("kind"), t1.get("reason"), src_obj))
        check("objects shown with their IPs", any("10.2.1.10" in x for x in t1.get("original", {}).get("Destination", [])), t1.get("original"))
        t3 = tby.get("RFC900000003", {})
        check("zero-hit rule without a monitoring window -> insufficient, not removed",
              t3.get("kind") == T.KIND_INSUFF and "unknown" in t3.get("reason", ""), (t3.get("kind"), t3.get("reason")))
        pc = T.write_tightening_custom(tres, [tsm], os.path.join(tmp, "tight_custom.xlsx"), "tester")
        pr_ = T.write_algosec_data_workbook({"FW1": {"categories": {"Over-Permissive Rules": td["permissive"]}, "errors": td["errors"]}},
                                            os.path.join(tmp, "tight_raw.xlsx"), "AlgoSec data")
        check("both tightening outputs written", os.path.isfile(pc) and os.path.isfile(pr_))
        # --- Global Firewall Search (AlgoSec live) ---
        q1, loc1 = build_search_query({"src": "10.1.1.5", "port": "443", "rfc": "900000001"})
        check("query builder uses documented grammar; port/RFC kept for local evaluation",
              q1 == "SOURCE == 10.1.1.5" and loc1 == ["port", "rfc"], (q1, loc1))
        q2, _ = build_search_query({"src": "10.0.0.0/8", "dst": "10.2.1.10,10.2.3.10", "action": "Allow"}, op="OR")
        check("CIDR quoted, multi-value OR group, action synonyms, OR join",
              q2 == '(SOURCE == "10.0.0.0/8") or (DESTINATION == 10.2.1.10 or DESTINATION == 10.2.3.10) or '
                    '(ACTION == allow or ACTION == accept or ACTION == permit)', q2)
        g1 = global_search(cl, s, {"src": "10.1.1.5"})
        check("live search across ALL_FIREWALLS", [r["rule_id"] for r in g1["records"]] == ["RFC900000001"]
              and g1["scope"] == ["ALL_FIREWALLS"] and st["search_queries"][-1][0] == "ALL_FIREWALLS", g1)
        check("containment/includeAny/exactMatch sent", st["search_queries"][-1][2].get("includeContainment") == "true"
              and st["search_queries"][-1][2].get("exactMatch") == "false")
        g2 = global_search(cl, s, {"dst": "10.2.1.10"}, include_any=True)
        check("include ANY returns the any-source rule with AlgoSec's criteria", {r["rule_id"] for r in g2["records"]} >= {"RFC900000001"}
              and all(r["criteria"] for r in g2["records"]), g2["records"])
        g3 = global_search(cl, s, {"src": "10.1.0.0/16"})
        check("subnet search finds every host object inside it (AlgoSec containment)",
              sorted(r["rule_id"] for r in g3["records"]) == ["RFC900000001", "RFC900000002-1", "RFC900000003"], g3["records"])
        g4 = global_search(cl, s, {"src": "10.1.1.5"}, trees=["fw1_tree"])
        check("selected-firewall search uses the tree name", st["search_queries"][-1][0] == "fw1_tree" and g4["per_tree"] == {"fw1_tree": 1})
        st["search_total_override"] = 5000
        g5 = global_search(cl, s, {"src": "10.1.1.5"})
        st.pop("search_total_override")
        check("5,000-rule cap flagged", g5["capped"] is True)
        try:
            global_search(cl, s, {"port": "443"})
            check("port-only search refused for AlgoSec (no such column)", False)
        except AlgoSecError as e:
            check("port-only search refused for AlgoSec (no such column)", "PolicyPulse index" in str(e))
        _ip = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fwaudit_intel.py")
        if os.path.isfile(_ip):
            _si = _ilu.spec_from_file_location("fwaudit_intel_t", _ip)
            I = _ilu.module_from_spec(_si)
            _si.loader.exec_module(I)
            I.set_core(C)
            ix = I.RuleIndex.from_snapshots(os.path.join(s["data_dir"], "snapshots"))
            mg = I.merge_algosec_results(global_search(cl, s, {"src": "10.1.1.5"}), ix, {"src": "10.1.1.5", "port": "443"})
            check("live results + index: port filter, hits and RFC from the stored snapshot",
                  [x["Rule ID"] for x in mg["results"]] == ["RFC900000001"] and mg["results"][0]["Hit Count"] == 1200
                  and mg["results"][0]["RFC"] == "RFC900000001", mg["results"][:1])
            ri = I.search_index(ix, {"dst": "10.2.1.10", "port": "443", "protocol": "TCP"})
            check("index search on synced AlgoSec data", [x["Rule ID"] for x in ri["results"]] == ["RFC900000001"], [x["Rule ID"] for x in ri["results"]])
        # --- Traffic Simulation Query (AlgoSec) ---
        tq = traffic_query(cl, s, "10.1.1.5", "10.2.1.10", "tcp/443", description="web check")
        sent = st["traffic_queries"][-1]
        check("traffic query: documented body + rule zones/device paths requested",
              sent[1]["queryInput"][0]["source"] == ["10.1.1.5"] and sent[1]["queryInput"][0]["service"] == ["tcp/443"]
              and sent[0].get("includeRulesZones") == "true" and sent[0].get("includeDevicesPaths") == "true", sent)
        _op = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fwaudit_ops.py")
        if os.path.isfile(_op):
            _so = _ilu.spec_from_file_location("fwaudit_ops_t", _op)
            O = _ilu.module_from_spec(_so)
            _so.loader.exec_module(O)
            O.set_core(C)
            t1 = O.normalize_traffic(tq)
            check("allowed flow: verdict + matching rule from AlgoSec", t1["verdict"] == "Allowed"
                  and t1["devices"][0]["rules"][0]["rule_id"] == "RFC900000001", (t1["verdict"], t1["devices"]))
            t2 = O.normalize_traffic(traffic_query(cl, s, "10.1.1.5", "10.2.1.10", "tcp/3389"))
            check("blocked flow explained as default deny", t2["verdict"] == "Blocked" and any("default deny" in x for x in t2["explanation"]),
                  t2["explanation"])
            t3 = O.normalize_traffic(traffic_query(cl, s, "10.1.2.5", "10.2.2.10", "tcp/1521"))
            check("route/NAT details from AlgoSec routing query", any(n["destination_nat_ip"] == "192.168.50.10" for n in t3["nat"]), t3["nat"])
        try:
            traffic_query(cl, s, "", "10.2.1.10", "tcp/443")
            check("traffic query input validated", False)
        except AlgoSecError:
            check("traffic query input validated", True)
        # --- API probe ---
        st["export_mode"] = "file"
        pr = run_probe(cl, s)
        ptxt = open(pr["path"], encoding="utf-8").read()
        check("probe records working endpoints", {"rules", "network_objects", "export_changes", "permissive"} <= set(pr["ok"]), pr)
        check("probe stores shapes only (no IPs, names or passwords)",
              not any(x in ptxt for x in ("10.1.1.5", "10.2.1.10", "RFC900000001", "s3cret", "SRV_WEB")))
        cl.logout()
        check("logout called, session cleared", st["logouts"] >= 1 and cl.session_id is None)
        src = open(os.path.abspath(__file__), encoding="utf-8").read()
        check("no password ever written to disk", "s3cret" not in "".join(
            open(p, encoding="utf-8", errors="ignore").read() for p in glob.glob(os.path.join(tmp, "data", "snapshots", "*", "*.json"))))
        check("connector is read-only (no PUT/DELETE/PATCH)", not re.search(r'"(PUT|DELETE|PATCH)"', src))
    finally:
        srv.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)
    lines.append("ALGOSEC CONNECTOR SELFTEST %s (%d failed)" % ("FAILED" if fails else "PASSED", len(fails)))
    return not fails, lines


# =========================================================================
# CLI
# =========================================================================
def _cli_client(a, s):
    if a.server:
        s["base_url"] = a.server
    if a.user:
        s["username"] = a.user
    if a.ca_file:
        s["ca_file"] = a.ca_file
    if a.insecure:
        s["verify_tls"] = False
    if not s.get("username"):
        raise AlgoSecError("Give --user (or set algosec.username in the config).")
    pw = os.environ.get("ALGOSEC_PASSWORD") or getpass.getpass("AlgoSec password for %s: " % s["username"])
    cl = client_from_settings(s, log=lambda m: print("  " + m))
    cl.login(s["username"], pw)
    return cl


def main(argv=None):
    p = argparse.ArgumentParser(prog="fwaudit_algosec.py", description="AlgoSec live connector for fwaudit (read-only).")
    p.add_argument("--version", action="version", version="fwaudit_algosec %s" % CONNECTOR_VERSION)
    sub = p.add_subparsers(dest="cmd")
    for name, hlp in (("test", "sign in, list devices, sign out"), ("devices", "list devices"),
                      ("daily", "sync rulebases, diff vs last sync, change reports, daily review"),
                      ("optimize", "AlgoSec policy-optimisation workbook"), ("find-ip", "find rules referencing IPs"),
                      ("changes", "download AlgoSec change reports for a date range"),
                      ("tighten", "unused IP ranges / ports per rule + FireFlow DRAFTS"),
                      ("probe", "check which API endpoints work (shapes only, no data)"),
                      ("schema-dump", "sanitized JSON schema of every probed endpoint (no values) for mock-vs-real comparison")):
        sp = sub.add_parser(name, help=hlp)
        sp.add_argument("--server")
        sp.add_argument("--user")
        sp.add_argument("--ca-file")
        sp.add_argument("--insecure", action="store_true", help="skip TLS certificate checks (not recommended)")
        sp.add_argument("--config")
        sp.add_argument("--devices", help="comma-separated device names (default: config filter / all)")
        if name == "daily":
            sp.add_argument("--rfc", help="RFC folder: also run the PIR audit on today's changes")
        if name == "find-ip":
            sp.add_argument("ips", nargs="+")
        if name == "changes":
            y = (datetime.date.today() - datetime.timedelta(days=1)).isoformat()
            sp.add_argument("--from", dest="date_from", default=y, help="YYYY-MM-DD (default: yesterday)")
            sp.add_argument("--to", dest="date_to", default=y, help="YYYY-MM-DD (default: yesterday)")
            sp.add_argument("--range", action="store_true", help="one report for the whole range (default: one per day)")
            sp.add_argument("--source", choices=("algosec", "snapshots"), default="algosec")
            sp.add_argument("--rfc", help="RFC folder: also run the PIR audit on the downloaded changes")
    sub.add_parser("selftest", help="offline test against a local mock AlgoSec")
    a = p.parse_args(argv)
    if a.cmd == "selftest":
        ok, lines = run_selftest()
        print("\n".join(lines))
        return 0 if ok else 1
    if not a.cmd:
        p.print_help()
        return 2
    C = core()
    cfg = C.load_config(a.config)
    s = settings_from_cfg(cfg)
    try:
        cl = _cli_client(a, s)
    except AlgoSecError as e:
        print(str(e))
        return 2
    try:
        devs = cl.devices()
        wanted = [x for x in (a.devices or "").split(",") if x.strip()]
        sel = select_devices(devs, s, wanted)
        if a.cmd in ("test", "devices"):
            for d in devs:
                print("  %-40s %-18s %s" % (d["display"], d["brand"], d["tree"]))
            print("%d device(s). Connection OK." % len(devs))
        elif a.cmd == "daily":
            out = run_daily(cl, s, devices=sel, rfc_folder=a.rfc, cfg=cfg, progress=lambda m: print("  " + m))
            print("Review: %s" % out["review"])
            if out["audit"]:
                print("PIR audit: %s -> %s" % (out["audit"]["status"], ", ".join(out["audit"]["outputs"])))
        elif a.cmd == "optimize":
            out = run_optimization(cl, s, sel, progress=lambda m: print("  " + m))
            print("Workbook: %s  %s" % (out["path"], out["counts"]))
        elif a.cmd == "find-ip":
            out = find_ips(cl, s, a.ips)
            print("%d rule(s). Workbook: %s" % (len(out["rows"]), out["path"]))
        elif a.cmd == "changes":
            out = extract_changes(cl, s, sel, a.date_from, a.date_to, per_day=not a.range, source=a.source,
                                  progress=lambda m: print("  " + m))
            print("%d report(s), %d failed. Folder: %s" % (len(out["files"]), len(out["errors"]), out["folder"]))
            if out["hint"]:
                print("NOTE: " + out["hint"])
            if a.rfc and out["files"]:
                ctx, outs = C.run_audit([out["folder"]], a.rfc, os.path.join(_data_root(s), "audit", "%s_to_%s" % (out["from"], out["to"])),
                                        cfg, operator=cl.username or None)
                print("PIR audit: %s -> %s" % (ctx.status, ", ".join(outs)))
        elif a.cmd == "tighten":
            out = run_tightening(cl, s, sel, progress=lambda m: print("  " + m))
            print("%d rule field(s) to tighten, %d FireFlow draft(s) (NOT submitted).\nWorkbook: %s\nDrafts: %s"
                  % (out["rules"], out["draft_count"], out["path"], out["drafts"]))
        elif a.cmd == "probe":
            out = run_probe(cl, s, progress=lambda m: print("  " + m))
            print("Working: %s\nNot available: %s\nSaved (field names/types only, no data): %s"
                  % (", ".join(out["ok"]) or "-", ", ".join(out["failed"]) or "-", out["path"]))
    except AlgoSecError as e:
        print("ERROR: %s" % e)
        return 1
    finally:
        cl.logout()
    return 0


if __name__ == "__main__":
    sys.exit(main())
