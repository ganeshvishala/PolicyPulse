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
import hashlib
import http.client
import importlib.util
import json
import os
import random
import re
import socket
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
    "timeout": 120,                  # read timeout (s) for ordinary calls (kept name: older settings files use it)
    "connect_timeout": 20,           # TCP + TLS connection must be up within this (s)
    "heavy_read_timeout": 300,       # read timeout (s) for large answers: rules, objects, services, hit counts, unused
    "retries": 2,                    # extra attempts of ONE call on transient errors (connect, refused/reset, 429, 502/503/504)
    "backoff_base": 2.0,             # exponential backoff: base * 2^attempt seconds (+/-20% jitter), capped
    "backoff_max": 30.0,
    "max_concurrent_requests": 2,    # API calls in flight at the same time (AFA /fa/server calls share one PHP session)
    "retry_failed_passes": 1,        # after all firewalls: retry the transiently failed ones, one at a time
    "retry_read_timeout": 600,       # read timeout (s) used in that retry pass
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
    # analysis freshness: algosec.max_analysis_age_hours (default and logic in fwaudit_tightening.freshness_threshold_hours)
    "max_log_gap_ratio": 0.25,            # >25% of the window without logs = inconclusive
    "low_hit_threshold": 10,              # rules with fewer hits are 'low-hit'
    "fireflow_modify_template": "145: Rule Modification Request",
    # rule paging request parameters - unknown for the real server; verify with the API schema dump at the Bank
    "rules_paging": {"mode": "auto", "page_param": "", "size_param": "", "first_page": None, "offset_param": "", "count_param": ""},
    "non_firewall_brands": [],          # extra regex patterns of AlgoSec brands that are not firewalls (built-in: router, switch, ...)
    "device_kinds": {},                 # {"<device name>": "firewall" | "exclude"} - Admin override of the classification
    "proxy": "system",                 # 'system' (Windows/env settings), 'none' (direct) or 'http://proxy:port'
    "probe_max_age_hours": 24,         # an older API probe never stops a new session from trying an endpoint
    "endpoints": {},
}


class AlgoSecError(Exception):
    kind = "ERROR"


class AuthError(AlgoSecError):
    kind = "AUTH"


# Failure classes of one API call (AlgoSecError.kind). Sync statuses are derived from these.
K_TIMEOUT = "TIMEOUT"                    # connected, but no / incomplete answer within the read timeout
K_CONNECT_TIMEOUT = "CONNECT_TIMEOUT"    # TCP / TLS connection not established within the connect timeout
K_CONNECTION = "CONNECTION_FAILED"       # refused, reset, unreachable, DNS, dropped mid-answer
K_TLS = "TLS"
K_AUTH = "AUTH"
K_RATE = "RATE_LIMITED"                  # HTTP 429
K_SERVER = "SERVER_ERROR"                # HTTP 5xx
K_HTTP = "HTTP_ERROR"                    # other HTTP 4xx
K_PROTOCOL = "PROTOCOL"                  # unexpected / non-JSON answer
# kinds worth one more attempt later (the firewall-level retry pass)
RETRYABLE_SYNC_KINDS = (K_TIMEOUT, K_CONNECT_TIMEOUT, K_CONNECTION, K_RATE, K_SERVER)


def _kerr(kind, msg, cls=None):
    e = (cls or AlgoSecError)(msg)
    e.kind = kind
    return e


def error_kind(e):
    """Kind of a failure: AlgoSecError.kind if set, else derived from the text (older errors / other modules)."""
    k = getattr(e, "kind", None)
    if k and k != "ERROR":
        return k
    if isinstance(e, AuthError):
        return K_AUTH
    t = str(e)
    if re.search(r"read operation timed out|Read timeout|did not answer", t, re.I):
        return K_TIMEOUT
    if re.search(r"timed out", t, re.I):
        return K_CONNECT_TIMEOUT
    if re.search(r"HTTP 429", t):
        return K_RATE
    if re.search(r"HTTP 5\d\d", t):
        return K_SERVER
    if re.search(r"HTTP 40[13]|login failed", t, re.I):
        return K_AUTH
    if re.search(r"TLS|SSL|certificate", t):
        return K_TLS
    if re.search(r"Cannot reach|Cannot connect|refused|reset|unreachable|getaddrinfo", t, re.I):
        return K_CONNECTION
    return "ERROR"


class NoChangesReported(AlgoSecError):
    """exportChanges answered with AlgoSec's own 'no changes' message instead of a report file."""
    pass


def _redact(url):
    """URL for messages/logs: credentials in the authority removed and every query value masked
    (parameter names are kept for troubleshooting; values such as device names, dates or session ids are not)."""
    u = re.sub(r"(?i)^([a-z][a-z0-9+.-]*://)[^/@\s]*@", r"\1***@", str(url or ""))
    if "?" in u:
        base, q = u.split("?", 1)
        q = re.sub(r"([^&=]+)=[^&]*", r"\1=***", q)
        u = base + "?" + q
    return u


_SECRET_PATTERNS = [
    (re.compile(r"(?i)\b(authorization|proxy-authorization)\s*[:=]\s*(basic|bearer|digest|negotiate|ntlm)?\s*[^\s,;]+"), r"\1: ***"),
    (re.compile(r"(?i)\b(basic|bearer|digest)\s+[A-Za-z0-9._~+/=-]{6,}"), r"\1 ***"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*"), "***"),                       # JWT
    (re.compile(r"(?i)([a-z][a-z0-9+.-]*://)[^/@\s:]+:[^/@\s]*@"), r"\1***@"),                                # user:pass@host
    (re.compile(r"(?i)\b(phpsessid|jsessionid|sessionid|session_id|session|sid|token|access_token|refresh_token|api[_-]?key|"
                r"apikey|secret|password|passwd|pwd|pass|cookie|set-cookie|csrf[_-]?token|x-auth-token)\b(\s*[=:]\s*|\"\s*:\s*\")"
                r"[^\s;&,\"']+"), r"\1=***"),
    (re.compile(r"(?i)\b(user(name)?|login|uid|account)\s*[=:]\s*([^\s;&,\"']+)(?=[\s;&,\"']+(password|passwd|pwd|pass)\b)"), r"\1=***"),
    (re.compile(r"(?<![A-Za-z0-9])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9])"), "***"),                          # long encoded blobs
]


def redact_secrets(text):
    """Remove credentials, session values, tokens and encoded secrets from any text (logs, events, dialogs)."""
    t = str(text or "")
    t = re.sub(r"(?i)\bhttps?://[^\s\"'<>]+", lambda m: _redact(m.group(0)), t)
    for rx, rep in _SECRET_PATTERNS:
        t = rx.sub(rep, t)
    return t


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
    st = txt.strip()
    if st[:1] in ("{", "["):                      # JSON error body: keep only the human-readable message fields
        try:
            obj = json.loads(st)
            msgs = []

            def pick(o, depth=0):
                if depth > 4:
                    return
                if isinstance(o, dict):
                    for k in ("message", "error", "errorMessage", "error_description", "description", "detail", "reason", "title"):
                        if isinstance(o.get(k), str) and o[k].strip():
                            msgs.append(o[k].strip())
                        elif isinstance(o.get(k), (dict, list)):
                            pick(o[k], depth + 1)
                    for k in ("errors", "messages"):
                        if isinstance(o.get(k), list):
                            for x in o[k][:3]:
                                pick(x if isinstance(x, dict) else {"message": str(x)}, depth + 1)
                elif isinstance(o, list):
                    for x in o[:3]:
                        pick(x, depth + 1)
            pick(obj)
            txt = "; ".join(dict.fromkeys(msgs)) or "(error body without a message field)"
        except ValueError:
            pass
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
    out = redact_secrets(out)
    out = re.sub(r"<[^>]*$", "", out)                  # dangling tag fragment
    out = re.sub(r"\s+", " ", out).strip()
    if title and title.lower() not in out.lower():
        out = (title + " - " + out) if out else title
    if len(out) > limit:
        cut = out[:limit].rsplit(" ", 1)[0]
        out = (cut if len(cut) > limit * 0.6 else out[:limit]).rstrip(" ,;:-") + " …"
    return out or "(no details)"


# Rule paging request parameters. Unknown for the real server until checked with the schema dump:
# leave empty to accept only parameters the server itself proves by echoing them (see AlgoSecClient.rules).
RULES_PAGING_DEFAULTS = {"mode": "auto", "page_param": "", "size_param": "", "first_page": None, "offset_param": "", "count_param": ""}


def _page_fingerprint(rules):
    ids = [str(x.get("ruleId", x.get("rule_id", x.get("ruleNum", "")))) if isinstance(x, dict) else str(x) for x in rules]
    return hashlib.sha256("\n".join(ids).encode("utf-8", "replace")).hexdigest() if ids else "empty"


def _int_or_none(v):
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None


# AlgoSec onboards more than firewalls. Brands matching these patterns are NOT firewalls and are kept
# out of PolicyPulse (case-insensitive regex on the AlgoSec brand). Extend with algosec.non_firewall_brands.
NON_FIREWALL_BRANDS = (r"\brouters?\b", r"\bswitch(es)?\b", r"\bnexus\b", r"\bcatalyst\b", r"\bload[ -]?balanc",
                       r"\bbig-?ip\b", r"\bf5\b", r"\bwireless\b", r"\bwlc\b")


def classify_device(raw, dv, rules=None):
    """('firewall' | 'group' | 'non-firewall', reason) from AlgoSec's own device fields:
    deviceExtendedInfo.singleFirewall / firewallsInGroup / userDefinedGroup (AlgoSec only accepts a single
    firewall for per-device calls) and the brand. algosec.device_kinds {name: 'firewall' | 'exclude'}
    overrides the result for a named device (Admin decision, in fwaudit_config.json)."""
    rules = rules or {}
    over = dict((str(k).lower(), str(v).lower()) for k, v in (rules.get("device_kinds") or {}).items())
    for n in (dv.get("tree"), dv.get("display")):
        v = over.get(str(n or "").lower())
        if v == "firewall":
            return "firewall", "set as firewall in algosec.device_kinds"
        if v in ("exclude", "excluded", "non-firewall", "group"):
            return "non-firewall", "excluded in algosec.device_kinds"
    ext = raw.get("deviceExtendedInfo") if isinstance(raw.get("deviceExtendedInfo"), dict) else {}
    members = ext.get("firewallsInGroup") if isinstance(ext.get("firewallsInGroup"), list) else []
    own = set(str(x or "").lower() for x in (dv.get("tree"), dv.get("display"), raw.get("name"), raw.get("treeName"), raw.get("displayName")))
    # Bank probe 30-Nov-2026: single firewalls carry a 1-entry firewallsInGroup - itself. Only OTHER members make a group.
    members = [m for m in members if str(m or "").lower() not in own]
    if ext.get("userDefinedGroup") is True:
        return "group", "AlgoSec user-defined group, not a single firewall"
    if members and ext.get("singleFirewall") is not True:
        return "group", "AlgoSec group / parent of %d firewall(s) - AlgoSec accepts only single firewalls; its members are listed separately" % len(members)
    pats = rules.get("non_firewall_brands")
    pats = list(NON_FIREWALL_BRANDS) + [p for p in (pats or []) if isinstance(p, str) and p.strip()]
    brand = " ".join(str(x) for x in (dv.get("brand"), raw.get("brand"), raw.get("brandName")) if x)
    for b in raw.get("ruleDocDevicesFromDB") or []:
        if isinstance(b, dict) and isinstance(b.get("brand"), dict):
            brand += " " + str(b["brand"].get("name") or "")
    for p in pats:
        try:
            if re.search(p, brand, re.I):
                return "non-firewall", "brand '%s' is not a firewall" % (dv.get("brand") or brand.strip())[:60]
        except re.error:
            continue
    return "firewall", "single firewall" if ext.get("singleFirewall") is True else "firewall brand"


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
HEAVY_KEYS = ("rules", "network_objects", "services", "hit_count", "unused")


def _split_timeout_conn(base_cls, read_timeout):
    """http.client connection whose socket uses the CONNECT timeout until the TCP/TLS connection (and any proxy
    tunnel) is up, then the READ timeout for every read - so 'cannot connect' and 'connected, slow answer' differ."""
    class _Conn(base_cls):
        def connect(self):
            base_cls.connect(self)
            if read_timeout and self.sock is not None:
                self.sock.settimeout(read_timeout)
            self._pp_connected = True
    return _Conn


class _SplitHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, client):
        urllib.request.HTTPHandler.__init__(self)
        self._client = client

    def http_open(self, req):
        return self.do_open(_split_timeout_conn(http.client.HTTPConnection, self._client._read_timeout_now()), req)


class _SplitHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, client, context):
        urllib.request.HTTPSHandler.__init__(self, context=context)
        self._client = client
        self._ctx_pp = context

    def https_open(self, req):
        return self.do_open(_split_timeout_conn(http.client.HTTPSConnection, self._client._read_timeout_now()), req,
                            context=self._ctx_pp)


class AlgoSecClient(object):
    def __init__(self, base_url, verify_tls=True, ca_file="", timeout=120,
                 endpoints=None, allow_http=False, retries=2, log=None, proxy="system", connect_timeout=20,
                 heavy_read_timeout=None, backoff_base=2.0, backoff_max=30.0, max_concurrent=2, sleep=None):
        u = urllib.parse.urlparse((base_url or "").strip().rstrip("/"))
        if u.scheme not in ("https", "http") or not u.netloc:
            raise AlgoSecError("Server URL must look like https://<algosec-server> (got %r)" % base_url)
        local = (u.hostname or "") in ("127.0.0.1", "localhost", "::1")
        if u.scheme == "http" and not (allow_http or local):
            raise AlgoSecError("Refusing plain http:// to a remote server; use https://")
        self.base = "%s://%s" % (u.scheme, u.netloc)
        self.timeout = float(timeout or 120)                       # read timeout, ordinary calls
        self.connect_timeout = float(connect_timeout or 20)
        self.heavy_read_timeout = float(heavy_read_timeout or max(self.timeout, 300.0))
        self.retries = int(retries)
        self.backoff_base = float(backoff_base)
        self.backoff_max = float(backoff_max)
        self.max_concurrent = max(1, int(max_concurrent or 1))
        self._sem = threading.BoundedSemaphore(self.max_concurrent)
        self._sleep = sleep or time.sleep
        self._tl = threading.local()     # per-thread: current endpoint key, read-timeout override, retry / timing counters
        self._session_gen = 0
        self._relogin_lock = threading.Lock()
        self._stat_lock = threading.Lock()
        self.auth_events = []            # (time, event) - never a password or session id
        self.inflight = 0
        self.max_inflight = 0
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
        # Proxy: 'system' = Windows / environment proxy settings (default, as before), 'none' = direct,
        # or an explicit 'http://proxy:port'. The local simulator (127.0.0.1 / localhost) is ALWAYS reached
        # directly - a workstation proxy must never see or break offline traffic.
        pmode = str(proxy or "system").strip()
        if local or pmode.lower() == "none":
            ph = urllib.request.ProxyHandler({})
            self.proxy_mode = "none (direct)" if not local else "none (local simulator)"
        elif pmode.lower() == "system":
            ph = urllib.request.ProxyHandler()
            self.proxy_mode = "system"
        else:
            pu = urllib.parse.urlparse(pmode)
            if pu.scheme not in ("http", "https") or not pu.netloc:
                raise AlgoSecError("Proxy must be 'system', 'none' or look like http://proxy:8080")
            ph = urllib.request.ProxyHandler({"http": pmode, "https": pmode})
            self.proxy_mode = "explicit %s" % _redact(pmode)
        handlers = [ph, _SplitHTTPHandler(self)]
        if self.ctx is not None:
            handlers.append(_SplitHTTPSHandler(self, self.ctx))
        self._opener = urllib.request.build_opener(*handlers)
        self.calls = 0
        self.device_rules = {}           # non_firewall_brands / device_kinds from settings (client_from_settings)
        self.excluded_devices = []
        self._kind_by_name = None
        self.rules_paging = {}
        self.last_rules_info = None
        self.export_denied = ""          # set when exportChanges answered 403 in THIS session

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
        gen0 = self._session_gen
        what = self._what(key, query, body, path_vars)
        last = None
        for attempt in range(self.retries + 1):
            req = urllib.request.Request(url, data=data, headers=headers, method=method)
            self._tl.key = key
            rt = self._read_timeout_now()
            try:
                self.calls += 1
                with self._sem:                      # never more than max_concurrent calls in flight against AlgoSec
                    with self._stat_lock:
                        self.inflight += 1
                        self.max_inflight = max(self.max_inflight, self.inflight)
                    try:
                        with self._opener.open(req, timeout=self.connect_timeout) as resp:
                            raw = resp.read()
                            status = resp.status
                            ctype = resp.headers.get("Content-Type", "") or ""
                    finally:
                        with self._stat_lock:
                            self.inflight -= 1
                break
            except urllib.error.HTTPError as e:
                raw = e.read() if hasattr(e, "read") else b""
                status = e.code
                sess_issue = status == 401 or (status == 403 and re.search(
                    rb"session|login|authent|expired", raw[:400], re.I) is not None)
                if sess_issue and key != "login" and _relogin and self._pw is not None:
                    self._relogin(gen0, status)
                    return self._raw(key, path_vars, query, body, form, False, url_override, accept, _alt_tried)
                if status in (429, 502, 503, 504) and attempt < self.retries:
                    wait = self._backoff(attempt)
                    if status == 429:
                        ra = (e.headers.get("Retry-After") if getattr(e, "headers", None) is not None else None) or ""
                        if str(ra).strip().isdigit():
                            wait = min(float(ra), self.backoff_max)
                    self._note_retry("HTTP %d" % status, what, wait)
                    continue
                msg = clean_error_text(raw[:8000])
                if status == 404 and not url_override and not _alt_tried:
                    alt = self._try_alternates(key, path_vars, query, body, form, _relogin, accept)
                    if alt is not None:
                        return alt
                if status in (401, 403):
                    self.auth_events.append((datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "HTTP %d on %s" % (status, key)))
                    raise _kerr(K_AUTH, "HTTP %d from %s: %s" % (status, _redact(url), msg), AuthError)
                if re.search(r"failed to locate last completed report", str(msg), re.I):
                    # Bank probe 30-Nov-2026 (hit-count / unused / covered / tightenPermissive / riskyRules -> HTTP 500)
                    msg = "%s [AlgoSec has no completed analysis report for this firewall - usage, unused, covered, risky and " \
                          "tightening data are not available until an AlgoSec (AFA) analysis completes for it]" % msg
                kind = K_RATE if status == 429 else (K_SERVER if status >= 500 else K_HTTP)
                if kind == K_SERVER and "no completed analysis report" in msg:
                    kind = K_HTTP                    # a data condition on AlgoSec, not a server outage - not retried
                raise _kerr(kind, "HTTP %d from %s %s: %s%s" % (status, method, _redact(url), msg,
                                                               (" (after %d attempts)" % (attempt + 1)) if attempt else ""))
            except (urllib.error.URLError, TimeoutError, socket.timeout, ConnectionError, ssl.SSLError,
                    http.client.HTTPException, OSError) as e:
                last = e
                kind, text = self._classify(e, rt)
                if kind == K_TLS:
                    raise _kerr(K_TLS, "TLS certificate / handshake problem with %s (%s). Give the AlgoSec/internal CA file in"
                                       " Settings, or (not recommended) untick 'Verify TLS'." % (self.base, text))
                transient = kind in (K_CONNECT_TIMEOUT, K_CONNECTION) and "name not resolved" not in text
                if transient and attempt < self.retries:
                    self._note_retry(text, what, self._backoff(attempt))
                    continue
                if kind == K_TIMEOUT:
                    raise _kerr(K_TIMEOUT, "Read timeout: AlgoSec (%s) accepted the connection but did not answer %s within %ds "
                                           "(server slow or busy computing a large answer). Detail: %s" % (self.base, what, int(rt), text))
                raise _kerr(kind, "%s %s for %s%s: %s" % ("Cannot connect to" if kind == K_CONNECT_TIMEOUT else "Cannot reach",
                                                          self.base, what, (" after %d attempts" % (attempt + 1)) if attempt else "", text))
        else:  # pragma: no cover
            raise _kerr(K_CONNECTION, "Request failed: %s" % last)
        return status, ctype, raw, url

    # -- reliability helpers -----------------------------------------------------
    def _read_timeout_now(self):
        ov = getattr(self._tl, "read_timeout", None)
        if ov:
            return float(ov)
        return self.heavy_read_timeout if getattr(self._tl, "key", None) in HEAVY_KEYS else self.timeout

    def set_thread_read_timeout(self, seconds):
        """Read-timeout override for the calling thread only (the firewall retry pass); None = defaults."""
        self._tl.read_timeout = seconds

    def thread_stats(self, reset=False):
        st = {"retries": getattr(self._tl, "retries", 0), "retry_notes": list(getattr(self._tl, "retry_notes", []))}
        if reset:
            self._tl.retries = 0
            self._tl.retry_notes = []
        return st

    def _note_retry(self, why, what, wait):
        self._tl.retries = getattr(self._tl, "retries", 0) + 1
        notes = getattr(self._tl, "retry_notes", None)
        if notes is None:
            notes = self._tl.retry_notes = []
        notes.append("%s on %s" % (why, what))
        self.log("RETRYING %s after %s (waiting %.1fs)." % (what, why, wait))
        self._sleep(wait)

    def _backoff(self, attempt):
        return min(self.backoff_max, self.backoff_base * (2 ** attempt)) * random.uniform(0.8, 1.2)

    @staticmethod
    def _what(key, query, body, path_vars):
        ent = (query.get("entity") or "") if isinstance(query, dict) else ""
        if not ent and isinstance(body, dict):
            ent = body.get("deviceTreeName") or ""
        if not ent and isinstance(path_vars, dict):
            ent = path_vars.get("device") or ""
        return "'%s'%s" % (key, (" for %s" % ent) if ent else "")

    def _classify(self, e, rt):
        """(kind, short text) of a network-level failure. URLError = raised while connecting (incl. TLS handshake and
        proxy tunnel); a bare timeout / reset = after the connection was up (waiting for or reading the answer)."""
        reason = getattr(e, "reason", None) if isinstance(e, urllib.error.URLError) else None
        inner = reason if reason is not None else e
        txt = str(inner) or type(inner).__name__
        if isinstance(inner, (ssl.SSLCertVerificationError, ssl.SSLError)) and "timed out" not in txt:
            return K_TLS, txt
        if isinstance(inner, socket.gaierror):
            return K_CONNECTION, "name not resolved (%s)" % txt
        if isinstance(inner, (TimeoutError, socket.timeout)) or "timed out" in txt:
            if reason is not None:
                return K_CONNECT_TIMEOUT, "no connection within %ds (%s)" % (int(self.connect_timeout), txt)
            return K_TIMEOUT, txt
        if isinstance(inner, ConnectionRefusedError):
            return K_CONNECTION, "connection refused (%s)" % txt
        if isinstance(inner, (ConnectionResetError, ConnectionAbortedError, http.client.RemoteDisconnected,
                              http.client.IncompleteRead, BrokenPipeError)):
            return K_CONNECTION, "connection dropped by the server or a proxy (%s)" % txt
        if isinstance(inner, OSError) and getattr(inner, "winerror", None) in (10051, 10065) or "unreachable" in txt.lower():
            return K_CONNECTION, "network / host unreachable (%s)" % txt
        return K_CONNECTION, txt

    def _relogin(self, gen0, status):
        """Session expired: ONE thread signs in again; threads that saw the same expired session reuse the new one.
        Read timeouts never trigger this."""
        with self._relogin_lock:
            if self._session_gen != gen0:
                return                              # another thread already renewed the session
            self.log("Session expired or rejected (HTTP %d); signing in again." % status)
            try:
                self.login(self.username, self._pw, keep_password=True)
                self.auth_events.append((datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "re-authenticated after HTTP %d" % status))
            except AlgoSecError as e:
                self.auth_events.append((datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "re-authentication FAILED"))
                raise _kerr(K_AUTH, "Session expired and signing in again failed: %s" % str(e)[:200], AuthError)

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
        self._session_gen += 1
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
            # The Bank's AlgoSec leaves the list key out when nothing matched; that is only accepted
            # as "no objects" when the server's own total agrees - never read as empty otherwise.
            if not ents and isinstance(r, dict) and (_int_or_none(r.get("totalElements")) or 0) > 0:
                raise AlgoSecError("%s: AlgoSec reports %s element(s) but sent no entitiesReponses list (unexpected structure)."
                                   % (key, r.get("totalElements")))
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
    def devices(self, include_all=False):
        """Firewalls only (default). AlgoSec also onboards routers, switches, load balancers and lists
        group / parent entries (e.g. a multi-vsys parent or a device group) that AlgoSec itself refuses
        for per-firewall calls ('Device should be single'). Those are kept out of every feature and
        listed in self.excluded_devices with the reason. include_all=True returns every entry, each
        with 'kind' and 'kind_reason'."""
        devs = self._all_devices()
        self._last_all_devices = list(devs)          # for the tech-support file (fwaudit_diag)
        fw = [d for d in devs if d["kind"] == "firewall"]
        self.excluded_devices = [d for d in devs if d["kind"] != "firewall"]
        self._kind_by_name = dict((n.lower(), d["kind"]) for d in devs for n in (d["tree"], d["display"]) if n)
        for d in self.excluded_devices:
            self.log("Not a firewall - excluded: %s (%s)" % (d["display"], d["kind_reason"]))
        return devs if include_all else fw

    def is_firewall_name(self, name):
        """True / False for a device name or display name seen in the device list; None if unknown."""
        if self._kind_by_name is None:
            try:
                self.devices()
            except AlgoSecError:
                return None
        k = (self._kind_by_name or {}).get(str(name or "").lower())
        return None if k is None else k == "firewall"

    def _all_devices(self):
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
            dv = {
                "id": d.get("id") if d.get("id") not in (None, "") else None,   # AlgoSec's own device id (stable across renames)
                "tree": str(tree),
                "display": str(d.get("display_name") or d.get("displayName") or tree),
                "brand": str(d.get("brand_name") or d.get("brandDisplayName") or d.get("brand") or ""),
                "ip": str(d.get("host_name") or d.get("deviceIp") or ""),
                "last_report": str(d.get("lastReportTime") or d.get("lastReport") or ""),
                "type": str(d.get("nodeType") or d.get("type") or ""),
                "parent": str(ext.get("superDisplayName") or ""),
                "group": "",
            }
            dv["kind"], dv["kind_reason"] = classify_device(d, dv, self.device_rules)
            out.append(dv)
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
        """All rules of one firewall, with a completeness check.

        The first request is the documented one (no paging parameters). Whether the real
        /afa/api/v1/rules endpoint pages - and with which REQUEST parameters - is NOT documented
        for this installation, so nothing is guessed:
          * further pages are requested only if the answer advertises paging (totalPages > 1, or
            offset + total), and only with a request parameter that is either configured
            (algosec.rules_paging) or proven, i.e. the server echoes the requested page/offset
            back in the same field of every following answer;
          * each page is validated: echoed number, not empty, not a repeat of an earlier page,
            no duplicate rule ids across pages, final count == totalElements/total;
          * any failure raises AlgoSecError - an incomplete rulebase is never returned as complete.
        self.last_rules_info records how completeness was established ('verified' or not)."""
        log = progress or self.log
        cfg = dict(RULES_PAGING_DEFAULTS)
        cfg.update(getattr(self, "rules_paging", None) or {})
        q = {"entity": entity, "entityType": "FIREWALL"}
        r = self._request("rules", query=q)
        if not isinstance(r, (list, dict)):
            raise AlgoSecError("%s: unexpected rules answer (%s, not a JSON list or object)." % (entity, type(r).__name__))
        if isinstance(r, dict) and not any(k in r for k in ("rules", "content", "ruleId", "ruleNum")):
            raise AlgoSecError("%s: unexpected rules answer structure (fields: %s)." % (
                entity, ", ".join(sorted(set(_mask_key(k) for k in r)))[:160] or "none"))
        if isinstance(r, list) and r and all(isinstance(x, dict) and "rules" not in x and "ruleId" not in x and "ruleNum" not in x
                                             for x in r):
            # Bank AlgoSec (schema dump 30-Nov-2026 13:30): [{name, type}] with no rule list. That is "no rule data",
            # never "0 rules" - an empty rulebase would make the next daily diff report every rule as removed.
            raise AlgoSecError("%s: AlgoSec returned the policy without a rule list (usually no completed AlgoSec analysis "
                               "report for this firewall). Rulebase not used - nothing is reported as added or removed." % entity)
        out, seen_pages = [], []
        n0 = self._collect_rules(r, out)
        seen_pages.append(_page_fingerprint(out))
        meta = r if isinstance(r, dict) else {}
        expected = _int_or_none(meta.get("totalElements", meta.get("total")))
        pages = _int_or_none(meta.get("totalPages"))
        info = {"entity": entity, "paged": False, "pages_reported": pages, "pages_received": 1, "expected": expected,
                "received": 0, "verified": False, "status": "", "notes": []}
        more = (pages or 1) > 1 or (expected is not None and n0 < expected)
        if more and str(cfg.get("mode")).lower() == "off":
            raise AlgoSecError("%s: AlgoSec reports more rules than one answer holds (%s), but rule paging is switched off "
                               "(algosec.rules_paging.mode = off). The rulebase would be incomplete." % (
                                   entity, ("%d pages" % pages) if pages else ("%d of %d rules" % (n0, expected))))

        def take(rr, label):
            if not isinstance(rr, (list, dict)):
                raise AlgoSecError("%s: unexpected answer for %s." % (entity, label))
            a = len(out)
            got = self._collect_rules(rr, out)
            if not got:
                raise AlgoSecError("%s: %s came back empty - the rule list would be incomplete (%d rules so far)." % (entity, label, len(out)))
            fp = _page_fingerprint(out[a:])
            if fp in seen_pages:
                raise AlgoSecError("%s: %s repeated an earlier page - the server did not honour the paging parameter; "
                                   "rule list would contain duplicates." % (entity, label))
            seen_pages.append(fp)
            info["pages_received"] += 1
            return got

        if pages and pages > 1:
            info["paged"] = True
            echo = next((f for f in ("pageNumber", "page", "currPageNumber") if f in meta), None)
            param = cfg.get("page_param") or (echo if echo in ("pageNumber", "page") else "")
            if not param:
                raise AlgoSecError("%s: AlgoSec answered page 1 of %d but did not say which request parameter selects a page "
                                   "(no pageNumber/page field). Set algosec.rules_paging.page_param after checking the API "
                                   "schema dump - PolicyPulse does not guess." % (entity, pages))
            size_param = cfg.get("size_param") or next((f for f in ("pageSize", "size") if f in meta), "")
            size_val = meta.get(size_param) if size_param in meta else None
            cur = _int_or_none(meta.get(echo)) if echo else None
            if cur is None:
                cur = _int_or_none(cfg.get("first_page"))
            if cur is None:
                raise AlgoSecError("%s: cannot tell whether AlgoSec numbers pages from 0 or 1 (no page number in the answer). "
                                   "Set algosec.rules_paging.first_page." % entity)
            for i in range(1, pages):
                want = cur + i
                qq = dict(q, **{param: want})
                if size_param and size_val:
                    qq[size_param] = size_val
                rr = self._request("rules", query=qq)
                if isinstance(rr, dict) and echo and echo in rr and _int_or_none(rr.get(echo)) != want:
                    raise AlgoSecError("%s: asked for rules page %d but AlgoSec answered page %s - the paging parameter '%s' is "
                                       "not honoured." % (entity, want, rr.get(echo), param))
                take(rr, "rules page %d/%d" % (i + 1, pages))
                if (i + 1) % 5 == 0 or i == pages - 1:
                    log("%s: rules page %d/%d (%d rules so far)" % (entity, i + 1, pages, len(out)))
        elif "offset" in meta and expected is not None and n0 < expected:
            info["paged"] = True
            oparam = cfg.get("offset_param") or "offset"           # 'offset' is echoed in every answer (validated below)
            cparam = cfg.get("count_param") or next((f for f in ("count", "limit") if f in meta), "")
            while len(out) < expected:
                want = len(out)
                qq = dict(q, **{oparam: want})
                if cparam and meta.get(cparam):
                    qq[cparam] = meta[cparam]
                rr = self._request("rules", query=qq)
                if isinstance(rr, dict) and "offset" in rr and _int_or_none(rr.get("offset")) != want:
                    raise AlgoSecError("%s: asked for rules from offset %d but AlgoSec answered offset %s - the offset parameter "
                                       "is not honoured." % (entity, want, rr.get("offset")))
                take(rr, "rules from offset %d" % want)
                if info["pages_received"] % 10 == 0:
                    log("%s: rules %d/%d" % (entity, len(out), expected))
        elif "offset" in meta and expected is None:
            info["notes"].append("offset paging fields present but no total - completeness not verifiable")
        info["received"] = len(out)
        if expected is not None and len(out) != expected:
            raise AlgoSecError("%s: rule list incomplete - AlgoSec reported %d rule(s) but %d were received." % (entity, expected, len(out)))
        seen, dups = set(), []
        for x in out:
            rid = str(x.get("ruleId", x.get("rule_id", ""))) if isinstance(x, dict) else ""
            if rid and rid in seen:
                dups.append(rid)
            seen.add(rid)
        if dups and info["paged"]:
            raise AlgoSecError("%s: %d duplicate rule id(s) across pages (first: %s) - the pages overlap, so the rule list is "
                               "not reliable." % (entity, len(dups), dups[0]))
        if dups:
            info["notes"].append("%d duplicate rule id(s) in the AlgoSec answer" % len(dups))
            log("%s: WARNING %d duplicate rule id(s) in the answer." % (entity, len(dups)))
        if expected is not None:
            info["verified"] = True
            info["status"] = "complete - %d rule(s) verified against the AlgoSec total" % expected
        elif info["paged"]:
            info["status"] = "all %d page(s) received - AlgoSec sent no rule total, count not verifiable" % info["pages_received"]
        else:
            info["status"] = "single answer - AlgoSec sent no rule total, completeness not verifiable"
        self.last_rules_info = info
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

    def hit_counts(self, tree, max_pages=1000):
        """Hit count per rule id. The Bank's AlgoSec answers a Spring page under data.ruleIds
        (content, number, totalPages, totalElements, last). Further pages are requested only while the
        server confirms the page number it served; a rule whose count is missing is left out (unknown),
        never set to 0. Raises AlgoSecError when paging cannot be followed reliably."""
        out, page, expected = {}, 0, None
        while True:
            r = self._request("hit_count", body={"deviceTreeName": tree, "latestReport": True,
                                                  "pageSize": 1000000, "page": page})
            data = (r or {}).get("data") if isinstance(r, dict) else None
            ids = (data or {}).get("ruleIds") if isinstance(data, dict) else None
            if not isinstance(ids, dict) or not isinstance(ids.get("content", []), list):
                raise AlgoSecError("Hit-count answer has an unexpected structure (no data.ruleIds page); hit counts not used.")
            served = _int_or_none(ids.get("number"))
            if served is None:
                served = _int_or_none((ids.get("pageable") or {}).get("pageNumber")) if isinstance(ids.get("pageable"), dict) else None
            if served is not None and served != page:
                raise AlgoSecError("Hit-count paging: asked for page %d, AlgoSec served page %s (the 'page' field is not honoured). "
                                   "PolicyPulse does not guess; hit counts not used." % (page, served))
            content = ids.get("content") or []
            for x in content:
                if not isinstance(x, dict) or x.get("ruleId") is None:
                    continue
                k = str(x.get("ruleId"))
                if k in out:
                    raise AlgoSecError("Hit-count paging returned rule %s twice (page %d); hit counts not used." % (k, page))
                c = _int_or_none(x.get("count"))
                out[k] = c  # None = AlgoSec sent no count for this rule (unknown)
            total_pages = _int_or_none(ids.get("totalPages"))
            expected = _int_or_none(ids.get("totalElements")) if expected is None else expected
            last = ids.get("last")
            more = (last is False) or (last is None and total_pages is not None and page + 1 < total_pages)
            if not more:
                break
            if served is None:
                raise AlgoSecError("Hit-count answer has more pages but does not confirm the page number; hit counts not used.")
            if not content:
                raise AlgoSecError("Hit-count page %d is empty although more pages are announced; hit counts not used." % page)
            page += 1
            if page >= max_pages:
                raise AlgoSecError("Hit-count paging exceeded %d pages; hit counts not used." % max_pages)
        if expected is not None and expected != len(out):
            raise AlgoSecError("Hit-count list incomplete: AlgoSec announced %d rule(s), received %d; hit counts not used." % (expected, len(out)))
        return dict((k, v) for k, v in out.items() if v is not None)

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

    @staticmethod
    def _rule_blocks(items):
        """Bank AlgoSec (probe 01-Dec-2026): content = [{deviceTreeName, ruleList: [rules]}]; other versions: a flat rule list."""
        out = []
        for it in items or []:
            if isinstance(it, dict) and isinstance(it.get("ruleList"), list):
                out.extend(x for x in it["ruleList"] if isinstance(x, dict))
            elif isinstance(it, dict):
                out.append(it)
        # objects arrive as {originalName, canonizedName, ...}: hand the consumers plain names, like every other rule list
        norm = []
        for x in out:
            x = dict(x)
            for k in ("source", "destination", "service", "sources", "destinations", "services"):
                if isinstance(x.get(k), list):
                    x[k] = [str(o.get("canonizedName") or o.get("originalName") or o.get("name") or "") if isinstance(o, dict) else str(o)
                            for o in x[k]]
            norm.append(x)
        return norm

    def disabled(self, tree):
        return self._rule_blocks(self._spring_pages("disabled", {"device": tree}, "content", {"ruleDisplayType": "BASIC"}))

    def no_logging(self, tree):
        return self._rule_blocks(self._spring_pages("no_logging", {"device": tree}, "content", {"ruleDisplayType": "BASIC"}))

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

    def permissive_full(self, tree, page_done=None):
        """tightenPermissive items with metadata (log coverage) attached.
        page_done(pages_read, total_pages, items_so_far): optional, called after each page (same requests, same
        order); it may raise to stop between two pages (a request in progress is always completed)."""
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
            if page_done:
                page_done(page, int((r or {}).get("totalPages") or 1), len(out))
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
            if isinstance(obj, str):
                # Bank AlgoSec (probe 30-Nov-2026): HTTP 200, a 26-byte JSON string starting '"No ' instead of a file
                msg = clean_error_text(obj, 160)
                if re.search(r"\bno\b.*\bchange", obj, re.I):
                    raise NoChangesReported(msg)
                raise AlgoSecError("exportChanges answered with a message instead of a report: %s" % msg)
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
        return self._rule_blocks(self._spring_pages("no_comment", {"device": tree}, "content", {"ruleDisplayType": "BASIC"}))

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
    cands = [p for p in (glob.glob(os.path.join(here, "policypulse*.py")) + glob.glob(os.path.join(here, "fwaudit*.py"))) if _is_core_file(p)]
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
    d = DEFAULT_SETTINGS
    cl = AlgoSecClient(s["base_url"], verify_tls=bool(s.get("verify_tls", True)), ca_file=s.get("ca_file") or "",
                       timeout=s.get("timeout") or 120, endpoints=s.get("endpoints") or {},
                       allow_http=allow_http, log=log, proxy=s.get("proxy") or "system",
                       retries=int(s.get("retries", d["retries"])), connect_timeout=s.get("connect_timeout") or d["connect_timeout"],
                       heavy_read_timeout=s.get("heavy_read_timeout") or d["heavy_read_timeout"],
                       backoff_base=float(s.get("backoff_base", d["backoff_base"])), backoff_max=float(s.get("backoff_max", d["backoff_max"])),
                       max_concurrent=int(s.get("max_concurrent_requests") or d["max_concurrent_requests"]))
    cl.rules_paging = dict(s.get("rules_paging") or {})
    cl.device_rules = {"non_firewall_brands": s.get("non_firewall_brands"), "device_kinds": s.get("device_kinds") or {}}
    return cl


# =========================================================================
# Normalising AlgoSec rules into fwaudit cells
# =========================================================================
_SAFE = re.compile(r'[<>:"/\\|?*\x00-\x1f]+')


def safe_name(s):
    return _SAFE.sub("_", str(s)).strip(" ._") or "device"


# (report label, raw keys) - optional rule fields; the Bank's AlgoSec (schema dump 30-Nov-2026) sends none of them
RULE_OPTIONAL_FIELDS = (("rule name", ("ruleName",)), ("comment", ("comment", "comments", "documentation")),
                        ("zones", ("sourceZone", "destinationZone", "fromZone", "toZone")),
                        ("application", ("application", "applications")))


def norm_rule(r):
    rid = r.get("ruleId", r.get("rule_id", r.get("id", "")))
    name = r.get("ruleName") or r.get("name") or rid
    en = r.get("enable")
    if en is None:
        en = "enabled" if r.get("isEnabled", True) else "disabled"
    comment = r.get("comment") if r.get("comment") not in (None, "", []) else r.get("comments")   # Bank rules: 'comments' list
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
        "neg_svc": bool(r.get("isNegateService")),
        "action": str(r.get("action") or ""),
        "enable": str(en),
        "log": str(r.get("log", "")),
        "comment": str(comment or doc or ""),
        # Bank AlgoSec (schema dump 01-Dec-2026): fromZone / toZone; other versions: sourceZone / destinationZone
        "from_zone": str(r.get("sourceZone") or r.get("fromZone") or ""),
        "to_zone": str(r.get("destinationZone") or r.get("toZone") or ""),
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
def fetch_device(client, dev, s, log=None, stage=None):
    log = log or client.log
    stage = stage or (lambda *_a: None)
    t0 = time.time()
    stage("CONNECTING")
    raw_rules = client.rules(dev["display"], progress=log)
    stage("SYNC IN PROGRESS")
    rinfo = dict(getattr(client, "last_rules_info", None) or {"status": "unknown", "verified": False, "notes": []})
    rules = [norm_rule(r) for r in raw_rules]
    # fields the API did not send at all for this device: reported, so an empty column is not read as "rule has none"
    absent = [lbl for lbl, keys in RULE_OPTIONAL_FIELDS
              if raw_rules and not any(isinstance(x, dict) and any(k in x for k in keys) for x in raw_rules)]
    del raw_rules
    objs = client.network_objects(dev["display"])
    partial = []          # parts NOT received because of a transient failure (timeout, connection, 5xx, 429)

    def _missing(part, e):
        if error_kind(e) in RETRYABLE_SYNC_KINDS:
            partial.append("%s (%s)" % (part, error_kind(e)))
    try:
        svcs = client.services(dev["display"])
    except AlgoSecError as e:
        log("%s: service objects not available (%s); named services resolved locally." % (dev["display"], str(e)[:80]))
        _missing("service objects", e)
        svcs = {}
    hits, unused, warnings = {}, {}, []
    if not rinfo.get("verified"):
        warnings.append("rule count not verifiable: %s" % rinfo.get("status", "unknown"))
    warnings.extend(rinfo.get("notes") or [])
    if absent:
        warnings.append("AlgoSec rule list does not include: %s - these columns are empty because the API did not send them, "
                        "not because the rules have none" % ", ".join(absent))
    nneg = sum(1 for r in rules if r.get("neg_svc"))
    if nneg:
        warnings.append("%d rule(s) use a negated service (all services EXCEPT the listed ones); service analysis does not "
                        "evaluate negated services - review these rules manually" % nneg)
    def _why(e):
        t = str(e)
        if "no completed analysis report" in t:
            return "AlgoSec has no completed analysis report for this firewall (HTTP 500) - run / complete the AlgoSec analysis"
        return t[:120]
    if s.get("fetch_hits", True):
        try:
            hits = client.hit_counts(dev["tree"])
        except AlgoSecError as e:
            warnings.append("hit counts unavailable: %s" % _why(e))
            _missing("hit counts", e)
    if s.get("fetch_unused", True):
        try:
            for u in client.unused(dev["tree"]):
                unused[str(u.get("ruleId"))] = str(u.get("lastUseDate") or "never")
        except AlgoSecError as e:
            warnings.append("unused-rules analysis unavailable: %s" % _why(e))
            _missing("unused-rules analysis", e)
            unused = {}
    used_names = set()
    for r in rules:
        used_names.update(r["source"])
        used_names.update(r["destination"])
    named = [n for n in used_names if n and n.strip().lower() not in ("any", "*", "any4", "all") and not _IPISH.match(n.strip())]
    unresolved = [n for n in named if n not in objs]
    if named and not objs:
        # Bank schema dumps 30-Nov-2026: network_objects totalElements 0 for firewalls whose rules use object names
        warnings.append("AlgoSec returned no network objects for this firewall; %d object name(s) used in rules could not be "
                        "resolved to IPs - IP-based analysis (tightening, IP search in the PolicyPulse index) is incomplete" % len(named))
    elif unresolved:
        warnings.append("%d object name(s) used in rules were not returned by AlgoSec and stay unresolved" % len(unresolved))
    snap = {
        "device": dev,
        "fetched_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "rules": rules,
        "objects": dict((k, v) for k, v in objs.items() if k in used_names),
        "services": dict((k, v) for k, v in svcs.items() if k in set(n for r in rules for n in r["service"])),
        "hits": hits,
        "unused": unused,
        "warnings": warnings,
        "rules_completeness": {"verified": bool(rinfo.get("verified")), "status": rinfo.get("status", "unknown"),
                               "pages": rinfo.get("pages_received"), "expected": rinfo.get("expected")},
        "connector": CONNECTOR_VERSION,
        "partial": partial,
        "duration_s": round(time.time() - t0, 1),
    }
    if partial:
        warnings.append("PARTIAL SYNC - not received: %s" % "; ".join(partial))
    log("%s: %d rules, %d objects, %d hit counts (%.1fs)" % (dev["display"], len(rules), len(snap["objects"]), len(hits), time.time() - t0))
    return snap


# =========================================================================
# Per-firewall synchronization status (sync_status.json in the AlgoSec data folder)
# =========================================================================
SYNC_STATUSES = ("SUCCESS", "CONNECTING", "SYNC IN PROGRESS", "TIMEOUT", "AUTHENTICATION FAILED", "CONNECTION FAILED",
                 "PARTIAL SYNC", "RETRYING", "STALE DATA", "NOT SYNCED")
KIND_STATUS = {K_TIMEOUT: "TIMEOUT", K_CONNECT_TIMEOUT: "CONNECTION FAILED", K_CONNECTION: "CONNECTION FAILED",
               K_TLS: "CONNECTION FAILED", K_AUTH: "AUTHENTICATION FAILED", K_RATE: "CONNECTION FAILED",
               K_SERVER: "CONNECTION FAILED", K_HTTP: "CONNECTION FAILED", K_PROTOCOL: "CONNECTION FAILED"}


def sync_status_of(kind):
    return KIND_STATUS.get(kind, "CONNECTION FAILED")


def data_completeness(snap, partial=None):
    """Completeness of one firewall's synchronized data, part by part, from what AlgoSec actually returned.
    -> {"state": COMPLETE | COMPLETE – RULE COUNT NOT VERIFIABLE | PARTIAL, "rules", "objects", "services", "hits", "unused"}."""
    partial = list(partial if partial is not None else (snap.get("partial") or []))
    rc = snap.get("rules_completeness") or {}
    warn = " ".join(snap.get("warnings") or [])

    def miss(part):
        return any(p.startswith(part) for p in partial)
    out = collections.OrderedDict()
    out["rules"] = ("%d – verified against the AlgoSec total" % len(snap.get("rules") or [])) if rc.get("verified") else \
        ("%d – %s" % (len(snap.get("rules") or []), rc.get("status") or "count not verifiable"))
    out["objects"] = ("%d" % len(snap.get("objects") or {})) if snap.get("objects") else (
        "none returned" + (" (rules use object names – IP analysis incomplete)" if "no network objects" in warn else ""))
    out["services"] = "NOT RECEIVED" if miss("service objects") else ("%d" % len(snap.get("services") or {}))
    out["hits"] = "NOT RECEIVED" if miss("hit counts") else (("%d" % len(snap.get("hits") or {})) if snap.get("hits") else
                                                              ("none – " + ("no completed AlgoSec analysis" if "no completed analysis" in warn
                                                                            else "not available")))
    out["unused"] = "NOT RECEIVED" if miss("unused") else ("%d" % len(snap.get("unused") or {}))
    if partial:
        state = "PARTIAL"
    elif rc.get("verified"):
        state = "COMPLETE"
    else:
        state = "COMPLETE – RULE COUNT NOT VERIFIABLE"
    out["state"] = state
    return out


def _completeness_text(c, has_data):
    if not has_data:
        return "no synchronized data"
    if not c:
        return "not recorded (synchronized before PolicyPulse update 16)"
    return "%s – rules %s; objects %s; services %s; hit counts %s" % (c.get("state", "?"), c.get("rules", "?"), c.get("objects", "?"),
                                                                     c.get("services", "?"), c.get("hits", "?"))


class SyncStatusStore(object):
    """Last attempt and last SUCCESSFUL synchronization per firewall + run history. A failed attempt never replaces the
    last-success data (counts, timestamp, snapshot), so stale data stays identifiable as stale."""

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
                pass                    # unreadable file: start fresh, never crash a sync

    @staticmethod
    def key(dev):
        return "id:%s" % dev["id"] if dev.get("id") not in (None, "") else "tree:%s" % str(dev.get("tree") or dev.get("display")).lower()

    def save(self):
        if not self.path:
            return
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.data, f, indent=1)
        os.replace(tmp, self.path)

    def record(self, rec):
        dev = rec["device"]
        k = self.key(dev)
        fw = self.data["firewalls"].setdefault(k, {"name": dev.get("display"), "first_seen": rec["ended"]})
        fw.update({"name": dev.get("display"), "ip": dev.get("ip") or "", "vendor": dev.get("brand") or "", "tree": dev.get("tree") or "",
                   "last_attempt": rec["ended"], "last_status": rec["status"], "last_kind": rec.get("kind") or "",
                   "last_reason": rec.get("reason") or "", "last_duration_s": rec.get("duration_s"), "last_retries": rec.get("retries", 0)})
        if rec["status"] in ("SUCCESS", "PARTIAL SYNC"):
            fw.update({"last_success": rec["ended"], "rules": rec.get("rules"), "objects": rec.get("objects"), "hits": rec.get("hits"),
                       "services": rec.get("services"), "completeness": rec.get("completeness") or {},
                       "success_duration_s": rec.get("duration_s"), "partial": rec.get("partial") or [], "snapshot": rec.get("snapshot") or ""})
        return fw

    def add_run(self, summary):
        self.data["history"].append(summary)
        self.data["history"] = self.data["history"][-300:]

    def overview(self, inventory=None, max_age_hours=24, now=None):
        """Rows for the GUI/report. Data state: CURRENT, STALE DATA (last good data older than the limit, or the last attempt
        failed), NOT SYNCED (never synchronized). inventory: AlgoSec firewall list - firewalls never attempted are shown too."""
        now = now or datetime.datetime.now()
        rows, seen = [], set()
        for dev in (inventory or []):
            k = self.key(dev)
            seen.add(k)
            rows.append(self._row(k, self.data["firewalls"].get(k), dev, max_age_hours, now))
        for k, fw in self.data["firewalls"].items():
            if k not in seen and inventory is None:
                rows.append(self._row(k, fw, None, max_age_hours, now))
        return rows

    @staticmethod
    def _row(k, fw, dev, max_age_hours, now):
        fw = fw or {}
        name = (dev or {}).get("display") or fw.get("name") or k
        ls = fw.get("last_success") or ""
        status = fw.get("last_status") or "NOT SYNCED"
        if not ls:
            data = "NOT SYNCED"
        else:
            try:
                age = (now - datetime.datetime.strptime(ls[:19], "%Y-%m-%d %H:%M:%S")).total_seconds() / 3600.0
            except ValueError:
                age = None
            failed = status not in ("SUCCESS", "PARTIAL SYNC")
            data = "STALE DATA" if failed or age is None or age > max_age_hours else ("PARTIAL" if status == "PARTIAL SYNC" else "CURRENT")
        return {"key": k, "firewall": name, "ip": (dev or {}).get("ip") or fw.get("ip") or "", "vendor": (dev or {}).get("brand") or fw.get("vendor") or "",
                "status": status, "data_state": data, "last_success": ls, "last_attempt": fw.get("last_attempt") or "",
                "rules": fw.get("rules"), "objects": fw.get("objects"), "hits": fw.get("hits"), "duration_s": fw.get("last_duration_s"),
                "retries": fw.get("last_retries", 0), "reason": fw.get("last_reason") or "", "kind": fw.get("last_kind") or "",
                "partial": fw.get("partial") or [], "services": fw.get("services"),
                "completeness": fw.get("completeness") or {},
                "completeness_text": _completeness_text(fw.get("completeness") or {}, bool(ls))}

    @staticmethod
    def summary(rows):
        c = collections.Counter(r["status"] for r in rows)
        return collections.OrderedDict([
            ("Total firewalls in AlgoSec inventory", len(rows)),
            ("Successfully synchronized", c["SUCCESS"]),
            ("Partial synchronization", c["PARTIAL SYNC"]),
            ("Failed synchronization", sum(v for s_, v in c.items() if s_ not in ("SUCCESS", "PARTIAL SYNC", "NOT SYNCED"))),
            ("   Timed out", c["TIMEOUT"]),
            ("   Authentication failed", c["AUTHENTICATION FAILED"]),
            ("   Connection failed", c["CONNECTION FAILED"]),
            ("Pending (never synchronized)", c["NOT SYNCED"]),
            ("Stale firewall data", sum(1 for r in rows if r["data_state"] == "STALE DATA")),
            ("Current and complete data", sum(1 for r in rows if r["data_state"] == "CURRENT"
                                              and str((r.get("completeness") or {}).get("state", "")).startswith("COMPLETE"))),
        ])


def write_sync_status_report(rows, summary, history, path, operator="", generated=None):
    """Bank-ready Synchronization Status Report: the complete AlgoSec firewall inventory with sync status, data state,
    completeness per part, counts, duration, retries and the failure reason; plus the run history. Read-only."""
    C = core()
    gen = generated or datetime.datetime.now().strftime("%d-%m-%Y %H:%M")
    bk = C.Book()
    ws = bk.sheet("Summary")
    C.title_block(ws, "AlgoSec Synchronization Status Report", [
        "Generated %s by %s | PolicyPulse %s | read-only AlgoSec API" % (gen, operator or "(operator not set)", CONNECTOR_VERSION),
        "STALE DATA = last good data kept but the latest attempt failed, or the data is older than the limit - not used as current.",
        "Data completeness is taken from what AlgoSec returned for each part (rules / objects / services / hit counts)."])
    C.table(ws, 6, ["Metric", "Value"], [[k, v] for k, v in summary.items()], [52, 16], center_cols=(2,), freeze=False, filt=False)
    w2 = bk.sheet("Firewalls")
    cols = ["Firewall", "IP", "Vendor", "Sync Status", "Data State", "Data Completeness", "Last Successful Sync", "Last Attempt",
            "Rules", "Objects", "Services", "Hit Counts", "Duration (s)", "Retries", "Failure Reason"]
    out = []
    for r in rows:
        out.append([r["firewall"], r["ip"], r["vendor"], r["status"], r["data_state"], r.get("completeness_text", ""),
                    r["last_success"][:16] or "never", r["last_attempt"][:16] or "-", "" if r["rules"] is None else r["rules"],
                    "" if r["objects"] is None else r["objects"], "" if r.get("services") is None else r["services"],
                    "" if r["hits"] is None else r["hits"], "" if r["duration_s"] is None else r["duration_s"], r["retries"] or 0,
                    r["reason"] or ("not received: " + "; ".join(r["partial"]) if r["partial"] else "")])
    C.table(w2, 1, cols, out or [["(no firewalls)"] + [""] * (len(cols) - 1)],
            [30, 15, 18, 20, 14, 70, 17, 17, 9, 9, 9, 10, 11, 8, 70])
    for i, r in enumerate(out, 2):
        st = r[3]
        fill = {"SUCCESS": ("C6EFCE", "006100"), "PARTIAL SYNC": ("FFEB9C", "9C5700"), "NOT SYNCED": ("E7E6E6", "3A3838")}.get(st, ("FFC7CE", "9C0006"))
        w2.restyle(i, 4, C.sty(bold=True, color=fill[1], fill=fill[0], h="center"))
        if r[4] != "CURRENT":
            w2.restyle(i, 5, C.sty(bold=True, color="9C5700", fill="FFEB9C", h="center"))
    w3 = bk.sheet("Sync History")
    hc = ["Started", "Ended", "Firewalls", "Success", "Partial", "Failed", "Timeout", "Auth failed", "Connection failed", "Retried", "Failures"]
    hr = [[h.get("started", ""), h.get("ended", ""), h.get("firewalls", ""), h.get("success", ""), h.get("partial", ""), h.get("failed", ""),
           h.get("timeout", ""), h.get("auth_failed", ""), h.get("connection_failed", ""), h.get("retried", ""),
           "; ".join("%s: %s" % (f[0], f[1]) for f in h.get("failures", []))] for h in reversed(history or [])]
    C.table(w3, 1, hc, hr or [["(no synchronization yet)"] + [""] * (len(hc) - 1)], [20, 20, 10, 9, 9, 9, 9, 11, 15, 9, 80])
    bk.save(path)
    return path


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


def write_change_report(old, new, diff, path, when_old, when_new, meta=None):
    """AlgoSec 'Changes Summary' compatible workbook (RULES sheet, PA layout)
    so the core PIR audit can read it unchanged. meta: extra label/value rows for the
    GENERAL sheet (requested period, compared dates, comparison method, warning)."""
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
    for i, (k, v) in enumerate((meta or {}).items(), 5):
        gen.put(i, 1, k)
        gen.put(i, 2, v, C.sty(bold=True, color="9C0006", fill="FFC7CE") if (k == "Warning" and v not in ("", "-")) else None)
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


def _ts():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def run_daily(client, s, devices=None, base_dir=None, progress=None, rfc_folder=None, cfg=None, now=None, status_cb=None):
    """Sync -> snapshot -> rulebase files -> diff vs last snapshot -> change
    reports -> Daily Firewall Review workbook (-> optional PIR audit).

    Reliability (02-Dec-2026): every firewall is synchronized independently - one failure never stops the others.
    Transient failures (timeout, connection, HTTP 429/5xx) get ONE more attempt per firewall after all others finished,
    one firewall at a time with a longer read timeout (algosec.retry_failed_passes / retry_read_timeout). Per-firewall
    status, counts, duration, retries and the reason are kept in sync_status.json; the last successful data is never
    overwritten by a failed or partial attempt. status_cb(dev, status, info) reports live per-firewall status."""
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
    store = SyncStatusStore(os.path.join(root, "sync_status.json"))
    sync = collections.OrderedDict()           # key -> per-firewall record of THIS run
    run_started = _ts()

    def emit(dev, status, info=""):
        if status_cb is not None:
            try:
                status_cb(dev, status, info)
            except Exception:
                pass

    def one(dev):
        client.thread_stats(reset=True)
        t0 = time.time()
        snap = fetch_device(client, dev, s, log, stage=lambda st_: emit(dev, st_))
        sp = os.path.join(dirs["snapshots"], safe_name(dev["display"]) + ".json")
        kept_note = ""
        partial = list(snap.get("partial") or [])
        if snap.get("partial") and os.path.isfile(sp):
            try:
                with open(sp, "r", encoding="utf-8") as f:
                    prev_today = json.load(f)
            except (OSError, ValueError):
                prev_today = None
            if prev_today is not None and not prev_today.get("partial"):
                # a complete snapshot from earlier today is NOT replaced by an incomplete one
                with open(sp + ".partial", "w", encoding="utf-8") as f:
                    json.dump(snap, f)
                kept_note = "kept the complete snapshot of %s; this partial result saved as .partial" % prev_today.get("fetched_at", "")[11:16]
                snap = prev_today
        if not kept_note:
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
        stt = client.thread_stats()
        rec["sync"] = {"device": dev, "status": "PARTIAL SYNC" if partial else "SUCCESS", "kind": "", "partial": partial,
                       "services": len(snap.get("services") or {}), "completeness": data_completeness(snap, partial),
                       "reason": "; ".join(x for x in (("not received: " + "; ".join(partial)) if partial else "", kept_note) if x),
                       "rules": len(snap["rules"]), "objects": len(snap.get("objects") or {}), "hits": len(snap.get("hits") or {}),
                       "duration_s": round(time.time() - t0, 1), "retries": stt["retries"], "ended": _ts(), "snapshot": sp}
        return rec

    def finish_ok(rec, attempt_retries=0):
        sy = rec["sync"]
        sy["retries"] += attempt_retries
        sync[SyncStatusStore.key(sy["device"])] = sy
        store.record(sy)
        emit(sy["device"], sy["status"], sy["reason"])
        log("%s %s – %d rules, %d objects, %d hit counts (%.1fs%s)%s" % (
            sy["status"], sy["device"]["display"], sy["rules"], sy["objects"], sy["hits"], sy["duration_s"],
            (", %d retr%s" % (sy["retries"], "y" if sy["retries"] == 1 else "ies")) if sy["retries"] else "",
            (" – " + sy["reason"]) if sy["reason"] else ""))

    def finish_fail(dev, e, t0, retries=0):
        kind = error_kind(e)
        st_ = sync_status_of(kind)
        sy = {"device": dev, "status": st_, "kind": kind, "reason": str(e)[:600], "partial": [], "duration_s": round(time.time() - t0, 1),
              "retries": retries, "ended": _ts()}
        sync[SyncStatusStore.key(dev)] = sy
        fw = store.record(sy)
        emit(dev, st_, str(e)[:300])
        log("%s %s – %s%s" % (st_, dev["display"], str(e)[:300],
                              (" | last good data: %s (now STALE)" % fw["last_success"]) if fw.get("last_success") else " | no earlier data"))

    workers = max(1, min(int(s.get("workers") or 4), 8))
    failed = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        starts = {}

        def timed(d):
            starts[SyncStatusStore.key(d)] = time.time()
            return one(d)
        futs = dict((ex.submit(timed, d), d) for d in devs)
        for fut in concurrent.futures.as_completed(futs):
            d = futs[fut]
            try:
                rec = fut.result()
                results.append(rec)
                finish_ok(rec)
            except Exception as e:  # keep going for the other firewalls
                failed.append((d, e))
                finish_fail(d, e, starts.get(SyncStatusStore.key(d), time.time()))
    # retry pass: transient failures only, one firewall at a time, longer read timeout - auth / TLS / data errors are not retried
    passes = max(0, int(s.get("retry_failed_passes", 1) or 0))
    rt = float(s.get("retry_read_timeout") or 600)
    for pno in range(passes):
        todo = [(d, e) for d, e in failed if error_kind(e) in RETRYABLE_SYNC_KINDS]
        if not todo:
            break
        log("RETRYING %d failed firewall(s) one at a time (pass %d of %d, read timeout %ds): %s" % (
            len(todo), pno + 1, passes, int(rt), ", ".join(d["display"] for d, _e in todo)))
        still = [(d, e) for d, e in failed if error_kind(e) not in RETRYABLE_SYNC_KINDS]
        for d, _e in todo:
            emit(d, "RETRYING", "")
            t0 = time.time()
            client.set_thread_read_timeout(rt)
            try:
                rec = one(d)
                results.append(rec)
                finish_ok(rec, attempt_retries=1)
            except Exception as e:
                still.append((d, e))
                finish_fail(d, e, t0, retries=1 + client.thread_stats()["retries"])
            finally:
                client.set_thread_read_timeout(None)
        failed = still
    errors = [(d, str(e)) for d, e in failed]
    c_ = collections.Counter(sy["status"] for sy in sync.values())
    run = {"started": run_started, "ended": _ts(), "firewalls": len(devs), "inventory": len(all_devs),
           "success": c_["SUCCESS"], "partial": c_["PARTIAL SYNC"], "failed": len(errors), "timeout": c_["TIMEOUT"],
           "auth_failed": c_["AUTHENTICATION FAILED"], "connection_failed": c_["CONNECTION FAILED"],
           "retried": sum(1 for sy in sync.values() if sy.get("retries")), "failures": [[d["display"], error_kind(e), str(e)[:200]] for d, e in failed]}
    store.add_run(run)
    store.save()
    log("Synchronization finished: %d of %d firewall(s) OK (%d partial), %d failed (%d timeout, %d authentication, %d connection)." % (
        run["success"] + run["partial"], len(devs), run["partial"], run["failed"], run["timeout"], run["auth_failed"], run["connection_failed"]))
    results.sort(key=lambda r: r["device"]["display"].lower())
    review = write_daily_review(results, errors, os.path.join(root, "reviews", "Daily_Firewall_Review_%s.xlsx" % tag), now, cfg)
    out = {"date": tag, "root": root, "dirs": dirs, "results": results, "errors": errors, "review": review,
           "baseline_only": all(r["baseline"] for r in results) if results else True, "audit": None,
           "sync": list(sync.values()), "sync_run": run, "not_in_audit": [d["display"] for d, _e in failed]}
    if failed:
        log("NOTE: %d firewall(s) failed to synchronize; their changes are NOT in today's change reports or audit (earlier data is "
            "stale and is not presented as current): %s" % (len(failed), ", ".join(d["display"] for d, _e in failed)))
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


def fetch_tightening_data(client, s, dev, progress=None, stage=None):
    """Rules + usage for ONE firewall: rule hit counts, last-use dates, and
    AlgoSec's per-object traffic breakdown (permissive-rules analysis).
    stage(text): optional, called before each of the five reads (same requests, same order) so the GUI can show
    the current stage; it may raise to stop between two reads (a request in progress is always completed)."""
    log = progress or client.log
    stage = stage or (lambda _t: None)
    tree, disp = dev["tree"], dev["display"]
    out = {"device": dev, "fetched_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "rules": [],
           "objects": {}, "hits": None, "unused": None, "unused_meta": {}, "permissive": None, "errors": {},
           "connector": CONNECTOR_VERSION}
    stage("rules")
    out["rules"] = [norm_rule(r) for r in client.rules(disp)]   # mandatory: no rules, no analysis
    stage("network objects (%d rules received)" % len(out["rules"]))
    try:
        out["objects"] = client.network_objects(disp)
    except AlgoSecError as e:
        out["errors"]["Network objects"] = str(e)[:300]
    stage("rule hit counts")
    try:
        out["hits"] = client.hit_counts(tree)
    except AlgoSecError as e:
        out["errors"]["Rule hit counts"] = str(e)[:300]
    stage("unused-rules analysis")
    try:
        items, meta = _unused_with_meta(client, tree)
        out["unused"] = dict((str(u.get("ruleId")), str(u.get("lastUseDate") or "")) for u in items)
        out["unused_meta"] = meta
    except AlgoSecError as e:
        out["errors"]["Unused rules"] = str(e)[:300]
    stage("per-object usage (permissive-rules analysis)")
    try:
        out["permissive"] = client.permissive_full(tree, page_done=lambda p_, n_, k_: stage(
            "per-object usage (permissive-rules analysis), page %d of %d" % (p_ + 1, n_)))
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


def _not_a_firewall(client, info):
    """True only when the device is known (from the device list) to be a router / switch / group, or its
    brand in the search answer is a non-firewall brand. Unknown devices are kept."""
    chk = getattr(client, "is_firewall_name", None)
    for n in (info.get("treeName"), info.get("displayName"), info.get("name")):
        if n and chk is not None:
            v = chk(n)
            if v is not None:
                return not v
    k, _r = classify_device({}, {"brand": str(info.get("brand") or info.get("brandName") or "")},
                            getattr(client, "device_rules", None))
    return k != "firewall"


def global_search(client, s, filters, trees=None, op="AND", exact=False, include_any=False, containment=True, progress=None):
    """AlgoSec live search. trees=None -> ALL_FIREWALLS in one call; otherwise
    one call per selected firewall (tree names, never display names)."""
    log = progress or client.log
    query, local = build_search_query(filters, s.get("adv_search_fields"), op)
    if not query:
        raise AlgoSecError("AlgoSec search needs at least one of: source, destination, service, rule name, action, zone or application. "
                           "Use the PolicyPulse index for port/protocol/RFC/hit-count-only searches.")
    scope = list(trees) if trees else ["ALL_FIREWALLS"]
    records, total, capped, per_tree, skipped = [], 0, False, {}, {}
    cap = int(s.get("adv_search_cap") or ADV_SEARCH_CAP)
    all_cache, via_all = {}, []
    for i, tree in enumerate(scope):
        try:
            r = client.search_rules(tree, query, include_any=include_any, include_containment=containment,
                                    body_key=s.get("adv_search_body_key") or "searchQuery", exact=exact)
            t = int((r or {}).get("totalFoundRulesCount") or 0)
            if t >= cap:
                capped = True
        except AuthError:
            raise
        except AlgoSecError as e:
            # Bank probe 30-Nov-2026: search on one firewall -> HTTP 400, ALL_FIREWALLS -> 200. Use the working
            # documented scope and keep only this firewall's rules (matched by AlgoSec's own treeName).
            if tree == "ALL_FIREWALLS" or "HTTP 400" not in str(e):
                raise
            if "r" not in all_cache:
                all_cache["r"] = client.search_rules("ALL_FIREWALLS", query, include_any=include_any, include_containment=containment,
                                                     body_key=s.get("adv_search_body_key") or "searchQuery", exact=exact)
                log("AlgoSec search on single firewalls refused (HTTP 400); using ALL_FIREWALLS filtered per firewall.")
            ra = all_cache["r"] or {}
            if int(ra.get("totalFoundRulesCount") or 0) >= cap:
                capped = True     # filtered from a capped ALL_FIREWALLS answer: may be incomplete for this firewall
            mine = [dv for dv in ra.get("devicesFoundBySearch") or []
                    if str((dv.get("deviceInfo") or {}).get("treeName") or "").lower() == str(tree).lower()]
            r = {"devicesFoundBySearch": mine}
            t = sum(len(dv.get("foundRules") or []) for dv in mine)
            via_all.append(tree)
        total += t
        per_tree[tree] = t
        for dv in (r or {}).get("devicesFoundBySearch") or []:
            info = dv.get("deviceInfo") or {}
            if _not_a_firewall(client, info):     # router / switch / group found by AlgoSec: not reported
                nm = str(info.get("displayName") or info.get("treeName") or "?")
                skipped[nm] = skipped.get(nm, 0) + len(dv.get("foundRules") or [])
                continue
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
    if skipped:
        log("Search: %d rule(s) on %d non-firewall / group device(s) left out: %s" % (
            sum(skipped.values()), len(skipped), ", ".join(sorted(skipped)[:5])))
    return {"query": query, "records": records, "total": total, "capped": capped, "per_tree": per_tree,
            "excluded_non_firewall": skipped, "filtered_from_all_firewalls": via_all,
            "scope": scope, "local_only": local, "at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "options": {"exact": exact, "include_any": include_any, "containment": containment, "op": op}}


# =========================================================================
# Traffic Simulation Query (AlgoSec's own engine - nothing is simulated here)
# =========================================================================
def _split_vals(v):
    if isinstance(v, (list, tuple)):
        return [str(x).strip() for x in v if str(x).strip()]
    return [x for x in re.split(r"[,\s;]+", str(v or "")) if x]


QUERY_TARGET_ALL = "ALL_FIREWALLS"


def query_body(src, dst, svc, target="", user="any", application="any"):
    """Body of POST /afa/api/v1/query as in AlgoSec's documented examples (ASMS A33.10 API guide):
    queryInput is a list; queryTarget is mandatory (ALL_FIREWALLS = whole network); the zone / path
    flags are sent in the body. The schema dump of 30-Nov-2026 showed HTTP 400 for an empty queryTarget
    with the flags as URL parameters - the exact cause is to be confirmed on the Bank network."""
    return {"queryInput": [{"source": list(src), "destination": list(dst), "service": list(svc),
                            "user": _split_vals(user) or ["any"], "application": _split_vals(application) or ["any"]}],
            "queryTarget": (target or "").strip() or QUERY_TARGET_ALL,
            "includeDevicesPaths": True, "includeRulesZones": True}


def traffic_query(client, s, sources, destinations, services, target="", application="any", user="any",
                  description="", with_route=True, progress=None):
    """POST /afa/api/v1/query (+ /query/routing for path and NAT).
    Returns {"query": raw, "routing": raw|None, "routing_error": str, "inputs": {...}, "at": ts}."""
    log = progress or client.log
    src, dst, svc = _split_vals(sources), _split_vals(destinations), _split_vals(services)
    if not src or not dst or not svc:
        raise AlgoSecError("Source, destination and service are required (e.g. 10.10.10.10 / 172.16.10.10 / tcp/443).")
    body = query_body(src, dst, svc, target, user, application)
    if description:
        body["queryDescription"] = description
    form = "documented example (flags in body)"
    try:
        raw = client._request("query", query={"resolveFqdn": "false"}, body=body)
    except AuthError:
        raise
    except AlgoSecError as e:
        if "HTTP 400" not in str(e):
            raise
        # 400 = AlgoSec rejected the body. Retry once with only the fields AlgoSec marks mandatory
        # (queryInput + queryTarget); the optional zone / path flags then go as URL parameters, as the
        # same documentation page lists them. Both forms are documented; neither is guessed.
        log("Traffic query: AlgoSec answered HTTP 400 (%s); retrying with the minimal documented body." % clean_error_text(str(e), 120))
        minimal = dict((k, v) for k, v in body.items() if k in ("queryInput", "queryTarget", "queryDescription"))
        raw = client._request("query", query={"resolveFqdn": "false", "includeRulesZones": "true", "includeDevicesPaths": "true"},
                              body=minimal)
        form = "minimal documented body (flags as URL parameters)"
    route, route_err = None, ""
    if with_route:
        try:
            route = client._request("routing", body={"source": ",".join(src), "destination": ",".join(dst)})
        except AlgoSecError as e:
            route_err = str(e)[:300]
    log("Traffic query %s -> %s %s on %s: done" % (",".join(src), ",".join(dst), ",".join(svc), target or "entire network"))
    return {"query": raw, "routing": route, "routing_error": route_err, "at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "request_form": form, "inputs":{"source": src, "destination": dst, "service": svc, "application": _split_vals(application) or ["any"],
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
            if _not_a_firewall(client, info):
                continue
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


def fingerprint_id(text):
    """Non-reversible id (server URL, account name) - stored instead of the value itself."""
    return hashlib.sha256(("policypulse|" + str(text or "").strip().lower()).encode("utf-8")).hexdigest()[:16]


def _export_unavailable_by_probe(root, client=None, max_age_hours=24, now=None):
    """Reason text if a RECENT saved API probe for the SAME server and account found exportChanges denied
    (HTTP 403/404), else ''. Stale, other-server/account, legacy (no id/time) and malformed probe files are
    ignored, so a new session or account always gets to try the endpoint itself."""
    now = now or datetime.datetime.now()
    want_srv = fingerprint_id(client.base) if client is not None else None
    want_acc = fingerprint_id(client.username) if client is not None else None
    for p in sorted(glob.glob(os.path.join(root, "algosec_api_probe_*.json")), reverse=True):
        try:
            with open(p, "r", encoding="utf-8") as f:
                d = json.load(f)
            at = datetime.datetime.strptime(str(d.get("probed_at", ""))[:19], "%Y-%m-%dT%H:%M:%S")
        except (OSError, ValueError, AttributeError, TypeError):
            continue                                   # malformed or legacy probe file: not trusted
        if not (datetime.timedelta(0) <= now - at <= datetime.timedelta(hours=float(max_age_hours))):
            continue                                   # stale (or clock in the future): not current permissions
        if client is not None and (d.get("server_id") != want_srv or d.get("account_id") != want_acc):
            continue                                   # different server or account
        ec = (d.get("checks") or {}).get("export_changes") if isinstance(d.get("checks"), dict) else None
        if not isinstance(ec, dict):
            continue
        if ec.get("ok"):
            return ""
        err = str(ec.get("error") or "")
        if re.search(r"HTTP 40[34]", err):
            return "API probe of %s (same server and account): %s" % (at.strftime("%Y-%m-%d %H:%M"), clean_error_text(err, 80))
        return ""                                      # failed for another reason (timeout ...): try live
    return ""


def _latest_two_snapshots(root, display):
    snaps = [os.path.join(root, "snapshots", t, safe_name(display) + ".json") for t in snapshot_dates({"data_dir": root})]
    snaps = [p for p in snaps if os.path.isfile(p)]
    return (snaps[-2], snaps[-1]) if len(snaps) >= 2 else (None, None)


def _snap_tag(path):
    return os.path.basename(os.path.dirname(path)) if path else ""


class OutOfRange(AlgoSecError):
    """Stored snapshots for the requested period are missing; another pair exists (needs operator confirmation)."""

    def __init__(self, msg, candidate):
        AlgoSecError.__init__(self, msg)
        self.candidate = candidate


def _snapshot_before(root, display, tag, inclusive):
    for t in reversed(snapshot_dates({"data_dir": root})):
        if (t <= tag) if inclusive else (t < tag):
            p = os.path.join(root, "snapshots", t, safe_name(display) + ".json")
            if os.path.isfile(p):
                return p
    return None


COMPARISON_LABELS = {"algosec": "AlgoSec Changes Summary report",
                     "exact": "EXACT DATES - snapshots of the day before and the last day of the requested period",
                     "period": "REQUESTED PERIOD - closest stored snapshots bounding the period (dates shown)",
                     "out_of_range": "OUT-OF-RANGE FALLBACK - snapshots outside the requested period (operator confirmed)"}


def extract_changes(client, s, devices, date_from, date_to, per_day=True, source="algosec",
                    base_dir=None, progress=None, allow_out_of_range=False):
    """Changes for the chosen firewalls and dates, written as Changes Summary
    workbooks in one folder (ready for the PIR audit).
    source='algosec'  : AlgoSec's own report via exportChanges (admin API); a 403/404 (now, earlier in
                        this session, or in a recent probe of the same server/account) falls back to snapshots
    source='snapshots': compare this tool's stored snapshots (works for any user, only for days that were synced)
    Snapshot comparisons never silently leave the requested period: when no stored snapshots bound it,
    the latest available pair is only RETURNED as a candidate (result['out_of_range'], 'needs_confirmation');
    it is used only when the caller passes allow_out_of_range=True after the operator confirmed it, and is
    then labelled OUT-OF-RANGE FALLBACK with the real dates in the file name, the report and the index."""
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
    files, errors, oor, no_chg = [], [], [], []
    # exportChanges is admin-only on AlgoSec. Prefer this session's own result, then a recent probe of the same
    # server/account; otherwise try it. A real 403/404 switches to the read-only snapshot fallback.
    first_reason = ""
    if source == "algosec" and client is not None:
        first_reason = getattr(client, "export_denied", "") or _export_unavailable_by_probe(
            root, client, float(s.get("probe_max_age_hours") or 24))
    fb = {"reason": first_reason, "logged": False, "lock": threading.Lock()}

    def _fallback(reason):
        with fb["lock"]:
            if not fb["reason"]:
                fb["reason"] = reason
            if client is not None and reason.startswith("HTTP 403"):
                client.export_denied = reason
            if not fb["logged"]:
                fb["logged"] = True
                log(FALLBACK_NOTICE + " (%s)" % fb["reason"][:120])

    def snapshot_pair(dev, p0, p1):
        old_p = _snapshot_before(root, dev["display"], str(p0), inclusive=False)
        new_p = _snapshot_before(root, dev["display"], str(p1), inclusive=True)
        if old_p and new_p and old_p != new_p:
            exact = _snap_tag(old_p) == str(p0 - datetime.timedelta(days=1)) and _snap_tag(new_p) == str(p1)
            return old_p, new_p, "exact" if exact else "period"
        c_old, c_new = _latest_two_snapshots(root, dev["display"])
        if not c_old:
            raise AlgoSecError("no stored snapshots before %s and on/before %s - sync on those days first" % (p0, p1))
        cand = (_snap_tag(c_old), _snap_tag(c_new))
        if not allow_out_of_range:
            raise OutOfRange("no stored snapshots bound the requested period %s..%s; the latest stored pair is %s -> %s "
                             "(outside the requested period) - needs operator confirmation" % (p0, p1, cand[0], cand[1]), cand)
        return c_old, c_new, "out_of_range"

    def one(dev, p0, p1):
        base_name = "%s_-_Changes_Summary_Report_%s_-_%s" % (safe_name(dev["display"]), p0.strftime("%b_%d_%Y"), p1.strftime("%b_%d_%Y"))
        rec = {"device": dev["display"], "tree": dev["tree"], "from": str(p0), "to": str(p1), "method": "", "path": "",
               "rule_changes": "", "note": "", "comparison": "", "compared_from": "", "compared_to": ""}
        use_snapshots = source != "algosec"
        if source == "algosec" and not fb["reason"]:
            try:
                raw, ext = client.export_changes(dev["tree"], _day_ms(p0), _day_ms(p1), tz)
                path = os.path.join(folder, base_name + ext)
                with open(path, "wb") as f:
                    f.write(raw)
                rec.update(method=COMPARISON_LABELS["algosec"], path=path, comparison="algosec", compared_from=str(p0), compared_to=str(p1))
            except NoChangesReported as e:
                # AlgoSec's own answer for the period: no changes. Recorded as 0, no file, nothing to audit.
                rec.update(method=COMPARISON_LABELS["algosec"], comparison="no_changes", compared_from=str(p0), compared_to=str(p1),
                           rule_changes=0, note="AlgoSec: %s" % str(e)[:160], no_changes=True)
                return rec
            except AuthError as e:
                if "HTTP 403" not in str(e):
                    raise
                m_ = re.search(r"HTTP 403 from \S+: (.*)$", str(e), re.S)
                _fallback("HTTP 403 from exportChanges: %s" % clean_error_text(m_.group(1) if m_ else "permission denied", 90))
                use_snapshots = True
            except AlgoSecError as e:
                if "HTTP 400" in str(e) and re.search(r"should be single|leaf", str(e), re.I):
                    # AlgoSec (Bank, 30-Nov-2026): "Device should be single(Only a firewall leaf/hybrid group)"
                    raise AlgoSecError("%s is not a single firewall in AlgoSec (a group / parent entry) - AlgoSec refuses "
                                       "change reports for it. Select its member firewalls instead." % dev["display"])
                if "HTTP 404" not in str(e):
                    raise
                _fallback("exportChanges not available on this server (HTTP 404)")
                use_snapshots = True
        elif source == "algosec":
            _fallback(fb["reason"])
            use_snapshots = True
        if use_snapshots:
            old_p, new_p, kind = snapshot_pair(dev, p0, p1)
            with open(old_p, "r", encoding="utf-8") as f:
                old = json.load(f)
            with open(new_p, "r", encoding="utf-8") as f:
                new = json.load(f)
            diff = diff_snapshots(old, new)
            d_old = datetime.datetime.strptime(old["fetched_at"][:19], "%Y-%m-%d %H:%M:%S")
            d_new = datetime.datetime.strptime(new["fetched_at"][:19], "%Y-%m-%d %H:%M:%S")
            t_old, t_new = _snap_tag(old_p), _snap_tag(new_p)
            if kind == "out_of_range":       # file named by the dates actually compared, never by the requested ones
                ao, an = datetime.datetime.strptime(t_old, "%Y-%m-%d"), datetime.datetime.strptime(t_new, "%Y-%m-%d")
                base_name = "%s_-_Changes_Summary_Report_%s_-_%s" % (safe_name(dev["display"]), ao.strftime("%b_%d_%Y"), an.strftime("%b_%d_%Y"))
            method = "Snapshot compare %s -> %s | %s | requested %s..%s" % (t_old, t_new, COMPARISON_LABELS[kind], p0, p1)
            if source == "algosec":
                method += " | FALLBACK: exportChanges restricted"
            warn = ("WARNING: compared snapshots %s -> %s lie OUTSIDE the requested period %s..%s (operator confirmed)."
                    % (t_old, t_new, p0, p1)) if kind == "out_of_range" else ""
            path = os.path.join(folder, base_name + ".xlsx")
            write_change_report(old, new, diff, path, d_old, d_new, meta={
                "Requested period": "%s to %s" % (p0, p1), "Compared snapshots (dates)": "%s -> %s" % (t_old, t_new),
                "Comparison method": COMPARISON_LABELS[kind] + (" (exportChanges restricted)" if source == "algosec" else ""),
                "Warning": warn or "-"})
            rec.update(method=method, path=path, comparison=kind, compared_from=t_old, compared_to=t_new)
            if warn:
                rec["note"] = warn
        try:
            rep = C.read_report(path)
            rec["rule_changes"] = rep.counts.get("rules", "")
            rec["note"] = "; ".join(x for x in [rec["note"]] + list(rep.warnings[:2]) if x)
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
                if r.get("no_changes"):
                    no_chg.append(r)
                    log("%s %s..%s: no changes (AlgoSec)" % (dev["display"], p0, p1))
                    continue
                files.append(r)
                log("%s %s..%s: %s rule change(s) [%s]" % (dev["display"], p0, p1, r["rule_changes"], r["comparison"]))
            except OutOfRange as e:
                oor.append({"device": dev["display"], "requested": (str(p0), str(p1)), "candidate": e.candidate})
                errors.append([dev["display"], str(p0), str(p1), "Needs confirmation: %s" % str(e)[:260]])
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
    if oor:
        hint = (hint + " " if hint else "") + ("%d firewall/period(s) have no stored snapshots inside the requested period; a comparison "
                                              "of other dates needs your confirmation." % len(oor))
    if any(r["comparison"] == "out_of_range" for r in files):
        hint = (hint + " " if hint else "") + "Some reports compare snapshots OUTSIDE the requested period (marked OUT-OF-RANGE FALLBACK)."
    bk = C.Book()
    ws = bk.sheet("Changes Index")
    C.title_block(ws, "Firewall changes %s to %s" % (a, b), [
        "Source: %s | %d report(s) | %d failed" % ("AlgoSec official Changes Summary" if source == "algosec" else "stored snapshots", len(files), len(errors)),
        "Folder: %s" % folder] + ([hint] if hint else []))
    C.table(ws, 5, ["Firewall", "Requested From", "Requested To", "Compared From", "Compared To", "Comparison", "Rule Changes", "Method",
                    "File", "Note"],
            [[r["device"], r["from"], r["to"], r["compared_from"], r["compared_to"], r["comparison"], r["rule_changes"], r["method"],
              os.path.basename(r["path"]), r["note"]] for r in files + sorted(no_chg, key=lambda x: (x["device"].lower(), x["from"]))]
            or [["(none)", "", "", "", "", "", "", "", "", ""]], [28, 12, 12, 12, 12, 14, 12, 60, 60, 50], center_cols=(2, 3, 4, 5, 7))
    if errors:
        C.table(bk.sheet("Failed"), 1, ["Firewall", "From", "To", "Reason"], errors, [28, 11, 11, 110])
    index = os.path.join(root, "changes_by_date", "Changes_Index_%s_to_%s%s.xlsx" % (a, b, "" if source == "algosec" else "_snapshots"))
    bk.save(index)
    return {"folder": folder, "files": files, "errors": errors, "index": index, "hint": hint, "from": str(a), "to": str(b),
            "fallback": fb["reason"], "out_of_range": oor, "needs_confirmation": bool(oor), "no_changes": no_chg}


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


# Endpoints each inspection queries (all read-only; the POST ones are search / count / simulation queries)
PROBE_ENDPOINT_KEYS = ("devices", "allowed_devices", "rules", "network_objects", "services", "hit_count", "unused", "covered", "permissive",
                       "disabled", "risky", "journal", "reports", "adv_search", "groups", "export_changes")
SCHEMA_ENDPOINT_KEYS = ("devices", "allowed_devices", "rules", "network_objects", "services", "hit_count", "unused", "covered", "risky",
                        "permissive", "groups", "query", "routing")


def mask_names(text, known=()):
    """Device names, user names and IP-derived names out of a text: the known names of the call
    (firewall tree / display name, API user) -> <device> / <user>; IPv4 -> <ipv4>; names built from an IP
    (e.g. 10_1_2_3_vsys1, as AlgoSec names devices) -> <ip-name>."""
    t = str(text or "")
    for k, tag in sorted(((str(k), tag) for k, tag in known if k and len(str(k)) > 2), key=lambda x: -len(x[0])):
        t = re.sub(re.escape(k), tag, t, flags=re.I)
    t = re.sub(r"(?<![\w.])\d{1,3}(?:[._-]\d{1,3}){3}(?:[_-][A-Za-z0-9]+)*", lambda m: "<ipv4>" if re.fullmatch(_IPV4, m.group(0)) else "<ip-name>", t)
    return t


def _probe_err(e, known=()):
    """Error text kept in a probe file: no server address (scheme+host -> <server>), no query values, no device
    or user names (Bank probe 30-Nov-2026 showed both inside AlgoSec's error texts), cleaned."""
    # names first: the long-token secret pattern in clean_error_text can cut a URL path in the middle of a device
    # name and leave a fragment (Bank probe: '***_16_188_70_root'), which would then no longer match
    t = mask_names(re.sub(r"(?i)\bhttps?://[^/\s]+", "<server>", _redact(str(e))), known)
    return mask_names(clean_error_text(t, 240), known)


def run_probe(client, s, base_dir=None, device=None, progress=None):
    log = progress or client.log
    now_ = datetime.datetime.now()
    # no URL, user name, password or session is stored - only non-reversible ids so a later run can tell
    # whether this probe belongs to the same server and account, and when it was taken
    res = {"connector": CONNECTOR_VERSION, "server": "<redacted>", "server_id": fingerprint_id(client.base),
           "account_id": fingerprint_id(client.username), "probed_at": now_.strftime("%Y-%m-%dT%H:%M:%S"),
           "at": now_.strftime("%Y-%m-%d %H:%M"), "checks": {}}
    devs = []
    try:
        devs = client.devices()
    except AlgoSecError as e:
        res["checks"]["devices"] = {"ok": False, "error": _probe_err(e, [(getattr(client, "username", ""), "<user>")])}
    d = device or (devs[0] if devs else None)
    res["device_count"] = len(devs)
    if d is None:
        log("Probe: no device visible; only login was checked.")
    else:
        tree, disp = d["tree"], d["display"]
        pknown = [(tree, "<device>"), (disp, "<device>"), (getattr(client, "username", ""), "<user>")]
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
                res["checks"][key] = {"ok": False, "error": _probe_err(e, pknown)}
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
            res["checks"]["export_changes"] = {"ok": False, "error": _probe_err(e, pknown)}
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
_SENSITIVE_KEY = re.compile(r"(session|token|cookie|password|passwd|passphrase|secret|auth|credential|apikey|api_key|private|"
                            r"(^|_)key$|Key$)", re.I)
_IPV4 = r"(?:\d{1,3}\.){3}\d{1,3}"
# A key is kept only if it looks like an API field name: camelCase / snake_case letters (digits only inside, e.g.
# 'ipv4Address'), not ending in a digit, <= 40 chars. Everything else (object / host / firewall / user names, IPs,
# ids, FQDNs, e-mail, MAC ...) used as a dictionary key is replaced by '<dynamic-key>'.
_FIELD_KEY = re.compile(r"^[a-z][a-zA-Z0-9]{0,39}$|^[a-z][a-z0-9]*(_[a-z][a-z0-9]*){1,6}$")
KNOWN_UPPER_FIELDS = frozenset(["SessionID", "IPAddress", "ID", "URL"])   # documented AlgoSec/REST field names that start upper-case
MAP_MIN_KEYS = 8                                                           # dicts with >= this many keys, mostly non-field -> a map


def count_bucket(n):
    """Exact sizes can describe the Bank's environment (rule / device counts) - only a coarse range is kept."""
    try:
        n = int(n)
    except (TypeError, ValueError):
        return "unknown"
    for lim, lab in ((0, "0"), (1, "1"), (10, "2-10"), (100, "11-100"), (1000, "101-1000"), (10000, "1001-10000")):
        if n <= lim:
            return lab
    return ">10000"


def _mask_str(key, v):
    """Never return the value - only a type tag (tags carry no part of the value)."""
    t = v.strip()
    if _SENSITIVE_KEY.search(str(key or "")):
        return "<redacted>"
    if not t:
        return "<empty>"
    if re.fullmatch(_IPV4, t):
        return "<ipv4>"
    if re.fullmatch(_IPV4 + r"/\d{1,2}", t):
        return "<ipv4-cidr>"
    if re.fullmatch(_IPV4 + r"\s*-\s*" + _IPV4, t):
        return "<ipv4-range>"
    if ":" in t and re.fullmatch(r"[0-9a-fA-F:]+(/\d{1,3})?", t) and t.count(":") >= 2 and not re.fullmatch(r"([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", t):
        return "<ipv6>"
    if re.fullmatch(r"([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}|[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}", t):
        return "<mac>"
    if re.fullmatch(r"[^@\s]+@[^@\s]+\.[A-Za-z]{2,}", t):
        return "<email>"
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}([ T]\d{2}:\d{2}(:\d{2})?(\.\d+)?Z?)?", t) or re.fullmatch(r"[A-Z][a-z]{2}-\d{2}-\d{4}( \d{2}:\d{2})?", t):
        return "<datetime>"
    if re.fullmatch(r"\d{12,13}", t):
        return "<epoch-ms>"
    if re.fullmatch(r"-?\d+", t):
        return "<int-string>"
    if re.fullmatch(r"(tcp|udp|icmp|any)(/[\d*\-]+)?(/\*)?", t, re.I):
        return "<service-def>"
    if re.match(r"^[a-z][a-z0-9+.-]*://", t, re.I) or t.startswith("/"):
        return "<url>"
    if re.fullmatch(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*", t) or re.fullmatch(r"[A-Za-z0-9+/=_-]{32,}", t):
        return "<token>"
    if re.fullmatch(r"(?=.*\.)[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63})+", t) and re.search(r"[A-Za-z]", t):
        return "<fqdn>"
    n = len(t)
    return "<str short>" if n <= 12 else ("<str medium>" if n <= 64 else "<str long>")


def _key_is_field(k):
    ks = str(k)
    return ks in KNOWN_UPPER_FIELDS or (bool(_FIELD_KEY.match(ks)) and (not ks[-1].isdigit() or bool(re.search(r"(?i)ipv[46]$", ks))))


def _mask_key(k):
    ks = str(k)
    return ks if _key_is_field(ks) else "<dynamic-key>"


def sanitized_schema(v, key=None, depth=0, max_items=5):
    """JSON value -> structure with API field names and types; every value, every dynamic key and every exact
    size is masked. Sub-trees under credential-like keys are not described at all."""
    if depth > 12:
        return {"type": "…"}
    if key is not None and _SENSITIVE_KEY.search(str(key)) and isinstance(v, (dict, list)):
        return {"type": "redacted"}
    if isinstance(v, dict):
        keys = list(v.keys())
        dyn = [k for k in keys if not _key_is_field(k)]
        as_map = len(keys) >= MAP_MIN_KEYS and len(dyn) * 2 >= len(keys)
        out, dyn_items = {}, []
        for k, x in v.items():
            if as_map or not _key_is_field(k):
                if len(dyn_items) < max_items:
                    dyn_items.append(sanitized_schema(x, None, depth + 1, max_items))
                continue
            out[str(k)] = sanitized_schema(x, k, depth + 1, max_items)
        if dyn_items or (as_map and keys):
            out["<dynamic-key>"] = dict(_merge_schemas(dyn_items) if dyn_items else {"type": "unknown"},
                                         dynamic_key_count=count_bucket(len(keys) if as_map else len(dyn)))
        return {"type": "map" if as_map else "object", "keys": out}
    if isinstance(v, list):
        items = [sanitized_schema(x, key, depth + 1, max_items) for x in v[:max_items]]
        merged = _merge_schemas(items) if items else {"type": "unknown (empty list)"}
        return {"type": "array", "length": count_bucket(len(v)), "items": merged}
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
        elif it.get("type") in ("object", "map"):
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
                sub = dict(("%s.%s" % (_mask_key(k), kk), t) for kk, t in _pagination_of(v).items())
                found.update(sub)
        return found
    return {}


PAGINATION_COUNT_KEYS = ("totalElements", "totalPages", "currPageElements", "numberOfElements", "size", "pageSize")


def _pagination_ranges(obj, prefix=""):
    """Paging counts as coarse ranges (count_bucket) - tells '0 elements' apart from 'list key missing'."""
    out = {}
    if isinstance(obj, dict):
        for k in PAGINATION_COUNT_KEYS:
            if k in obj and not isinstance(obj[k], bool) and _int_or_none(obj[k]) is not None:
                out[prefix + k] = count_bucket(obj[k])
        for k, v in obj.items():
            if isinstance(v, dict):
                out.update(_pagination_ranges(v, "%s%s." % (prefix, _mask_key(k))))
    return out


_ERR_KEEP = {"HTTP", "JSON", "API", "ID", "GET", "POST", "URL", "XML", "SQL", "NULL"}


def masked_error_message(text, known=()):
    """Server error reason with every value masked, for the schema dump: keeps the wording AlgoSec uses
    (e.g. 'Unrecognized field', 'is mandatory', a field name) so a 400 can be diagnosed outside the Bank,
    but replaces addresses, URLs, quoted text, numbers, names with dots/digits/underscores/hyphens,
    upper-case words and the device / user names of the call."""
    t = clean_error_text(_redact(str(text or "")), 400)
    m = re.match(r"^\s*HTTP \d{3} from (?:[A-Z]+ )?\S+?(?::\s+(.*))?$", t, re.S)
    if m:
        t = (m.group(1) or "").strip()
        if not t:   # Bank dump 30-Nov-2026: AlgoSec sent no reason text, only the status (the URL was kept by mistake)
            return "(no reason text from AlgoSec)"
    for k in sorted((x for x in known if x and len(str(x)) > 1), key=lambda x: -len(str(x))):
        t = t.replace(str(k), "<name>")
    t = re.sub(r"(?i)\bhttps?://\S+", "<url>", t)
    t = re.sub(r"[^@\s]+@[^@\s]+", "<email>", t)
    # quoted text: kept only when it is a camelCase field name (e.g. "includeDevicesPaths"), otherwise masked
    t = re.sub(r"\"[^\"]*\"|'[^']*'", lambda m: m.group(0) if re.fullmatch(r"[a-z][a-z]+(?:[A-Z][a-z]+)+", m.group(0)[1:-1])
               else "\"<value>\"", t)
    t = re.sub(r"\b[\w.:/\-]*\d[\w.:/\-]*\b", "<value>", t)  # anything containing a digit (ips, ids, counts, versions)
    t = re.sub(r"\b\w+[._\-]\w[\w.\-]*\b", "<value>", t)      # dotted / underscored / hyphenated names
    t = re.sub(r"\b[A-Z]{3,}\b", lambda m: m.group(0) if m.group(0) in _ERR_KEEP else "<value>", t)
    return t[:200]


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
        # evidence only (Bank dumps 30-Nov-2026: 0 objects with the display name): the same call with the tree name
        ("network_objects", {}, {"entity": tree, "entityType": "device", "size": 5, "page": 1}, None, "network_objects_by_tree"),
        ("services", {}, {"entity": disp, "entityType": "FIREWALL", "page": 0, "size": 5}, None),
        ("hit_count", {}, None, {"deviceTreeName": tree, "latestReport": True, "pageSize": 5, "page": 0}),
        ("unused", {"device": tree}, {"pageNumber": 0, "pageSize": 5}, None),
        ("covered", {"device": tree}, {"pageNumber": 0, "pageSize": 5}, None),
        ("risky", {}, {"entity": disp, "entityType": "FIREWALL", "responseType": "json"}, None),
        ("permissive", {"device": tree}, {"pageNumber": 0, "pageSize": 5, "includeAllRuleInfo": "true"}, None),
        ("groups", {}, None, None),
        # traffic simulation: AlgoSec's documented example form first, then the minimal documented form
        # (mandatory fields only, flags as URL parameters) - the two forms traffic_query() may use
        ("query", {}, {"resolveFqdn": "false"}, query_body(["10.0.0.1"], ["10.0.0.2"], ["tcp/443"])),
        ("query", {}, {"resolveFqdn": "false", "includeRulesZones": "true", "includeDevicesPaths": "true"},
         dict((k, v) for k, v in query_body(["10.0.0.1"], ["10.0.0.2"], ["tcp/443"]).items() if k in ("queryInput", "queryTarget")),
         "query_minimal"),
        ("routing", {}, None, {"source": "10.0.0.1", "destination": "10.0.0.2"}),
    ]
    known = [tree, disp, getattr(client, "username", "") or "", (d or {}).get("ip", "") if d else ""]
    out = {"schema_version": SCHEMA_VERSION, "connector": CONNECTOR_VERSION, "source": source_label,
           "generated_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "server": "<redacted>",
           "device_used": "<redacted>", "device_count": count_bucket(len(devs)),
           "redaction": "No values are exported. Strings -> type tags (<ipv4>, <fqdn>, <email>, <str short> ...), numbers -> type, "
                        "dynamic dictionary keys (object/host/firewall/user names, ids) -> <dynamic-key>, credential sub-trees -> redacted, "
                        "list lengths / counts / sizes -> ranges. Documented API field names, nesting and paging fields are kept. "
                        "Error reasons (error_message_masked) keep only AlgoSec's wording and field names: every address, number, "
                        "quoted value, dotted/underscored/hyphenated name, upper-case word and the device / user names are masked.",
           "endpoints": {}}
    for call in calls:
        key, pv, q, body = call[:4]
        name = call[4] if len(call) > 4 else key
        method, path = client.endpoints.get(key, ("?", "?"))
        rec = {"method": method, "path_template": path if str(path).startswith("/") else "<custom endpoint>"}
        if key == "query":
            rec["request_form"] = "body keys: %s; URL parameters: %s" % (", ".join(sorted(body or {})), ", ".join(sorted(q or {})))
        try:
            st_, ct_, raw_, _u = client._raw(key, pv or None, q, body=body, _relogin=True)
            rec.update(http_status=st_, content_type=(ct_ or "").split(";")[0][:60], bytes=count_bucket(len(raw_)))
            try:
                obj = json.loads(raw_.decode("utf-8", "replace")) if raw_ else None
                rec["top_level"] = "array" if isinstance(obj, list) else ("object" if isinstance(obj, dict) else type(obj).__name__)
                rec["top_level_keys"] = sorted(set(_mask_key(k) for k in obj.keys())) if isinstance(obj, dict) else []
                rec["pagination"] = _pagination_of(obj)
                pr = _pagination_ranges(obj)
                if pr:
                    rec["pagination_ranges"] = pr
                rec["schema"] = sanitized_schema(obj)
                if key == "routing" and isinstance(obj, dict) and isinstance(obj.get("message"), str) and not obj.get("paths"):
                    rec["message_masked"] = masked_error_message(obj["message"], known)
            except ValueError:
                rec["top_level"] = "non-JSON"
            rec["ok"] = True
        except AlgoSecError as e:
            m = re.search(r"HTTP (\d{3})", str(e))
            rec.update(ok=False, http_status=int(m.group(1)) if m else None, error_class=type(e).__name__,
                       error=("HTTP %s" % m.group(1)) if m else "no HTTP answer (timeout / connection / TLS)")
            if m and m.group(1) not in ("401",):
                rec["error_message_masked"] = masked_error_message(str(e), known)
        out["endpoints"][name] = rec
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

    # --- schema dump leakage fixtures (synthetic values only) ---
    leak = {
        "devices": [{"name": "fw-dc-core-01.bank.example", "displayName": "DC-CORE-FW-01", "hostName": "core01.int.example",
                     "ip": "10.20.30.40", "ipv6": "2001:db8:abcd::17", "range": "10.1.0.0 - 10.1.255.255", "net": "192.0.2.0/24",
                     "owner": "jane.doe@bank.example", "user": "svc_algosec_ro", "mac": "00:1A:2B:3C:4D:5E",
                     "url": "https://algosec.int.example/afa/api/v1/devices?session=abc", "sessionId": "SESS-123456",
                     "token": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.sig", "password": "Sup3rS3cret!", "credentials": {"user": "u1", "pass": "p1"},
                     "apiKey": "AKIAEXAMPLEKEY1234567890", "comment": "Approved by John Smith for the payments VIP"}],
        "objects": dict(("GRP_PAYMENT_SRV_%02d" % i, ["10.9.%d.10" % i]) for i in range(12)),
        "byHost": {"fw-dc-core-01": {"rules": 12}, "10.20.30.40": {"rules": 3}, "DC_CORE_FW": {"rules": 1}},
        "SessionID": "abc123", "totalElements": 65000, "totalPages": 65}
    lsch = sanitized_schema(leak)
    ltxt = json.dumps(lsch)
    secrets = ["fw-dc-core-01", "bank.example", "DC-CORE-FW-01", "core01", "10.20.30.40", "2001:db8", "10.1.0.0", "192.0.2.0",
               "jane.doe", "svc_algosec_ro", "00:1A:2B", "algosec.int", "SESS-123456", "eyJhbGci", "Sup3rS3cret", "u1", "p1",
               "AKIAEXAMPLE", "John Smith", "GRP_PAYMENT", "10.9.", "DC_CORE_FW", "abc123", "65000"]
    check("schema: no firewall/host/FQDN/IPv4/IPv6/range/e-mail/user/MAC/object name/URL/session/token/password/key/comment leaks",
          not [x for x in secrets if x in ltxt], [x for x in secrets if x in ltxt])
    dkeys = lsch["keys"]["devices"]["items"]["keys"]
    check("schema: documented field names kept with their types", all(k in dkeys for k in ("name", "displayName", "hostName", "ip", "ipv6",
                                                                                         "owner", "mac", "url", "comment"))
          and "SessionID" in lsch["keys"] and "totalPages" in lsch["keys"])
    check("schema: value tags detected (fqdn, ipv4, ipv6, range, cidr, email, mac, url, token)",
          all(t in ltxt for t in ("<fqdn>", "<ipv4>", "<ipv6>", "<ipv4-range>", "<ipv4-cidr>", "<email>", "<mac>", "<url>", "<redacted>")), ltxt[:400])
    check("schema: credential sub-trees not described", dkeys["credentials"] == {"type": "redacted"})
    check("schema: dynamic dictionary keys (object / host / firewall names, IPs) masked; maps detected",
          lsch["keys"]["objects"]["type"] == "map" and list(lsch["keys"]["objects"]["keys"]) == ["<dynamic-key>"]
          and set(lsch["keys"]["byHost"]["keys"]) == {"<dynamic-key>"})
    check("schema: exact sizes replaced by ranges", lsch["keys"]["devices"]["length"] == "1" and count_bucket(65000) == ">10000"
          and count_bucket(5000) == "1001-10000")
    lsch2 = sanitized_schema(dict(leak, devices=[dict(leak["devices"][0], name="other-fw.example", ip="172.16.0.1")]))
    check("schema diff still works after masking: same structure -> no differences", compare_schema_dumps(
        {"endpoints": {"x": {"http_status": 200, "pagination": {}, "schema": lsch}}},
        {"endpoints": {"x": {"http_status": 200, "pagination": {}, "schema": lsch2}}}) == [])

    # --- error / log leakage fixtures ---
    leaks = {
        "json body": b'{"status":false,"message":"Access denied for user","trace":"java.lang.Exception at x.y(Z.java:1)",'
                     b'"headers":{"Authorization":"Bearer abc.def.ghi"},"debug":{"session":"S1"}}',
        "bearer": "Request failed: Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.c2lnbmF0dXJl",
        "basic": "proxy said Proxy-Authorization: Basic dXNlcjpwYXNzd29yZA==",
        "cookie": "Set-Cookie: JSESSIONID=ABCDEF0123456789; HttpOnly",
        "session in url": "HTTP 500 from https://algosec.int.example/fa/server/x?session=S3CR3TSESSION&entity=DC-FW",
        "user:pass url": "Cannot reach https://svc_user:P%40ssw0rd@algosec.int.example/afa",
        "user/pass pair": "login username=svc_algosec password=Winter2026! rejected",
        "encoded": "token blob " + "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9w" * 2,
        "api key": "api_key=AKIA1234567890ABCD failed",
    }
    bad = ["eyJhbGci", "dXNlcjpw", "ABCDEF0123456789", "S3CR3TSESSION", "DC-FW", "P%40ssw0rd", "svc_user", "Winter2026",
           "svc_algosec", "QUJDREVG", "AKIA1234", "abc.def.ghi", "Z.java", "S1\""]
    for name, raw_ in leaks.items():
        ce_ = clean_error_text(raw_)
        rs_ = redact_secrets(raw_ if isinstance(raw_, str) else raw_.decode())
        check("error/log redaction (%s): nothing sensitive in the dialog text or the log text" % name,
              not [x for x in bad if x in ce_] and not [x for x in bad if x in rs_ and name != "json body"], (ce_, rs_[:160]))
    check("error text keeps the useful part (JSON message, host for troubleshooting)",
          clean_error_text(leaks["json body"]) == "Access denied for user" and "algosec.int.example" in clean_error_text(leaks["session in url"]))
    check("URL redaction keeps parameter names, masks values", _redact("https://h/p?session=1&entity=FW") == "https://h/p?session=***&entity=***")

    # --- rule pagination: every structure, never an incomplete rulebase reported as complete ---
    class _Pg(AlgoSecClient):
        def __init__(self, total=2500, size=1000, style="page", first=0, fault=None, echo="pageNumber", totals=True, param="pageNumber"):
            AlgoSecClient.__init__(self, "http://127.0.0.1:1")
            self.total, self.size, self.style, self.first, self.fault = total, size, style, first, fault
            self.echo, self.totals, self.param, self.calls_q = echo, totals, param, []

        def _request(self, key, path_vars=None, query=None, body=None, form=None, _relogin=True):
            q = dict(query or {})
            self.calls_q.append(q)
            if self.fault == "string":
                return "unexpected"
            if self.fault == "nokeys":
                return {"status": True, "data": 1}
            if self.style == "page":
                p = int(q.get(self.param, self.first))
                idx = p - self.first
                if self.fault == "repeat" and idx == 1:
                    idx = 0
                if self.fault == "ignore":
                    idx, p = 0, self.first
                lo = idx * self.size
                ids = list(range(lo, min(lo + self.size, self.total)))
                if self.fault == "missing" and idx == 1:
                    ids = []
                if self.fault == "dup" and idx == 1:
                    ids = [ids[0] - 1] + ids[1:]
                resp = {"totalPages": (self.total + self.size - 1) // self.size, "content": [{"name": "t", "rules": [
                    {"ruleId": "R%d" % i, "ruleNum": str(i + 1)} for i in ids]}]}
                if self.echo:
                    resp[self.echo] = p
                if self.totals:
                    resp["totalElements"] = self.total + (100 if self.fault == "wrongtotal" else 0)
                resp["pageSize"] = self.size
                return resp
            off = int(q.get("offset", 0))
            return {"offset": off, "count": self.size, "total": self.total,
                    "rules": [{"ruleId": "R%d" % i} for i in range(off, min(off + self.size, self.total))]}

    def pg_try(**kw):
        cfg_ = kw.pop("cfg", None)
        c_ = _Pg(**kw)
        if cfg_:
            c_.rules_paging = cfg_
        try:
            r_ = c_.rules("FW")
            return ("ok", r_, c_.last_rules_info, c_.calls_q)
        except AlgoSecError as e:
            return ("err", str(e), None, c_.calls_q)
    r = pg_try()
    check("paging: zero-based pages, order kept, verified", r[0] == "ok" and len(r[1]) == 2500 and r[1][0]["ruleId"] == "R0"
          and r[1][-1]["ruleId"] == "R2499" and r[2]["verified"] and [q.get("pageNumber") for q in r[3]] == [None, 1, 2], r[2])
    r = pg_try(first=1)
    check("paging: one-based pages (server says page 1 first)", r[0] == "ok" and len(r[1]) == 2500 and [q.get("pageNumber") for q in r[3]] == [None, 2, 3])
    r = pg_try(style="offset")
    check("paging: offset-based", r[0] == "ok" and len(r[1]) == 2500 and r[2]["verified"])
    r = pg_try(fault="missing")
    check("paging: missing (empty) page detected", r[0] == "err" and "empty" in r[1], r[1])
    r = pg_try(fault="repeat")
    check("paging: repeated page detected", r[0] == "err" and "repeated" in r[1], r[1])
    r = pg_try(fault="ignore", echo=None, cfg={"page_param": "pageNumber", "first_page": 0})
    check("paging: server ignoring the page parameter detected (repeated page)", r[0] == "err" and "repeated" in r[1], r[1])
    r = pg_try(fault="dup")
    check("paging: duplicate rule ids across pages detected", r[0] == "err" and "duplicate" in r[1], r[1])
    r = pg_try(fault="wrongtotal")
    check("paging: incorrect total count detected", r[0] == "err" and "incomplete" in r[1], r[1])
    r = pg_try(totals=False)
    check("paging: no total -> all pages read but NOT claimed verified", r[0] == "ok" and len(r[1]) == 2500 and not r[2]["verified"]
          and "not verifiable" in r[2]["status"], r[2])
    r = pg_try(echo=None)
    check("paging: request parameter unknown (not echoed, not configured) -> stop, no guessing", r[0] == "err" and "does not guess" in r[1], r[1])
    r = pg_try(echo=None, param="pg", cfg={"page_param": "pg", "first_page": 1}, first=1)
    check("paging: configured parameter names used", r[0] == "ok" and len(r[1]) == 2500 and [q.get("pg") for q in r[3]] == [None, 2, 3])
    r = pg_try(cfg={"mode": "off"})
    check("paging switched off but server has more pages -> error, not a partial rulebase", r[0] == "err" and "switched off" in r[1], r[1])
    r = pg_try(fault="string")
    check("paging: non-JSON-object answer rejected", r[0] == "err" and "unexpected" in r[1])
    r = pg_try(fault="nokeys")
    check("paging: answer without rules/content rejected", r[0] == "err" and "unexpected" in r[1])
    one = _Pg(total=3)
    one._request = lambda *a, **k: [{"name": "t", "rules": [{"ruleId": "a"}, {"ruleId": "b"}]}]
    check("unpaged list without total: returned, completeness marked NOT verifiable", len(one.rules("FW")) == 2
          and not one.last_rules_info["verified"] and "not verifiable" in one.last_rules_info["status"])

    srv, st = _mock_server()
    tmp = tempfile.mkdtemp(prefix="fwaudit_algosec_test_")
    _cat_prev = getattr(core(), "SERVICE_CATALOG_DIR", None)
    core().SERVICE_CATALOG_DIR = tmp          # learned object definitions of test runs stay in the temp folder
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
            # Offline vs Online consistency: the same change report through the OFFLINE Run Audit entry point (run_audit on
            # the change-report folder + RFC folder) gives exactly the verdicts and WHY of the ONLINE run above
            ctx_off, _o = C.run_audit([os.path.dirname(res["change_report"])], os.path.join(tmp, "rfc"), os.path.join(tmp, "aud_offline"),
                                      C.load_config(), record_job=False)
            vd_off = dict(("%s|%s" % (r.name, r.change_type), ctx_off.verdicts[r.uid].status) for r in ctx_off.rules)
            why_off = sorted("|".join("%s %s %s" % st for st in C.explain_verdict(r, ctx_off.verdicts[r.uid])) for r in ctx_off.rules)
            ctx_on, _o2 = C.run_audit([out2["dirs"]["changes"]], os.path.join(tmp, "rfc"), os.path.join(tmp, "aud_online2"),
                                      C.load_config(), record_job=False)
            why_on = sorted("|".join("%s %s %s" % st for st in C.explain_verdict(r, ctx_on.verdicts[r.uid])) for r in ctx_on.rules)
            check("Offline and Online Run Audit consistent: same change report -> identical verdicts and identical WHY evidence "
                  "(one shared PIR engine)", vd_off == vd and why_off == why_on, (vd_off, vd))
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
        # stored snapshots exist for 2026-11-26 and 2026-11-27 only
        ex3 = extract_changes(cl, s, devs, "2026-11-27", "2026-11-27", source="algosec")
        f3 = (ex3["files"] or [{}])[0]
        check("non-admin (403): automatic fallback to snapshot diff with a clear notice", ex3["files"] and not ex3["errors"]
              and ex3["fallback"].startswith("HTTP 403") and FALLBACK_NOTICE in ex3["hint"]
              and "FALLBACK" in f3.get("method", "") and "http://" not in ex3["fallback"], ex3)
        check("fallback for the requested day uses EXACT-date snapshots (2026-11-26 -> 2026-11-27) and says so",
              f3.get("comparison") == "exact" and (f3.get("compared_from"), f3.get("compared_to")) == ("2026-11-26", "2026-11-27")
              and "EXACT DATES" in f3.get("method", ""), f3)
        ex3b = extract_changes(cl, s, devs, "2026-11-25", "2026-11-25", source="algosec")
        check("requested period without stored snapshots: NO silent substitution - nothing written, candidate dates offered",
              not ex3b["files"] and ex3b["needs_confirmation"] and ex3b["out_of_range"][0]["candidate"] == ("2026-11-26", "2026-11-27")
              and "Needs confirmation" in ex3b["errors"][0][3], ex3b)
        ex3c = extract_changes(cl, s, devs, "2026-11-25", "2026-11-25", source="algosec", allow_out_of_range=True)
        f3c = (ex3c["files"] or [{}])[0]
        gen = C.XlsxBook(f3c["path"]).rows("GENERAL") if f3c.get("path") else []
        gtxt = " ".join(C.clean(c) for r in gen for c in r)
        check("operator-confirmed out-of-range comparison is labelled, named by the real dates, warns in the report",
              f3c.get("comparison") == "out_of_range" and "OUT-OF-RANGE FALLBACK" in f3c.get("method", "")
              and "Nov_26_2026_-_Nov_27_2026" in os.path.basename(f3c.get("path", "")) and "OUTSIDE the requested period" in gtxt
              and "2026-11-25 to 2026-11-25" in gtxt and "OUT-OF-RANGE" in ex3c["hint"], (f3c, gtxt[:300]))
        idx = C.XlsxBook(ex3c["index"]).rows("Changes Index")
        check("changes index shows requested vs compared dates and the method", any("Compared From" in C.clean(c) for r in idx for c in r)
              and any(C.clean(c) == "out_of_range" for r in idx for c in r))
        os.makedirs(os.path.join(tmp, "no_rfc"), exist_ok=True)
        ctx_o, outs_o = C.run_audit([ex3c["folder"]], os.path.join(tmp, "no_rfc"), os.path.join(tmp, "aud_oor"), C.load_config(), record_job=False)
        check("PIR audit still reads the change report with the extra GENERAL rows", len(ctx_o.rules) == 3, len(ctx_o.rules))
        # --- probe freshness: only a recent probe of the SAME server+account may skip exportChanges ---
        root_ = _data_root(s)
        st["export_mode"] = "file"
        cl2 = client_from_settings(s, allow_http=True)
        cl2.login("api_ro", "s3cret")
        logins_before += 1                      # this deliberate sign-in is not a re-login

        def probe(name, **kw):
            d = {"server_id": fingerprint_id(cl2.base), "account_id": fingerprint_id("api_ro"),
                 "probed_at": datetime.datetime.now().strftime("%Y-%m-%dT%H:%M:%S"),
                 "checks": {"export_changes": {"ok": False, "error": "HTTP 403 from <url>: Non-admin user"}}}
            d.update(kw)
            p = os.path.join(root_, "algosec_api_probe_%s.json" % name)
            with open(p, "w", encoding="utf-8") as f:
                f.write(d if isinstance(d, str) else json.dumps(d))
            return p

        def calls_for(**kw):
            n0 = len(st["export_calls"])
            r_ = extract_changes(cl2, s, devs, "2026-11-27", "2026-11-27", source="algosec")
            return len(st["export_calls"]) - n0, r_
        pf = probe("20991231_000001")
        n, r_ = calls_for()
        check("fresh probe, same server+account, 403 -> exportChanges not called, snapshot fallback", n == 0 and r_["fallback"].startswith("API probe")
              and r_["files"], (n, r_["fallback"]))
        os.remove(pf)
        pf = probe("20991231_000002", probed_at=(datetime.datetime.now() - datetime.timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%S"))
        n, r_ = calls_for()
        check("stale probe (3 days) ignored -> exportChanges tried in the new session", n == 1 and not r_["fallback"], (n, r_["fallback"]))
        os.remove(pf)
        pf = probe("20991231_000003", server_id=fingerprint_id("https://other-algosec.example"))
        n, r_ = calls_for()
        check("probe of a different server ignored -> exportChanges tried", n == 1 and not r_["fallback"], n)
        os.remove(pf)
        pf = probe("20991231_000004", account_id=fingerprint_id("someone-else"))
        n, r_ = calls_for()
        check("probe of a different account ignored -> exportChanges tried", n == 1, n)
        os.remove(pf)
        pf = os.path.join(root_, "algosec_api_probe_20991231_000005.json")
        with open(pf, "w", encoding="utf-8") as f:
            f.write("{ not json")
        p2 = probe("20991231_000006", probed_at="")
        n, r_ = calls_for()
        check("malformed / legacy probe files ignored -> exportChanges tried", n == 1, n)
        os.remove(pf)
        os.remove(p2)
        st["export_mode"] = "forbidden"
        n1, r1 = calls_for()
        n2, r2 = calls_for()
        check("403 in THIS session: first call tries, later calls reuse the session result (no repeated 403s)",
              n1 == 1 and n2 == 0 and r1["fallback"].startswith("HTTP 403") and r2["fallback"].startswith("HTTP 403"), (n1, n2))
        pdata = json.load(open(run_probe(cl2, s)["path"], encoding="utf-8"))
        ptxt = json.dumps(pdata)
        check("probe file stores ids + time, not the server URL, user name, password or session", "127.0.0.1" not in ptxt and "api_ro" not in ptxt
              and "s3cret" not in ptxt and (cl2.session_id or "x") not in ptxt and pdata.get("server_id") == fingerprint_id(cl2.base)
              and pdata.get("probed_at"), [k for k in pdata])
        for p_ in glob.glob(os.path.join(root_, "algosec_api_probe_*.json")):
            os.remove(p_)
        cl2.logout()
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
        # The Bank's AlgoSec answered HTTP 400 to the earlier form (empty queryTarget, flags as URL parameters).
        # Now: AlgoSec's documented example - mandatory queryTarget, rule zones / device paths requested in the body.
        check("traffic query: documented body (queryInput list, queryTarget ALL_FIREWALLS, zones/paths flags in body, resolveFqdn in URL)",
              sent[1]["queryInput"][0]["source"] == ["10.1.1.5"] and sent[1]["queryInput"][0]["service"] == ["tcp/443"]
              and sent[1]["queryTarget"] == "ALL_FIREWALLS" and sent[1].get("includeRulesZones") is True
              and sent[1].get("includeDevicesPaths") is True and sent[0].get("resolveFqdn") == "false"
              and tq["request_form"].startswith("documented example"), sent)
        st["query_strict_body"] = True
        n_q = len(st["traffic_queries"])
        tq_b = traffic_query(cl, s, "10.1.1.5", "10.2.1.10", "tcp/443", target="fw1_tree")
        qs = st["traffic_queries"][n_q:]
        check("traffic query: HTTP 400 on the body flags -> one retry with only the mandatory fields, flags as URL parameters",
              len(qs) == 2 and "includeDevicesPaths" not in qs[1][1] and qs[1][1]["queryTarget"] == "fw1_tree"
              and qs[1][0].get("includeDevicesPaths") == "true" and tq_b["request_form"].startswith("minimal")
              and tq_b["query"]["queryResult"][0]["finalResult"] == "Allowed", (qs, tq_b.get("request_form")))
        st["query_strict_body"] = False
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
        core().SERVICE_CATALOG_DIR = _cat_prev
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
    sd = sub.add_parser("schema-diff", help="compare two schema dumps (e.g. REAL vs SIMULATED); offline, no connection")
    sd.add_argument("dump_a", help="first schema dump (A), e.g. AlgoSec_Schema_Dump_REAL_<time>.json")
    sd.add_argument("dump_b", help="second schema dump (B), e.g. docs\\AlgoSec_Schema_Dump_SIMULATED_reference.json")
    sd.add_argument("--out", help="also write the differences to this text file")
    a = p.parse_args(argv)
    if a.cmd == "selftest":
        ok, lines = run_selftest()
        print("\n".join(lines))
        return 0 if ok else 1
    if a.cmd == "schema-diff":
        try:
            diffs = compare_schema_dumps(a.dump_a, a.dump_b)
        except (OSError, ValueError) as e:
            print("ERROR: cannot read schema dump: %s" % clean_error_text(str(e), 200))
            return 2
        lines = ["Schema differences  A = %s  |  B = %s" % (os.path.basename(a.dump_a), os.path.basename(a.dump_b))]
        lines += ["  %-48s %-22s %s" % (pth, what, det) for pth, what, det in diffs]
        lines.append("%d difference(s)." % len(diffs))
        print("\n".join(lines))
        if a.out:
            with open(a.out, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
            print("Written: %s" % a.out)
        return 0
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
            for d in cl.excluded_devices:
                print("  EXCLUDED %-31s %-18s %s" % (d["display"], d["brand"], d["kind_reason"]))
            print("%d firewall(s), %d non-firewall / group entr(ies) excluded. Connection OK." % (len(devs), len(cl.excluded_devices)))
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
