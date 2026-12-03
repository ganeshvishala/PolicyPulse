#!/usr/bin/env python3
"""PolicyPulse - bank network readiness test (READ-ONLY).

Run this on the bank laptop, inside the bank network, from the PolicyPulse folder:

    python tools\\bank_network_test.py
    python tools\\bank_network_test.py --firewall <one firewall name> --smax-rfc <9 digits> --bmc-ticket <CRQ...>
    python tools\\bank_network_test.py --full --firewall <one firewall name> --ip <one IP>

What it does
  1. Local checks      Python version, Tk, write access, engine selftest + QA, ITSM unit tests (no network).
  2. Network checks    DNS, TCP and TLS (certificate verified with your CA file) to the AlgoSec, SMAX and
                       BMC servers that are already in your settings.
  3. AlgoSec           sign in, list firewalls, API probe (19 endpoints), sanitized schema dump, compare it
                       with the simulator, sign out. --full adds: daily sync, optimisation, change report,
                       rule tightening and (with --ip) IP search, on ONE firewall only.
  4. SMAX / BMC        login + logout test; with a ticket number: field discovery and one sheet download.

Safety
  * READ-ONLY. Only GET calls and the normal login/logout. Nothing is changed on any firewall, in AlgoSec,
    FireFlow, SMAX or BMC. Rule-tightening DRAFTS (with --full) are written to a local file, never submitted.
  * Passwords: Windows Credential Manager (PolicyPulse/AlgoSec, PolicyPulse/SMAX, PolicyPulse/BMC) or a hidden
    prompt. Never printed, logged or written anywhere.
  * Server addresses, user names, tenant ID, firewall names, IP addresses, ticket numbers and e-mails are
    REPLACED in the report (<algosec-server>, <user>, <fw-1>, <ipv4>, <ticket-1>, ...). The report
    PolicyPulse_Bank_Test_<time>.md is the only file meant to be shared.
  * Everything else it writes (AlgoSec data, probe/schema files, downloaded sheets, discovered fields) stays in
    bank_test_results\\local_only_DO_NOT_SHARE on this laptop. Check the report before you share it.

Settings it reads (nothing is edited):
  AlgoSec   the desktop app's saved connection settings (policypulse config: algosec.base_url, username, ca_file)
  SMAX/BMC  itsm\\my_config.yaml (or --itsm-config)
Try it first without the bank network (built-in simulators, SIMULATED data, no network):
    python tools\bank_network_test.py --simulate --full --smax-rfc 253454567 --bmc-ticket CRQ000000008837
Exit code: 0 all passed, 1 something failed, 2 cannot start.
"""
from __future__ import annotations

import argparse
import datetime as dt
import getpass
import glob
import json
import os
import platform
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import traceback
import urllib.parse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)          # root policypulse.py; the ITSM package is imported as itsm.policypulse
PY = sys.executable

RESULTS = []          # (area, check, status, detail, seconds)
KNOWN = []            # (secret text, placeholder) - replaced in every line of the report
SIM = {"on": False}
PLACEHOLDER_HOSTS = ("example.invalid", "example.com", "placeholder")


# ------------------------------------------------------------------ sanitising
def remember(value, tag):
    v = str(value or "").strip()
    if len(v) > 2 and all(v != k for k, _ in KNOWN):
        KNOWN.append((v, tag))


def clean(text):
    t = str(text or "")
    for k, tag in sorted(KNOWN, key=lambda x: -len(x[0])):
        t = re.sub(re.escape(k), tag, t, flags=re.I)
    t = re.sub(r"(?i)\bhttps?://[^/\s'\"]+", "<server>", t)
    t = re.sub(r"[\w.+-]+@[\w-]+(\.[\w-]+)+", "<e-mail>", t)
    t = re.sub(r"(?<![\w.])\d{1,3}(?:[._-]\d{1,3}){3}(?:[_-][A-Za-z0-9]+)*", "<ipv4>", t)
    t = re.sub(r"\b[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}::?[0-9a-fA-F]{0,4}\b", lambda m: "<ipv6>" if "::" in m.group(0) or m.group(0).count(":") == 7 else m.group(0), t)
    t = re.sub(r"(?i)\b(RFC|CRQ)[ _-]?\d{6,}", "<ticket>", t)
    t = re.sub(r"(?<!\d)\d{9,}(?!\d)", "<number>", t)
    t = re.sub(r"(?i)(password|passwd|pwd|token|cookie|session|authorization)\s*[=:]\s*\S+", r"\1=***", t)
    return " ".join(t.split())


def record(area, check, status, detail="", seconds=0.0):
    d = clean(detail)[:500]
    RESULTS.append((area, check, status, d, round(seconds, 1)))
    print("[%-4s] %-10s %-40s %s" % (status, area, check[:40], d[:150]), flush=True)


def step(area, check, fn):
    """fn() -> detail (PASS) or (STATUS, detail). Any exception -> FAIL with a cleaned message."""
    t = time.time()
    try:
        out = fn()
        st, det = out if isinstance(out, tuple) else ("PASS", out or "")
    except Exception as e:                                   # noqa: BLE001
        st, det = "FAIL", "%s: %s" % (type(e).__name__, e)
        if os.environ.get("PP_BANK_TEST_DEBUG"):
            traceback.print_exc()
    record(area, check, st, det, time.time() - t)
    return st == "PASS"


def need(cond, msg):
    if not cond:
        raise AssertionError(msg)


def run(cmd, timeout=900, env=None):
    e = dict(os.environ)
    e.update(env or {})
    p = subprocess.run(cmd, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout,
                       env=e, text=True, encoding="utf-8", errors="replace")
    return p.returncode, p.stdout or ""


def last(text, n=1):
    lines = [x.strip() for x in (text or "").splitlines() if x.strip()]
    return " | ".join(lines[-n:])


def is_placeholder(url):
    return not url or any(p in url.lower() for p in PLACEHOLDER_HOSTS)


# ------------------------------------------------------------------ 1. local
def local_checks(out_dir, quick):
    L = "Local"
    step(L, "Python version", lambda: ("PASS" if sys.version_info >= (3, 8) else "FAIL",
                                       "Python %s on %s" % (platform.python_version(), platform.system())))

    def tk():
        import tkinter                                         # noqa: F401
        return "tkinter %s available (desktop window can start)" % tkinter.TkVersion
    step(L, "Tk for the desktop window", tk)

    def write():
        p = os.path.join(out_dir, "write_test.tmp")
        with open(p, "w") as f:
            f.write("ok")
        os.remove(p)
        return "results folder is writable"
    step(L, "Write access", write)

    def proxy():
        names = [k for k in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy") if os.environ.get(k)]
        return ("INFO", "proxy variables set: %s (values not shown)" % ", ".join(names) if names else
                "no proxy variables set (Windows system proxy may still apply)")
    step(L, "Proxy environment", proxy)

    def selftest():
        rc, out = run([PY, "policypulse.py", "selftest"])
        need(rc == 0 and "SELFTEST PASSED" in out, last(out, 3))
        return last(out)
    step(L, "Engine selftest (offline)", selftest)

    def qa():
        rc, out = run([PY, "policypulse.py", "qa"])
        m = re.search(r"\((\d+)/(\d+) passed, (\d+) failed\)", out)
        need(rc == 0 and m and m.group(3) == "0", last(out, 2))
        return "%s/%s synthetic QA cases passed" % (m.group(1), m.group(2))
    step(L, "QA benchmark (offline)", qa)

    if not quick and os.path.isdir(os.path.join(ROOT, "itsm", "tests")):
        def unit():
            p = subprocess.run([PY, "-m", "unittest", "discover", "-s", "tests"], cwd=os.path.join(ROOT, "itsm"),
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=900,
                               encoding="utf-8", errors="replace")
            m = re.search(r"Ran (\d+) tests", p.stdout or "")
            need(p.returncode == 0, last(p.stdout, 3))
            return "%s ITSM unit tests passed" % (m.group(1) if m else "?")
        step(L, "ITSM unit tests (offline)", unit)


# ------------------------------------------------------------------ 2. network
def network_checks(area, url, ca_file, verify=True):
    u = urllib.parse.urlsplit(url)
    host, port = u.hostname, u.port or (443 if u.scheme == "https" else 80)
    remember(host, "<%s-server>" % area.lower())
    state = {}

    def https():
        need(u.scheme == "https", "server URL is not https")
        return "https URL set"
    step(area, "Server URL uses https", https)

    def dns():
        addrs = sorted({a[4][0] for a in socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)})
        return "name resolves (%d address(es))" % len(addrs)
    step(area, "DNS", dns)

    def tcp():
        t = time.time()
        with socket.create_connection((host, port), timeout=10):
            pass
        state["tcp"] = True
        return "port %d reachable in %.0f ms" % (port, (time.time() - t) * 1000)
    has_proxy = any(os.environ.get(k) for k in ("HTTPS_PROXY", "https_proxy"))
    if not step(area, "TCP connect", tcp) and has_proxy:
        record(area, "TCP note", "INFO", "a proxy is configured; a direct connection may be blocked by design")

    def tls():
        if not state.get("tcp"):
            return ("SKIP", "no direct TCP connection")
        if ca_file and not os.path.isfile(ca_file):
            raise AssertionError("CA file in your settings does not exist")
        ctx = ssl.create_default_context(cafile=ca_file or None)
        if not verify:
            return ("WARN", "certificate checks are turned OFF in your settings - set a CA file instead")
        with socket.create_connection((host, port), timeout=10) as s:
            with ctx.wrap_socket(s, server_hostname=host) as ss:
                cert = ss.getpeercert()
                left = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)
                return "%s, certificate verified with %s, expires in %d days" % (
                    ss.version(), "your CA file" if ca_file else "the Windows/Python trust store", left)
    step(area, "TLS certificate check", tls)


# ------------------------------------------------------------------ 3. AlgoSec
def algosec_checks(args, local_dir):
    AR = "AlgoSec"
    try:
        import fwaudit_algosec as A
        import policypulse as C
        cfg = C.load_config(args.algosec_config or None)
        s = A.settings_from_cfg(cfg)
    except Exception as e:                                   # noqa: BLE001
        record(AR, "Load settings", "FAIL", "%s: %s" % (type(e).__name__, e))
        return
    if SIM["on"]:
        import fwaudit_mock as M
        prov = M.MockAlgoSecProvider(conn=A, scenario="bank_shape", delay=2.0)
        SIM["prov"] = prov
        s = prov.client_settings(A.DEFAULT_SETTINGS)
        SIM["pw"] = prov.credentials()[1]
    url, user = s.get("base_url") or "", s.get("username") or ""
    remember(user, "<user>")
    if is_placeholder(url) or not user:
        record(AR, "Saved connection settings", "SKIP",
               "no AlgoSec server/user saved - open AlgoSec Live, enter them, press Save connection settings")
        return
    record(AR, "Saved connection settings", "PASS", "server, user%s found" % (", CA file" if s.get("ca_file") else ""))
    if SIM["on"]:
        record(AR, "Network checks", "SKIP", "SIMULATED run: local simulator, no network")
    else:
        network_checks(AR, url, s.get("ca_file") or "", bool(s.get("verify_tls", True)))

    s = dict(s, data_dir=os.path.join(local_dir, "algosec_data"))
    pw = SIM.get("pw")
    try:
        if pw is not None:
            raise RuntimeError("simulated")
        from itsm.policypulse import wincred
        if wincred.available():
            c = wincred.read("PolicyPulse/AlgoSec")
            if c and (not c[0] or c[0].lower() == user.lower()):
                pw = c[1]
                record(AR, "Password source", "INFO", "Windows Credential Manager (PolicyPulse/AlgoSec)")
    except Exception:                                        # noqa: BLE001
        pass
    if pw is None:
        pw = getpass.getpass("AlgoSec password for the saved user (hidden, not stored): ")
        record(AR, "Password source", "INFO", "typed at a hidden prompt (not stored)")

    ctx = {}

    def login():
        cl = A.client_from_settings(s, log=lambda m: None, allow_http=SIM["on"])
        cl.login(user, pw, keep_password=False)
        ctx["cl"] = cl
        return "signed in (read-only API account)"
    ok = step(AR, "Sign in", login)
    pw = None
    if not ok:
        return
    cl = ctx["cl"]
    try:
        def devices():
            devs = cl.devices()
            ctx["devs"] = devs
            for i, d in enumerate(devs, 1):
                remember(d.get("display"), "<fw-%d>" % i)
                remember(d.get("tree"), "<fw-%d>" % i)
            need(devs, "no firewalls returned - check the account's permissions")
            brands = {}
            for d in devs:
                brands[d.get("brand") or "?"] = brands.get(d.get("brand") or "?", 0) + 1
            return "%d firewall(s), %d other device(s) excluded; brands: %s" % (
                len(devs), len(cl.excluded_devices), ", ".join("%s %d" % kv for kv in sorted(brands.items())))
        if not step(AR, "Firewall list", devices):
            return
        devs = ctx["devs"]
        one = [d for d in devs if args.firewall and args.firewall.lower() in (d["display"].lower(), d["tree"].lower())]
        if args.firewall and not one:
            record(AR, "Chosen firewall", "FAIL", "--firewall name not found in the AlgoSec list")
            return
        one = one or devs[:1]
        remember(args.firewall, "<fw-chosen>")

        def rules():
            t = time.time()
            r = cl.rules(one[0]["display"])
            n = len(r) if isinstance(r, list) else len((r or {}).get("rules", []))
            return "%d rule(s) read from %s in %.1fs" % (n, one[0]["display"], time.time() - t)
        step(AR, "Read one rulebase", rules)

        def probe():
            out = A.run_probe(cl, s, device=one[0], progress=lambda m: None)
            ctx["probe"] = out
            return ("PASS" if out["ok"] else "FAIL",
                    "%d endpoint(s) working: %s | not available: %s" % (
                        len(out["ok"]), ", ".join(out["ok"]), ", ".join(out["failed"]) or "none"))
        step(AR, "API probe (all endpoints)", probe)

        def schema():
            out = A.schema_dump(cl, s, device=one[0], source_label="REAL", progress=lambda m: None)
            real = out["path"] if isinstance(out, dict) else out
            ctx["schema"] = real
            sim = simulator_schema(A, local_dir)
            diffs = A.compare_schema_dumps(real, sim)
            ctx["schema_diffs"] = diffs
            return ("PASS", "sanitized dump written (key names + types only); %d difference(s) from the simulator "
                            "(listed at the end of the report)" % len(diffs))
        step(AR, "Schema dump vs simulator", schema)

        if args.full:
            full_algosec(args, A, cl, s, one, ctx)
    finally:
        def logout():
            cl.logout()
            return "signed out"
        step(AR, "Sign out", logout)
        if SIM.get("prov"):
            SIM["prov"].stop()
    return ctx


def simulator_schema(A, local_dir):
    import fwaudit_mock as M
    p = M.MockAlgoSecProvider(conn=A, scenario="bank_shape", delay=2.0)
    try:
        s = p.client_settings(A.DEFAULT_SETTINGS)
        s.update(data_dir=os.path.join(local_dir, "simulator_reference"))
        c = A.client_from_settings(s, allow_http=True, log=lambda m: None)
        c.login(*p.credentials())
        out = A.schema_dump(c, s, source_label="SIMULATED", progress=lambda m: None)
        c.logout()
        return out["path"] if isinstance(out, dict) else out
    finally:
        p.stop()


def full_algosec(args, A, cl, s, one, ctx):
    AR = "AlgoSec"

    def daily():
        out = A.run_daily(cl, s, devices=one, progress=lambda m: None)
        r = out["sync_run"]
        need(r["success"] + r["partial"] == r["firewalls"], "sync result %s; %s" % (r, out["errors"][:2]))
        return "1 firewall synced (success %d, partial %d), snapshot + rulebase workbook + daily review written locally" % (
            r["success"], r["partial"])
    step(AR, "Daily sync (1 firewall)", daily)

    def optimise():
        out = A.run_optimization(cl, s, one, progress=lambda m: None)
        return "optimisation workbook written locally; counts %s" % out["counts"]
    step(AR, "AlgoSec optimisation (1 firewall)", optimise)

    def changes():
        y = (dt.date.today() - dt.timedelta(days=1)).isoformat()
        out = A.extract_changes(cl, s, one, y, y, per_day=True, source="algosec", progress=lambda m: None)
        need(not out["errors"], out["errors"][:2])
        return "yesterday's change report: %d file(s)" % len(out["files"])
    step(AR, "Change report download (1 firewall)", changes)

    def tighten():
        out = A.run_tightening(cl, s, one, progress=lambda m: None)
        return "%d rule field(s) to tighten, %d DRAFT(s) written locally - NOT submitted to FireFlow" % (
            out["rules"], out["draft_count"])
    step(AR, "Rule tightening (1 firewall)", tighten)

    if args.ip:
        remember(args.ip, "<ip>")

        def find():
            out = A.find_ips(cl, s, [args.ip])
            return "%d rule(s) reference the IP" % len(out["rows"])
        step(AR, "IP search", find)


# ------------------------------------------------------------------ 4. SMAX / BMC
def itsm_checks(portal, args, local_dir):
    P = portal.upper()
    try:
        from itsm.policypulse import config as IC, cli as ICLI
        path = args.itsm_config or ICLI.default_config_path()
        cfg = IC.load_config(path)
    except Exception as e:                                   # noqa: BLE001
        record(P, "Load itsm config", "FAIL", "%s: %s" % (type(e).__name__, e))
        return
    pc = cfg.get(portal) or {}
    url = pc.get("base_url") or ""
    remember(pc.get("tenant_id"), "<tenant>")
    remember(pc.get("username"), "<user>")
    if SIM["on"]:
        url = "https://%s.simulated.test" % portal
    if is_placeholder(url):
        record(P, "Config", "SKIP", "base_url is still the placeholder - put the real one in itsm\\my_config.yaml")
        return
    record(P, "Config", "PASS", "base_url%s set in %s" % (" + tenant" if pc.get("tenant_id") else "",
                                                          os.path.basename(path or "defaults")))
    ca = ICLI.config_path(cfg.get("ca_bundle") or pc.get("ca_bundle") or "")
    if SIM["on"]:
        record(P, "Network checks", "SKIP", "SIMULATED run: invented tickets, no network")
    else:
        network_checks(P, url, ca)
    base = [PY, "-m", "itsm"]
    common = (["--config", path] if path else []) + (["--mock"] if SIM["on"] else [])

    def itsm(*a, timeout=900):
        # output is captured (masked by the module itself); password prompts are hidden and go to the console
        p = subprocess.run(base + list(a) + common, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           text=True, encoding="utf-8", errors="replace", timeout=timeout)
        return p.returncode, p.stdout or ""

    print("\n%s: if asked, type the %s password at the hidden prompt (not stored)." % (P, P), flush=True)

    def login():
        rc, out = itsm("creds", "test", "--portal", portal)
        need(rc == 0 and "login OK" in out, last(out, 2))
        return last(out)
    if not step(P, "Login + logout", login):
        return
    ticket = args.smax_rfc if portal == "smax" else args.bmc_ticket
    if not ticket:
        record(P, "Ticket checks", "SKIP", "give --%s to test field discovery and sheet download"
               % ("smax-rfc" if portal == "smax" else "bmc-ticket"))
        return
    remember(ticket, "<ticket-1>")
    tk = ("RFC" + ticket) if portal == "smax" and ticket.isdigit() else ticket

    def discover():
        rc, out = itsm("discover", "--portal", portal, "--ticket", tk)
        need(rc == 0, last(out, 3))
        files = glob.glob(os.path.join(ROOT, "itsm", "discovered_fields_%s*.txt" % portal))
        txt = open(max(files, key=os.path.getmtime), encoding="utf-8").read() if files else ""
        dest = os.path.join(local_dir, "discovered_fields_%s.txt" % portal)
        if files:
            os.replace(max(files, key=os.path.getmtime), dest)
        m = re.search(r"(\d+) fields", txt)
        keys = sorted(set(re.findall(r"\s(\w+)\s+<== best", txt)))
        return "%s field(s) found; mapping suggested for: %s; %d attachment line(s). Full list kept locally." % (
            m.group(1) if m else "?", ", ".join(keys) or "none", len(re.findall(r"(?im)^\s*attachment", txt)))
    step(P, "Field discovery (1 ticket)", discover)

    def fetch():
        o = os.path.join(local_dir, "sheets_%s" % portal)
        rc, out = itsm("fetch", "--portal", portal, "--ticket", tk, "--out", o, "--details")
        need(rc == 0, last(out, 3))
        files = sorted(os.listdir(o)) if os.path.isdir(o) else []
        good = 0
        for f in files:
            with open(os.path.join(o, f), "rb") as fh:
                head = fh.read(8)
            good += head[:2] == b"PK" or head == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
        return ("PASS" if files else "WARN", "%d sheet(s) downloaded, %d valid Excel file(s) (.xlsx/.xls)" % (len(files), good))
    step(P, "Sheet download (1 ticket)", fetch)


# ------------------------------------------------------------------ report
def write_report(path, args, started, ctx):
    tot = {}
    for r in RESULTS:
        tot[r[2]] = tot.get(r[2], 0) + 1
    L = ["# PolicyPulse - bank network test (READ-ONLY)%s" % (" - SIMULATED DRY RUN, NOT REAL DATA" if SIM["on"] else ""), "",
         "> Sanitized: server names, user names, tenant, firewall names, IPs, tickets and e-mails are replaced.",
         "> Read it once before sharing.", "",
         "- Run: %s, %s mode" % (started.strftime("%d-%m-%Y %H:%M"), "full" if args.full else "light"),
         "- Machine: %s %s, Python %s" % (platform.system(), platform.release(), platform.python_version()),
         "- Result: " + ", ".join("%s %d" % kv for kv in sorted(tot.items())), "",
         "| Area | Check | Result | Time (s) | Detail |", "|---|---|---|---|---|"]
    for a, c, st, d, sec in RESULTS:
        L.append("| %s | %s | %s | %s | %s |" % (a, c, st, sec, d.replace("|", "/")))
    diffs = (ctx or {}).get("schema_diffs")
    if diffs:
        L += ["", "## AlgoSec schema: real vs simulator (key names and types only)", "",
              "| Path | Difference | Detail |", "|---|---|---|"]
        for p_, w, det in diffs[:300]:
            L.append("| %s | %s | %s |" % (clean(p_), clean(w), clean(det).replace("|", "/")))
        if len(diffs) > 300:
            L.append("| ... | %d more | |" % (len(diffs) - 300))
    L += ["", "Local files (NOT for sharing) are in `bank_test_results/local_only_DO_NOT_SHARE`.", ""]
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(L))
    return tot


def main():
    ap = argparse.ArgumentParser(description="PolicyPulse bank network readiness test (read-only).")
    ap.add_argument("--full", action="store_true", help="also run daily sync, optimisation, change report and "
                                                        "rule tightening on ONE firewall")
    ap.add_argument("--firewall", default="", help="the one firewall to use (default: the first in the list)")
    ap.add_argument("--ip", default="", help="one IP for the IP-search check (with --full)")
    ap.add_argument("--smax-rfc", default="", help="one SMAX RFC (9 digits) for discovery + download")
    ap.add_argument("--bmc-ticket", default="", help="one BMC change (CRQ...) for discovery + download")
    ap.add_argument("--skip", default="", help="comma list to skip: local,algosec,smax,bmc")
    ap.add_argument("--quick", action="store_true", help="skip the ITSM unit tests")
    ap.add_argument("--algosec-config", default="", help="PolicyPulse config file (default: the app's own)")
    ap.add_argument("--itsm-config", default="", help="ITSM config (default: itsm\\my_config.yaml)")
    ap.add_argument("--out", default=os.path.join(ROOT, "bank_test_results"))
    ap.add_argument("--simulate", action="store_true", help="dry run against the built-in simulators "
                                                            "(SIMULATED data, no network) to check the script itself")
    args = ap.parse_args()
    if args.smax_rfc and not re.fullmatch(r"(RFC)?\d{9}", args.smax_rfc, re.I):
        print("--smax-rfc must be 9 digits")
        return 2
    SIM["on"] = args.simulate
    skip = {x.strip() for x in args.skip.split(",") if x.strip()}
    started = dt.datetime.now()
    os.makedirs(args.out, exist_ok=True)
    local_dir = os.path.join(args.out, "local_only_DO_NOT_SHARE", started.strftime("%Y%m%d_%H%M%S"))
    os.makedirs(local_dir, exist_ok=True)
    print("PolicyPulse bank network test - READ-ONLY - nothing is changed on any system.%s\n" % (
        " SIMULATED DRY RUN (no network)." if SIM["on"] else ""), flush=True)
    ctx = None
    try:
        if "local" not in skip:
            local_checks(args.out, args.quick)
        if "algosec" not in skip:
            ctx = algosec_checks(args, local_dir)
        for portal in ("smax", "bmc"):
            if portal not in skip:
                itsm_checks(portal, args, local_dir)
    except KeyboardInterrupt:
        record("Run", "Stopped", "INFO", "stopped by the user (Ctrl+C)")
    report = os.path.join(args.out, "PolicyPulse_Bank_Test_%s%s.md" % ("SIMULATED_" if SIM["on"] else "", started.strftime("%Y%m%d_%H%M%S")))
    tot = write_report(report, args, started, ctx)
    print("\n%s\nReport (sanitized, the only file to share): %s" % (
        "  ".join("%s %d" % kv for kv in sorted(tot.items())), report))
    return 1 if tot.get("FAIL") else 0


if __name__ == "__main__":
    sys.exit(main())
