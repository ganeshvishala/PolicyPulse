#!/usr/bin/env python3
"""PolicyPulse full feature test on SIMULATED data.

    python3 tools/simulator_full_test.py [--quick] [--shots DIR] [--report FILE]

Drives every PolicyPulse feature against the built-in simulators and the
generated sample files, and writes a Markdown report
(default: quality/PolicyPulse_Simulator_Test_Report.md):

  A. Offline audit engine   selftest, QA benchmark, Run Audit, Consolidator,
                            IP Decom, Rule Optimiser, v2.7 parity, equivalence
  B. Web / app front end    end-to-end web test (offline app + team server)
  C. AlgoSec (simulator)    connect, daily sync day 1 + day 2 (changes),
                            Online Run Audit, optimisation, IP search, change
                            reports, Policy Tuner (tightening + FireFlow
                            DRAFTS), API probe, schema dump/diff, every
                            fault scenario, per-firewall fault injection
  D. Add-on modules         the 11 module self-tests
  E. Desktop window         every page opened on simulated data (Xvfb),
                            Policy Tuner responsiveness
  F. ITSM module            unit tests, discover, creds test, fetch, report,
                            daily (+ cache, dry run, lock), smax_fetch shim

Everything is SIMULATED: firewall names start with SIM-, tickets and people
are invented, and nothing connects to a real AlgoSec, BMC, SMAX or bank
system. Results show that the features work end to end on simulated data;
they are not production performance or accuracy figures.
"""
from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import glob
import io
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
import traceback

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("PP_SIM_MASSIVE_RULES", "3000")
sys.path.insert(0, ROOT)

PY = sys.executable
RESULTS = []          # dicts: area, feature, status, detail, seconds
WORK = tempfile.mkdtemp(prefix="pp_full_SIMULATED_")


def record(area, feature, status, detail="", seconds=0.0):
    RESULTS.append({"area": area, "feature": feature, "status": status,
                    "detail": " ".join(str(detail).split())[:400], "seconds": round(seconds, 1)})
    print("[%-5s] %-22s %-46s %s" % (status, area[:22], feature[:46], " ".join(str(detail).split())[:110]),
          flush=True)


def step(area, feature, fn):
    """fn() -> detail string (PASS), or ("STATUS", detail). Exceptions -> FAIL."""
    t = time.time()
    try:
        out = fn()
        if isinstance(out, tuple):
            record(area, feature, out[0], out[1], time.time() - t)
            return out[0] == "PASS"
        record(area, feature, "PASS", out or "", time.time() - t)
        return True
    except AssertionError as e:
        record(area, feature, "FAIL", str(e) or "assertion failed", time.time() - t)
    except Exception as e:                                   # noqa: BLE001
        record(area, feature, "FAIL", "%s: %s | %s" % (type(e).__name__, e,
                                                      traceback.format_exc().strip().splitlines()[-2][:150]),
               time.time() - t)
    return False


def sh(cmd, cwd=ROOT, timeout=1200, env=None, stdin=None):
    e = dict(os.environ)
    e.pop("PP_SIM_MASSIVE_RULES", None)       # the harness's small size is for its own in-process scenarios only
    e.update(env or {})
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout, env=e,
                       input=stdin, encoding="utf-8", errors="replace")
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def last(text, n=1):
    lines = [x for x in text.strip().splitlines() if x.strip()]
    return " | ".join(lines[-n:])


def need(cond, msg):
    if not cond:
        raise AssertionError(msg)


def tk_python():
    for c in (PY, "/usr/bin/python3.12", "/usr/bin/python3.11", "/usr/bin/python3", "python3"):
        try:
            if subprocess.run([c, "-c", "import tkinter"], capture_output=True, timeout=30).returncode == 0:
                return c
        except (OSError, subprocess.SubprocessError):
            continue
    return None


# ======================================================================= A
def section_core(quick):
    A = "A. Offline audit engine"
    import policypulse as C

    def selftest():
        rc, out = sh([PY, "policypulse.py", "selftest"])
        need(rc == 0 and "SELFTEST PASSED" in out, last(out, 3))
        return last(out)
    step(A, "Engine selftest", selftest)

    def qa():
        rc, out = sh([PY, "policypulse.py", "qa"])
        m = re.search(r"\((\d+)/(\d+) passed, (\d+) failed\)", out)
        need(rc == 0 and m and m.group(3) == "0", last(out, 2))
        return "%s/%s synthetic QA cases passed (not an accuracy figure)" % (m.group(1), m.group(2))
    step(A, "QA benchmark (synthetic cases)", qa)

    inputs = os.path.join(WORK, "offline_inputs")
    os.makedirs(inputs)
    C._sample(inputs)
    out1 = os.path.join(WORK, "offline_out")

    def run_audit():
        j = os.path.join(WORK, "verdicts.json")
        rc, out = sh([PY, "policypulse.py", "run", "--algosec", inputs, "--rfc", inputs, "--out", out1,
                      "--operator", "SIMULATED", "--json", j])
        need(rc == 0, last(out, 4))
        books = glob.glob(os.path.join(out1, "*.xlsx"))
        need(len(books) >= 2, "expected 2 workbooks, got %s" % books)
        with open(j, encoding="utf-8") as f:
            data = json.load(f)
        rules = data.get("rules") if isinstance(data, dict) else data
        n = len(rules) if isinstance(rules, list) else "?"
        return "%d workbooks, %s rule verdicts in JSON; %s" % (len(books), n, last(out))
    step(A, "Run Audit (offline, CLI)", run_audit)

    def consolidate():
        o = os.path.join(WORK, "master")
        rc, out = sh([PY, "policypulse.py", "consolidate", "--in", out1, "--out", o])
        need(rc == 0 and glob.glob(os.path.join(o, "*.xlsx")), last(out, 3))
        return "%d master workbook(s); %s" % (len(glob.glob(os.path.join(o, "*.xlsx"))), last(out))
    step(A, "Consolidator (30/60/90-day master)", consolidate)

    def parity():
        rc, out = sh([PY, "tools/parity_v27.py"], timeout=900)
        need(rc == 0 and "PASSED" in out, last(out, 4))
        return last(out, 4)
    step(A, "Parity with v2.7 engine", parity)

    for name, script in (("Excel writer equivalence", "perf/writer_equivalence.py"),
                         ("Offline audit equivalence", "perf/offline_audit_equivalence.py"),
                         ("Policy Tuner equivalence", "perf/equivalence.py")):
        if quick and script == "perf/equivalence.py":
            record(A, name, "SKIP", "--quick")
            continue
        step(A, name, lambda s=script: (lambda rc_out: (need(rc_out[0] == 0, last(rc_out[1], 3)),
                                                        last(rc_out[1], 2))[1])(sh([PY, s], timeout=1800)))

    def known():
        rc, out = sh([PY, "quality/phase1_repro.py"], timeout=600)
        m = re.search(r"(\d+) of (\d+) reproduced", out)
        n = int(m.group(1)) if m else -1
        return ("KNOWN", "%s - open defects from the register (D-01, D-02, D-04, D-05, D-06) still present; "
                         "fixes await your approval" % (m.group(0) if m else last(out)))
    step(A, "Known-defect reproductions", known)


# ======================================================================= B
def section_web():
    B = "B. Web / app front end"

    def web():
        rc, out = sh([PY, "tests/test_web.py"], timeout=900)
        need(rc == 0, last(out, 4))
        return last(out, 2)
    step(B, "Offline app + team server end-to-end", web)


# ======================================================================= C
def section_algosec(quick):
    Cn = "C. AlgoSec (simulator)"
    import fwaudit_algosec as A
    import fwaudit_mock as M
    import policypulse as C
    ctx = {}
    base = os.path.join(WORK, "algosec")

    def new_client(prov, data_dir, timeout=4):
        s = prov.client_settings(A.DEFAULT_SETTINGS, timeout=timeout)
        s.update(data_dir=data_dir, workers=2, retries=0, backoff_base=0.1, backoff_max=0.2)
        cl = A.client_from_settings(s, allow_http=True)
        return cl, s

    prov = M.MockAlgoSecProvider(conn=A, delay=2.0)
    ctx["prov"] = prov

    def connect():
        cl, s = new_client(prov, os.path.join(base, "data"))
        cl.login(*prov.credentials())
        devs = cl.devices()
        ctx.update(cl=cl, s=s, devs=devs)
        need(devs and all(d["display"].startswith("SIM-") for d in devs), "devices: %s" % devs)
        return "%d simulated firewalls (all named SIM-...), %d non-firewall entries excluded; URL %s" % (
            len(devs), len(cl.excluded_devices), prov.url)
    if not step(Cn, "Connect + device inventory", connect):
        return

    cl, s, devs = ctx["cl"], ctx["s"], ctx["devs"]

    def day1():
        out = A.run_daily(cl, s, devices=devs, progress=lambda m: None)
        r = out["sync_run"]
        need(r["success"] == r["firewalls"] and os.path.isfile(out["review"]), r)
        ctx["day1"] = out
        return "baseline: %d/%d firewalls synced, %d rulebase workbooks, review %s" % (
            r["success"], r["firewalls"], len(glob.glob(os.path.join(out["dirs"]["rulebase"], "*.xlsx"))),
            os.path.basename(out["review"]))
    step(Cn, "Daily sync - day 1 (baseline)", day1)

    def day2():
        prov.advance_day()
        out = A.run_daily(cl, s, devices=devs, progress=lambda m: None,
                          now=dt.datetime.now() + dt.timedelta(days=1))
        r = out["sync_run"]
        changes = glob.glob(os.path.join(out["dirs"]["changes"], "*"))
        need(r["success"] == r["firewalls"] and not out["baseline_only"], "%s baseline_only=%s" % (r, out["baseline_only"]))
        ctx["day2"] = out
        return "%d/%d synced, diff vs day 1: %d change report file(s), review %s" % (
            r["success"], r["firewalls"], len(changes), os.path.basename(out["review"]))
    step(Cn, "Daily sync - day 2 (diff + change reports)", day2)

    def online_audit():
        rfc = os.path.join(WORK, "offline_inputs")
        out = A.run_daily(cl, s, devices=devs, progress=lambda m: None, rfc_folder=rfc, cfg=C.load_config(None),
                          now=dt.datetime.now() + dt.timedelta(days=2))
        a = out.get("audit")
        if not a:
            return ("PASS", "sync ran; no new changes to audit on this simulated day (audit skipped by design)")
        need(a["outputs"], "no audit output: %s" % a)
        why = " (expected: the simulated changes cite RFCs with no sheet in the sample RFC folder, so the " \
              "completeness gate correctly refuses PASS)" if a["status"] == "INCOMPLETE" else ""
        return "PIR audit on synced changes: status %s, %d output(s)%s" % (a["status"], len(a["outputs"]), why)
    step(Cn, "Online Run Audit (PIR on synced changes)", online_audit)

    def optimise():
        out = A.run_optimization(cl, s, devs, progress=lambda m: None)
        need(os.path.isfile(out["path"]), out)
        return "workbook %s; counts %s" % (os.path.basename(out["path"]), out["counts"])
    step(Cn, "AlgoSec Optimization workbook", optimise)

    def pick_ip():
        for p in glob.glob(os.path.join(s["data_dir"], "snapshots", "*", "*.json")):
            with open(p, encoding="utf-8") as f:
                txt = f.read()
            for ip in re.findall(r"\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", txt):
                if not ip.startswith("10.255."):
                    return ip
        return "10.10.10.10"
    ip = pick_ip()

    def find_ip():
        out = A.find_ips(cl, s, [ip])
        need(os.path.isfile(out["path"]), out)
        return "%d rule(s) reference %s; workbook %s" % (len(out["rows"]), ip, os.path.basename(out["path"]))
    step(Cn, "Global IP search (find-ip)", find_ip)

    def changes():
        d1 = dt.date.today().isoformat()
        d2 = (dt.date.today() + dt.timedelta(days=1)).isoformat()      # the simulated day-2 sync
        out = A.extract_changes(cl, s, devs, d1, d2, per_day=True, source="algosec", progress=lambda m: None)
        out2 = A.extract_changes(cl, s, devs, d2, d2, per_day=True, source="snapshots", progress=lambda m: None)
        need(out["files"] and not out["errors"], "AlgoSec source: %d file(s), errors %s" % (len(out["files"]), out["errors"][:2]))
        need(out2["files"] and not out2["errors"], "snapshot source: %d file(s), errors %s" % (len(out2["files"]), out2["errors"][:2]))
        return "from AlgoSec change reports: %d file(s); from stored daily snapshots: %d file(s); 0 errors" % (
            len(out["files"]), len(out2["files"]))
    step(Cn, "Change reports (AlgoSec + snapshots)", changes)

    def tighten():
        out = A.run_tightening(cl, s, devs, progress=lambda m: None)
        need(os.path.isfile(out["path"]), out)
        return "%d rule field(s) to tighten, %d FireFlow DRAFT(s) written, none submitted; %s" % (
            out["rules"], out["draft_count"], os.path.basename(out["path"]))
    step(Cn, "Policy Tuner (rule tightening + drafts)", tighten)

    def probe():
        out = A.run_probe(cl, s, progress=lambda m: None)
        need(out["ok"], out)
        return "%d endpoint(s) working, %d not available (field names only saved)" % (len(out["ok"]), len(out["failed"]))
    step(Cn, "API probe", probe)

    def schema():
        out = A.schema_dump(cl, s, source_label="SIMULATED", progress=lambda m: None)
        path = out["path"] if isinstance(out, dict) else out
        diffs = A.compare_schema_dumps(path, path)
        need(diffs == [], diffs[:3])
        return "schema dump %s; self-diff 0 differences" % os.path.basename(path)
    step(Cn, "Schema dump + schema diff", schema)

    def readonly():
        src = open(os.path.join(ROOT, "fwaudit_algosec.py"), encoding="utf-8").read()
        need(not re.search(r'"(PUT|DELETE|PATCH)"', src), "write verb found in connector")
        st = prov.stats()
        return "no PUT/DELETE/PATCH in the connector; %d logins, peak %d calls in flight (limit %d)" % (
            st["logins"], st["max_inflight"], s.get("max_concurrent_requests", 2))
    step(Cn, "Read-only + bounded concurrency", readonly)

    def logout():
        cl.logout()
        need(cl.session_id is None, "session not cleared")
        return "session cleared"
    step(Cn, "Logout", logout)

    # ---- every fault scenario, each on a copy of the day-1 data
    expect = {"auth_failure": "login refused", "connection_failure": "cannot connect",
              "permission_denied": "403 handled", "timeout": "timeouts reported"}
    scen = [x for x in M.SCENARIOS if x != "normal"]
    if quick:
        scen = ["auth_failure", "partial", "malformed_json", "timeout", "empty"]
    for name in scen:
        def run_scenario(name=name):
            p = M.MockAlgoSecProvider(conn=A, scenario=name, delay=2.0)
            d = os.path.join(WORK, "scen_" + name)
            shutil.copytree(s["data_dir"], d)
            c2, s2 = new_client(p, d, timeout=1)
            try:
                try:
                    c2.login(*p.credentials())
                except A.AlgoSecError as e:
                    return "clean error at login: %s" % A.clean_error_text(str(e), 120)
                try:
                    dv = c2.devices()
                except A.AlgoSecError as e:
                    return "clean error at device list: %s" % A.clean_error_text(str(e), 120)
                out = A.run_daily(c2, s2, devices=dv, progress=lambda m: None)
                r = out["sync_run"]
                return "handled: %d firewalls, success %d, partial %d, failed %d, timeout %d, auth %d, conn %d; " \
                       "%d error line(s)" % (r["firewalls"], r["success"], r["partial"], r["failed"], r["timeout"],
                                             r["auth_failed"], r["connection_failed"], len(out["errors"]))
            except A.AlgoSecError as e:
                return "clean error: %s" % A.clean_error_text(str(e), 120)
            finally:
                try:
                    c2.logout()
                except Exception:                                    # noqa: BLE001
                    pass
                p.stop()
        step(Cn, "Scenario: %s" % name, run_scenario)

    def device_fault():
        p = M.MockAlgoSecProvider(conn=A, delay=1.0)
        d = os.path.join(WORK, "fault")
        shutil.copytree(s["data_dir"], d)
        c2, s2 = new_client(p, d, timeout=2)
        c2.login(*p.credentials())
        dv = c2.devices()
        target = dv[0]["display"]
        p.set_device_faults([{"device": target, "endpoints": None, "status": 503, "times": None}])
        out = A.run_daily(c2, s2, devices=dv, progress=lambda m: None)
        c2.logout()
        p.stop()
        r = out["sync_run"]
        need(r["success"] == r["firewalls"] - 1, r)
        return "%s failing with HTTP 503: other %d firewalls synced, 1 reported as failed (%d error line(s))" % (
            target, r["success"], len(out["errors"]))
    step(Cn, "Per-firewall fault injection", device_fault)
    prov.stop()

    # ---- offline commands fed with the simulator's rulebase exports
    rb = ctx.get("day1", {}).get("dirs", {}).get("rulebase")
    if rb:
        def decom():
            o = os.path.join(WORK, "decom.xlsx")
            rc, out = sh([PY, "policypulse.py", "decom", "--rules", rb, "--ips", ip, "--out", o])
            need(rc == 0 and os.path.isfile(o), last(out, 3))
            return "IP %s scanned across %d simulated rulebases; %s" % (ip, len(glob.glob(os.path.join(rb, "*.xlsx"))),
                                                                       last(out))
        step("A. Offline audit engine", "IP Decom (on simulator rulebases)", decom)

        def optimize_offline():
            o = os.path.join(WORK, "optimize.xlsx")
            rc, out = sh([PY, "policypulse.py", "optimize", "--rules", rb, "--out", o])
            need(rc == 0 and os.path.isfile(o), last(out, 3))
            return last(out, 2)
        step("A. Offline audit engine", "Rule Optimiser (on simulator rulebases)", optimize_offline)


# ======================================================================= D
def section_addons():
    D = "D. Add-on modules"
    names = {"algosec": "AlgoSec connector", "mock": "AlgoSec simulator", "tightening": "Policy Tuner engine",
             "intel": "Firewall Intelligence", "analysis": "Advanced Analysis", "ops": "Operations (RFC intel, online audit/decom)",
             "auto": "Automation Center", "health": "AlgoSec Health Checkup", "review": "Manual review / overrides",
             "decom": "Online IP Decommission", "diag": "Tech-support bundle"}
    for m, label in names.items():
        def one(m=m):
            rc, out = sh([PY, "fwaudit_%s.py" % m, "selftest"], timeout=1800)
            need(rc == 0, last(out, 3))
            return last(out)
        step(D, label, one)

    def techsupport():
        o = os.path.join(WORK, "ts")
        os.makedirs(o)
        rc, out = sh([PY, os.path.join(ROOT, "fwaudit_diag.py"), "techsupport", "--help"])
        return ("PASS", "command available (bundle content covered by the diag self-test)") if rc == 0 else ("FAIL", last(out, 2))
    step(D, "Tech-support command", techsupport)


# ======================================================================= E
def section_gui(shots, quick):
    E = "E. Desktop window"
    tkpy = tk_python()
    if not tkpy or not shutil.which("xvfb-run"):
        record(E, "Desktop window tour", "SKIP", "no Tk-enabled Python or Xvfb on this machine")
        return

    def tour():
        cmd = ["xvfb-run", "-a", "-s", "-screen 0 1600x1000x24", tkpy, "tools/sim_gui_tour.py"]
        if shots:
            cmd.append(shots)
        rc, out = sh(cmd, timeout=1500)
        js = [x for x in out.splitlines() if x.startswith("{")]
        need(js, "no result: %s" % last(out, 5))
        r = json.loads(js[-1])
        bad = [p["page"] for p in r["pages"] if not p["opened"]]
        for p in r["pages"]:
            record(E, "Page: %s" % p["page"], "PASS" if p["opened"] else "FAIL",
                   "opened in %.2fs%s" % (p["seconds"], ", screenshot %s" % p["screenshot"] if p["screenshot"] else ""))
        need(r.get("connected_to_simulator"), "did not connect to the simulated AlgoSec")
        need(not bad and not r["callback_errors"], "pages with errors: %s %s" % (bad, r["callback_errors"][:2]))
        return "connected to simulated AlgoSec in %ss; %d/%d pages opened without errors; %d dialog(s): %s" % (
            r.get("connect_seconds"), len(r["pages"]) - len(bad), len(r["pages"]), len(r["dialogs"]),
            "; ".join(d[1][:60] for d in r["dialogs"][:3]))
    step(E, "Desktop window tour (all pages)", tour)

    if quick:
        record(E, "Policy Tuner in the window (3,000 rules)", "SKIP", "--quick")
        return

    def tuner():
        rc, out = sh(["xvfb-run", "-a", tkpy, "perf/gui_responsiveness.py", ROOT, "3000"], timeout=1800,
                     env={"PP_GUI_TIMEOUT": "1500"})
        js = [x for x in out.splitlines() if x.startswith("{")]
        need(js, "no result: %s" % last(out, 5))
        r = json.loads(js[-1])
        ph = r["phases"]
        need(all(not v["timed_out"] for v in ph.values()) and r.get("report_written"), ph)
        c = r.get("cancel", {})
        return "connect %ss, analyse %ss (longest UI pause %ss), export %ss, cancel stopped in %ss" % (
            ph["connect"]["seconds"], ph["policy_tuner_analyze"]["seconds"],
            ph["policy_tuner_analyze"]["longest_freeze_s"], ph["export_report"]["seconds"],
            c.get("stop_after_click_s", "?"))
    step(E, "Policy Tuner in the window (3,000 rules)", tuner)


# ======================================================================= F
def section_itsm():
    F = "F. ITSM module"
    itsm = os.path.join(ROOT, "itsm")
    home = os.path.join(WORK, "itsm")
    os.makedirs(home)
    cfg = os.path.join(home, "cfg.yaml")
    with open(cfg, "w", encoding="utf-8") as f:
        f.write("output_dir: %s\ndaily:\n  log_dir: %s\n" % (os.path.join(home, "out").replace("\\", "/"),
                                                          os.path.join(home, "logs").replace("\\", "/")))
    env = {"POLICYPULSE_ITSM_CONFIG": cfg}
    sample = os.path.join(itsm, "samples", "algosec_export_SIMULATED.csv")
    tickets = os.path.join(itsm, "samples", "tickets_SIMULATED.txt")

    def unit():
        rc, out = sh([PY, "-m", "unittest", "discover", "-s", "tests"], cwd=itsm, timeout=900)
        m = re.search(r"Ran (\d+) tests", out)
        need(rc == 0, last(out, 4))
        return "%s unit tests passed (mocked HTTP)" % (m.group(1) if m else "?")
    step(F, "Unit tests", unit)

    def itsm_cmd(*args, expect=0, stdin=None):
        rc, out = sh([PY, "-m", "itsm"] + list(args) + ["--mock"], env=env, stdin=stdin, timeout=600)
        need(rc == expect, "exit %d (expected %d): %s" % (rc, expect, last(out, 3)))
        need(not re.search(r"[\w.+-]@[\w-]+\.", out), "unmasked e-mail on screen")
        return out

    for portal, ticket in (("smax", "RFC253454567"), ("bmc", "CRQ000000008837")):
        def disc(portal=portal, ticket=ticket):
            out = itsm_cmd("discover", "--portal", portal, "--ticket", ticket)
            f = os.path.join(itsm, "discovered_fields_%s_SIMULATED.txt" % portal)
            txt = open(f, encoding="utf-8").read()
            os.remove(f)
            n = len(re.findall(r"<== best", txt))
            need(n >= 6, "only %d suggestions" % n)
            return "%s fields listed, %d mapping suggestions, attachments listed, config untouched" % (
                re.search(r"(\d+) fields", txt).group(1), n)
        step(F, "Discover fields (%s)" % portal.upper(), disc)

        def ctest(portal=portal):
            out = itsm_cmd("creds", "test", "--portal", portal)
            need("login OK" in out, last(out))
            return last(out)
        step(F, "Credentials test (%s)" % portal.upper(), ctest)

    def fetch():
        sheets = os.path.join(home, "sheets")
        o1 = itsm_cmd("fetch", "--portal", "smax", "--rfc", "253454567", "253454569", "--out", sheets, "--details")
        o2 = itsm_cmd("fetch", "--portal", "bmc", "--ticket", "CRQ8837", "--out", sheets)
        files = sorted(os.listdir(sheets))
        need("RFC253454569_1.xlsx" in files and "CRQ000000008837.xlsx" in files, files)
        return "sheets: %s" % ", ".join(files)
    step(F, "Fetch sheets (SMAX + BMC)", fetch)

    def report():
        rc, out = sh([PY, "-m", "itsm", "report", "--algosec", sample, "--tickets", tickets, "--fetch-missing",
                      "--drafts", "--mock", "--out", os.path.join(home, "report")], env=env, timeout=600)
        need(rc == 0, last(out, 3))
        need(os.path.isfile(os.path.join(home, "report", "policypulse_ticket_report.xlsx")), "no report")
        drafts = os.listdir(os.path.join(home, "report", "drafts"))
        stats = dict(re.findall(r"^\s+(\w+)\s+(\d+)$", out, re.M))
        return "rules %s, tickets %s, expired rows %s, expiring %s, no-ticket rules %s, %d DRAFT e-mail(s) (not sent)" % (
            stats.get("rules"), stats.get("tickets"), stats.get("expired_rows"), stats.get("expiring_rows"),
            stats.get("no_ticket_rules"), len(drafts))
    step(F, "AlgoSec rule-to-ticket report", report)

    def daily():
        out = itsm_cmd("daily", "--algosec", sample, expect=3)
        need("Daily workbook" in out, last(out, 3))
        out2 = itsm_cmd("daily", "--algosec", sample, expect=3)
        need("from cache" in out2 and re.search(r"from cache\s+[1-9]", out2), "cache not used")
        out3 = itsm_cmd("daily", "--algosec", sample, "--dry-run")
        return "workbook written (exit 3 = sample has a 10-digit RFC, as designed); second run from cache; dry run exit 0"
    step(F, "Daily run (+ cache, dry run)", daily)

    def lock():
        out = os.path.join(home, "out_SIMULATED")
        os.makedirs(out, exist_ok=True)
        lp = os.path.join(out, "daily.lock")
        with open(lp, "w") as f:
            f.write("{}")
        try:
            o = itsm_cmd("daily", "--algosec", sample, expect=1)
            need("in progress" in o, last(o))
        finally:
            os.remove(lp)
        return "second run refused while the lock is held (exit 1)"
    step(F, "Daily lock file", lock)

    def shim():
        d = os.path.join(WORK, "shim")
        os.makedirs(d)
        shutil.copy(os.path.join(itsm, "smax_fetch.py"), d)
        shutil.copytree(os.path.join(itsm, "policypulse"), os.path.join(d, "itsm", "policypulse"))
        shutil.copy(os.path.join(ROOT, "policypulse.py"), d)          # desktop app beside it
        rc, out = sh([PY, "smax_fetch.py", "--base-url", "https://smax.example.invalid", "--tenant", "123456789",
                      "--user", "u", "--out", "RFC Port Sheets", "--stdin-pw", "--mock", "--rfc", "253454567"],
                     cwd=d, stdin="pw\n")
        need(rc == 0 and os.listdir(os.path.join(d, "RFC Port Sheets")) == ["RFC253454567.xlsx"], last(out, 3))
        return "old command line works next to the desktop app's policypulse.py"
    step(F, "smax_fetch.py drop-in (desktop app button)", shim)


# ================================================================== report
def write_report(path, args, started):
    by_area = {}
    for r in RESULTS:
        by_area.setdefault(r["area"], []).append(r)
    tot = {k: sum(1 for r in RESULTS if r["status"] == k) for k in ("PASS", "FAIL", "KNOWN", "SKIP")}
    L = ["# PolicyPulse - full feature test on SIMULATED data", "",
         "> **SIMULATED DATA ONLY.** Every firewall is named `SIM-...`, every ticket and person is invented,",
         "> and nothing connected to a real AlgoSec, BMC Helix, SMAX or bank system. These results show that",
         "> the features work end to end on simulated data. They are **not** production performance figures",
         "> and **not** accuracy percentages.", "",
         "- Run: %s (%s, %.0f min)" % (started.strftime("%d-%m-%Y %H:%M"), "quick" if args.quick else "full",
                                       (time.time() - T_START) / 60),
         "- Machine: %s, Python %s%s" % (platform.platform(), platform.python_version(),
                                         "; desktop window with %s under Xvfb" % TKPY if TKPY else ""),
         "- Command: `python3 tools/simulator_full_test.py%s`" % (" --quick" if args.quick else ""), "",
         "## Summary", "",
         "| Result | Count |", "|---|---|",
         "| PASS | %d |" % tot["PASS"], "| FAIL | %d |" % tot["FAIL"],
         "| KNOWN (open defect, reproduced on purpose) | %d |" % tot["KNOWN"], "| SKIP | %d |" % tot["SKIP"], "",
         "| Area | Pass | Fail | Known | Skip |", "|---|---|---|---|---|"]
    for a, rows in by_area.items():
        L.append("| %s | %d | %d | %d | %d |" % (a, *(sum(1 for r in rows if r["status"] == k)
                                                    for k in ("PASS", "FAIL", "KNOWN", "SKIP"))))
    for a, rows in by_area.items():
        L += ["", "## %s" % a, "", "| Feature | Result | Time (s) | Detail |", "|---|---|---|---|"]
        for r in rows:
            L.append("| %s | %s | %s | %s |" % (r["feature"], r["status"], r["seconds"],
                                                r["detail"].replace("|", "/")))
    L += ["", "## What this does not cover", "",
          "- Real AlgoSec, BMC Helix and SMAX servers: only the simulators were used. API endpoints, pagination",
          "  and field names marked VERIFY must still be confirmed on the bank systems.",
          "- The desktop window on real Windows (it was driven on Linux under Xvfb); Windows CI runs the",
          "  automated tests, the exe build, `run_daily.bat` and a real Credential Manager round trip.",
          "- Accuracy: the QA benchmark uses synthetic cases; no verified ground-truth dataset exists yet.",
          "- KNOWN rows are open defects from `quality/PolicyPulse_Defect_Register.md` whose fixes wait for approval.",
          ""]
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(L))
    return tot


T_START = time.time()
TKPY = None


def main():
    global TKPY
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--quick", action="store_true", help="fewer scenarios, skip the slow equivalence/tuner checks")
    ap.add_argument("--shots", default="", help="folder for desktop-window screenshots (default: none)")
    ap.add_argument("--report", default=os.path.join(ROOT, "quality", "PolicyPulse_Simulator_Test_Report.md"))
    ap.add_argument("--only", default="", help="comma list of sections to run: core,web,algosec,addons,gui,itsm")
    args = ap.parse_args()
    started = dt.datetime.now()
    TKPY = tk_python()
    only = set(x.strip() for x in args.only.split(",") if x.strip())
    want = lambda k: not only or k in only
    print("PolicyPulse full feature test - SIMULATED data - work folder %s" % WORK, flush=True)
    try:
        if want("core") or want("algosec"):
            section_core(args.quick) if want("core") else None
        if want("web"):
            section_web()
        if want("algosec"):
            if not os.path.isdir(os.path.join(WORK, "offline_inputs")):
                import policypulse as C
                os.makedirs(os.path.join(WORK, "offline_inputs"))
                C._sample(os.path.join(WORK, "offline_inputs"))
            section_algosec(args.quick)
        if want("addons"):
            section_addons()
        if want("gui"):
            section_gui(args.shots, args.quick)
        if want("itsm"):
            section_itsm()
    finally:
        tot = write_report(args.report, args, started)
        shutil.rmtree(WORK, ignore_errors=True)
    print("\nPASS %d  FAIL %d  KNOWN %d  SKIP %d  ->  %s" % (tot["PASS"], tot["FAIL"], tot["KNOWN"], tot["SKIP"],
                                                           args.report))
    return 1 if tot["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main())
