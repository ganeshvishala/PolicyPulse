#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
PolicyPulse tech-support file (diagnostic bundle) - like a firewall "techsupport" file.

One ZIP that lets a developer diagnose PolicyPulse problems OUTSIDE the Bank, without Bank data:

  README.txt           what is inside and how it was masked
  summary.txt          PolicyPulse files (size + SHA-256), Python / Windows version, mode, safe settings
  devices.csv          AlgoSec device list: kind (firewall / group / non-firewall), reason, brand, report age
  snapshots.csv        latest stored snapshot per firewall: rules, completeness, hits, objects, warnings
  probe_*.json         latest API probe files            (already value-free; masked again)
  schema_dump_*.json   latest sanitized schema dumps     (already value-free; masked again)
  log_tail.txt         last lines of fwaudit.log
  system_events.csv    last entries of the System Logs page
  verify_results.txt   last offline self-test result, if present

Masking (applied to every file):
  * firewall / device / group names   -> DEV-001, DEV-002 ...  (the key file that maps them back is written
                                          NEXT TO the ZIP and is NOT inside it - keep it in the Bank)
  * AlgoSec server, API user, local PolicyPulse users, Windows user / computer name -> <server> / <user> / <host>
  * IPv4 / IPv6 addresses and IP-derived names (10_1_2_3_vsys1) -> <ipv4> / <ipv6> / <ip-name>
  * e-mail addresses, session ids, tokens, passwords, cookies -> masked
A final leak check scans every file for the known names, users, server and IP addresses; if anything is
found the bundle is NOT written.

Read-only: reads local files only. No network, no AlgoSec call, no password is ever read.

CLI:  python fwaudit_diag.py techsupport [--dir <PolicyPulse folder>] [--out <folder>]
      python fwaudit_diag.py selftest
"""
from __future__ import print_function

import csv
import datetime
import glob
import hashlib
import importlib.util
import io
import json
import os
import platform
import re
import sqlite3
import sys
import zipfile

MODULE_VERSION = "1.0.0"
LOG_TAIL_LINES = 3000
EVENTS_MAX = 500
_IPV4 = r"(?:\d{1,3}\.){3}\d{1,3}"


class DiagError(Exception):
    pass


def _here():
    return os.path.dirname(os.path.abspath(__file__))


def _connector():
    """fwaudit_algosec (for its secret redaction), if present next to this file."""
    p = os.path.join(_here(), "fwaudit_algosec.py")
    if not os.path.isfile(p):
        return None
    try:
        spec = importlib.util.spec_from_file_location("fwaudit_algosec_diag", p)
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        return m
    except Exception:
        return None


# ------------------------------------------------------------------ masking
class Masker(object):
    def __init__(self, names=(), users=(), hosts=()):
        uniq, alias = {}, {}
        for n in names:
            n = str(n or "").strip()
            if len(n) >= 3 and n.lower() not in ("any", "all", "none", "true", "false", "firewall", "device", "group"):
                uniq.setdefault(n.lower(), n)
        self.key = {}
        for i, low in enumerate(sorted(uniq), 1):
            self.key[low] = "DEV-%03d" % i
            # file-name form of the same name (PolicyPulse writes e.g. 'DC CORE/FW' as 'DC_CORE_FW' in file names)
            fs = re.sub(r"[^A-Za-z0-9._-]+", "_", uniq[low]).strip(" ._")
            if fs and fs.lower() != low and len(fs) >= 3:
                alias.setdefault(fs.lower(), (fs, self.key[low]))
        for low, (fs, k) in alias.items():
            if low not in self.key:
                uniq[low] = fs
                self.key[low] = k
        self.names = sorted(uniq.values(), key=lambda x: -len(x))
        self.users = sorted(set(str(u).strip() for u in users if u and len(str(u).strip()) >= 3), key=lambda x: -len(x))
        self.hosts = sorted(set(str(h).strip() for h in hosts if h and len(str(h).strip()) >= 3), key=lambda x: -len(x))
        # boundaries: letters / digits only - '_' and '-' join names to other words in file names
        # ('SIM-BR-BLR-FW-01_-_Changes_Summary_Report...'), so they must NOT protect a name from masking
        self._name_rx = [(re.compile(r"(?<![A-Za-z0-9])%s(?![A-Za-z0-9])" % re.escape(n), re.I), self.key[n.lower()]) for n in self.names]
        c = _connector()
        self._secrets = getattr(c, "redact_secrets", None) if c else None

    def pseudonym(self, name):
        return self.key.get(str(name or "").strip().lower(), "")

    def mask(self, text):
        t = str(text if text is not None else "")
        for h in self.hosts:
            t = re.sub(re.escape(h), "<server>", t, flags=re.I)
        t = re.sub(r"(?i)\bhttps?://[^/\s\"']+", "<server>", t)
        for u in self.users:
            t = re.sub(r"(?<![A-Za-z0-9])%s(?![A-Za-z0-9])" % re.escape(u), "<user>", t, flags=re.I)
        for rx, tag in self._name_rx:
            t = rx.sub(tag, t)
        t = re.sub(r"(?i)\b([A-Z]:\\Users\\)[^\\/\s\"']+", r"\1<user>", t)
        t = re.sub(r"[\w.+-]+@[\w-]+(\.[\w-]+)+", "<email>", t)
        t = re.sub(r"(?<![\w.])\d{1,3}(?:[._-]\d{1,3}){3}(?:/\d{1,2})?(?:[_-][A-Za-z0-9]+)*",
                   lambda m: "<ipv4>" if re.fullmatch(_IPV4 + r"(/\d{1,2})?", m.group(0)) else "<ip-name>", t)
        t = re.sub(r"(?<![\w:])(?:[0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{1,4}(?![\w:])|(?<![\w:])[0-9a-fA-F]{0,4}::[0-9a-fA-F:]*[0-9a-fA-F](?![\w:])",
                   "<ipv6>", t)
        if self._secrets:
            t = self._secrets(t)
        return t

    def leaks(self, text):
        """Categories of identifying data still present (never the values)."""
        # a known name / user next to anything but a letter or digit ('_', '-', '.', '/', space ...) counts as a leak
        found = []
        low = text.lower()
        b = r"(?<![a-z0-9])%s(?![a-z0-9])"
        if any(re.search(b % re.escape(n.lower()), low) for n in self.names):
            found.append("device name")
        if any(re.search(b % re.escape(u.lower()), low) for u in self.users):
            found.append("user name")
        if any(h.lower() in low for h in self.hosts):
            found.append("server / host name")
        if re.search(r"(?<![\w.])" + _IPV4 + r"(?![\w.])", text):
            found.append("IPv4 address")
        return found


# ------------------------------------------------------------------ collection
def _data_roots(tool_dir):
    out = []
    for d in sorted(glob.glob(os.path.join(tool_dir, "algosec_data*"))):
        if os.path.isdir(d):
            out.append(d)
    return out


def _latest_snapshots(root):
    latest = {}
    for p in sorted(glob.glob(os.path.join(root, "snapshots", "*", "*.json"))):
        if re.match(r"^\d{4}-\d{2}-\d{2}$", os.path.basename(os.path.dirname(p))):
            latest[os.path.basename(p)] = p
    snaps = []
    for p in sorted(latest.values()):
        try:
            with open(p, "r", encoding="utf-8") as f:
                snaps.append((p, json.load(f)))
        except (OSError, ValueError):
            continue
    return snaps


def _local_users(tool_dir):
    users = []
    p = os.path.join(tool_dir, "fwaudit_auth.json")
    try:
        with open(p, "r", encoding="utf-8") as f:
            d = json.load(f)
    except (OSError, ValueError):
        return users

    def walk(o):
        if isinstance(o, dict):
            for k, v in o.items():
                if str(k).lower() in ("username", "user", "user_name", "name") and isinstance(v, str):
                    users.append(v)
                walk(v)
            if isinstance(o.get("users"), dict):
                users.extend(str(k) for k in o["users"])
        elif isinstance(o, list):
            for v in o:
                walk(v)
    walk(d)
    return users


def _settings(tool_dir):
    p = os.path.join(tool_dir, "fwaudit_config.json")
    try:
        with open(p, "r", encoding="utf-8") as f:
            return (json.load(f) or {}).get("algosec") or {}
    except (OSError, ValueError):
        return {}


def _report_age_days(txt, now):
    t = str(txt or "")
    for fmt, rx in (("%Y-%m-%d", r"\d{4}-\d{2}-\d{2}"), ("%b-%d-%Y", r"[A-Z][a-z]{2}-\d{2}-\d{4}")):
        m = re.search(rx, t)
        if m:
            try:
                return (now.date() - datetime.datetime.strptime(m.group(0), fmt).date()).days
            except ValueError:
                pass
    return ""


def _csv(rows, header):
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(header)
    w.writerows(rows)
    return buf.getvalue()


def build_techsupport(tool_dir=None, out_dir=None, devices=None, settings=None, client=None, now=None, verify_file=None):
    """Write PolicyPulse_TechSupport_<time>.zip (+ the KEY file beside it, NOT inside).
    devices: the AlgoSec device list (firewalls + excluded entries) if connected; otherwise names come from
    stored snapshots. Returns {"zip", "key", "files", "devices", "warnings"}. Raises DiagError on a leak."""
    tool_dir = tool_dir or _here()
    now = now or datetime.datetime.now()
    s = dict(_settings(tool_dir))
    s.update(settings or {})
    out_dir = out_dir or os.path.join(tool_dir, "techsupport")
    devs = list(devices or [])
    if client is not None and not devs:
        devs = list(getattr(client, "_last_all_devices", None) or [])
    snaps = []
    for root in _data_roots(tool_dir):
        snaps.extend((root, p, sn) for p, sn in _latest_snapshots(root))
    names, hosts = [], []
    for d in devs:
        names.extend([d.get("tree"), d.get("display"), d.get("parent")])
        hosts.append(d.get("ip"))
    for _r, _p, sn in snaps:
        dv = sn.get("device") or {}
        names.extend([dv.get("tree"), dv.get("display"), dv.get("parent"), os.path.splitext(os.path.basename(_p))[0]])
        hosts.append(dv.get("ip"))
        for g in str(dv.get("group") or "").split(","):
            names.append(g.strip())
    base = str(s.get("base_url") or getattr(client, "base", "") or "")
    hn = re.sub(r"(?i)^https?://", "", base).split("/")[0].split(":")[0]
    hosts += [hn, os.environ.get("COMPUTERNAME", ""), os.environ.get("USERDOMAIN", "")]
    users = [s.get("username"), getattr(client, "username", ""), os.environ.get("USERNAME", "")] + _local_users(tool_dir)
    mk = Masker(names=[n for n in names if n], users=[u for u in users if u], hosts=[h for h in hosts if h])
    files, warnings = {}, []

    # summary
    lines = ["PolicyPulse tech-support file", "Generated: %s" % now.strftime("%Y-%m-%d %H:%M:%S"),
             "Generator: fwaudit_diag %s" % MODULE_VERSION, "",
             "Python: %s" % sys.version.split()[0], "Platform: %s %s" % (platform.system(), platform.release()), "",
             "PolicyPulse files (name, bytes, SHA-256 first 16):"]
    for p in sorted(glob.glob(os.path.join(tool_dir, "fwaudit_*.py"))):
        try:
            with open(p, "rb") as f:
                b = f.read()
            lines.append("  %-26s %9d  %s" % (os.path.basename(p), len(b), hashlib.sha256(b).hexdigest()[:16]))
        except OSError:
            pass
    pm = str(s.get("proxy") or "system")
    lines += ["", "AlgoSec settings (identifying values removed):",
              "  mode: %s" % (s.get("mode") or "mock"),
              "  server URL set: %s" % ("yes" if base else "no"),
              "  verify TLS: %s   CA file set: %s" % (s.get("verify_tls", True), "yes" if s.get("ca_file") else "no"),
              "  timeout: %s   workers: %s" % (s.get("timeout", ""), s.get("workers", "")),
              "  proxy: %s" % (pm if pm.lower() in ("system", "none") else "explicit proxy URL"),
              "  rules_paging: %s" % json.dumps(s.get("rules_paging") or {}, sort_keys=True),
              "  non_firewall_brands: %s   device_kinds overrides: %d" % (json.dumps(s.get("non_firewall_brands") or []),
                                                                         len(s.get("device_kinds") or {})),
              "  probe_max_age_hours: %s" % s.get("probe_max_age_hours", ""),
              "", "Environment:",
              "  HTTP_PROXY set: %s   HTTPS_PROXY set: %s   NO_PROXY set: %s" % tuple(
                  "yes" if (os.environ.get(k) or os.environ.get(k.lower())) else "no" for k in ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY")),
              "  data folders: %s" % (", ".join(os.path.basename(r) for r in _data_roots(tool_dir)) or "none"),
              "  stored snapshots (latest per firewall): %d" % len(snaps),
              "  device names known for masking: %d%s" % (len(mk.key), "" if devs else
                                                           "  (NOT connected to AlgoSec: only names from stored snapshots are known - "
                                                           "connect first so every AlgoSec device name is masked)")]
    files["summary.txt"] = "\n".join(lines) + "\n"

    # devices
    drows = []
    for d in devs:
        drows.append([mk.pseudonym(d.get("display")) or mk.pseudonym(d.get("tree")) or "DEV-?", d.get("kind", "firewall"),
                      d.get("kind_reason", ""), d.get("brand", ""), d.get("type", ""), "yes" if d.get("ip") else "no",
                      _report_age_days(d.get("last_report"), now)])
    files["devices.csv"] = _csv(drows, ["Device", "Kind", "Reason", "Brand", "Type", "Has IP", "AlgoSec report age (days)"]) if drows else \
        "Not connected to AlgoSec when the file was made - no live device list. See snapshots.csv.\n"

    # snapshots
    srows = []
    for root, p, sn in snaps:
        dv = sn.get("device") or {}
        rc = sn.get("rules_completeness") or {}
        srows.append([mk.pseudonym(dv.get("display")) or mk.pseudonym(os.path.splitext(os.path.basename(p))[0]) or "DEV-?",
                      os.path.basename(root), os.path.basename(os.path.dirname(p)), dv.get("kind", ""), dv.get("brand", ""),
                      len(sn.get("rules") or []), rc.get("verified", ""), rc.get("status", ""), len(sn.get("hits") or {}),
                      len(sn.get("unused") or {}), len(sn.get("objects") or {}), sn.get("connector", ""),
                      " | ".join(str(w) for w in (sn.get("warnings") or []))[:1500]])
    files["snapshots.csv"] = _csv(srows, ["Device", "Data folder", "Snapshot date", "Kind", "Brand", "Rules", "Count verified",
                                          "Completeness", "Hit counts", "Unused", "Objects", "Connector", "Warnings"])

    # probe + schema dumps (latest two of each, per data folder)
    for root in _data_roots(tool_dir):
        tag = "SIM" if "SIMULATED" in os.path.basename(root).upper() else "REAL"
        for pat, lab in (("algosec_api_probe_*.json", "probe"), ("AlgoSec_Schema_Dump_*.json", "schema_dump")):
            for p in sorted(glob.glob(os.path.join(root, pat)))[-2:]:
                try:
                    with open(p, "r", encoding="utf-8") as f:
                        files["%s_%s_%s" % (lab, tag, os.path.basename(p))] = f.read()
                except OSError:
                    pass

    # log tail
    for lp in (os.path.join(tool_dir, "fwaudit.log"), os.path.join(os.environ.get("TEMP", ""), "fwaudit.log")):
        if os.path.isfile(lp):
            try:
                with open(lp, "r", encoding="utf-8", errors="replace") as f:
                    tail = f.readlines()[-LOG_TAIL_LINES:]
                files["log_tail.txt"] = "".join(tail)
                break
            except OSError:
                pass
    files.setdefault("log_tail.txt", "No fwaudit.log found.\n")

    # system events
    dbp = os.path.join(tool_dir, "fwaudit_history.db")
    if os.path.isfile(dbp):
        try:
            con = sqlite3.connect(dbp)
            try:
                rows = con.execute("SELECT ts, role, category, action, outcome, detail FROM system_logs ORDER BY id DESC LIMIT ?",
                                   (EVENTS_MAX,)).fetchall()
            finally:
                con.close()
            files["system_events.csv"] = _csv([list(r) for r in reversed(rows)], ["Time", "Role", "Category", "Action", "Outcome", "Detail"])
        except sqlite3.Error as e:
            warnings.append("system events not readable: %s" % e)
    vp = verify_file or os.path.join(tool_dir, "verify_results.txt")
    if os.path.isfile(vp):
        try:
            with open(vp, "r", encoding="utf-8", errors="replace") as f:
                files["verify_results.txt"] = f.read()
        except OSError:
            pass

    files["README.txt"] = (
        "PolicyPulse tech-support file - generated %s\n\n"
        "Contents: %s\n\n"
        "Masking: firewall / device / group names -> DEV-nnn; AlgoSec server, API user, local users, Windows user and\n"
        "computer name -> <server> / <user> / <host>; IP addresses and IP-derived names -> <ipv4> / <ipv6> / <ip-name>;\n"
        "e-mail addresses, sessions, tokens, passwords and cookies -> masked. A leak check found none of the known\n"
        "names, users, server or IPv4 addresses in these files.\n\n"
        "The KEY file (DEV-nnn -> real name) is NOT in this ZIP. It stays next to it on the Bank PC.\n"
        "Review the files before sharing them, following the Bank's data-handling policy.\n"
        % (now.strftime("%Y-%m-%d %H:%M:%S"), ", ".join(sorted(files))))

    masked = dict((k, mk.mask(v)) for k, v in files.items())
    leaks = [(k, mk.leaks(v)) for k, v in masked.items()]
    leaks = [(k, c) for k, c in leaks if c]
    if leaks:
        raise DiagError("Tech-support file NOT written - identifying data still found after masking: %s"
                        % "; ".join("%s (%s)" % (k, ", ".join(c)) for k, c in leaks))
    os.makedirs(out_dir, exist_ok=True)
    stamp = now.strftime("%Y%m%d_%H%M%S")
    zp = os.path.join(out_dir, "PolicyPulse_TechSupport_%s.zip" % stamp)
    with zipfile.ZipFile(zp, "w", zipfile.ZIP_DEFLATED) as z:
        for k in sorted(masked):
            z.writestr(k, masked[k])
    kp = os.path.join(out_dir, "PolicyPulse_TechSupport_%s_KEY_keep-in-Bank.csv" % stamp)
    with open(kp, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["Pseudonym", "Real name (do NOT share)"])
        for n in sorted(mk.names, key=lambda x: mk.key[x.lower()]):
            w.writerow([mk.key[n.lower()], n])
    return {"zip": zp, "key": kp, "files": sorted(masked), "devices": len(mk.key), "warnings": warnings}


# ------------------------------------------------------------------ self-test
def run_selftest():
    import shutil
    import tempfile
    results = []

    def check(label, cond, detail=""):
        results.append((label, bool(cond)))
        print("%s %s%s" % ("PASS" if cond else "FAIL", label, ("  -> %s" % (detail,)) if (detail and not cond) else ""))

    tmp = tempfile.mkdtemp(prefix="fwaudit_diag_test_")
    try:
        for f in ("fwaudit_233.py", "fwaudit_algosec.py"):
            with open(os.path.join(tmp, f), "w", encoding="utf-8") as fh:
                fh.write("# stub\n")
        root = os.path.join(tmp, "algosec_data", "snapshots", "2026-11-30")
        os.makedirs(root)
        snap = {"device": {"display": "DC-CORE-FW-01", "tree": "10_20_30_40_vsys1", "brand": "Palo Alto", "ip": "10.20.30.40",
                           "group": "DC Core", "kind": "firewall"},
                "fetched_at": "2026-11-30 07:00:00", "rules": [{"id": "R1"}, {"id": "R2"}], "hits": {"R1": 4}, "unused": {},
                "objects": {"H_10.1.1.1": ["10.1.1.1"]}, "rules_completeness": {"verified": False, "status": "single answer"},
                "warnings": ["hit counts unavailable: device DC-CORE-FW-01 at 10.20.30.40 has no report"], "connector": "1.0.0"}
        with open(os.path.join(root, "DC-CORE-FW-01.json"), "w", encoding="utf-8") as fh:
            json.dump(snap, fh)
        with open(os.path.join(tmp, "algosec_data", "algosec_api_probe_20261130_132924.json"), "w", encoding="utf-8") as fh:
            json.dump({"checks": {"devices": {"error": "Permission Denied; User APIUSER01 is not an administrator"}}}, fh)
        with open(os.path.join(tmp, "fwaudit.log"), "w", encoding="utf-8") as fh:
            fh.write("2026-11-30 13:29:20 INFO fwaudit: Connected to https://algosec.bank.example as APIUSER01\n"
                     "2026-11-30 13:29:21 ERROR fwaudit: DC-CORE-FW-01 exportChanges HTTP 400 for 10_20_30_40_vsys1\n"
                     "2026-11-30 13:29:22 INFO fwaudit: file C:\\Users\\jdoe\\Desktop\\x.xlsx Cookie: PHPSESSID=abc123secret\n"
                     "2026-11-30 13:29:23 INFO fwaudit: BR-RTR-01 excluded (brand Cisco router) contact ops@bank.example\n"
                     "2026-11-30 13:29:24 INFO fwaudit: saved DC-CORE-FW-01_-_Changes_Summary_Report_Nov_30_2026.xlsx\n")
        con = sqlite3.connect(os.path.join(tmp, "fwaudit_history.db"))
        con.execute("CREATE TABLE system_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, user_name TEXT, role TEXT, "
                    "category TEXT, action TEXT, outcome TEXT, detail TEXT)")
        con.execute("INSERT INTO system_logs (ts, user_name, role, category, action, outcome, detail) VALUES "
                    "('2026-11-30 13:29:20', 'GANESH', 'Admin', 'Feature', 'ALGOSEC_CONNECT', 'SUCCESS', 'https://algosec.bank.example')")
        con.commit()
        con.close()
        with open(os.path.join(tmp, "fwaudit_auth.json"), "w", encoding="utf-8") as fh:
            json.dump({"users": {"GANESH": {"role": "Admin"}}}, fh)
        devs = [{"display": "DC-CORE-FW-01", "tree": "10_20_30_40_vsys1", "brand": "Palo Alto", "ip": "10.20.30.40",
                 "kind": "firewall", "kind_reason": "single firewall", "last_report": "2024-09-11-183000", "type": "FIREWALL"},
                {"display": "BR-RTR-01", "tree": "br_rtr_01", "brand": "Cisco router", "ip": "10.9.9.9", "kind": "non-firewall",
                 "kind_reason": "brand 'Cisco router' is not a firewall", "last_report": "", "type": "ROUTER"}]
        r = build_techsupport(tmp, os.path.join(tmp, "out"), devices=devs,
                              settings={"base_url": "https://algosec.bank.example", "username": "APIUSER01", "mode": "real"},
                              now=datetime.datetime(2026, 11, 30, 14, 0, 0))
        check("tech-support ZIP written with the expected parts", os.path.isfile(r["zip"]) and {
            "summary.txt", "devices.csv", "snapshots.csv", "log_tail.txt", "system_events.csv", "README.txt"} <= set(r["files"])
            and any(f.startswith("probe_REAL_") for f in r["files"]), r["files"])
        with zipfile.ZipFile(r["zip"]) as z:
            allt = "\n".join(z.read(n).decode("utf-8") for n in z.namelist())
            names = z.namelist()
        bad = [x for x in ("DC-CORE-FW-01", "10_20_30_40", "10.20.30.40", "APIUSER01", "algosec.bank.example", "GANESH", "jdoe",
                           "abc123secret", "ops@bank.example", "BR-RTR-01", "10.9.9.9", "DC Core") if x.lower() in allt.lower()]
        check("no device name, IP, server, API user, local user, Windows user, e-mail or session in the ZIP", not bad, bad)
        need = ["DEV-", "exportChanges HTTP 400", "Cisco router", "single answer", ",non-firewall,", ",810"]
        check("pseudonyms used and the diagnostic content kept (incl. AlgoSec report age 810 days)",
              all(x in allt for x in need), [x for x in need if x not in allt])
        check("key file beside the ZIP, NOT inside it", os.path.isfile(r["key"]) and not any("KEY" in n for n in names)
              and "DC-CORE-FW-01" in open(r["key"], encoding="utf-8").read())
        mk = Masker(names=["SECRET-FW"], users=["bob"], hosts=["10.1.1.1"])
        check("leak check refuses unmasked identifying data", mk.leaks("seen SECRET-FW at 10.2.3.4 by bob") ==
              ["device name", "user name", "IPv4 address"])
        check("leak check also catches a name joined by '_' / '-' (file names), but not inside an ordinary word",
              mk.leaks("SECRET-FW_-_Changes_Summary.xlsx") == ["device name"] and mk.leaks("bobcat XSECRET-FWX") == []
              and mk.mask("SECRET-FW_-_Changes_Summary.xlsx").startswith("DEV-001_-_Changes"))
        try:
            orig = Masker.mask
            Masker.mask = lambda self, t: t          # simulate a masking failure
            try:
                build_techsupport(tmp, os.path.join(tmp, "out2"), devices=devs, settings={"username": "APIUSER01"})
                refused = False
            except DiagError as e:
                refused = "NOT written" in str(e) and "10.20.30.40" not in str(e)
        finally:
            Masker.mask = orig
        check("bundle NOT written when masking misses something (error names the file, not the value)", refused
              and not os.path.isdir(os.path.join(tmp, "out2")))
        check("times and versions are not mistaken for addresses", Masker().mask("13:29:20 v1.0.0 2026-11-30 3.14.6") ==
              "13:29:20 v1.0.0 2026-11-30 3.14.6")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    failed = [l for l, ok in results if not ok]
    print("TECHSUPPORT SELFTEST %s (%d checks, %d failed)" % ("PASSED" if not failed else "FAILED", len(results), len(failed)))
    return not failed


def main(argv=None):
    import argparse
    p = argparse.ArgumentParser(prog="fwaudit_diag.py", description="PolicyPulse tech-support file (masked diagnostic bundle).")
    sub = p.add_subparsers(dest="cmd")
    t = sub.add_parser("techsupport", help="write the masked tech-support ZIP (local files only, no network)")
    t.add_argument("--dir", help="PolicyPulse folder (default: this file's folder)")
    t.add_argument("--out", help="output folder (default: <PolicyPulse folder>\\techsupport)")
    sub.add_parser("selftest")
    a = p.parse_args(argv)
    if a.cmd == "selftest":
        return 0 if run_selftest() else 1
    if a.cmd == "techsupport":
        try:
            r = build_techsupport(a.dir, a.out)
        except DiagError as e:
            print("ERROR: %s" % e)
            return 1
        print("Tech-support file: %s\nKey file (keep in the Bank, do not share): %s\nContents: %s"
              % (r["zip"], r["key"], ", ".join(r["files"])))
        return 0
    p.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
