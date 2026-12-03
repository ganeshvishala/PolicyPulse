"""
PolicyPulse - Mock AlgoSec Provider (fwaudit_mock.py)
=====================================================

OFFLINE DEVELOPMENT MODE - SIMULATED ALGOSEC DATA.

A local, in-process simulation of the AlgoSec ASMS REST API used for offline
development and testing. It serves the same paths and response shapes that the
real connector (fwaudit_algosec.py) parses, on 127.0.0.1 only, so the real
connector code is exercised unchanged. Nothing here talks to any network
outside this computer and no real credentials are used or accepted.

Separation of concerns
  * fwaudit_algosec.py  = REAL provider (production connector). No mock data.
  * fwaudit_mock.py     = MOCK provider (this file): synthetic dataset,
                          fault scenarios, and the small fixture used by the
                          connector's own self-test.

Every simulated firewall name starts with "SIM-" so simulated data can never be
mistaken for real Bank firewalls on screen or in exported reports.

Scenarios (MockAlgoSecProvider.set_scenario):
  normal, empty, partial, missing_fields, malformed_json, timeout,
  connection_failure, permission_denied, auth_failure, stale, incomplete_usage,
  no_recommendations, unsupported_rules, large

python fwaudit_mock.py selftest
"""
from __future__ import print_function

import collections
import datetime
import http.server
import importlib.util
import io
import ipaddress
import json
import os
import random
import re
import sys
import threading
import time
import urllib.parse
import zipfile

MODULE_VERSION = "1.0.0"
SIMULATED_LABEL = "OFFLINE DEVELOPMENT MODE - SIMULATED ALGOSEC DATA"
# Fake, non-secret credentials for the simulator only (any non-empty values are accepted).
MOCK_USER = "simulated.user"
MOCK_PASSWORD = "simulated-password-not-real"

SCENARIOS = collections.OrderedDict([
    ("normal", "Successful responses for every endpoint"),
    ("empty", "Every list is empty (no firewalls, no rules)"),
    ("partial", "Some endpoints fail or return only part of the data"),
    ("missing_fields", "Responses with fields left out"),
    ("malformed_json", "Data endpoints return invalid JSON"),
    ("timeout", "Data endpoints answer slower than the client timeout"),
    ("connection_failure", "The server drops every connection"),
    ("permission_denied", "API user lacks permission for data endpoints (HTTP 403)"),
    ("auth_failure", "Login is rejected"),
    ("stale", "Usage analysis is 30 days old"),
    ("incomplete_usage", "Hit counts unavailable, too few days of logs"),
    ("no_recommendations", "Analyses return no findings"),
    ("unsupported_rules", "Negated, IPv6, application-only, user-based and unresolved-object rules"),
    ("large", "Adds a firewall with 5,000 rules"),
    ("massive_rulebase", "Adds a firewall with 65,000 rules served in pages of 1,000"),
    ("readonly_account", "Read-only API user: exportChanges answers HTTP 403, everything else works"),
    ("proxy_error_html", "Data endpoints answer HTTP 502 with a proxy HTML page (headers, stack trace, cookie)"),
])

# ------------------------------------------------------------------ dataset
SVC = collections.OrderedDict([
    ("https", ["tcp/443/*"]), ("http", ["tcp/80/*"]), ("ssh", ["tcp/22/*"]), ("rdp", ["tcp/3389/*"]),
    ("oracle", ["tcp/1521/*"]), ("mssql", ["tcp/1433/*"]), ("mysql", ["tcp/3306/*"]), ("postgres", ["tcp/5432/*"]),
    ("dns-udp", ["udp/53/*"]), ("ntp", ["udp/123/*"]), ("snmp", ["udp/161/*"]), ("syslog", ["udp/514/*"]),
    ("smtp", ["tcp/25/*"]), ("ldap", ["tcp/389/*"]), ("ldaps", ["tcp/636/*"]), ("tcp-8443", ["tcp/8443/*"]),
    ("tcp-8080", ["tcp/8080/*"]), ("tcp-9443", ["tcp/9443/*"]), ("kafka", ["tcp/9092/*"]), ("mq", ["tcp/1414/*"]),
    ("telnet", ["tcp/23/*"]),
])
APPS = {"https": "ssl", "http": "web-browsing", "ssh": "ssh", "rdp": "ms-rdp", "oracle": "oracle", "mssql": "mssql-db",
        "mysql": "mysql", "postgres": "postgres", "dns-udp": "dns", "ntp": "ntp", "snmp": "snmp", "syslog": "syslog",
        "smtp": "smtp", "ldap": "ldap", "ldaps": "ldap", "kafka": "kafka", "mq": "ibm-mq"}


def _hosts(prefix, a, b):
    return ["%s.%d" % (prefix, i) for i in range(a, b)]


POOLS = {
    "WEB": _hosts("10.10.1", 11, 27), "APP": _hosts("10.20.1", 11, 27), "DB": _hosts("10.30.1", 11, 21),
    "JUMP": ["10.99.0.5", "10.99.0.6"], "MON": ["10.98.0.10", "10.98.0.11"], "DNS": ["10.0.0.53", "10.0.1.53"],
    "NTP": ["10.0.0.123"], "DMZ": _hosts("172.20.10", 11, 25), "PROXY": ["10.40.0.8", "10.40.0.9"],
    "PARTNER": ["100.64.10.5", "100.64.10.6", "100.64.12.20"], "MAIL": ["10.50.0.25"], "LDAP": ["10.0.2.10", "10.0.2.11"],
    "LOG": ["10.97.0.14"], "MQ": ["10.21.1.40", "10.21.1.41"],
}
NETS = {"WEB": "10.10.1.0/24", "APP": "10.20.1.0/24", "DB": "10.30.1.0/24", "DMZ": "172.20.10.0/24",
        "BR_MUM": "192.168.10.0/24", "BR_BLR": "192.168.20.0/24", "LAB": "10.250.0.0/16", "MGMT": "10.99.0.0/28"}

FLOWS = {
    "core": [("WEB", "APP", ["https", "tcp-8443", "tcp-9443"], "WEB_TO_APP"), ("APP", "DB", ["oracle", "mssql", "postgres"], "APP_TO_DB"),
             ("JUMP", "APP", ["ssh", "rdp"], "MGMT_TO_APP"), ("JUMP", "DB", ["ssh"], "MGMT_TO_DB"), ("MON", "APP", ["snmp"], "MON_TO_APP"),
             ("APP", "DNS", ["dns-udp", "ntp"], "APP_TO_INFRA"), ("APP", "MQ", ["mq", "kafka"], "APP_TO_MQ"),
             ("APP", "LDAP", ["ldap", "ldaps"], "APP_TO_LDAP"), ("APP", "LOG", ["syslog"], "APP_TO_SIEM")],
    "inet": [("ANY", "DMZ", ["https", "http"], "INET_TO_DMZ"), ("PROXY", "ANY", ["https", "http"], "PROXY_OUT"),
             ("PARTNER", "DMZ", ["tcp-8443", "https"], "PARTNER_TO_DMZ"), ("DMZ", "APP", ["https", "tcp-9443"], "DMZ_TO_APP"),
             ("MAIL", "ANY", ["smtp"], "MAIL_OUT")],
    "dmz": [("DMZ", "APP", ["https", "tcp-8443", "tcp-9443"], "DMZ_TO_APP"), ("JUMP", "DMZ", ["ssh"], "MGMT_TO_DMZ"),
            ("DMZ", "DNS", ["dns-udp", "ntp"], "DMZ_TO_INFRA"), ("MON", "DMZ", ["snmp"], "MON_TO_DMZ")],
    "branch": [("BRNET", "WEB", ["https", "http"], "BR_TO_WEB"), ("BRNET", "APP", ["tcp-9443", "https"], "BR_TO_APP"),
               ("BRNET", "DNS", ["dns-udp"], "BR_TO_DNS"), ("JUMP", "BRNET", ["ssh", "rdp"], "MGMT_TO_BR")],
    "lab": [("LABNET", "APP", ["https", "tcp-8080"], "LAB_TO_APP"), ("JUMP", "LABNET", ["ssh"], "MGMT_TO_LAB")],
}

# tree, display, brand, ip, model, group, profile, rule count, per-device usage conditions
DEVICES = [
    ("sim_dc_core_fw01", "SIM-DC-CORE-FW-01", "Palo Alto Networks", "10.255.0.11", "PA-5260", "DC Core", "core", 64, "ok"),
    ("sim_dr_core_fw01", "SIM-DR-CORE-FW-01", "Palo Alto Networks", "10.255.1.11", "PA-5260", "DR Core", "core", 0, "ok"),
    ("sim_dc_inet_fw01", "SIM-DC-INET-FW-01", "Check Point", "10.255.0.21", "CP-6600", "DC Internet", "inet", 46, "ok"),
    ("sim_dr_inet_fw01", "SIM-DR-INET-FW-01", "Check Point", "10.255.1.21", "CP-6600", "DR Internet", "inet", 0, "ok"),
    ("sim_dc_dmz_fw01", "SIM-DC-DMZ-FW-01", "Fortinet", "10.255.0.31", "FG-1800F", "DC DMZ", "dmz", 40, "stale"),
    ("sim_br_mum_fw01", "SIM-BR-MUM-FW-01", "Fortinet", "10.255.2.41", "FG-200F", "Branches", "branch", 32, "ok"),
    ("sim_br_blr_fw01", "SIM-BR-BLR-FW-01", "Cisco", "10.255.2.51", "ASA-5555", "Branches", "branch", 30, "short_logs"),
    ("sim_lab_fw99", "SIM-LAB-FW-99", "Juniper", "10.255.9.99", "SRX-345", "Lab", "lab", 22, "no_usage"),
]
BIG_DEVICE = ("sim_dc_big_fw01", "SIM-DC-BIG-FW-01", "Palo Alto Networks", "10.255.0.99", "PA-7080", "DC Big", "core", 5000, "ok")
MASSIVE_DEVICE = ("sim_dc_massive_fw01", "SIM-DC-MASSIVE-FW-01", "Palo Alto Networks", "10.255.0.98", "PA-7080", "DC Massive", "core", 65000, "ok")
RULES_PAGE_SIZE = 1000


def _obj_name(kind, val):
    if kind == "host":
        return "H_%s" % val
    if kind == "net":
        n = ipaddress.ip_network(val, strict=False)
        return "NET_%s_%d" % (n.network_address, n.prefixlen)
    return val


class Dataset(object):
    """Deterministic synthetic AlgoSec data (same seed -> same data)."""

    def __init__(self, seed=7, now=None, large=False, unsupported=False, massive=False):
        self.now = now or datetime.datetime.now().replace(second=0, microsecond=0)
        self.rng = random.Random(seed)
        self.objects = collections.OrderedDict()      # name -> [ips]
        self.devices = []                              # device dicts
        self.base_rules = {}                           # tree -> [raw rule]
        self.hits = {}                                 # tree -> {ruleId: count}
        self.last_use = {}                             # tree -> {ruleId: date}
        self.usage_cond = {}
        self.unattached = {}
        devs = list(DEVICES) + ([BIG_DEVICE] if large else []) + ([MASSIVE_DEVICE] if massive else [])
        self._rules_cache = {}
        for tree, disp, brand, ip, model, group, prof, n, cond in devs:
            self.devices.append({"name": tree, "display_name": disp, "brand_name": brand, "host_name": ip, "nodeType": "FIREWALL",
                                 "model": model, "group": group, "profile": prof, "lastReportTime": (self.now - datetime.timedelta(hours=self.rng.randint(2, 20))).strftime("%Y-%m-%d %H:%M")})
            self.usage_cond[tree] = cond
            if tree.startswith("sim_dr_"):
                continue
            self.base_rules[tree] = self._gen_rules(tree, prof, n, brand, unsupported)
        # DR mirrors of DC (with deliberate differences for DC/DR comparison)
        for dr, dc in (("sim_dr_core_fw01", "sim_dc_core_fw01"), ("sim_dr_inet_fw01", "sim_dc_inet_fw01")):
            src = self.base_rules[dc]
            mirror = []
            for i, r in enumerate(src):
                if i in (5, 17) or "_DC_ONLY_" in r.get("ruleName", ""):    # missing on DR
                    continue
                x = json.loads(json.dumps(r))
                x["ruleId"] = r["ruleId"].replace("DC", "DR")
                if i == 9:                             # different port on DR
                    x["service"] = [s for s in x["service"] if s != "tcp-9443"] + ["tcp-8443"]
                mirror.append(x)
            for j, x in enumerate(mirror, 1):
                x["ruleNum"] = str(j)
            self.base_rules[dr] = mirror
        for d in self.devices:
            self._gen_usage(d["name"])
        # objects defined but used by no rule (unattached)
        for d in self.devices:
            names = []
            for k in range(self.rng.randint(2, 5)):
                ipx = "10.240.%d.%d" % (self.rng.randint(0, 9), self.rng.randint(2, 250))
                nm = "OLD_H_%s" % ipx
                self.objects[nm] = [ipx]
                names.append(nm)
            self.unattached[d["name"]] = names

    # -- generation ------------------------------------------------------
    def _pool_obj(self, pool, tree):
        r = self.rng
        if pool == "ANY":
            return ["any"]
        if pool == "BRNET":
            net = NETS["BR_MUM"] if "mum" in tree else NETS["BR_BLR"]
            nm = _obj_name("net", net)
            self.objects[nm] = [net]
            return [nm]
        if pool == "LABNET":
            nm = _obj_name("net", NETS["LAB"])
            self.objects[nm] = [NETS["LAB"]]
            return [nm]
        hosts = POOLS[pool]
        pick = r.random()
        if pool in NETS and pick < 0.18:
            nm = _obj_name("net", NETS[pool])
            self.objects[nm] = [NETS[pool]]
            return [nm]
        if pick < 0.30 and len(hosts) >= 4:
            members = sorted(r.sample(hosts, r.randint(3, min(5, len(hosts)))), key=lambda x: tuple(int(p) for p in x.split(".")))
            nm = "GRP_%s_%s" % (pool, "_".join(m.split(".")[-1] for m in members[:3]))
            self.objects[nm] = members
            return [nm]
        out = []
        for h in r.sample(hosts, min(len(hosts), r.randint(1, 3))):
            nm = _obj_name("host", h)
            self.objects[nm] = [h]
            out.append(nm)
        return out

    def _gen_rules(self, tree, prof, n, brand, unsupported):
        r = self.rng
        code = tree.replace("sim_", "").replace("_fw", "").replace("_", "-").upper()
        flows = FLOWS[prof]
        rules = []
        for i in range(max(1, n - 4)):
            src_p, dst_p, svcs, label = flows[i % len(flows)] if n < 200 else flows[r.randrange(len(flows))]
            svc = r.sample(svcs, r.randint(1, len(svcs)))
            rfc = "RFC25%07d" % r.randint(1000000, 9999999)
            named_rfc = r.random() < 0.65
            rid = "R-%s-%04d" % (code, i + 1)
            rule = {"ruleNum": str(i + 1), "ruleId": rid,
                    "ruleName": ("%s_%s" % (rfc, label)) if named_rfc else ("%s_%02d" % (label, i + 1)),
                    "source": self._pool_obj(src_p, tree), "destination": self._pool_obj(dst_p, tree), "service": svc,
                    "application": [APPS[s] for s in svc if s in APPS] if brand.startswith("Palo") else [],
                    "action": "allow", "enable": "enabled", "log": "1",
                    "comment": ("%s - %s access" % (rfc, label.replace("_", " ").lower())) if (named_rfc or r.random() < 0.4) else "",
                    "sourceZone": src_p.lower() if brand.startswith("Palo") else "", "destinationZone": dst_p.lower() if brand.startswith("Palo") else ""}
            if r.random() < 0.05:
                rule["enable"] = "disabled"
            if r.random() < 0.06:
                rule["log"] = "0"
            rules.append(rule)
        # risky, deny, duplicate, cleanup
        if n >= 10:
            dst = "DB" if prof == "core" else ("DMZ" if prof in ("inet", "dmz") else "WEB")
            rules.append({"ruleNum": "", "ruleId": "R-%s-ANY1" % code, "ruleName": "TEMP_ANY_TO_%s" % dst, "source": ["any"],
                          "destination": self._pool_obj(dst, tree), "service": ["tcp-8080"], "application": [], "action": "allow",
                          "enable": "enabled", "log": "0", "comment": "", "sourceZone": "", "destinationZone": ""})
            rules.append({"ruleNum": "", "ruleId": "R-%s-DENYTEL" % code, "ruleName": "BLOCK_TELNET", "source": ["any"], "destination": ["any"],
                          "service": ["telnet"], "application": [], "action": "deny", "enable": "enabled", "log": "1",
                          "comment": "Security baseline", "sourceZone": "", "destinationZone": ""})
            dup = json.loads(json.dumps(rules[2]))
            dup.update(ruleId="R-%s-DUP1" % code, ruleName="%s_COPY" % rules[2]["ruleName"][:40], comment="")
            rules.append(dup)
        if prof in ("core", "inet") and n < 200:
            # a DC-only flow with addresses used nowhere else -> genuinely 'Missing on DR' in the DC/DR comparison
            for k, (a, b, p_) in enumerate((("10.60.0.10", "10.61.0.10", "tcp-9443"), ("10.60.0.11", "10.61.0.11", "mq"))):
                for h in (a, b):
                    self.objects[_obj_name("host", h)] = [h]
                rules.append({"ruleNum": "", "ruleId": "R-%s-DCONLY%d" % (code, k + 1), "ruleName": "RFC2512%06d_DC_ONLY_BATCH_%d" % (k + 1, k + 1),
                              "source": [_obj_name("host", a)], "destination": [_obj_name("host", b)], "service": [p_], "application": [],
                              "action": "allow", "enable": "enabled", "log": "1", "comment": "DC-only batch flow (SIMULATED)",
                              "sourceZone": "", "destinationZone": ""})
        if unsupported:
            rules.extend(self._unsupported_rules(code))
        rules.append({"ruleNum": "", "ruleId": "R-%s-CLEANUP" % code, "ruleName": "CLEANUP_DENY_ALL", "source": ["any"], "destination": ["any"],
                      "service": ["any"], "application": [], "action": "deny", "enable": "enabled", "log": "1", "comment": "Default deny",
                      "sourceZone": "", "destinationZone": ""})
        for j, x in enumerate(rules, 1):
            x["ruleNum"] = str(j)
        return rules

    def _unsupported_rules(self, code):
        self.objects["H_2001:db8:10::15"] = ["2001:db8:10::15"]
        self.objects["GRP_DYNAMIC_TAG_APPS"] = []          # dynamic group: no IPs resolvable
        base = {"application": [], "action": "allow", "enable": "enabled", "log": "1", "comment": "", "sourceZone": "", "destinationZone": ""}
        out = []
        for k, (nm, src, dst, svc, extra) in enumerate((
                ("NEGATED_SRC_TO_APP", ["NET_10.99.0.0_28"], ["H_10.20.1.11"], ["https"], {"isNegateSource": True}),
                ("IPV6_WEB", ["any"], ["H_2001:db8:10::15"], ["https"], {}),
                ("APP_ID_ONLY", ["H_10.10.1.11"], ["any"], ["application-default"], {"application": ["salesforce-base"]}),
                ("USER_BASED_VPN", ["any"], ["H_10.20.1.12"], ["rdp"], {"user": ["BANK\\vpn-admins"]}),
                ("DYNAMIC_GROUP_RULE", ["GRP_DYNAMIC_TAG_APPS"], ["H_10.30.1.11"], ["oracle"], {}))):
            self.objects.setdefault("NET_10.99.0.0_28", ["10.99.0.0/28"])
            x = dict(base, ruleNum="", ruleId="R-%s-UNS%d" % (code, k + 1), ruleName=nm, source=src, destination=dst, service=svc)
            x.update(extra)
            out.append(x)
        return out

    def _gen_usage(self, tree):
        r = self.rng
        hits, last = {}, {}
        for x in self.base_rules[tree]:
            rid = x["ruleId"]
            if x["ruleName"] == "CLEANUP_DENY_ALL":
                hits[rid] = r.randint(200000, 900000)
            elif x["enable"] == "disabled":
                hits[rid] = 0
            elif r.random() < 0.14 or x["ruleName"].startswith("TEMP_ANY"):
                hits[rid] = 0
            else:
                hits[rid] = int(r.lognormvariate(6, 2)) + 1
            if hits[rid] == 0:
                last[rid] = "" if r.random() < 0.3 else (self.now - datetime.timedelta(days=r.randint(95, 420))).strftime("%Y-%m-%d")
        self.hits[tree] = hits
        self.last_use[tree] = last

    # -- versions (simulated daily changes) --------------------------------
    def rules_for(self, tree, version=1):
        key = (tree, version)
        if key not in self._rules_cache:
            self._rules_cache[key] = self._rules_for(tree, version)
        return self._rules_cache[key]

    def _rules_for(self, tree, version=1):
        rules = json.loads(json.dumps(self.base_rules.get(tree) or []))
        for v in range(2, max(1, version) + 1):
            if len(rules) < 12:
                break
            code = tree.replace("sim_", "").upper()
            k = v - 1
            new = json.loads(json.dumps(rules[1]))
            new.update(ruleId="R-%s-NEW%d" % (code, k), ruleName="RFC2511%06d_NEW_ACCESS_%d" % (100000 + k, k), comment="RFC2511%06d - new" % (100000 + k))
            rules.insert(len(rules) - 1, new)
            rules.pop(4 + (k % 5))
            ed = rules[7 + (k % 5)]
            if "tcp-8443" not in ed["service"]:
                ed["service"] = list(ed["service"]) + ["tcp-8443"]
        for j, x in enumerate(rules, 1):
            x["ruleNum"] = str(j)
        return rules

    # -- per-rule analyses ---------------------------------------------------
    def _date(self, days_ago, hour=12):
        return (self.now - datetime.timedelta(days=days_ago)).replace(hour=hour, minute=0).strftime("%Y-%m-%d %H:%M")

    def permissive(self, tree, rules, scenario):
        """AlgoSec 'tighten permissive rules' items for a device."""
        rr = random.Random("perm-" + tree)
        items = []
        hits = self.hits.get(tree, {})
        for x in rules:
            if x["action"] != "allow" or x["enable"] != "enabled" or not hits.get(x["ruleId"]):
                continue
            multi = any(len(x[f]) > 1 for f in ("source", "destination", "service")) or any(
                n.startswith(("NET_", "GRP_")) for n in x["source"] + x["destination"])
            if not multi or rr.random() < 0.35:
                continue
            tb, recs, total, last = [], [], 0, ""
            all_zero_field = rr.random() < 0.06   # deliberately inconsistent usage (tests 'Inconclusive')
            for fld, ft in (("source", "src"), ("destination", "dst"), ("service", "srv")):
                names = x[fld]
                if names == ["any"]:
                    continue
                used_any = False
                for idx, nm in enumerate(names):
                    zero = (rr.random() < 0.3 and len(names) > 1 and not (idx == len(names) - 1 and not used_any)) or (all_zero_field and ft == "src")
                    if ft == "srv":
                        port = SVC.get(nm, ["tcp/0/*"])[0].replace("/*", "")
                        if zero:
                            tb.append({"fieldType": "srv", "definition": "SERVICE", "name": nm, "density": "0", "densityMeaning": "Sparse",
                                       "unused": [port], "usage": []})
                        else:
                            c = rr.randint(5, 50000)
                            d = self._date(rr.randint(0, 20))
                            total += c
                            last = max(last, d)
                            used_any = True
                            tb.append({"fieldType": "srv", "definition": "SERVICE", "name": nm, "density": "100", "densityMeaning": "Dense",
                                       "unused": [], "usage": [{"name": port.replace("/", ":*:"), "count": c, "date": d, "percentage": "100"}]})
                        continue
                    ips = self.objects.get(nm) or []
                    if not ips:
                        continue
                    if zero:
                        tb.append({"fieldType": ft, "definition": "NETWORK_OBJECT", "name": nm, "density": "0", "densityMeaning": "Sparse",
                                   "unused": [_range_text(i) for i in ips], "usage": []})
                        continue
                    used_any = True
                    if len(ips) == 1 and "/" not in ips[0]:
                        c = rr.randint(5, 80000)
                        d = self._date(rr.randint(0, 25))
                        total += c
                        last = max(last, d)
                        tb.append({"fieldType": ft, "definition": "NETWORK_OBJECT", "name": nm, "density": "100", "densityMeaning": "Dense",
                                   "unused": [], "usage": [{"name": ips[0], "count": c, "date": d, "percentage": "100"}]})
                        continue
                    # network or group: partially used
                    cands = []
                    for i in ips:
                        if "/" in i:
                            net = ipaddress.ip_network(i, strict=False)
                            cands.extend(str(net.network_address + rr.randint(1, min(250, net.num_addresses - 2))) for _ in range(3))
                        else:
                            cands.append(i)
                    used = sorted(set(rr.sample(cands, max(1, min(len(cands), rr.randint(1, 3))))), key=_ipkey)
                    usage = []
                    for u in used:
                        c = rr.randint(3, 30000)
                        d = self._date(rr.randint(0, 30))
                        total += c
                        last = max(last, d)
                        usage.append({"name": u, "count": c, "date": d, "percentage": "%.1f" % (100.0 / len(used))})
                    tb.append({"fieldType": ft, "definition": "NETWORK_OBJECT", "name": nm, "density": "<0.01", "densityMeaning": "Sparse",
                               "unused": _unused_ranges(ips, used), "usage": usage})
                    recs.append({"fieldType": ft, "name": "New_Object_%s_%s" % (ft, x["ruleNum"]), "definition": ["%s/32" % u for u in used],
                                 "recommendationOperation": "create a new object and replace"})
            if not tb:
                continue
            rd = {"ruleId": x["ruleId"], "ruleNumber": int(x["ruleNum"]), "ruleName": x["ruleName"], "sources": x["source"],
                  "destinations": x["destination"], "services": x["service"], "action": x["action"]}
            items.append({"ruleData": rd, "count": total, "percentage": "%.3f%%" % rr.uniform(0.001, 2), "lastUse": last,
                          "tightenPermissiveRuleRecommendations": recs, "trafficBreakdown": tb})
        return items

    def meta(self, tree, scenario):
        cond = self.usage_cond.get(tree, "ok")
        calc = self.now - datetime.timedelta(days=1, hours=3)
        total, with_logs, without = 90, 87, 3
        if cond == "stale" or scenario == "stale":
            calc = self.now - datetime.timedelta(days=30 if scenario == "stale" else 21)
        if cond == "short_logs" or scenario == "incomplete_usage":
            total, with_logs, without = 30, 9, 21
        return {"totalLogDays": total, "daysWithLogs": with_logs, "daysWithoutLogs": without, "reportName": "afa-%d" % (900 + DEVICE_INDEX.get(tree, 0)),
                "calculationTime": calc.strftime("%Y-%m-%d %H:%M"), "startDate": (calc - datetime.timedelta(days=total)).strftime("%Y-%m-%d"),
                "endDate": calc.strftime("%Y-%m-%d"), "dataSource": "SIMULATED"}


DEVICE_INDEX = dict((d[0], i) for i, d in enumerate(DEVICES + [BIG_DEVICE, MASSIVE_DEVICE]))


def _ipkey(s):
    try:
        return (0, int(ipaddress.ip_address(s)))
    except ValueError:
        return (1, s)


def _range_text(spec):
    if "/" in spec:
        n = ipaddress.ip_network(spec, strict=False)
        return "%s - %s" % (n.network_address, n.broadcast_address)
    return spec


def _unused_ranges(specs, used):
    used_i = sorted(int(ipaddress.ip_address(u)) for u in used)
    out = []
    for spec in specs:
        if "/" in spec:
            n = ipaddress.ip_network(spec, strict=False)
            a, b = int(n.network_address), int(n.broadcast_address)
        else:
            a = b = int(ipaddress.ip_address(spec))
        cur = a
        for u in used_i:
            if u < a or u > b:
                continue
            if u > cur:
                out.append("%s - %s" % (ipaddress.ip_address(cur), ipaddress.ip_address(u - 1)) if u - 1 > cur else str(ipaddress.ip_address(cur)))
            cur = u + 1
        if cur <= b:
            out.append("%s - %s" % (ipaddress.ip_address(cur), ipaddress.ip_address(b)) if b > cur else str(ipaddress.ip_address(cur)))
    return out


def _simulated_zip(title, lines):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("SIMULATED_ALGOSEC_REPORT_README.txt", "\r\n".join(
            ["SIMULATED ALGOSEC REPORT - NOT GENERATED BY AN ALGOSEC SERVER", SIMULATED_LABEL, "", title, ""] + list(lines)))
    return buf.getvalue()


# ------------------------------------------------------------------ server
class MockAlgoSecServer(object):
    """Local HTTP server speaking the AlgoSec REST paths used by PolicyPulse."""

    DATA_FREE = ("/fa/server/connection/login", "/fa/server/connection/logout")

    def __init__(self, conn=None, scenario="normal", seed=7, delay=6.0):
        self.conn = conn
        self.seed = seed
        self.state = {"scenario": scenario, "version": 1, "delay": float(delay), "sessions": set(), "logins": 0, "logouts": 0,
                      "calls": collections.Counter(), "export_calls": []}
        self._build()
        self.httpd = None

    def _build(self):
        sc = self.state["scenario"]
        self.data = Dataset(self.seed, large=(sc == "large"), unsupported=(sc == "unsupported_rules"), massive=(sc == "massive_rulebase"))

    def set_scenario(self, name):
        if name not in SCENARIOS:
            raise ValueError("unknown scenario %r" % name)
        special = ("large", "unsupported_rules", "massive_rulebase")
        rebuild = name in special or self.state["scenario"] in special
        self.state["scenario"] = name
        if rebuild:
            self._build()

    def advance_day(self):
        self.state["version"] += 1
        return self.state["version"]

    def start(self):
        srv_self = self

        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def log_message(self, *a):
                pass

            def do_GET(self):
                self._safe("GET")

            def do_POST(self):
                self._safe("POST")

            def _safe(self, method):
                try:
                    srv_self._handle(self, method)
                except (ConnectionError, OSError):
                    pass          # the client gave up (timeout scenario) - nothing to report

            def handle(self):
                try:
                    http.server.BaseHTTPRequestHandler.handle(self)
                except (ConnectionError, OSError):
                    pass

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.httpd.daemon_threads = True
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        return "http://127.0.0.1:%d" % self.httpd.server_address[1]

    def stop(self):
        if self.httpd is not None:
            self.httpd.shutdown()
            self.httpd.server_close()
            self.httpd = None

    # -- helpers ---------------------------------------------------------------
    @staticmethod
    def _send(h, code, obj, ctype="application/json"):
        b = obj if isinstance(obj, (bytes, bytearray)) else json.dumps(obj).encode()
        h.send_response(code)
        h.send_header("Content-Type", ctype)
        h.send_header("Content-Length", str(len(b)))
        h.send_header("X-PolicyPulse-Data", "SIMULATED")
        h.end_headers()
        h.wfile.write(b)

    def _dev(self, key):
        for d in self.data.devices:
            if key in (d["name"], d["display_name"]):
                return d
        return None

    def _rules(self, tree):
        rs = self.data.rules_for(tree, self.state["version"])          # cached: copy before changing anything
        if self.state["scenario"] == "missing_fields":
            rs = json.loads(json.dumps(rs))
            for i, x in enumerate(rs):
                if i % 3 == 0:
                    x.pop("ruleName", None)
                    x.pop("comment", None)
                if i % 4 == 0:
                    x.pop("sourceZone", None)
                    x.pop("application", None)
        return rs

    @staticmethod
    def _pages(items, q, size_key="pageSize", page_key="pageNumber", default=500):
        size = int((q.get(size_key) or [default])[0] or default)
        page = int((q.get(page_key) or [0])[0] or 0)
        total = max(1, (len(items) + size - 1) // size)
        return items[page * size:(page + 1) * size], total

    def _handle(self, h, method):
        st = self.state
        sc = st["scenario"]
        u = urllib.parse.urlparse(h.path)
        q = urllib.parse.parse_qs(u.query)
        ln = int(h.headers.get("Content-Length") or 0)
        body = h.rfile.read(ln) if ln else b""
        p = u.path
        st["calls"][p] += 1
        if sc == "connection_failure":
            h.close_connection = True
            try:
                h.connection.shutdown(2)
            except OSError:
                pass
            return
        if p == "/fa/server/connection/login":
            d = json.loads(body or b"{}")
            if sc == "auth_failure" or not d.get("username") or not d.get("password"):
                return self._send(h, 403, {"status": False, "message": "Login Failed: incorrect username or password (SIMULATED)"})
            sid = "sim-session-%d" % (st["logins"] + 1)
            st["logins"] += 1
            st["sessions"].add(sid)
            return self._send(h, 200, {"status": True, "SessionID": sid})
        if p == "/fa/server/connection/logout":
            st["logouts"] += 1
            return self._send(h, 200, {"status": True})
        ck = h.headers.get("Cookie") or ""
        sid = (q.get("session") or [""])[0] or (ck.split("PHPSESSID=")[-1] if "PHPSESSID=" in ck else "")
        if sid not in st["sessions"]:
            return self._send(h, 401, {"error": "Unauthorized - session expired"})
        inventory = p in ("/afa/api/v1/devices", "/afa/api/v1/allowedDevices", "/afa/api/v1/groups")
        if sc == "timeout" and not inventory:
            time.sleep(st["delay"])
        if sc == "malformed_json" and not inventory:
            return self._send(h, 200, b'{"status": true, "data": [ {"ruleId": "R-1", ', "application/json")
        if sc == "proxy_error_html" and not inventory:
            page = ("<html><head><title>502 Bad Gateway</title></head><body><h1>Bad Gateway</h1><p>The proxy server received an invalid "
                    "response from an upstream server (SIMULATED).</p><pre>Traceback (most recent call last):\n  File \"/opt/afa/api.py\", "
                    "line 88, in handle\nRuntimeError: upstream reset\n\tat com.algosec.afa.RulesService.get(RulesService.java:211)\n</pre>\n"
                    "Via: 1.1 sim-proxy01.example.internal\nX-Forwarded-For: 10.9.8.7\nSet-Cookie: PHPSESSID=simcookie123; path=/\n"
                    "</body></html>").encode()
            return self._send(h, 502, page, "text/html")
        if sc == "permission_denied" and not inventory:
            return self._send(h, 403, {"status": False, "message": "Access denied: insufficient privileges for this API (SIMULATED)"})
        try:
            return self._route(h, method, p, q, body)
        except (ConnectionError, OSError):
            raise
        except Exception as e:  # a simulator bug must never hang the client
            return self._send(h, 500, {"status": False, "message": "Simulator error: %s" % e})

    def _route(self, h, method, p, q, body):
        st, sc, D = self.state, self.state["scenario"], self.data
        empty = sc == "empty"
        if p in ("/afa/api/v1/devices", "/afa/api/v1/allowedDevices"):
            if empty:
                return self._send(h, 200, [])
            out = []
            for d in D.devices:
                x = {"name": d["name"], "display_name": d["display_name"], "brand_name": d["brand_name"], "host_name": d["host_name"],
                     "nodeType": d["nodeType"], "lastReportTime": d["lastReportTime"]}
                if sc == "missing_fields" and d["name"].endswith("01"):
                    x.pop("brand_name")
                    x.pop("host_name")
                out.append(x)
            return self._send(h, 200, out)
        if p == "/afa/api/v1/groups":
            if sc == "partial":
                return self._send(h, 404, {"error": "Not found"})
            groups = collections.OrderedDict()
            for d in D.devices:
                groups.setdefault(d["group"], []).append({"entityType": "FIREWALL", "name": d["name"], "displayName": d["display_name"]})
            return self._send(h, 200, [{"entityType": "GROUP", "name": k.lower().replace(" ", "_"), "displayName": k, "firewalls": v}
                                       for k, v in groups.items()])
        if p == "/afa/api/v1/rules":
            ent = (q.get("entity") or [""])[0]
            d = self._dev(ent)
            if d is None:
                return self._send(h, 404, {"status": False, "message": "Entity %s not found (SIMULATED)" % ent})
            rs = [] if empty else self._rules(d["name"])
            if sc == "massive_rulebase" and len(rs) > RULES_PAGE_SIZE:
                # paged answer: the server advertises its paging, the client follows it
                p = int((q.get("pageNumber") or [0])[0] or 0)
                size = int((q.get("pageSize") or [RULES_PAGE_SIZE])[0] or RULES_PAGE_SIZE)
                st["rules_pages"] = st.get("rules_pages", 0) + 1
                return self._send(h, 200, {"totalPages": (len(rs) + size - 1) // size, "pageNumber": p, "pageSize": size,
                                           "totalElements": len(rs), "content": [{"name": d["name"], "rules": rs[p * size:(p + 1) * size]}]})
            return self._send(h, 200, [{"name": d["name"], "rules": rs}])
        if p == "/fa/server/network_objects/read":
            d = self._dev((q.get("entity") or [""])[0])
            if d is None:
                return self._send(h, 404, {"status": False, "message": "Entity not found"})
            used = set(n for x in D.rules_for(d["name"], st["version"]) for n in x["source"] + x["destination"])
            vals = [{"name": n, "ipaddresses": ips, "ipType": "IPv6" if ips and ":" in ips[0] else "IPv4"}
                    for n, ips in D.objects.items() if n in used or n in D.unattached.get(d["name"], [])]
            if empty:
                vals = []
            size = int((q.get("size") or [5000])[0])
            page = int((q.get("page") or [1])[0])
            total = max(1, (len(vals) + size - 1) // size)
            if sc == "partial" and page >= 2:
                vals = []
            chunk = vals[(page - 1) * size: page * size]
            return self._send(h, 200, {"totalPages": total, "totalElements": len(vals), "currPageNumber": page, "currPageElements": len(chunk),
                                       "status": True, "entitiesReponses": [{"name": d["display_name"], "values": chunk}]})
        if p == "/afa/api/v1/network_services":
            vals = [] if empty else [{"id": i + 1, "name": k, "serviceDefinitions": v} for i, (k, v) in enumerate(SVC.items())]
            return self._send(h, 200, {"totalPages": 1, "currPageNumber": 0, "status": True, "entitiesReponses": [{"name": "services", "values": vals}]})
        if p == "/ms-policy-optimizations/api/v1/rules/hit-count":
            d = json.loads(body or b"{}")
            tree = d.get("deviceTreeName")
            dv = self._dev(tree or "")
            if dv is None:
                return self._send(h, 404, {"status": "ERROR", "message": "Device not found"})
            if sc in ("partial", "incomplete_usage") or D.usage_cond.get(dv["name"]) == "no_usage":
                return self._send(h, 404 if sc != "partial" else 500, {"status": "ERROR", "message": "Hit-count data not available (SIMULATED)"})
            content = [] if empty else [{"ruleId": k, "count": v} for k, v in D.hits.get(dv["name"], {}).items()]
            if sc == "missing_fields":
                for c in content[::5]:
                    c.pop("count")
            return self._send(h, 200, {"status": "OK", "data": {"deviceTreeName": dv["name"], "ruleIds": {"content": content, "totalPages": 1}}})
        m = re.match(r"^/ms-policy-optimizations/api/v1/(rules|objects)/(unused|covered|tightenPermissive|consolidated|specialCase|unattached)/(.+)$", p)
        if m:
            return self._optimizations(h, m.group(2), urllib.parse.unquote(m.group(3)), q)
        m = re.match(r"^/afa/api/v1/rule/policy-optimization/(.+)/(disabledrules|withoutlogging|withoutcomment)$", p)
        if m:
            dv = self._dev(urllib.parse.unquote(m.group(1)))
            if dv is None:
                return self._send(h, 404, {"error": "Device not found"})
            rs = [] if empty or sc == "no_recommendations" else self._rules(dv["name"])
            kind = m.group(2)
            sel = [x for x in rs if (kind == "disabledrules" and x.get("enable") == "disabled") or (kind == "withoutlogging" and x.get("log") == "0")
                   or (kind == "withoutcomment" and not x.get("comment"))]
            content = [{"ruleId": x["ruleId"], "ruleNum": x["ruleNum"], "ruleName": x.get("ruleName", ""), "source": x["source"],
                        "destination": x["destination"], "service": x["service"], "action": x["action"], "comment": [x.get("comment", "")]} for x in sel]
            page, total = self._pages(content, q)
            return self._send(h, 200, {"totalPages": total, "content": page})
        if p == "/fa/server/risks/riskyRules":
            dv = self._dev((q.get("entity") or [""])[0])
            if dv is None:
                return self._send(h, 404, {"status": False, "message": "Entity not found"})
            rs = [] if empty or sc == "no_recommendations" else [x for x in self._rules(dv["name"]) if x["action"] == "allow" and (
                "any" in x["source"] or "any" in x["destination"] or "telnet" in x["service"] or "tcp-8080" in x["service"])]
            risky = [{"ruleNum": x["ruleNum"], "ruleId": x["ruleId"], "ruleName": x.get("ruleName", ""), "source": x["source"],
                      "destination": x["destination"], "service": x["service"], "action": x["action"],
                      "risks": [{"code": "SIM-R%02d" % (i % 7 + 1), "severity": "HIGH" if "any" in x["source"] else "MEDIUM",
                                 "title": "Access from any source" if "any" in x["source"] else "Non-standard clear-text port"}]}
                     for i, x in enumerate(rs)]
            if (q.get("responseType") or [""])[0].upper() == "CSV":
                lines = ["Device,Rule,Id,Source,Destination,Service,Action,High Risks,Medium Risks"] + [
                    "%s,%s,%s,[%s],[%s],[%s],%s,%d,%d" % (dv["display_name"], x["ruleNum"], x["ruleId"], " ".join(x["source"]), " ".join(x["destination"]),
                                                       " ".join(x["service"]), x["action"], int(x["risks"][0]["severity"] == "HIGH"),
                                                       int(x["risks"][0]["severity"] != "HIGH")) for x in risky]
                return self._send(h, 200, {"status": True, "riskyRules": "\n".join(lines) + "\n"})
            return self._send(h, 200, {"status": True, "riskyRules": risky})
        if p.startswith("/afa/api/v1/seikan/journal/report/"):
            return self._send(h, 200, {"status": True, "changes": []})
        if p.startswith("/afa/api/v1/seikan/journal/"):
            n = 0 if empty else 3 * (st["version"] - 1)
            return self._send(h, 200, {"totalNumberChanges": n, "summary": "CHANGED" if n else "NO_CHANGES",
                                       "changesStatus": {"ruleChanges": {"status": "CHANGED" if n else "NO_CHANGES", "count": n}}})
        if p == "/afa/api/v1/report/findAllReports":
            tree = (q.get("deviceName") or [""])[0]
            i = DEVICE_INDEX.get(tree, 0)
            return self._send(h, 200, [] if empty else [
                {"report_id": "afa-%d" % (800 + i), "status": "COMPLETED", "completed_on": (D.now - datetime.timedelta(days=8)).strftime("%b-%d-%Y %H:%M")},
                {"report_id": "afa-%d" % (900 + i), "status": "COMPLETED", "completed_on": (D.now - datetime.timedelta(days=1)).strftime("%b-%d-%Y %H:%M")}])
        m = re.match(r"^/afa/api/v1/seikan/report/(.+)/export/pdf$", p)
        if m:
            d = json.loads(body or b"null")
            pages = [x.get("pageName") for x in (d if isinstance(d, list) else (d or {}).get("pagesToExportRequest") or [])]
            st["pdf_pages"] = pages
            return self._send(h, 200, "/afa/sim/work/%s-simulated-report.zip" % m.group(1))
        m = re.match(r"^/afa/sim/work/(.+)-simulated-report\.zip$", p)
        if m:
            return self._send(h, 200, _simulated_zip("Report %s pages: %s" % (m.group(1), ", ".join(st.get("pdf_pages") or [])),
                                                     ["This archive stands in for AlgoSec's own PDF report in offline development.",
                                                      "At the Bank the real AlgoSec PDF is saved unchanged instead."]), "application/zip")
        m = re.match(r"^/afa/api/v1/rules/covered/csv/(.+)$", p)
        if m:
            return self._send(h, 200, {"status": True, "downloadUrl": "/afa/sim/work/covered_%s.csv" % m.group(1)})
        if p.startswith("/afa/sim/work/covered_"):
            return self._send(h, 200, b"# SIMULATED ALGOSEC DATA - not generated by AlgoSec\nRule,Covered By\n", "text/csv")
        if p == "/afa/api/v1/device/exportChanges/xls":
            tree = (q.get("deviceName") or [""])[0]
            st["export_calls"].append((tree, (q.get("startTime") or [""])[0], (q.get("endTime") or [""])[0]))
            dv = self._dev(tree)
            if dv is None:
                return self._send(h, 404, {"error": "Device not found"})
            if sc == "readonly_account":
                return self._send(h, 403, {"status": False, "message": "Non-admin user is not permitted to export changes (SIMULATED)"})
            return self._send(h, 200, self._change_report(dv), "application/vnd.ms-excel")
        if p in ("/afa/api/v1/query", "/afa/api/v1/query/"):
            return self._send(h, 200, self._traffic(json.loads(body or b"{}")))
        if p == "/afa/api/v1/query/routing":
            return self._send(h, 200, self._routing(json.loads(body or b"{}")))
        m = re.match(r"^/afa/api/v1/rule/advancedsearch/full/(.+)$", p)
        if m:
            return self._search(h, urllib.parse.unquote(m.group(1)), q, json.loads(body or b"{}"))
        return self._send(h, 404, {"error": "no route %s %s (SIMULATED AlgoSec)" % (method, p)})

    # -- optimization categories -------------------------------------------
    def _optimizations(self, h, kind, dev_key, q):
        st, sc, D = self.state, self.state["scenario"], self.data
        dv = self._dev(dev_key)
        if dv is None:
            return self._send(h, 404, {"error": "Device %s not found (SIMULATED)" % dev_key})
        tree = dv["name"]
        none = sc in ("empty", "no_recommendations")
        rules = self._rules(tree)
        meta = D.meta(tree, sc)
        if kind == "tightenPermissive":
            if D.usage_cond.get(tree) == "no_usage" or (sc == "partial" and DEVICE_INDEX.get(tree, 0) % 2):
                return self._send(h, 400, {"message": "Bad Request - permissive rules analysis not supported for this device (SIMULATED)"})
            items = [] if none else D.permissive(tree, rules, sc)
            if sc == "missing_fields":
                for it in items[::3]:
                    it.pop("trafficBreakdown", None)
                meta = {}
            page, total = self._pages(items, q, default=200)
            return self._send(h, 200, {"totalPages": total, "tightenDevicePermissiveRules": [
                {"deviceTreeName": tree, "tightenPermissiveRules": page, "metadata": meta}]})
        if kind == "unused":
            if D.usage_cond.get(tree) == "no_usage":
                return self._send(h, 400, {"message": "Unused-rules analysis not available for this device (SIMULATED)"})
            hits = D.hits.get(tree, {})
            ur = [] if none else [x for x in rules if hits.get(x["ruleId"]) == 0]
            items = [{"ruleId": x["ruleId"], "ruleNumber": int(x["ruleNum"]), "sources": x["source"], "destinations": x["destination"],
                      "services": x["service"], "action": x["action"], "lastUseDate": D.last_use.get(tree, {}).get(x["ruleId"], "")} for x in ur]
            umeta = {"configuredLogAnalysisDays": meta.get("totalLogDays"), "calculationTime": meta.get("calculationTime"),
                     "reportName": meta.get("reportName")} if sc != "incomplete_usage" else {}
            page, total = self._pages(items, q)
            return self._send(h, 200, {"totalPages": total, "unusedRulesPerDevice": [{"deviceTreeName": tree, "unusedRules": page, "metadata": umeta}]})
        if kind == "covered":
            cov = []
            if not none:
                by_sig = {}
                for x in rules:
                    sig = json.dumps([sorted(x["source"]), sorted(x["destination"]), sorted(x["service"]), x["action"]])
                    if sig in by_sig and x["enable"] == "enabled":
                        o = by_sig[sig]
                        cov.append({"ruleId": x["ruleId"], "ruleNumber": int(x["ruleNum"]), "ruleName": x.get("ruleName", ""), "sources": x["source"],
                                    "destinations": x["destination"], "services": x["service"], "action": x["action"],
                                    "coveredBy": [{"ruleId": o["ruleId"], "ruleNumber": int(o["ruleNum"]), "ruleName": o.get("ruleName", "")}]})
                    by_sig.setdefault(sig, x)
            page, total = self._pages(cov, q)
            return self._send(h, 200, {"totalPages": total, "coveredRulesPerDevice": [{"deviceTreeName": tree, "coveredRules": page}]})
        if kind == "consolidated":
            groups = []
            if not none:
                by = collections.defaultdict(list)
                for x in rules:
                    if x["action"] == "allow" and x["enable"] == "enabled":
                        by[json.dumps([sorted(x["source"]), sorted(x["service"])])].append(x)
                for v in by.values():
                    if len(v) >= 2:
                        groups.append({"consolidatedBy": "DESTINATION", "rules": [
                            {"ruleId": x["ruleId"], "ruleNum": x["ruleNum"], "source": [{"canonizedName": n} for n in x["source"]],
                             "destination": [{"canonizedName": n} for n in x["destination"]], "service": x["service"], "action": x["action"]} for x in v[:4]]})
            return self._send(h, 200, {"totalPages": 1, "content": [{"deviceTreeName": tree, "reportId": meta.get("reportName", ""),
                                                                       "consolidatedRuleDtoList": groups[:10]}]})
        if kind == "specialCase":
            lst = []
            if not none and len(rules) > 12:
                broad, narrow = rules[0], rules[11]
                lst.append({"rule": {"ruleId": broad["ruleId"], "ruleNum": broad["ruleNum"]},
                            "specialCaseRule": {"ruleId": narrow["ruleId"], "ruleNum": narrow["ruleNum"], "source": narrow["source"],
                                                "destination": narrow["destination"], "service": narrow["service"], "action": narrow["action"]}})
            return self._send(h, 200, {"totalPages": 1, "content": [{"deviceTreeName": tree, "specialCaseRulesList": lst}]})
        if kind == "unattached":
            objs = [] if none else [{"id": i + 1, "name": n} for i, n in enumerate(D.unattached.get(tree, []))]
            return self._send(h, 200, {"totalPages": 1, "unattached": [{"treeName": tree, "reportId": meta.get("reportName", ""), "unattachedObjects": objs}]})
        return self._send(h, 404, {"error": "unknown"})

    # -- change report -------------------------------------------------------
    def _change_report(self, dv):
        conn = self.conn
        if conn is None:
            raise RuntimeError("change reports need the connector module")
        tree, v = dv["name"], self.state["version"]
        old_rules = [conn.norm_rule(x) for x in self.data.rules_for(tree, max(1, v - 1))]
        new_rules = [conn.norm_rule(x) for x in self.data.rules_for(tree, v)] if self.state["scenario"] != "empty" else old_rules
        objs = dict((n, ips) for n, ips in self.data.objects.items())
        svcs = dict(SVC)
        t1 = self.data.now
        t0 = t1 - datetime.timedelta(days=1)
        old = {"device": {"display": dv["display_name"], "tree": tree}, "fetched_at": t0.strftime("%Y-%m-%d %H:%M:%S"), "rules": old_rules,
               "objects": objs, "services": svcs}
        new = dict(old, fetched_at=t1.strftime("%Y-%m-%d %H:%M:%S"), rules=new_rules)
        import tempfile
        fd, pth = tempfile.mkstemp(prefix="pp_sim_changes_", suffix=".xlsx")
        os.close(fd)
        try:
            conn.write_change_report(old, new, conn.diff_snapshots(old, new), pth, t0, t1)
            with open(pth, "rb") as f:
                return f.read()
        finally:
            try:
                os.remove(pth)
            except OSError:
                pass

    # -- traffic simulation --------------------------------------------------
    def _resolve(self, names):
        out = []
        for n in names:
            if n.lower() == "any":
                return None
            for x in self.data.objects.get(n, [n]):
                try:
                    out.append(ipaddress.ip_network(x, strict=False))
                except ValueError:
                    pass
        return out

    def _path(self, src, dst, target):
        if target:
            d = self._dev(target)
            return [d] if d else []

        def inn(ip, net):
            try:
                return ipaddress.ip_address(ip) in ipaddress.ip_network(net)
            except ValueError:
                return False
        names = []
        external = lambda ip: not (inn(ip, "10.0.0.0/8") or inn(ip, "172.16.0.0/12") or inn(ip, "192.168.0.0/16"))
        if any(external(s) for s in src) or any(external(d) for d in dst) or any(inn(d, NETS["DMZ"]) for d in dst):
            names.append("sim_dc_inet_fw01")
        if any(inn(d, NETS["DMZ"]) for d in dst) or any(inn(s, NETS["DMZ"]) for s in src):
            names.append("sim_dc_dmz_fw01")
        if any(inn(s, NETS["BR_MUM"]) for s in src) or any(inn(d, NETS["BR_MUM"]) for d in dst):
            names.append("sim_br_mum_fw01")
        if any(inn(s, NETS["BR_BLR"]) for s in src) or any(inn(d, NETS["BR_BLR"]) for d in dst):
            names.append("sim_br_blr_fw01")
        if any(inn(d, "10.0.0.0/8") for d in dst) and not all(inn(d, NETS["DMZ"]) for d in dst):
            names.append("sim_dc_core_fw01")
        return [self._dev(n) for n in names if self._dev(n)]

    def _match(self, tree, src, dst, svc):
        def covers(names, ips):
            nets = self._resolve(names)
            if nets is None:
                return True
            for ip in ips:
                try:
                    a = ipaddress.ip_address(ip)
                except ValueError:
                    return False
                if not any(a in n for n in nets):
                    return False
            return True
        want = [s.lower().replace("/*", "") for s in svc]
        for x in self._rules(tree):
            if x.get("enable") != "enabled":
                continue
            if not covers(x["source"], src) or not covers(x["destination"], dst):
                continue
            defs = []
            for s in x["service"]:
                defs += [s.lower()] if s.lower() == "any" else [d.lower().replace("/*", "") for d in SVC.get(s, [s])] + [s.lower()]
            if "any" in defs or any(w in defs for w in want):
                return x
        return None

    def _traffic(self, d):
        qi = (d.get("queryInput") or [{}])[0]
        src, dst, svc = qi.get("source") or [], qi.get("destination") or [], qi.get("service") or []
        path = self._path(src, dst, d.get("queryTarget") or "")
        items, finals = [], []
        for dv in path:
            hit = self._match(dv["name"], src, dst, svc)
            allowed = bool(hit) and hit["action"] == "allow"
            finals.append(allowed)
            items.append({"isAllowed": allowed, "deviceName": dv["name"], "displayName": dv["display_name"],
                          "rules": [{"ruleName": hit.get("ruleName", hit["ruleId"]), "rule_id": hit["ruleId"], "sourceZone": hit.get("sourceZone", ""),
                                     "destinationZone": hit.get("destinationZone", ""), "service": hit["service"], "source": hit["source"],
                                     "destination": hit["destination"], "install": "", "action": hit["action"]}] if hit else []})
        final = "Not Routed" if not path else ("Allowed" if all(finals) else ("Blocked" if not any(finals) else "Partially Allowed"))
        return {"queryUIResult": "/afa/php/home.php?segment=QUERY&queryId=sim", "dataSource": "SIMULATED",
                "queryResult": [{"queryDescription": d.get("queryDescription", ""), "fipResult": "Routed" if path else "Not Routed", "finalResult": final,
                                 "devicesInPath": [[{"name": x["name"], "displayName": x["display_name"]} for x in path]],
                                 "queryItem": items, "paths": [{"pathId": 1, "pathResult": final, "devices": [x["display_name"] for x in path]}]}]}

    def _routing(self, d):
        src = [x for x in str(d.get("source") or "").split(",") if x]
        dst = [x for x in str(d.get("destination") or "").split(",") if x]
        path = self._path(src, dst, "")
        hops = []
        for x in path:
            nat = x["name"] == "sim_dc_inet_fw01" and any(_in_net(v, NETS["DMZ"]) for v in dst)
            hops.append({"deviceName": x["name"], "displayName": x["display_name"], "brandName": x["brand_name"],
                         "destinationNatIp": ("10.10.1.%s" % dst[0].split(".")[-1]) if nat else "", "sourceNat": False, "destinationNat": nat})
        return {"paths": [hops] if hops else [], "message": "The traffic is successfully routed (SIMULATED)" if hops else "No route found (SIMULATED)"}

    # -- advanced search -------------------------------------------------------
    def _search(self, h, tree, q, d):
        devs = self.data.devices if tree == "ALL_FIREWALLS" else [x for x in [self._dev(tree)] if x]
        if not devs:
            return self._send(h, 404, {"error": "Device not found"})
        qtxt = d.get("searchQuery") or ""
        inc_any = (q.get("includeAny") or ["false"])[0] == "true"
        contain = (q.get("includeContainment") or ["true"])[0] == "true"
        import fnmatch

        def obj_match(names, val, label, crit):
            for n in names:
                if n.lower() == "any":
                    if inc_any:
                        crit.append({"field": label, "values": ["Any"]})
                        return True
                    continue
                if fnmatch.fnmatch(n.lower(), val.lower()):
                    crit.append({"field": label, "values": [n]})
                    return True
                try:
                    vnet = ipaddress.ip_network(val, strict=False)
                    for ipx in self.data.objects.get(n, [n]):
                        onet = ipaddress.ip_network(ipx, strict=False)
                        if onet == vnet or (contain and (vnet.subnet_of(onet) or onet.subnet_of(vnet))):
                            crit.append({"field": label, "values": [n]})
                            return True
                except (ValueError, TypeError):
                    pass
            return False
        out, total = [], 0
        for dv in devs:
            found = []
            for ru in self._rules(dv["name"]):
                crit = []

                def clause(mm):
                    fld, op, val = mm.group(1).strip('"').upper(), mm.group(2), mm.group(3).strip('"')
                    if fld == "SOURCE":
                        ok = obj_match(ru["source"], val, "Src. Address", crit)
                    elif fld == "DESTINATION":
                        ok = obj_match(ru["destination"], val, "Dst. Address", crit)
                    elif fld == "SOURCE_DESTINATION":
                        ok = obj_match(ru["source"], val, "Src. Address", crit) or obj_match(ru["destination"], val, "Dst. Address", crit)
                    elif fld == "SERVICE":
                        ok = any(fnmatch.fnmatch(s.lower(), val.lower()) or val.lower() in [x.lower().replace("/*", "") for x in SVC.get(s, [])]
                                 for s in ru["service"])
                    elif fld == "NAME":
                        ok = fnmatch.fnmatch((ru.get("ruleName") or ru["ruleId"]).lower(), val.lower())
                    elif fld == "ACTION":
                        ok = ru["action"].lower() == val.lower()
                    else:
                        ok = False
                    return " %s " % (ok if op == "==" else not ok)
                expr = re.sub(r'("[^"]+"|[A-Za-z_]+)\s*(==|!=)\s*("[^"]*"|[^\s()]+)', clause, qtxt)
                if not re.fullmatch(r"[\s()]*((True|False|and|or|not)[\s()]*)*", expr):
                    return self._send(h, 400, {"error": "Invalid search query", "query": qtxt})
                if _bool_eval(expr):
                    found.append({"criteriaMatch": crit, "rule": ru})
            total += len(found)
            if found:
                out.append({"deviceFoundRulesCount": len(found), "deviceInfo": {"treeName": dv["name"], "displayName": dv["display_name"],
                                                                                 "brand": dv["brand_name"]}, "foundRules": found[:5000]})
        return self._send(h, 200, {"totalFoundRulesCount": total, "devicesFoundBySearch": out})


def _in_net(ip, net):
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(net)
    except ValueError:
        return False


def _bool_eval(expr):
    """Evaluate an expression made only of True/False/and/or/not/parentheses (no eval)."""
    toks = re.findall(r"\(|\)|True|False|and|or|not", expr)
    pos = [0]

    def peek():
        return toks[pos[0]] if pos[0] < len(toks) else None

    def take():
        t = peek()
        pos[0] += 1
        return t

    def atom():
        t = take()
        if t == "not":
            return not atom()
        if t == "(":
            v = orx()
            take()
            return v
        return t == "True"

    def andx():
        v = atom()
        while peek() == "and":
            take()
            v = atom() and v
        return v

    def orx():
        v = andx()
        while peek() == "or":
            take()
            v = andx() or v
        return v
    return bool(orx()) if toks else False


# ------------------------------------------------------------------ provider
class MockAlgoSecProvider(object):
    """MOCK provider: starts the local simulator and gives the URL + fake credentials
    the real connector should use. Real provider = fwaudit_algosec.AlgoSecClient against the Bank server."""

    kind = "mock"
    label = SIMULATED_LABEL

    def __init__(self, conn=None, scenario="normal", seed=7, delay=6.0):
        self.server = MockAlgoSecServer(conn, scenario, seed, delay)
        self.url = None

    def start(self):
        if self.url is None:
            self.url = self.server.start()
        return self.url

    def stop(self):
        self.server.stop()
        self.url = None

    def set_scenario(self, name):
        self.server.set_scenario(name)

    @property
    def scenario(self):
        return self.server.state["scenario"]

    def advance_day(self):
        return self.server.advance_day()

    def credentials(self):
        return MOCK_USER, MOCK_PASSWORD

    def client_settings(self, base_settings, timeout=4):
        s = dict(base_settings or {})
        s.update(base_url=self.start(), username=MOCK_USER, verify_tls=False, ca_file="", timeout=timeout, endpoints={})
        return s


# ============================================================ legacy fixture
# Small single-firewall fixture used by fwaudit_algosec.py's own self-test and the
# older GUI test harnesses (moved here so no mock code lives in the production connector).
def simple_test_server(conn):
    import http.server
    state = {"version": 1, "expire_next": False, "sessions": set(), "logouts": 0, "logins": 0,
             "export_mode": "file", "permissive_ok": False, "export_calls": [], "report_bytes": None}

    gen_lock = threading.Lock()

    def report_bytes():
        with gen_lock:
            return _report_bytes()

    def _report_bytes():
        if state["report_bytes"] is None:
            import tempfile as _tf
            old = {"device": {"display": "FW1"}, "fetched_at": "2026-11-26 07:00:00", "rules": [], "objects": {}, "services": {}}
            new = dict(old, fetched_at="2026-11-27 07:00:00", rules=[conn.norm_rule(
                {"ruleNum": "4", "ruleId": "RFC900000002-1", "source": ["10.1.2.5"], "destination": ["10.2.2.10"],
                 "service": ["tcp/1521"], "action": "Allow", "enable": "enabled"})])
            p = os.path.join(_tf.gettempdir(), "fwaudit_mock_changes_%d.xlsx" % os.getpid())
            conn.write_change_report(old, new, conn.diff_snapshots(old, new), p,
                                datetime.datetime(2026, 11, 26), datetime.datetime(2026, 11, 27))
            with open(p, "rb") as f:
                state["report_bytes"] = f.read()
            os.remove(p)
        return state["report_bytes"]

    def rules_for(v):
        r = [
            {"ruleNum": "1", "ruleId": "RFC900000001", "source": ["H_10.1.1.5"], "destination": ["SRV_WEB"],
             "service": ["https"], "action": "Allow", "enable": "enabled", "log": "1"},
            {"ruleNum": "2", "ruleId": "RFC900000003", "source": ["10.1.3.5"], "destination": ["10.2.3.10"],
             "service": ["ssh"], "action": "Allow", "enable": "enabled", "log": "1"},
            {"ruleNum": "3", "ruleId": "OLD_TEMP_RULE", "source": ["any"], "destination": ["SRV_WEB"],
             "service": ["tcp-8080"], "action": "Allow", "enable": "disabled", "log": "0"},
        ]
        if v >= 2:
            r = [x for x in r if x["ruleId"] != "OLD_TEMP_RULE"]
            r[0] = dict(r[0], service=["https", "tcp-8443"])          # edited: port added
            r.append({"ruleNum": "4", "ruleId": "RFC900000002-1", "source": ["10.1.2.5"],
                      "destination": ["10.2.2.10"], "service": ["oracle"], "action": "Allow",
                      "enable": "enabled", "log": "1"})                 # added: 1521 not in RFC
        return [{"name": "FW1", "type": "DEVICE", "rules": r}]

    objects = [{"name": "H_10.1.1.5", "ipaddresses": ["10.1.1.5"], "ipType": "IPv4"},
               {"name": "SRV_WEB", "ipaddresses": ["10.2.1.10"], "ipType": "IPv4"}]
    services = [{"id": 1, "name": "https", "serviceDefinitions": ["tcp/443/*"]},
                {"id": 2, "name": "tcp-8443", "serviceDefinitions": ["tcp/8443/*"]},
                {"id": 3, "name": "tcp-8080", "serviceDefinitions": ["tcp/8080/*"]},
                {"id": 4, "name": "oracle", "serviceDefinitions": ["tcp/1521/*"]},
                {"id": 5, "name": "ssh", "serviceDefinitions": ["tcp/22/*"]}]

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, obj):
            b = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def _send_bytes(self, b, ctype="application/vnd.ms-excel"):
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def _authed(self, q):
            ck = self.headers.get("Cookie") or ""
            sid = (q.get("session") or [""])[0] or (ck.split("PHPSESSID=")[-1] if "PHPSESSID=" in ck else "")
            if state["expire_next"]:
                state["expire_next"] = False
                state["sessions"].discard(sid)
            return sid in state["sessions"]

        def _route(self, method):
            u = urllib.parse.urlparse(self.path)
            q = urllib.parse.parse_qs(u.query)
            ln = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(ln) if ln else b""
            p = u.path
            if p == "/fa/server/connection/login":
                d = json.loads(body or b"{}")
                if d.get("username") == "api_ro" and d.get("password") == "s3cret":
                    sid = "sid%d" % (len(state["sessions"]) + state["logins"] + 1)
                    state["logins"] += 1
                    state["sessions"].add(sid)
                    return self._send(200, {"status": True, "SessionID": sid})
                return self._send(403, {"status": False, "message": "Login Failed: incorrect username or password"})
            if p == "/fa/server/connection/logout":
                state["logouts"] += 1
                return self._send(200, {"status": True})
            if not self._authed(q):
                return self._send(401, {"error": "Unauthorized"})
            v = state["version"]
            if p == "/afa/api/v1/devices":
                return self._send(200, [{"name": "fw1_tree", "display_name": "FW1", "brand_name": "Palo Alto", "host_name": "10.0.0.1", "nodeType": "FW_GEN"}])
            if p == "/afa/api/v1/rules":
                return self._send(200, rules_for(v))
            if p == "/fa/server/network_objects/read":
                page = int((q.get("page") or ["1"])[0])
                vals = objects[:1] if page == 1 else objects[1:]
                return self._send(200, {"totalPages": 2, "totalElements": 2, "currPageNumber": page,
                                        "currPageElements": 1, "status": True,
                                        "entitiesReponses": [{"name": "FW1", "devices": ["FW1"], "values": vals}]})
            if p == "/afa/api/v1/network_services":
                return self._send(200, {"totalPages": 1, "currPageNumber": 0, "status": True,
                                        "entitiesReponses": [{"name": "FW1", "values": services}]})
            if p == "/ms-policy-optimizations/api/v1/rules/hit-count":
                content = [{"ruleId": "RFC900000001", "count": 1200}, {"ruleId": "RFC900000003", "count": 0}]
                return self._send(200, {"status": "OK", "data": {"deviceTreeName": "fw1_tree", "ruleIds": {"content": content, "totalPages": 1}}})
            if p.startswith("/ms-policy-optimizations/api/v1/rules/unused/"):
                return self._send(200, {"totalPages": 1, "unusedRulesPerDevice": [{"deviceTreeName": "fw1_tree", "unusedRules": [
                    {"ruleId": "RFC900000003", "ruleNumber": 2, "sources": ["10.1.3.5"], "destinations": ["10.2.3.10"], "services": ["ssh"], "action": "allow", "lastUseDate": "2026-05-01"}]}]})
            if p.startswith("/ms-policy-optimizations/api/v1/rules/covered/"):
                return self._send(200, {"totalPages": 1, "coveredRulesPerDevice": [{"coveredRules": [
                    {"ruleId": "R9", "ruleNumber": 9, "ruleName": "dup", "sources": ["a"], "destinations": ["b"], "services": ["https"], "action": "allow", "coveredBy": [{"ruleName": "RFC900000001"}]}]}]})
            if p.startswith("/ms-policy-optimizations/api/v1/rules/tightenPermissive/"):
                if not state["permissive_ok"]:
                    return self._send(400, {"message": "Bad Request - not supported for this device"})
                rd = {"ruleId": "RFC900000001", "ruleNumber": 1, "ruleName": "RFC900000001", "sources": ["NET_10.1.0.0_16"],
                      "destinations": ["SRV_WEB"], "services": ["https", "tcp-8443"], "action": "allow"}
                item = {"ruleData": rd, "count": 244, "percentage": "0.024%", "lastUse": "2026-11-25 12:00",
                        "tightenPermissiveRuleRecommendations": [
                            {"fieldType": "src", "name": "New_Object_1", "definition": ["10.1.1.5/32"], "recommendationOperation": "create a new object and replace"},
                            {"fieldType": "srv", "name": "New_Service_1", "definition": ["tcp/443"], "recommendationOperation": "create a new object and replace"}],
                        "trafficBreakdown": [
                            {"fieldType": "src", "definition": "NETWORK_OBJECT", "name": "NET_10.1.0.0_16", "density": "<0.01", "densityMeaning": "Sparse",
                             "unused": ["10.1.0.0 - 10.1.1.4", "10.1.1.6 - 10.1.255.255"], "usage": [{"name": "10.1.1.5", "count": 244, "date": "2026-11-25 12:00", "percentage": "100"}]},
                            {"fieldType": "srv", "definition": "SERVICE", "name": "https", "density": "100", "densityMeaning": "Dense",
                             "unused": [], "usage": [{"name": "tcp:*:443", "count": 244, "date": "2026-11-25 12:00", "percentage": "100"}]},
                            {"fieldType": "srv", "definition": "SERVICE", "name": "tcp-8443", "density": "0", "densityMeaning": "Sparse",
                             "unused": ["tcp/8443"], "usage": []}]}
                return self._send(200, {"totalPages": 1, "tightenDevicePermissiveRules": [
                    {"deviceTreeName": "fw1_tree", "tightenPermissiveRules": [item],
                     "metadata": {"totalLogDays": 60, "daysWithLogs": 45, "daysWithoutLogs": 15, "reportName": "afa-77",
                                  "calculationTime": (datetime.datetime.now() - datetime.timedelta(days=1)).strftime("%Y-%m-%d %H:%M")}}]})
            if p == "/afa/api/v1/device/exportChanges/xls":
                state["export_calls"].append((q.get("startTime", [""])[0], q.get("endTime", [""])[0], q.get("timeZone", [""])[0]))
                if state["export_mode"] == "forbidden":
                    return self._send(403, {"error": "Non-admin user"})
                if state["export_mode"] == "link":
                    return self._send(200, {"status": True, "downloadUrl": "/afa/api/v1/files/download/changes_%d.xlsx" % len(state["export_calls"])})
                return self._send_bytes(report_bytes())
            if p.startswith("/afa/api/v1/files/download/"):
                return self._send_bytes(report_bytes(), "application/octet-stream")
            if p == "/afa/api/v1/groups":
                return self._send(200, [{"entityType": "GROUP", "name": "g1", "displayName": "DC Firewalls",
                                         "firewalls": [{"entityType": "FW_GEN", "name": "fw1_tree", "displayName": "FW1"}]}])
            if p.startswith("/afa/api/v1/rules/policy-optimization/consolidated/"):   # only the alternate path exists
                return self._send(200, {"totalPages": 1, "content": [{"deviceTreeName": "fw1_tree", "reportId": "afa-77",
                    "consolidatedRuleDtoList": [{"consolidatedBy": "DESTINATION", "rules": [
                        {"ruleId": "RFC900000001", "ruleNum": "1", "source": [{"canonizedName": "H_10.1.1.5"}], "destination": [{"canonizedName": "SRV_WEB"}], "service": ["https"], "action": "allow"},
                        {"ruleId": "R8", "ruleNum": "8", "source": [{"canonizedName": "H_10.1.1.5"}], "destination": [{"canonizedName": "SRV_APP"}], "service": ["https"], "action": "allow"}]}]}]})
            if p.startswith("/ms-policy-optimizations/api/v1/rules/specialCase/"):
                return self._send(200, {"totalPages": 1, "content": [{"deviceTreeName": "fw1_tree", "specialCaseRulesList": [
                    {"rule": {"ruleId": "RFC900000001", "ruleNum": "1"}, "specialCaseRule": {"ruleId": "R5", "ruleNum": "5", "source": ["10.1.1.5"], "destination": ["10.2.1.10"], "service": ["https"], "action": "allow"}}]}]})
            if p.endswith("/withoutcomment"):
                return self._send(200, {"totalPages": 1, "content": [{"ruleId": "RFC900000003", "ruleNum": "2", "comment": [""], "action": "allow"}]})
            if p.startswith("/ms-policy-optimizations/api/v1/objects/unattached/"):
                return self._send(200, {"totalPages": 1, "unattached": [{"treeName": "fw1_tree", "reportId": "afa-77",
                                                                         "unattachedObjects": [{"id": 1, "name": "OLD_HOST"}]}]})
            if p.startswith("/afa/api/v1/seikan/report/") and p.endswith("/export/pdf"):
                d = json.loads(body or b"null")
                if not isinstance(d, list):
                    return self._send(400, "Invalid request parameters.")
                state["pdf_pages"] = [x.get("pageName") for x in d]
                return self._send(200, "/afa/session-x/work/export-1/afa-77-multiple-pdf.zip")
            if p == "/afa/session-x/work/export-1/afa-77-multiple-pdf.zip":
                return self._send_bytes(b"PK\x03\x04" + b"\x00" * 40, "application/zip")
            if p.startswith("/afa/api/v1/rules/covered/csv/"):
                return self._send(200, {"status": True, "downloadUrl": "/afa/work/covered_afa-77.csv"})
            if p == "/afa/work/covered_afa-77.csv":
                return self._send_bytes(b"Rule,Covered By\nR9,RFC900000001\n", "text/csv")
            if p == "/afa/api/v1/report/findAllReports":
                return self._send(200, [{"report_id": "afa-76", "status": "COMPLETED", "completed_on": "Nov-26-2026 07:05"},
                                        {"report_id": "afa-77", "status": "COMPLETED", "completed_on": "Nov-27-2026 07:05"}])
            if p.endswith("/disabledrules") or p.endswith("/withoutlogging"):
                return self._send(200, {"totalPages": 1, "content": []})
            if p == "/fa/server/risks/riskyRules":
                if (q.get("responseType") or [""])[0] == "CSV":
                    return self._send(200, {"status": True, "riskyRules": "Device,Rule,Id,Source,Destination,Application,Service,Action,Comment,Traffic count,Documentation,High Risks,Suspected High Risks,Meduim Risks,Low Risks\nFW1,3,OLD_TEMP_RULE,[any],[SRV_WEB],N/A,[tcp-8080],allow,,0,,1,0,0,0\n"})
                return self._send(200, {"status": True, "riskyRules": [{"ruleNum": "3", "ruleId": "OLD_TEMP_RULE", "source": ["any"], "destination": ["SRV_WEB"], "service": ["tcp-8080"], "action": "allow", "risks": [{"code": "R1", "severity": "HIGH", "title": "Any source"}]}]})
            if p.startswith("/afa/api/v1/seikan/journal/"):
                return self._send(200, {"totalNumberChanges": 3 if v >= 2 else 0, "summary": "CHANGED" if v >= 2 else "NO_CHANGES",
                                        "changesStatus": {"ruleChanges": {"status": "CHANGED", "count": 3 if v >= 2 else 0}}})
            if p in ("/afa/api/v1/query", "/afa/api/v1/query/"):
                import ipaddress as _ipa
                d = json.loads(body or b"{}")
                qi = (d.get("queryInput") or [{}])[0]
                state.setdefault("traffic_queries", []).append((dict((k, v[0]) for k, v in q.items()), d))
                objs = dict((o["name"], o["ipaddresses"]) for o in objects)
                svcs = dict((x["name"], [y.replace("/*", "") for y in x["serviceDefinitions"]]) for x in services)

                def ip_in(names, ip):
                    for n in names:
                        if n.lower() == "any":
                            return True
                        for x in objs.get(n, [n]):
                            try:
                                if _ipa.ip_address(ip) in _ipa.ip_network(x, strict=False):
                                    return True
                            except ValueError:
                                pass
                    return False
                want_svc = [x.lower() for x in qi.get("service") or []]
                hit = None
                for ru in rules_for(state["version"])[0]["rules"]:
                    if ru.get("enable", "enabled") != "enabled":
                        continue
                    if all(ip_in(ru["source"], s_) for s_ in qi.get("source") or []) and \
                       all(ip_in(ru["destination"], d_) for d_ in qi.get("destination") or []) and \
                       any(sv.lower() in [z.lower() for z in svcs.get(rs, [rs])] or rs.lower() == "any" for rs in ru["service"] for sv in want_svc):
                        hit = ru
                        break
                allowed = bool(hit) and hit["action"].lower() == "allow"
                rules_out = [{"ruleName": hit["ruleId"], "rule_id": hit["ruleId"], "sourceZone": "trust", "destinationZone": "dmz",
                              "service": hit["service"], "source": hit["source"], "destination": hit["destination"], "install": "",
                              "action": hit["action"]}] if hit else []
                final = "Allowed" if allowed else "Blocked"
                return self._send(200, {"queryUIResult": "/afa/php/home.php?segment=QUERY&queryId=17",
                                        "queryResult": [{"queryDescription": d.get("queryDescription", ""), "fipResult": "Routed", "finalResult": final,
                                                         "queryHTMLPath": "/afa/work/query17.html",
                                                         "devicesInPath": [[{"name": "fw1_tree", "displayName": "FW1"}]],
                                                         "queryItem": [{"isAllowed": allowed, "deviceName": "fw1_tree", "displayName": "FW1", "rules": rules_out}],
                                                         "paths": [{"pathId": 1, "pathResult": final, "devices": ["FW1"]}]}]})
            if p == "/afa/api/v1/query/routing":
                d = json.loads(body or b"{}")
                nat = "10.2.2.10" in str(d.get("destination"))
                return self._send(200, {"paths": [[{"deviceName": "fw1_tree", "displayName": "FW1", "brandName": "Palo Alto",
                                                    "destinationNatIp": "192.168.50.10" if nat else "", "sourceNat": False, "destinationNat": nat}]],
                                        "message": "The traffic is successfully routed"})
            if p.startswith("/afa/api/v1/rule/advancedsearch/full/"):
                tree = urllib.parse.unquote(p.rsplit("/", 1)[1])
                if tree not in ("ALL_FIREWALLS", "fw1_tree"):
                    return self._send(404, {"error": "Device not found"})
                d = json.loads(body or b"{}")
                qtxt = d.get("searchQuery") or ""
                state.setdefault("search_queries", []).append((tree, qtxt, dict((k, v[0]) for k, v in q.items())))
                inc_any = (q.get("includeAny") or ["false"])[0] == "true"
                contain = (q.get("includeContainment") or ["true"])[0] == "true"
                objs = dict((o["name"], o["ipaddresses"]) for o in objects)
                svcs = dict((x["name"], x["serviceDefinitions"]) for x in services)
                import ipaddress as _ipa
                import fnmatch as _fn

                def obj_match(names, val, label, crit):
                    for n in names:
                        if n.lower() == "any":
                            if inc_any:
                                crit.append({"field": label, "values": ["Any"]})
                                return True
                            continue
                        if _fn.fnmatch(n.lower(), val.lower()):
                            crit.append({"field": label, "values": [n]})
                            return True
                        try:
                            vnet = _ipa.ip_network(val, strict=False)
                            for ipx in objs.get(n, [n]):
                                onet = _ipa.ip_network(ipx, strict=False)
                                if onet == vnet or (contain and vnet.subnet_of(onet)) or (contain and onet.subnet_of(vnet)):
                                    crit.append({"field": label, "values": [n]})
                                    return True
                        except ValueError:
                            pass
                    return False

                found = []
                for ru in rules_for(state["version"])[0]["rules"]:
                    crit = []

                    def clause(m):
                        fld, op, val = m.group(1).strip('"').upper(), m.group(2), m.group(3).strip('"')
                        if fld == "SOURCE":
                            ok = obj_match(ru["source"], val, "Src. Address", crit)
                        elif fld == "DESTINATION":
                            ok = obj_match(ru["destination"], val, "Dst. Address", crit)
                        elif fld == "SOURCE_DESTINATION":
                            ok = obj_match(ru["source"], val, "Src. Address", crit) or obj_match(ru["destination"], val, "Dst. Address", crit)
                        elif fld == "SERVICE":
                            ok = any(_fn.fnmatch(sv.lower(), val.lower()) or val.lower() in [x.lower().replace("/*", "") for x in svcs.get(sv, [])]
                                     for sv in ru["service"])
                        elif fld == "NAME":
                            ok = _fn.fnmatch(ru["ruleId"].lower(), val.lower())
                        elif fld == "ACTION":
                            ok = ru["action"].lower() == val.lower()
                        else:
                            ok = False
                        return " %s " % (ok if op == "==" else not ok)
                    expr = re.sub(r'("[^"]+"|[A-Za-z_]+)\s*(==|!=)\s*("[^"]*"|[^\s()]+)', clause, qtxt)
                    if not re.fullmatch(r"[\s()]*((True|False|and|or|not)[\s()]*)*", expr):
                        return self._send(400, {"error": "Invalid search query", "query": qtxt})
                    if _bool_eval(expr):  # mock only: expression is restricted to True/False/and/or
                        found.append({"criteriaMatch": crit, "rule": ru})
                total = state.get("search_total_override") or len(found)
                return self._send(200, {"totalFoundRulesCount": total, "devicesFoundBySearch": [
                    {"deviceFoundRulesCount": len(found), "deviceInfo": {"treeName": "fw1_tree", "displayName": "FW1", "brand": "Palo Alto"},
                     "foundRules": found}]})
            return self._send(404, {"error": "no route %s %s" % (method, p)})

        def do_GET(self):
            self._route("GET")

        def do_POST(self):
            self._route("POST")

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    return srv, state


# ------------------------------------------------------------------ selftest
def _load_sibling(name):
    p = os.path.join(os.path.dirname(os.path.abspath(__file__)), name + ".py")
    spec = importlib.util.spec_from_file_location(name + "_for_mock", p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def run_selftest():
    conn = _load_sibling("fwaudit_algosec")
    T = _load_sibling("fwaudit_tightening")
    O = _load_sibling("fwaudit_ops")
    C = conn.core()
    T.set_core(C)
    O.set_core(C)
    results = []

    def check(label, cond, detail=""):
        results.append((label, bool(cond)))
        print(("PASS " if cond else "FAIL ") + label + ("" if cond else "   -> %s" % (str(detail)[:300],)))

    import tempfile
    import shutil
    tmp = tempfile.mkdtemp(prefix="pp_mock_")
    prov = MockAlgoSecProvider(conn, delay=3.0)
    try:
        base = dict(conn.DEFAULT_SETTINGS, data_dir=os.path.join(tmp, "data"), workers=2)

        def client(timeout=4):
            s = prov.client_settings(base, timeout=timeout)
            cl = conn.client_from_settings(s)
            cl.retries = 0
            return cl, s

        # ---- normal
        cl, s = client()
        cl.login(*prov.credentials())
        devs = cl.devices()
        check("simulated inventory: 8 firewalls, every name starts with SIM-", len(devs) == 8 and all(d["display"].startswith("SIM-") for d in devs), devs)
        check("several vendors and DC/DR groups", len(set(d["brand"] for d in devs)) >= 5 and any(d["group"] == "DR Core" for d in devs))
        dc = [d for d in devs if d["display"] == "SIM-DC-CORE-FW-01"][0]
        td = conn.fetch_tightening_data(cl, s, dc)
        check("realistic rulebase with objects, services, hits, unused, permissive", len(td["rules"]) > 40 and len(td["objects"]) > 20
              and td["hits"] and td["unused"] is not None and td["permissive"], {k: (len(v) if hasattr(v, "__len__") else v) for k, v in td.items()})
        res, sm = T.analyze_tightening(td, s)
        kinds = collections.Counter(r["kind"] for r in res)
        check("tightening finds source/destination/service removals", sm["remove_src"] + sm["remove_dst"] > 0 and sm["remove_svc"] > 0, sm)
        check("zero-hit rules and no-per-object-data rules present", kinds.get(T.KIND_ZERO_RULE) and kinds.get(T.KIND_NO_DATA), kinds)
        check("AlgoSec recommended objects carried", any(sum(r["algosec_recs"].values(), []) for r in res))
        br = [d for d in devs if d["display"] == "SIM-BR-BLR-FW-01"][0]
        r2, sm2 = T.analyze_tightening(conn.fetch_tightening_data(cl, s, br), s)
        check("too few log days -> insufficient, nothing removed", not sm2["window_objects"]["ok"] and sm2["remove_src"] + sm2["remove_dst"] + sm2["remove_svc"] == 0, sm2["window_objects"])
        dmz = [d for d in devs if d["display"] == "SIM-DC-DMZ-FW-01"][0]
        r3, sm3 = T.analyze_tightening(conn.fetch_tightening_data(cl, s, dmz), s)
        check("stale analysis flagged", any("stale" in p for p in sm3["window_objects"]["problems"]), sm3["window_objects"])
        lab = [d for d in devs if d["display"] == "SIM-LAB-FW-99"][0]
        tdl = conn.fetch_tightening_data(cl, s, lab)
        r4, sm4 = T.analyze_tightening(tdl, s)
        check("no usage data: hits None (never 0), evidence 'INSUFFICIENT EVIDENCE'", tdl["hits"] is None and tdl["permissive"] is None
              and all(r["hits"] is None or r["hits"] == 0 for r in r4) and all(r.get("evidence_class") == T.EVIDENCE_NONE for r in r4
                                                                                if r["kind"] in (T.KIND_NO_DATA, T.KIND_INSUFF)), tdl["errors"])
        opt = conn.fetch_optimization(cl, s, dc)
        cats = opt.get("categories") or {}
        check("optimization categories (unused, covered, risky, unattached...)", all(cats.get(k) for k in ("Unused Rules", "Covered / Shadowed", "Risky Rules", "Unattached Objects")),
              dict((k, len(v)) for k, v in cats.items()))
        tq = conn.traffic_query(cl, s, "10.10.1.11", "10.20.1.11", "tcp/443")
        tqo = O.normalize_traffic(tq)
        check("traffic simulation: verdict, path and matching rule", tqo["verdict"] in ("Allowed", "Blocked") and tqo["devices"], tqo["verdict"])
        tq2 = O.normalize_traffic(conn.traffic_query(cl, s, "203.0.113.50", "172.20.10.11", "tcp/443"))
        check("traffic simulation: internet -> DMZ goes through the Internet firewall with NAT", any("INET" in d["display"] for d in tq2["devices"]) and tq2["nat"], tq2["devices"])
        gs = cl.search_rules("ALL_FIREWALLS", "SOURCE_DESTINATION == 10.20.1.11")
        check("advanced search across all simulated firewalls", (gs or {}).get("totalFoundRulesCount", 0) > 0 and len(gs["devicesFoundBySearch"]) >= 2)
        try:
            cl.rules("SIM-NOT-A-FIREWALL")
            ok = False
        except conn.AlgoSecError as e:
            ok = "not found" in str(e).lower()
        check("invalid firewall selection -> clear error", ok)
        prov.advance_day()
        ex = conn.extract_changes(cl, s, [dc], datetime.date.today() - datetime.timedelta(days=1), datetime.date.today() - datetime.timedelta(days=1),
                                  base_dir=tmp)
        check("simulated change report readable by the offline report reader", ex["files"] and ex["files"][0]["rule_changes"] not in ("", None)
              and not ex["errors"], ex)
        cl.logout()

        # ---- error scenarios
        def scenario(name, fn):
            prov.set_scenario(name)
            try:
                return ("ok", fn())
            except conn.AuthError as e:
                return ("auth", str(e))
            except conn.AlgoSecError as e:
                return ("err", str(e))
            except Exception as e:  # anything else would crash the GUI worker
                return ("CRASH", "%s: %s" % (type(e).__name__, e))

        def login_only():
            c, _s = client()
            c.login(*prov.credentials())
            return c

        r = scenario("auth_failure", login_only)
        check("authentication failure -> AuthError with a clear message", r[0] == "auth" and "login failed" in r[1].lower(), r)
        r = scenario("connection_failure", login_only)
        check("connection failure -> 'Cannot reach' error", r[0] == "err" and "cannot reach" in r[1].lower(), r)

        def with_login(fn):
            def go():
                prev = prov.scenario
                prov.set_scenario("normal")
                c, s_ = client(timeout=2)
                c.login(*prov.credentials())
                prov.set_scenario(prev)
                return fn(c, s_)
            return go
        r = scenario("timeout", with_login(lambda c, s_: c.rules("SIM-DC-CORE-FW-01")))
        check("API timeout -> error, no hang", r[0] == "err" and ("timed out" in r[1].lower() or "cannot reach" in r[1].lower()), r)
        r = scenario("malformed_json", with_login(lambda c, s_: c.rules("SIM-DC-CORE-FW-01")))
        check("malformed JSON -> 'Non-JSON answer' error", r[0] == "err" and "non-json" in r[1].lower(), r)
        r = scenario("permission_denied", with_login(lambda c, s_: conn.fetch_tightening_data(c, s_, dc)))
        check("permission denied -> AuthError (HTTP 403), no silent empty result", r[0] == "auth" and "403" in r[1], r)
        r = scenario("empty", with_login(lambda c, s_: c.devices()))
        check("empty response -> no firewalls, no crash", r == ("ok", []), r)
        r = scenario("partial", with_login(lambda c, s_: T.analyze_tightening(conn.fetch_tightening_data(c, s_, dc), s_)[1]))
        check("partial response -> analysis continues, missing parts reported", r[0] == "ok" and r[1]["errors"], r)
        r = scenario("missing_fields", with_login(lambda c, s_: T.analyze_tightening(conn.fetch_tightening_data(c, s_, dc), s_)))
        check("missing fields -> handled (no crash), unknown values not invented", r[0] == "ok" and r[1][0], r[0])
        r = scenario("incomplete_usage", with_login(lambda c, s_: T.analyze_tightening(conn.fetch_tightening_data(c, s_, dc), s_)[1]))
        check("incomplete usage -> no removals proposed", r[0] == "ok" and r[1]["remove_src"] + r[1]["remove_dst"] + r[1]["remove_svc"] == 0, r)
        r = scenario("stale", with_login(lambda c, s_: T.analyze_tightening(conn.fetch_tightening_data(c, s_, dc), s_)[1]))
        check("stale data -> flagged, no removals", r[0] == "ok" and not r[1]["window_objects"]["ok"] and r[1]["remove_svc"] == 0, r)
        r = scenario("no_recommendations", with_login(lambda c, s_: T.analyze_tightening(conn.fetch_tightening_data(c, s_, dc), s_)[1]))
        check("no recommendations -> zero proposals, no crash", r[0] == "ok" and r[1]["by_kind"].get(T.KIND_TIGHTEN, 0) == 0, r)
        r = scenario("unsupported_rules", with_login(lambda c, s_: T.analyze_tightening(conn.fetch_tightening_data(c, s_, dc), s_)[0]))
        uns = [x for x in (r[1] if r[0] == "ok" else []) if "UNS" in x["rule_id"]]
        check("unsupported rule types handled (negated, IPv6, app-only, user, dynamic)", r[0] == "ok" and len(uns) == 5, r[0])
        t0 = time.time()
        r = scenario("large", with_login(lambda c, s_: T.analyze_tightening(conn.fetch_tightening_data(
            c, s_, [d for d in c.devices() if d["display"] == "SIM-DC-BIG-FW-01"][0]), s_)))
        el = time.time() - t0
        check("large rulebase (5,000 rules) fetched and analysed", r[0] == "ok" and len(r[1][0]) >= 5000, r[0])
        check("large rulebase within 60 s (took %.1f s)" % el, el < 60)
        prov.set_scenario("normal")
        c, s_ = client()
        c.login(*prov.credentials())
        multi = [d for d in c.devices() if d["display"] in ("SIM-DC-CORE-FW-01", "SIM-DR-CORE-FW-01", "SIM-DC-INET-FW-01")]
        allr = []
        for d in multi:
            allr.extend(T.analyze_tightening(conn.fetch_tightening_data(c, s_, d), s_)[0])
        check("multiple firewall selection analysed together", set(x["firewall"] for x in allr) == set(d["display"] for d in multi))
        I = _load_sibling("fwaudit_intel")
        I.set_core(C)
        idx = I.RuleIndex()
        for d in [x for x in multi if "CORE" in x["display"]]:
            tdx = conn.fetch_tightening_data(c, s_, d)
            idx.add_snapshot({"device": {"display": d["display"], "tree": d["tree"], "brand": d["brand"], "group": d["group"]},
                              "fetched_at": tdx["fetched_at"], "rules": tdx["rules"], "objects": tdx["objects"],
                              "services": dict((k, v) for k, v in SVC.items()), "hits": tdx["hits"] or {}, "unused": {}})
        dd = O.dcdr_compare(idx, "SIM-DC-CORE-FW-01", "SIM-DR-CORE-FW-01")
        stc = collections.Counter(r["Status"] for r in dd["rows"])
        check("DC/DR data: DC-only rules 'Missing on DR' and a port difference", stc.get("Missing on DR", 0) >= 2
              and stc.get("Different ports for the same flow", 0) >= 1, stc)
        check("no real network: simulator bound to 127.0.0.1 only", prov.url.startswith("http://127.0.0.1:"))

        # ---- upgrade 1: read-only account -> exportChanges 403 -> automatic snapshot-diff fallback
        prov.set_scenario("normal")
        c, s_ = client(timeout=30)
        c.login(*prov.credentials())
        dc = [d for d in c.devices() if d["display"] == "SIM-DC-CORE-FW-01"][0]
        y = datetime.date.today() - datetime.timedelta(days=1)
        conn.run_daily(c, s_, devices=[dc], base_dir=tmp, now=datetime.datetime.combine(y, datetime.time(7, 0)))
        prov.advance_day()
        conn.run_daily(c, s_, devices=[dc], base_dir=tmp)
        prov.set_scenario("readonly_account")
        logs = []
        ex = conn.extract_changes(c, s_, [dc], y, y, source="algosec", base_dir=tmp, progress=logs.append)
        check("read-only account: exportChanges 403 -> changes computed from local snapshots, no errors",
              ex["files"] and not ex["errors"] and ex["fallback"].startswith("HTTP 403") and "FALLBACK" in ex["files"][0]["method"]
              and ex["files"][0]["rule_changes"] not in ("", None, 0), ex)
        check("read-only account: clear status notice logged once", sum(1 for l in logs if conn.FALLBACK_NOTICE in l) == 1
              and conn.FALLBACK_NOTICE in ex["hint"], logs)
        rfc_dir = os.path.join(tmp, "rfc_sheets")
        os.makedirs(rfc_dir)
        C._sample(rfc_dir)
        for pth in [x for x in os.listdir(rfc_dir) if "Changes_Summary" in x]:
            os.remove(os.path.join(rfc_dir, pth))
        ctx_a, outs_a = C.run_audit([ex["folder"]], rfc_dir, os.path.join(tmp, "online_audit"), C.load_config(), record_job=False)
        check("Online Run Audit completes on the fallback change report (same PIR engine)", len(ctx_a.rules) > 0 and outs_a
              and all(os.path.isfile(p) for p in outs_a), (len(ctx_a.rules), ctx_a.status))

        # ---- upgrade 2: sanitized schema dump
        prov.set_scenario("normal")
        sd = conn.schema_dump(c, s_, base_dir=tmp, source_label="SIMULATED")
        txt = open(sd["path"], encoding="utf-8").read()
        dump = json.loads(txt)
        eps = dump["endpoints"]
        check("schema dump: all 13 probed endpoints recorded with HTTP status", len(eps) == 13 and all(v.get("http_status") for v in eps.values())
              and not sd["failed"], sd)
        check("schema dump: exact key names kept (rules, objects, hit-count, unused, risky, tightenPermissive, traffic)",
              all(k in txt for k in ('"tightenDevicePermissiveRules"', '"trafficBreakdown"', '"entitiesReponses"', '"unusedRulesPerDevice"',
                                     '"riskyRules"', '"queryResult"', '"ruleIds"', '"ipaddresses"')))
        check("schema dump: pagination structure captured", eps["permissive"]["pagination"].get("totalPages") == "int"
              and eps["network_objects"]["pagination"].get("currPageNumber") == "int")
        check("schema dump: no IP address, firewall name, hostname, comment or session value leaked",
              not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", txt) and "SIM-" not in txt and "sim_" not in txt and "sim-session" not in txt
              and "access" not in txt.lower().replace("accessed", "") and dump["server"] == "<redacted>" and "<ipv4" in txt, re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", txt)[:3])
        check("schema dump: saved in the active data folder", os.path.dirname(sd["path"]) == conn._data_root(s_, tmp))
        check("schema diff: identical dumps -> no differences", conn.compare_schema_dumps(sd["path"], sd["path"]) == [])

        # ---- upgrade 3: 65,000 rules over paged responses
        import tracemalloc
        prov.set_scenario("massive_rulebase")
        prov.server.state["rules_pages"] = 0
        c, s_ = client(timeout=60)
        c.login(*prov.credentials())
        mdev = [d for d in c.devices() if d["display"] == "SIM-DC-MASSIVE-FW-01"][0]
        logs = []
        tracemalloc.start()
        t0 = time.time()
        snap = conn.fetch_device(c, mdev, s_, log=logs.append)
        el = time.time() - t0
        peak = tracemalloc.get_traced_memory()[1] / 1e6
        tracemalloc.stop()
        ids = [r["id"] for r in snap["rules"]]
        check("massive rulebase: 65,000 rules received over 65 pages of 1,000, none dropped or duplicated",
              len(ids) == 65000 and len(set(ids)) == 65000 and prov.server.state["rules_pages"] == 65, (len(ids), prov.server.state["rules_pages"]))
        check("massive rulebase: rule order preserved", [r["num"] for r in snap["rules"][:3]] == ["1", "2", "3"] and snap["rules"][-1]["num"] == "65000")
        check("massive rulebase: progress reported while paging", sum(1 for l in logs if "rules page" in l) >= 10, logs[:3])
        check("massive rulebase: memory bounded (peak %.0f MB < 600 MB incl. simulator), time %.0f s < 120 s" % (peak, el), peak < 600 and el < 120)

        # ---- upgrade 4: proxy HTML error page is cleaned before it reaches the UI
        prov.set_scenario("proxy_error_html")
        c, s_ = client()
        c.login(*prov.credentials())
        try:
            c.rules("SIM-DC-CORE-FW-01")
            msg = ""
        except conn.AlgoSecError as e:
            msg = str(e)
        check("proxy HTML error: message keeps status/title, strips tags, stack trace, headers, cookie",
              "502" in msg and "Bad Gateway" in msg and not any(x in msg for x in ("<", "Traceback", "RulesService.java", "api.py",
                                                                                   "simcookie123", "10.9.8.7", "sim-proxy01", "Via:")), msg)
        check("proxy HTML error: message length bounded", 0 < len(msg) < 420, len(msg))
        prov.set_scenario("normal")
    finally:
        prov.stop()
        shutil.rmtree(tmp, ignore_errors=True)
    failed = [l for l, ok in results if not ok]
    print("MOCK PROVIDER SELFTEST %s (%d checks, %d failed)" % ("PASSED" if not failed else "FAILED", len(results), len(failed)))
    return not failed


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "selftest":
        sys.exit(0 if run_selftest() else 1)
    print(__doc__)
