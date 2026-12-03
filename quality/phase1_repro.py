"""Phase 1 quality assessment - reproductions of the defects and policy conflicts in PolicyPulse_Defect_Register.md.

Read-only: it calls the existing engine functions with small synthetic inputs (SIMULATED data) and prints what the
current code does. It changes no file and needs no network.

    (from the repository root)
    python quality/phase1_repro.py

Each line shows the defect id, what was expected under the new requirements, and what the current code returns.
"""
import datetime
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import policypulse as F            # noqa: E402
import fwaudit_algosec as A        # noqa: E402
import fwaudit_tightening as T     # noqa: E402

out = []


def show(did, title, expected, actual, reproduced):
    out.append((did, reproduced))
    print("%-5s %-11s %s\n      expected: %s\n      actual:   %s" % (did, "REPRODUCED" if reproduced else "not reprod.",
                                                                    title, expected, actual))


# D-01 Policy Tuner: decision engine and "Firewall Changes Required" view disagree on the same rule
now = datetime.datetime(2026, 11, 28, 9, 0)
d = T._example_data(now)
for x in d["permissive"]:
    if "R100" in json.dumps(x):      # one USED source object loses its usage entry -> "No usage data"
        x["trafficBreakdown"] = [tb for tb in x["trafficBreakdown"] if tb.get("name") != "10.10.10.30"]
res, _ = T.analyze_tightening(d, {}, now)
r = [x for x in res if x["rule_id"] == "R100"][0]
cr = T.changes_required(r)
show("D-01", "Tuner engine vs Changes-Required view (field with a zero-hit object and an object without usage data)",
     "one consistent answer for Source (insufficient data -> no removal proposed)",
     "engine kind=%r removes Source %s; Changes view Source=%s" % (r["kind"], r["removed"]["Source"],
                                                                   cr["changes"]["Source"]["status"]),
     bool(r["removed"]["Source"]) and cr["changes"]["Source"]["status"] == T.OPT_INSUFF)

# D-02 Sync: a PARTIAL snapshot (objects / services not received) diffed against the last complete one
rule = {"id": "R1", "num": "1", "name": "RFC111111111", "source": ["WEB_SRV"], "destination": ["10.2.2.2"],
        "service": ["HTTPS_1"], "neg_src": False, "neg_dst": False, "application": [], "action": "allow",
        "enable": "enabled", "from_zone": "", "to_zone": "", "comment": ""}
old = {"rules": [rule], "objects": {"WEB_SRV": ["10.1.1.5"]}, "services": {"HTTPS_1": ["tcp/443"]},
       "fetched_at": "2026-12-01 06:00:00"}
new = {"rules": [dict(rule)], "objects": {}, "services": {}, "partial": ["network objects", "services"],
       "fetched_at": "2026-12-02 06:00:00"}
dd = A.diff_snapshots(old, new)
show("D-02", "Unchanged rule after a partial sync on the next day",
     "no change reported (or the comparison refused because the new snapshot is partial)",
     "edited=%s" % [(o["id"], ch) for o, n, ch, ro, rn in dd["edited"]], bool(dd["edited"]))

# D-04 / D-05 / D-06: default PIR policies that conflict with the new requirements (verdict changes need approval)
cfg = F.load_config()


def pir(name, src, dst, svc, lines):
    v, _ = F.run_pir_test_case(name, "Added", "Allow", src, dst, svc, lines, cfg)
    return v.status, ",".join(v.policy_flags or [])


two = [("111111111", 1, "10.1.1.1", "10.2.2.2", "TCP/80"), ("222222222", 1, "10.1.1.1", "10.2.2.2", "TCP/443")]
st, fl = pir("RFC111111111_RFC222222222", "10.1.1.1", "10.2.2.2", "tcp/80,tcp/443", two)
show("D-04", "Two RFCs in one rule name; only their union approves the rule",
     "REVIEW (ambiguous reference - manual review)", "%s flags=%s (policy multi_rfc_fallback=union)" % (st, fl),
     st == "NO")
st, fl = pir("Allow_111111111_web", "10.1.1.1", "10.2.2.2", "tcp/80", [("111111111", 1, "10.1.1.1", "10.2.2.2", "TCP/80")])
show("D-05", "Bare 9-digit number without an RFC prefix used as the approving RFC",
     "not a verified reference -> REVIEW (or explicit MEDIUM-confidence label on the verdict)", st, st == "NO")
st, fl = pir("RFC111111111", "10.1.1.1", "10.2.2.2", "SSH_1", [("111111111", 1, "10.1.1.1", "10.2.2.2", "TCP/22")])
show("D-06", "Service SSH_1 with no definition; port identified from the NAME",
     "unverified candidate -> REVIEW", "%s (policy identify_service_ports_from_names=True)" % st, st == "NO")

print("\n%d of %d reproduced (SIMULATED inputs, current code)." % (sum(1 for _, x in out if x), len(out)))
