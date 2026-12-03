"""Accuracy guard for the performance work - SIMULATED data only.

Runs the ORIGINAL Policy Tuner engine (fwaudit_tightening.py as committed in the baseline, read from git) and the
CURRENT one on identical simulator data for every scenario, and fails on ANY difference in a single result field,
summary field or report cell. A speed change must never change a verdict, an object, a port or a reason.

    python perf/equivalence.py              # baseline = commit in PP_BASELINE (default 3a99112)
"""
import collections
import copy
import datetime
import importlib.util
import os
import subprocess
import sys
import tempfile

os.environ.setdefault("PP_SIM_MASSIVE_RULES", "6000")
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, SRC)
BASE = os.environ.get("PP_BASELINE", "3a99112")


def _load_baseline(name):
    code = subprocess.run(["git", "-C", SRC, "show", "%s:old-src/%s.py" % (BASE, name)], stdout=subprocess.PIPE, check=True).stdout
    d = tempfile.mkdtemp(prefix="pp_baseline_")
    p = os.path.join(d, name + "_baseline.py")
    with open(p, "wb") as f:
        f.write(code)
    spec = importlib.util.spec_from_file_location(name + "_baseline", p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def _diff(a, b, path="", out=None, limit=8):
    out = [] if out is None else out
    if len(out) >= limit:
        return out
    if type(a) is not type(b):
        out.append("%s: type %s != %s" % (path, type(a).__name__, type(b).__name__))
    elif isinstance(a, dict):
        if list(a.keys()) != list(b.keys()):
            out.append("%s: keys/order differ %s" % (path, sorted(set(a) ^ set(b)) or "order"))
        for k in a:
            if k in b:
                _diff(a[k], b[k], "%s.%s" % (path, k), out, limit)
    elif isinstance(a, (list, tuple)):
        if len(a) != len(b):
            out.append("%s: len %d != %d" % (path, len(a), len(b)))
        for i, (x, y) in enumerate(zip(a, b)):
            _diff(x, y, "%s[%d]" % (path, i), out, limit)
    elif a != b:
        out.append("%s: %r != %r" % (path, str(a)[:80], str(b)[:80]))
    return out


def main():
    import fwaudit_mock as M
    import fwaudit_algosec as conn
    import fwaudit_tightening as NEW
    C = conn.core()
    OLD = _load_baseline("fwaudit_tightening")
    for m in (NEW, OLD):
        m.set_core(C)
    tmp = tempfile.mkdtemp(prefix="pp_equiv_SIMULATED_")
    C.SERVICE_CATALOG_DIR = tmp
    prov = M.MockAlgoSecProvider(conn, delay=3.0)
    base = dict(conn.DEFAULT_SETTINGS, data_dir=os.path.join(tmp, "data"), workers=2)
    now = datetime.datetime.now()
    checked, failures = collections.Counter(), []
    datasets = []
    for sc in ("normal", "stale", "incomplete_usage", "no_recommendations", "unsupported_rules", "partial", "missing_fields",
               "bank_shape", "readonly_account", "large", "massive_rulebase"):
        prov.set_scenario("normal")
        s = prov.client_settings(base, timeout=60)
        cl = conn.client_from_settings(s)
        cl.retries = 0
        cl.login(*prov.credentials())
        prov.set_scenario(sc)
        try:
            devs = cl.devices()
        except conn.AlgoSecError:
            prov.set_scenario("normal")
            devs = cl.devices()
            prov.set_scenario(sc)
        for d in devs:
            if sc in ("large", "massive_rulebase") and d["display"] not in ("SIM-DC-BIG-FW-01", "SIM-DC-MASSIVE-FW-01"):
                continue
            try:
                data = conn.fetch_tightening_data(cl, s, d, progress=lambda m_: None)
            except conn.AlgoSecError as e:
                checked["fetch error (same input for both, nothing to compare)"] += 1
                continue
            datasets.append(("%s/%s" % (sc, d["display"]), data, s))
    # imported usage file: per-object usage from a CSV for rules AlgoSec gives nothing for
    first = datasets[0][1]
    imp = {}
    for i, r in enumerate(first["rules"][:40]):
        imp[str(r["id"])] = {"log_days": 45 if i % 3 else 5, "calculated": now.strftime("%Y-%m-%d"),
                             "objects": [("Source", n, (i * 7) % 3, "2026-11-30") for n in r["source"]] +
                                        [("Service", n, i % 2, "") for n in r["service"]]}
    datasets.append(("imported-usage/" + first["device"]["display"], first, datasets[0][2], ))
    for entry in datasets:
        label, data, s = entry[0], entry[1], entry[2]
        kw = {"imported": imp} if label.startswith("imported") else {}
        r_old, s_old = OLD.analyze_tightening(copy.deepcopy(data), s, now=now, **kw)
        r_new, s_new = NEW.analyze_tightening(copy.deepcopy(data), s, now=now, **kw)
        d = _diff(r_old, r_new, "results") + _diff(s_old, s_new, "summary")
        checked["firewall datasets compared"] += 1
        checked["rules compared"] += len(r_old)
        if d:
            failures.append((label, d))
        # report cells: the same workbook content (timestamps of the run excluded)
        bo, bn = _capture(C, OLD, r_old, s_old), _capture(C, NEW, r_new, s_new)
        dd = _diff(bo, bn, "report")
        checked["report cells compared"] += sum(len(v) for v in bo.values())
        if dd:
            failures.append((label + " (report)", dd))
        # run snapshot file (GUI 'done' step): byte-identical apart from the run stamp
        snaps = []
        for T_, rr in ((OLD, r_old), (NEW, r_new)):
            pth = T_.save_run_snapshot(os.path.join(tmp, "snap_" + T_.__name__), "tightening", {data["device"]["display"]: data}, rr, "SIMULATED")
            with open(pth, encoding="utf-8") as fh:
                snaps.append(_SNAPSTAMP.sub('"at": "<stamp>"', fh.read()))
            os.remove(pth)
        checked["run snapshot bytes compared"] += len(snaps[0])
        if snaps[0] != snaps[1]:
            failures.append((label + " (run snapshot)", ["snapshot JSON differs"]))
    for k, v in checked.items():
        print("  %-55s %d" % (k, v))
    if failures:
        for label, d in failures:
            print("FAIL %s" % label)
            for x in d:
                print("     " + x)
        print("EQUIVALENCE FAILED (%d dataset(s) differ)" % len(failures))
        return False
    print("EQUIVALENCE PASSED: identical results, summaries and report cells (SIMULATED data)")
    return True


_SNAPSTAMP = __import__("re").compile(r'"at": "\d{8}_\d{6}"')
_STAMP = __import__("re").compile(r"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}(:\d{2})?")


def _capture(C, T, results, summary):
    """All sheets/cells/styles write_tightening_custom produces (run timestamps masked)."""
    saved = {}
    orig_save = C.Book.save

    def grab(bk, path):
        for ws in bk.sheets:
            saved[ws.name] = dict(((r, c), (_STAMP.sub("<ts>", v) if isinstance(v, str) else v, st))
                                  for (r, c), (v, st) in ws.cells.items())
            saved[ws.name + "#validations"] = list(ws.validations)
    C.Book.save = grab
    try:
        T.write_tightening_custom(copy.deepcopy(results), [copy.deepcopy(summary)], "unused.xlsx", "SIMULATED-equivalence")
    finally:
        C.Book.save = orig_save
    return saved


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
