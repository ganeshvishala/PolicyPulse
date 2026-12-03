"""Before/after tables (Markdown) from bench_tuner.py output files. SIMULATED data."""
import json
import sys


def load(p):
    out = {}
    try:
        for line in open(p):
            if line.startswith("{"):
                d = json.loads(line)
                out[(d["rules_per_fw"], d["firewalls"])] = d
    except OSError:
        pass
    return out


def st(d, prefix, key="wall_s"):
    return sum(s[key] or 0 for s in d["stages"] if s["stage"].startswith(prefix))


def peak(d, prefix):
    v = [s["peak_traced_mb"] for s in d["stages"] if s["stage"].startswith(prefix) and s["peak_traced_mb"] is not None]
    return max(v) if v else None


def x(a, b):
    return ("%.1f×" % (a / b)) if b else "–"


def main(bt, at, bm, am, bmu, amu):
    BT, AT, BM, AM = load(bt), load(at), load(bm), load(am)
    print("### Time per stage (seconds, wall clock; tracemalloc off)\n")
    print("| Rules | Stage | Before | After | Speed-up |\n|---:|---|---:|---:|---:|")
    stages = [("fetch_tightening_data", "Fetch from AlgoSec simulator (wall, includes simulator)"),
              ("analyze_tightening", "Policy Tuner analysis"),
              ("gui_done: save_run_snapshot", "Run snapshot (JSON) write"),
              ("gui_done: audit trail", "Audit trail (proposal records)"),
              ("export: write_tightening_custom", "PolicyPulse Excel report")]
    for k in sorted(BT):
        if k not in AT:
            continue
        b, a = BT[k], AT[k]
        for pre, lab in stages:
            print("| %s | %s | %.2f | %.2f | %s |" % ("{:,}".format(k[0]), lab, st(b, pre), st(a, pre), x(st(b, pre), st(a, pre))))
        print("| %s | **Total wall / client CPU** | **%.1f / %.1f** | **%.1f / %.1f** | %s CPU |" % (
            "{:,}".format(k[0]), b["total"]["wall_s"], b["total"]["cpu_s"], a["total"]["wall_s"], a["total"]["cpu_s"],
            x(b["total"]["cpu_s"], a["total"]["cpu_s"])))
    print("\n### Memory (tracemalloc on; peak traced Python memory per stage, peak process RSS)\n")
    print("| Rules | Analysis peak (MB) before → after | Excel export peak (MB) before → after | Peak RSS (MB) before → after |")
    print("|---:|---|---|---|")
    for k in sorted(BM):
        if k in AM:
            b, a = BM[k], AM[k]
            print("| %s | %s → %s | %s → %s | %s → %s |" % ("{:,}".format(k[0]), peak(b, "analyze"), peak(a, "analyze"),
                                                          peak(b, "export"), peak(a, "export"), b["peak_rss_mb"], a["peak_rss_mb"]))
    print("\n### Timing runs: peak process RSS (MB) before → after (tracemalloc off)\n")
    for k in sorted(BT):
        if k in AT:
            print("- %s rules: %s → %s MB" % ("{:,}".format(k[0]), BT[k]["peak_rss_mb"], AT[k]["peak_rss_mb"]))
    BU, AU = load(bmu), load(amu)
    for k in BU:
        if k in AU:
            b, a = BU[k], AU[k]
            print("\n### %d firewalls × %s rules in one run\n" % (k[1], "{:,}".format(k[0])))
            print("| | Before | After |\n|---|---:|---:|")
            for pre, lab in stages:
                print("| %s | %.2f | %.2f |" % (lab, st(b, pre), st(a, pre)))
            print("| Total wall / CPU (s) | %.1f / %.1f | %.1f / %.1f |" % (b["total"]["wall_s"], b["total"]["cpu_s"], a["total"]["wall_s"],
                                                                          a["total"]["cpu_s"]))
            print("| Peak RSS (MB) | %s | %s |" % (b["peak_rss_mb"], a["peak_rss_mb"]))
            print("| Rules analysed / result kinds identical | %d | %d / %s |" % (b["rules_analysed"], a["rules_analysed"],
                                                                               "yes" if b["kinds"] == a["kinds"] else "NO"))
    print("\nResult kinds identical before/after for every size: %s" % all(
        BT[k]["kinds"] == AT[k]["kinds"] for k in BT if k in AT))


if __name__ == "__main__":
    main(*sys.argv[1:7])
