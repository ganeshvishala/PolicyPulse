"""PolicyPulse Policy Tuner benchmark - SIMULATED data only.

Runs the same sequence the GUI's Policy Tuner page runs (fetch_tightening_data -> analyze_tightening ->
ReviewStore.apply / save_run_snapshot / audit trail -> write_tightening_custom) against the bundled
AlgoSec simulator, one firewall size per fresh process, so memory figures are never cumulative.

    python perf/bench_tuner.py 1000 10000 22000 40000      # one row per size (JSON)
    python perf/bench_tuner.py --profile 40000             # + cProfile top functions per stage
    python perf/bench_tuner.py --multi 22000 3             # 3 x 22,000-rule firewalls in one run

Wall time includes the simulator (own process) building and serving its answers; client CPU time is
PolicyPulse's own work. Simulator figures are NOT production figures."""
import cProfile
import io
import json
import os
import pstats
import resource
import subprocess
import sys
import tempfile
import time
import tracemalloc

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, SRC)


def _rss_mb():
    # ru_maxrss: KB on Linux, bytes on macOS
    v = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return round(v / (1024.0 * 1024.0 if sys.platform == "darwin" else 1024.0), 1)


def _cur_rss_mb():
    try:
        with open("/proc/self/statm") as f:
            return round(int(f.read().split()[1]) * os.sysconf("SC_PAGE_SIZE") / 1e6, 1)
    except Exception:
        return None


MEM = os.environ.get("PP_BENCH_MEM", "1") != "0"   # tracemalloc slows Python ~2x: time with MEM=0, memory with MEM=1


class Stage(object):
    def __init__(self, rows, name, prof):
        self.rows, self.name, self.prof = rows, name, prof

    def __enter__(self):
        if MEM:
            tracemalloc.reset_peak()
        self.m0 = tracemalloc.get_traced_memory()[0] if MEM else 0
        self.t0, self.c0 = time.perf_counter(), time.process_time()
        self.pr = cProfile.Profile() if self.prof else None
        if self.pr:
            self.pr.enable()
        return self

    def __exit__(self, *a):
        if self.pr:
            self.pr.disable()
        cur, peak = tracemalloc.get_traced_memory() if MEM else (0, 0)
        row = {"stage": self.name, "wall_s": round(time.perf_counter() - self.t0, 2),
               "cpu_s": round(time.process_time() - self.c0, 2),
               "retained_mb": round((cur - self.m0) / 1e6, 1) if MEM else None,
               "peak_traced_mb": round(peak / 1e6, 1) if MEM else None}
        if self.pr:
            s = io.StringIO()
            pstats.Stats(self.pr, stream=s).sort_stats("cumulative").print_stats(18)
            t = io.StringIO()
            pstats.Stats(self.pr, stream=t).sort_stats("tottime").print_stats(12)
            row["profile_cumulative"] = s.getvalue()
            row["profile_tottime"] = t.getvalue()
        self.rows.append(row)


def run_one(n_rules, n_fw=1, prof=False):
    os.environ["PP_SIM_MASSIVE_RULES"] = str(n_rules)
    import fwaudit_mock as M
    import fwaudit_algosec as conn
    import fwaudit_tightening as T
    C = conn.core()
    T.set_core(C)
    srv = subprocess.Popen([sys.executable, "-I", M.__file__, "serve", "massive_rulebase"], stdin=subprocess.PIPE,
                           stdout=subprocess.PIPE, text=True, env=dict(os.environ))
    tmp = tempfile.mkdtemp(prefix="pp_bench_SIMULATED_")
    stages = []
    try:
        info = json.loads(srv.stdout.readline())
        s = dict(conn.DEFAULT_SETTINGS, base_url=info["url"], verify_tls=False, timeout=600)
        cl = conn.client_from_settings(s)
        cl.login(M.MOCK_USER, M.MOCK_PASSWORD)
        dev = [d for d in cl.devices() if d["display"] == "SIM-DC-MASSIVE-FW-01"][0]
        if MEM:
            tracemalloc.start()
        t_all, c_all = time.perf_counter(), time.process_time()
        results, sums, raw = [], [], {}
        for i in range(n_fw):
            with Stage(stages, "fetch_tightening_data #%d" % (i + 1), prof):
                data = conn.fetch_tightening_data(cl, s, dev, progress=lambda m: None)
            with Stage(stages, "analyze_tightening #%d" % (i + 1), prof):
                r, sm = T.analyze_tightening(data, s)
            raw["%s#%d" % (dev["display"], i)] = data
            results.extend(r)
            sums.append(sm)
        with Stage(stages, "gui_done: review store apply", prof):
            store = T.ReviewStore(os.path.join(tmp, "reviews.json"))
            store.apply(results)
        with Stage(stages, "gui_done: save_run_snapshot", prof):
            T.save_run_snapshot(os.path.join(tmp, "runs"), "tightening", raw, results, "SIMULATED-bench")
        with Stage(stages, "gui_done: audit trail proposals", prof):
            trail = T.AuditTrail(os.path.join(tmp, "trail.jsonl"))
            for r_ in results:
                if r_["kind"] in (T.KIND_TIGHTEN, T.KIND_ZERO_RULE):
                    trail.add("proposal", "SIMULATED-bench", r_["firewall"], r_["rule_id"],
                              {"kind": r_["kind"], "removed": r_["removed"], "narrowed": r_["narrowed"], "fingerprint": r_["fingerprint"]})
        with Stage(stages, "export: write_tightening_custom", prof):
            p = os.path.join(tmp, "SIMULATED_Rule_Tightening.xlsx")
            T.write_tightening_custom(results, sums, p, "SIMULATED-bench", trail)
        total = {"wall_s": round(time.perf_counter() - t_all, 1), "cpu_s": round(time.process_time() - c_all, 1)}
        if MEM:
            tracemalloc.stop()
        kinds = {}
        for r_ in results:
            kinds[r_["kind"]] = kinds.get(r_["kind"], 0) + 1
        out = {"data": "SIMULATED", "rules_per_fw": n_rules, "firewalls": n_fw, "rules_analysed": len(results),
               "permissive_items": len(data.get("permissive") or []), "kinds": kinds,
               "xlsx_mb": round(os.path.getsize(p) / 1e6, 1), "total": total, "peak_rss_mb": _rss_mb(), "tracemalloc": MEM,
               "stages": stages}
        cl.logout()
        return out
    finally:
        srv.stdin.close()
        srv.wait(timeout=120)


if __name__ == "__main__":
    a = sys.argv[1:]
    prof = "--profile" in a
    a = [x for x in a if x != "--profile"]
    if a and a[0] == "--child":
        print(json.dumps(run_one(int(a[1]), int(a[2]), prof)))
        sys.exit(0)
    if a and a[0] == "--multi":
        jobs = [(int(a[1]), int(a[2]))]
    else:
        jobs = [(int(x), 1) for x in (a or ["1000", "10000", "22000", "40000"])]
    for n, k in jobs:
        cmd = [sys.executable, os.path.abspath(__file__), "--child", str(n), str(k)] + (["--profile"] if prof else [])
        print(subprocess.run(cmd, stdout=subprocess.PIPE, text=True, check=True).stdout.strip(), flush=True)
