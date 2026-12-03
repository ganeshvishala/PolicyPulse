"""Drives the REAL PolicyPulse window (Tk, under Xvfb) on SIMULATED data and measures how long the GUI event loop
is blocked: a 20 ms heartbeat records every gap. Steps: connect to the simulated AlgoSec, Policy Tuner on the
SIM-DC-MASSIVE-FW-01 firewall (N rules), PolicyPulse report export, then (if the build has it) Analyze + Cancel.

    xvfb-run -a python3 perf/gui_responsiveness.py <source folder> <rules>

The folder is copied to a temp dir first (fresh settings, no login file). Prints one JSON line. The simulator runs
inside the same process (as in the GUI's offline mode), so its own work also competes for the GIL: absolute
numbers are pessimistic, the before/after comparison is what matters. NOT production figures."""
import json
import os
import shutil
import sys
import tempfile
import time

SRC, N = os.path.abspath(sys.argv[1]), int(sys.argv[2])
work = tempfile.mkdtemp(prefix="pp_gui_SIMULATED_")
for f in os.listdir(SRC):
    if (f.startswith("fwaudit_") or f == "policypulse.py") and f.endswith(".py"):
        shutil.copy(os.path.join(SRC, f), work)
os.environ["PP_SIM_MASSIVE_RULES"] = str(N)
sys.path.insert(0, work)
os.chdir(work)

import tkinter as tk                    # noqa: E402
from tkinter import ttk, filedialog, messagebox  # noqa: E402,F401

boxes = []
for name in ("showinfo", "showwarning", "showerror"):
    setattr(messagebox, name, (lambda n: (lambda *a, **k: boxes.append((n, str(a[:2])[:300])) or "ok"))(name))
for name in ("askyesno", "askokcancel"):
    setattr(messagebox, name, lambda *a, **k: True)
OUT_XLSX = os.path.join(work, "SIMULATED_report.xlsx")
filedialog.asksaveasfilename = lambda *a, **k: OUT_XLSX

import policypulse as C   # noqa: E402

R = {"data": "SIMULATED", "rules": N, "build": SRC, "phases": {}, "boxes": boxes}


def walk(w):
    yield w
    for c in w.winfo_children():
        yield from walk(c)


def find(root, cls, pred):
    for w in walk(root):
        if isinstance(w, cls):
            try:
                if pred(w):
                    return w
            except tk.TclError:
                pass
    return None


def text_of(w):
    try:
        return str(w.cget("text"))
    except tk.TclError:
        return ""


def log(*a):
    sys.stderr.write("[gui-driver %.1fs] %s\n" % (time.perf_counter() - T0, " ".join(str(x) for x in a)))
    sys.stderr.flush()


T0 = time.perf_counter()


def driver(root):
    root.after(int(float(os.environ.get("PP_GUI_TIMEOUT", "3000")) * 1000), lambda: (log("GLOBAL TIMEOUT", R), os._exit(3)))
    beat = {"last": time.perf_counter(), "gaps": []}

    def hb():
        now = time.perf_counter()
        beat["gaps"].append(now - beat["last"] - 0.02)
        beat["last"] = now
        root.after(20, hb)
    root.after(20, hb)
    status = find(root, tk.Label, lambda w: text_of(w).startswith("● Ready"))
    connect = find(root, ttk.Button, lambda w: "Connect" in text_of(w) and "settings" not in text_of(w))
    analyze = find(root, ttk.Button, lambda w: "Analyze rules" in text_of(w))
    export, anc = None, analyze
    while export is None and anc is not None:      # the Policy Tuner page's own export button (other pages have one too)
        anc = anc.master
        export = find(anc, ttk.Button, lambda w: "PolicyPulse report" in text_of(w)) if anc is not None else None
    scen = find(root, ttk.Combobox, lambda w: "massive_rulebase" in str(w.cget("values")) or w.cget("textvariable") and
                root.getvar(w.cget("textvariable")) == "normal")
    picker = find(analyze.master, ttk.Treeview, lambda w: "Firewall" in w.cget("columns"))
    cancel = find(analyze.master, ttk.Button, lambda w: text_of(w) == "Cancel")
    R["has_cancel_button"] = cancel is not None
    log("widgets", "status", status is not None, "connect", text_of(connect) if connect else None, "analyze", analyze is not None,
        "export", export is not None, "scenario", scen is not None, "picker", picker is not None, "cancel", cancel is not None)
    steps = []

    def phase(name, start_fn, done_fn, timeout):
        def go():
            log("phase start", name)
            beat["gaps"] = []
            t0 = time.perf_counter()
            start_fn()

            def check():
                if done_fn() or time.perf_counter() - t0 > timeout:
                    # include the gap still in progress: a long Tk-thread callback (e.g. done()) can end just
                    # before this check runs, before the heartbeat has had a chance to record it
                    g = beat["gaps"] + [time.perf_counter() - beat["last"] - 0.02]
                    R["phases"][name] = {"seconds": round(time.perf_counter() - t0, 1), "timed_out": not done_fn(),
                                         "longest_freeze_s": round(max(g) if g else 0, 2),
                                         "freezes_over_0_5s": sum(1 for x in g if x > 0.5),
                                         "freezes_over_2s": sum(1 for x in g if x > 2),
                                         "time_frozen_over_0_2s": round(sum(x for x in g if x > 0.2), 1)}
                    log("phase end", name, R["phases"][name])
                    nxt()
                else:
                    root.after(100, check)
            root.after(100, check)
        steps.append(go)

    def nxt():
        if steps:
            root.after(300, steps.pop(0))
        else:
            R["report_written"] = os.path.isfile(OUT_XLSX)
            print(json.dumps(R), flush=True)
            root.after(200, root.destroy)

    ready = lambda: text_of(status).startswith("● Ready")
    prog_lbl = [w for w in walk(analyze.master) if isinstance(w, tk.Label) and w.cget("textvariable")]

    def tick():
        log("status=%r export=%s progress=%r boxes=%s" % (text_of(status), export.cget("state"),
                                                          [root.getvar(w.cget("textvariable")) for w in prog_lbl][-2:], boxes[-2:]))
        root.after(5000, tick)
    if os.environ.get("PP_GUI_DEBUG"):
        root.after(5000, tick)
    state = {}

    def do_connect():
        if scen is not None:
            root.setvar(scen.cget("textvariable"), "massive_rulebase")
        connect.invoke()
    massive = lambda: [i for i in picker.get_children() if "MASSIVE" in str(picker.item(i, "values"))]
    phase("connect", do_connect, lambda: bool(massive()) and ready(), 300)

    def do_analyze():
        log("picker rows", [picker.item(i, "values")[0] for i in picker.get_children()], "boxes", boxes)
        picker.selection_set(massive())
        analyze.invoke()
    phase("policy_tuner_analyze", do_analyze, lambda: str(export.cget("state")) == "normal" and ready(), 1800)

    def do_export():
        state["exp_t"] = time.time()
        export.invoke()
    phase("export_report", do_export, lambda: os.path.isfile(OUT_XLSX) and os.path.getmtime(OUT_XLSX) >= state["exp_t"] - 1 and ready(),
          1800)
    results_tv = find(anc, ttk.Treeview, lambda w: len(w.cget("columns")) > 8)
    if cancel is not None:
        def do_cancel_run():
            state["rows_before"] = len(results_tv.get_children())

            def press():
                state["cancel_at"] = time.perf_counter()
                cancel.invoke()
            analyze.invoke()
            root.after(3000, press)

        def cancelled():
            if "cancel_at" not in state or not ready():
                return False
            R["cancel"] = {"stop_after_click_s": round(time.perf_counter() - state["cancel_at"], 1),
                           "progress_text": [root.getvar(w.cget("textvariable")) for w in prog_lbl][-1],
                           "result_rows_before": state["rows_before"], "result_rows_after": len(results_tv.get_children()),
                           "dialogs": list(boxes)}
            return True
        phase("analyze_then_cancel_after_3s", do_cancel_run, cancelled, 900)

    def picked():
        R["note"] = "firewall rows in picker: %d" % len(picker.get_children())
    root.after(2500, nxt)


orig = tk.Misc.mainloop


def ml(self, n=0):
    if isinstance(self, tk.Tk):
        self.after(1500, lambda: driver(self))
    return orig(self, n)


tk.Misc.mainloop = ml
tk.Tk.mainloop = ml
C.run_gui()
