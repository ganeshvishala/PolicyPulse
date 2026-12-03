"""Desktop window tour on SIMULATED data (run under Xvfb):

    xvfb-run -a -s "-screen 0 1600x1000x24" python3 tools/sim_gui_tour.py <screenshot folder>

Opens the real PolicyPulse desktop window (policypulse.py classic) from a
temporary copy of the tool (fresh settings), connects to the built-in
SIMULATED AlgoSec, opens every page of the left-hand navigation, takes a
screenshot of each and records any Tk callback error or error dialog.
Prints one JSON line. Nothing here talks to a real AlgoSec or bank system.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import traceback

SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHOTS = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else None
work = tempfile.mkdtemp(prefix="pp_gui_tour_SIMULATED_")
for f in os.listdir(SRC):
    if (f.startswith("fwaudit_") or f == "policypulse.py") and f.endswith(".py"):
        shutil.copy(os.path.join(SRC, f), work)
sys.path.insert(0, work)
os.chdir(work)

import tkinter as tk                    # noqa: E402
from tkinter import ttk, filedialog, messagebox  # noqa: E402

dialogs = []
for name in ("showinfo", "showwarning", "showerror"):
    setattr(messagebox, name, (lambda n: (lambda *a, **k: dialogs.append((n, str(a[:2])[:300])) or "ok"))(name))
for name in ("askyesno", "askokcancel", "askyesnocancel"):
    setattr(messagebox, name, lambda *a, **k: False)     # never confirm anything during the tour
filedialog.asksaveasfilename = lambda *a, **k: ""
filedialog.askopenfilename = lambda *a, **k: ""
filedialog.askdirectory = lambda *a, **k: ""

import policypulse as C   # noqa: E402

R = {"data": "SIMULATED", "pages": [], "callback_errors": [], "dialogs": dialogs}
T0 = time.time()


def walk(w):
    yield w
    for c in w.winfo_children():
        yield from walk(c)


def text_of(w):
    try:
        return str(w.cget("text"))
    except tk.TclError:
        return ""


def shot(root, name):
    if not SHOTS:
        return ""
    os.makedirs(SHOTS, exist_ok=True)
    p = os.path.join(SHOTS, "%s.png" % name)
    root.update()
    try:
        subprocess.run(["import", "-window", "root", "-display", os.environ.get("DISPLAY", ":99"), p],
                       check=True, timeout=30, capture_output=True)
        return p
    except Exception as e:
        R.setdefault("screenshot_errors", []).append(str(e)[:200])
        return ""


def driver(root):
    root.report_callback_exception = lambda et, ev, tb: R["callback_errors"].append(
        "".join(traceback.format_exception(et, ev, tb))[-800:])
    root.after(600000, lambda: (print(json.dumps(dict(R, error="GLOBAL TIMEOUT"))), os._exit(3)))
    try:
        root.geometry("1600x1000+0+0")
    except tk.TclError:
        pass
    navs = [w for w in walk(root) if isinstance(w, tk.Button) and str(w.cget("command"))
            and str(w.cget("font")).find("bold") >= 0 and text_of(w).startswith(" ")]
    status = next((w for w in walk(root) if isinstance(w, tk.Label) and text_of(w).startswith("● ")), None)
    connect = next((w for w in walk(root) if isinstance(w, ttk.Button) and "Connect" in text_of(w)
                    and "settings" not in text_of(w)), None)
    R["nav_buttons"] = len(navs)
    state = {"i": 0, "t": time.time()}

    def connected():
        labels = [text_of(w) for w in walk(root) if isinstance(w, tk.Label)]
        return any(t.startswith("● Ready") for t in labels) and any("Connected to the SIMULATED" in t for t in labels) and \
            any("SIM-" in str(v) for w in walk(root) if isinstance(w, ttk.Treeview)
                for i in w.get_children()[:50] for v in w.item(i, "values"))

    def after_connect():
        R["connected_to_simulator"] = connected()
        R["connect_seconds"] = round(time.time() - state["t"], 1)
        root.after(300, next_page)

    def wait_connect():
        if connected() or time.time() - state["t"] > 240:
            after_connect()
        else:
            root.after(500, wait_connect)

    def next_page():
        if state["i"] >= len(navs):
            R["seconds"] = round(time.time() - T0, 1)
            print(json.dumps(R), flush=True)
            root.after(200, root.destroy)
            return
        b = navs[state["i"]]
        state["i"] += 1
        label = text_of(b).strip()
        before = len(R["callback_errors"])
        t = time.time()
        try:
            b.invoke()
            root.update()
            ok = True
        except Exception as e:                       # noqa: BLE001
            ok = False
            R["callback_errors"].append("%s: %s" % (label, e))
        title = ""
        for w in walk(root):
            if isinstance(w, tk.Label) and w.cget("textvariable"):
                pass
        safe = "%02d_%s" % (state["i"], "".join(ch if ch.isalnum() else "_" for ch in label.split("  ")[-1]).strip("_"))
        p = shot(root, safe)
        R["pages"].append({"page": label.split("  ")[-1], "opened": ok and len(R["callback_errors"]) == before,
                           "seconds": round(time.time() - t, 2), "screenshot": os.path.basename(p) if p else ""})
        root.after(400, next_page)

    if connect is not None:
        state["t"] = time.time()
        connect.invoke()
        root.after(1000, wait_connect)
    else:
        R["connected_to_simulator"] = False
        root.after(300, next_page)


orig = tk.Misc.mainloop


def ml(self, n=0):
    if isinstance(self, tk.Tk):
        self.after(2500, lambda: driver(self))
    return orig(self, n)


tk.Misc.mainloop = ml
tk.Tk.mainloop = ml
try:
    C.run_gui()
finally:
    shutil.rmtree(work, ignore_errors=True)
