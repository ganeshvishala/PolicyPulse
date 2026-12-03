"""Parity check: PolicyPulse 3.1 (policypulse.py) must give the SAME audit results as the v2.7 engine it was built from.

v2.7 is loaded from git (commit given below, file old-src/fwaudit_233.py). Both run Run Audit on the same generated
sample inputs (SIMULATED); verdicts, details and every workbook entry are compared, with run timestamps and the
version string masked. Also compares the QA benchmark per-case results.

    python tools/parity_v27.py [COMMIT]
"""
import importlib.util
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from contextlib import redirect_stdout

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
V27_COMMIT = sys.argv[1] if len(sys.argv) > 1 else "e6abfea"
TS = re.compile(rb"\d{4}-\d{2}-\d{2}[ T_]\d{2}[:.]?\d{2}([:.]?\d{2})?|\d{2}-[A-Z][a-z]{2}-\d{4} \d{2}:\d{2}(:\d{2})?")
VER = re.compile(rb"3\.1\.0|2\.7\.0-single|2\.7\.0")


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def audit(C, inputs):
    tmp = tempfile.mkdtemp(prefix="pp_parity_")
    for f in os.listdir(inputs):
        shutil.copy2(os.path.join(inputs, f), tmp)
    ctx, outs = C.run_audit([tmp], tmp, os.path.join(tmp, "out"), C.load_config(), report_date="08-11-2026",
                            operator="parity", record_job=False, overrides_path="")
    verdicts = sorted((r.name, r.change_type, ctx.verdicts[r.uid].status, ctx.verdicts[r.uid].detail) for r in ctx.rules)
    files = {}
    for p in sorted(outs):
        with zipfile.ZipFile(p) as z:
            files[os.path.basename(p)[:20]] = [(i.filename, VER.sub(b"<ver>", TS.sub(b"<ts>", z.read(i)))) for i in z.infolist()]
    shutil.rmtree(tmp, ignore_errors=True)
    return verdicts, files


def main():
    tmpd = tempfile.mkdtemp(prefix="pp_v27_")
    src = subprocess.check_output(["git", "show", "%s:old-src/fwaudit_233.py" % V27_COMMIT], cwd=ROOT)
    p27 = os.path.join(tmpd, "fwaudit_233.py")
    with open(p27, "wb") as f:
        f.write(src)
    OLD = load("v27_core", p27)
    NEW = load("policypulse_31", os.path.join(ROOT, "policypulse.py"))
    inputs = tempfile.mkdtemp(prefix="pp_parity_inputs_")
    OLD._sample(inputs)
    vo, fo = audit(OLD, inputs)
    vn, fn = audit(NEW, inputs)
    ok_v = vo == vn
    ok_f = sorted(fo) == sorted(fn) and all(fo[k] == fn[k] for k in fo)
    print("Run Audit verdicts (%d rules): %s" % (len(vo), "IDENTICAL" if ok_v else "DIFFERENT"))
    print("Run Audit workbooks (%d, %d entries): %s" % (len(fo), sum(len(v) for v in fo.values()), "IDENTICAL" if ok_f else "DIFFERENT"))
    if not ok_f:
        for k in fo:
            for (a, x), (b, y) in zip(fo[k], fn.get(k, [])):
                if x != y:
                    print("   differs:", k, a)
    q = []
    for C in (OLD, NEW):
        buf = io.StringIO()
        with redirect_stdout(buf):
            r = C.run_qa_benchmark()
        q.append(repr(r) if r is not None else buf.getvalue())
    ok_q = q[0] == q[1]
    print("QA benchmark per-case results: %s" % ("IDENTICAL" if ok_q else "DIFFERENT"))
    ok = ok_v and ok_f and ok_q
    print("PARITY WITH v2.7 %s" % ("PASSED" if ok else "FAILED"))
    shutil.rmtree(tmpd, ignore_errors=True)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
