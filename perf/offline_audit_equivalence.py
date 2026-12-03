"""Offline Audit guard: Run Audit on the self-test's generated sample files with the ORIGINAL core (baseline commit)
and the CURRENT core must give the same verdicts and byte-identical workbook entries (run timestamps masked)."""
import os
import re
import sys
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
from equivalence import _load_baseline  # noqa: E402

VER = re.compile(rb"v?(?:2\.[67]\.0-single|3\.[0-9]+\.[0-9]+)")   # the program version label differs by design
TS = re.compile(rb"\d{4}-\d{2}-\d{2}[ T_]\d{2}[:.]?\d{2}([:.]?\d{2})?|\d{2}-[A-Z][a-z]{2}-\d{4} \d{2}:\d{2}(:\d{2})?")


def audit(C, inputs):
    import shutil
    tmp = tempfile.mkdtemp(prefix="pp_offline_")
    for f in os.listdir(inputs):           # the SAME input files for both versions (their hashes appear in the report)
        shutil.copy2(os.path.join(inputs, f), tmp)
    ctx, outs = C.run_audit([tmp], tmp, os.path.join(tmp, "out"), C.load_config(), report_date="08-11-2026",
                            operator="equivalence", record_job=False, overrides_path="")
    verdicts = sorted((r.name, r.change_type, ctx.verdicts[r.uid].status, ctx.verdicts[r.uid].detail) for r in ctx.rules)
    files = {}
    for p in sorted(outs):
        with zipfile.ZipFile(p) as z:
            files[os.path.basename(p)[:20]] = [(i.filename, VER.sub(b"<ver>", TS.sub(b"<ts>", z.read(i)))) for i in z.infolist()]
    return verdicts, files


def main():
    import policypulse as NEW
    OLD = _load_baseline("fwaudit_233")
    inputs = tempfile.mkdtemp(prefix="pp_offline_inputs_")
    OLD._sample(inputs)
    vo, fo = audit(OLD, inputs)
    vn, fn = audit(NEW, inputs)
    ok_v, ok_f = vo == vn, [x for x, _ in sorted(fo.items())] == [x for x, _ in sorted(fn.items())] and \
        all(fo[k] == fn[k] for k in fo)
    print("Offline Audit verdicts (%d rules): %s" % (len(vo), "IDENTICAL" if ok_v else "DIFFERENT"))
    print("Offline Audit workbooks (%d, %d entries): %s" % (len(fo), sum(len(v) for v in fo.values()), "IDENTICAL" if ok_f else "DIFFERENT"))
    if not ok_f:
        for k in fo:
            for (n1, b1), (n2, b2) in zip(fo[k], fn.get(k, [])):
                if b1 != b2:
                    i = next(j for j in range(min(len(b1), len(b2))) if b1[j] != b2[j]) if b1[:len(b2)] != b2[:len(b1)] else min(len(b1), len(b2))
                    print("  %s %s first difference at byte %d: %r | %r" % (k, n1, i, b1[i - 40:i + 40], b2[i - 40:i + 40]))
    print("OFFLINE AUDIT EQUIVALENCE %s" % ("PASSED" if ok_v and ok_f else "FAILED"))
    return ok_v and ok_f


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
