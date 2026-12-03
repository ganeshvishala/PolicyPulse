"""Excel writer guard: the CURRENT core writer must produce byte-identical sheet and style XML to the
ORIGINAL (baseline commit, read from git) for tricky values and for a full SIMULATED Policy Tuner report."""
import datetime
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
from equivalence import _load_baseline  # noqa: E402


def book_xml(C, fill):
    bk = C.Book()
    fill(C, bk)
    return [bk._sheet_xml(ws, i == 0) for i, ws in enumerate(bk.sheets)] + [bk._styles_xml()]


def saved_entries(C, fill, mask=None):
    """Save through Book.save() and return [(entry name, compress type, bytes)] of the .xlsx."""
    import tempfile
    import zipfile
    bk = C.Book()
    fill(C, bk)
    p = os.path.join(tempfile.mkdtemp(prefix="pp_wr_"), "x.xlsx")
    bk.save(p)
    with zipfile.ZipFile(p) as z:
        out = [(i.filename, i.compress_type, z.read(i)) for i in z.infolist()]
    if mask:
        out = [(n, t, mask(b)) for n, t, b in out]
    return out


def tricky(C, bk):
    rnd = random.Random(11)
    alphabet = [chr(i) for i in range(0, 64)] + ["\ud800", "\udfff", "￾", "￿", "�", "é", "中", "&", "<", ">", '"', "'",
                                                  "\r\n", "\U0001F600", " ", "\x7f", "\x85"]
    ws = bk.sheet("Tricky")
    vals = ["", None, True, False, 0, -1, 3.25, 10 ** 15, datetime.date(2026, 12, 3), datetime.datetime(2026, 12, 3, 13, 45, 7),
            "=cmd()", "x" * 32001, "\x01" * 40 + "ok", "a\tb\nc\rd"]
    for i in range(3000):
        vals.append("".join(rnd.choice(alphabet) for _ in range(rnd.randint(0, 30))))
    C.table(ws, 3, ["A", "B", "C", "D"], [vals[i:i + 4] for i in range(0, len(vals), 4)], [10, 20, 30, 40], status_cols=(2,), center_cols=(3,))
    big = bk.sheet("Wide")
    for c in range(1, 800):
        big.put(1, c, "col%d" % c)


def main():
    import fwaudit_233 as NEW
    OLD = _load_baseline("fwaudit_233")
    ok = True
    a, b = book_xml(OLD, tricky), book_xml(NEW, tricky)
    print("tricky values: %s" % ("IDENTICAL" if a == b else "DIFFERENT"))
    ok &= a == b
    a, b = saved_entries(OLD, tricky), saved_entries(NEW, tricky)
    print("tricky values, saved .xlsx (entries + bytes): %s" % ("IDENTICAL" if a == b else "DIFFERENT"))
    ok &= a == b
    # full Policy Tuner report through both writers (same SIMULATED results)
    os.environ.setdefault("PP_SIM_MASSIVE_RULES", "3000")
    import fwaudit_mock as M
    import fwaudit_algosec as conn
    import fwaudit_tightening as T
    import tempfile
    prov = M.MockAlgoSecProvider(conn, delay=3.0)
    tmp = tempfile.mkdtemp(prefix="pp_writer_SIMULATED_")
    NEW.SERVICE_CATALOG_DIR = OLD.SERVICE_CATALOG_DIR = tmp
    prov.set_scenario("large")
    s = prov.client_settings(dict(conn.DEFAULT_SETTINGS, data_dir=tmp), timeout=60)
    cl = conn.client_from_settings(s)
    cl.login(*prov.credentials())
    res, sms = [], []
    for d in cl.devices():
        r, sm = T.analyze_tightening(conn.fetch_tightening_data(cl, s, d, progress=lambda m: None), s)
        res += r
        sms.append(sm)
    outs = []
    for C in (OLD, NEW):
        T.set_core(C)
        got = []
        orig = C.Book.save
        C.Book.save = lambda bk, path, got=got: got.extend([bk._sheet_xml(ws, i == 0) for i, ws in enumerate(bk.sheets)] + [bk._styles_xml()])
        try:
            T.write_tightening_custom(res, sms, "unused.xlsx", "SIMULATED")
        finally:
            C.Book.save = orig
        outs.append(got)
    import re
    st = re.compile(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}")
    same = [st.sub("<ts>", x) for x in outs[0]] == [st.sub("<ts>", x) for x in outs[1]]
    print("Policy Tuner report (%d rules, %d sheets, %d bytes XML): %s" % (len(res), len(outs[0]) - 1, sum(map(len, outs[0])),
                                                                          "IDENTICAL" if same else "DIFFERENT"))
    ok &= same
    import re as _re
    stb = _re.compile(rb"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}")
    files = []
    for C in (OLD, NEW):
        T.set_core(C)
        files.append(None)
        import tempfile
        import zipfile
        p = os.path.join(tempfile.mkdtemp(prefix="pp_wr_"), "r.xlsx")
        T.write_tightening_custom(res, sms, p, "SIMULATED")
        with zipfile.ZipFile(p) as z:
            files[-1] = [(i.filename, i.compress_type, stb.sub(b"<ts>", z.read(i))) for i in z.infolist()]
    same = files[0] == files[1]
    print("Policy Tuner report, saved .xlsx (entries + bytes): %s" % ("IDENTICAL" if same else "DIFFERENT"))
    ok &= same
    print("WRITER EQUIVALENCE %s" % ("PASSED" if ok else "FAILED"))
    return ok


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
