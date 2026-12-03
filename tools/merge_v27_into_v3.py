"""One-off build step (kept for review): PolicyPulse 3.1 = the v2.7 engine and desktop window (old-src/fwaudit_233.py)
+ the 3.0 web/app server and interface (policypulse.py from the 3.0 commit).

3.0 changed only VERSION, run_selftest (network check), run_gui (two message strings) and main (split into
engine_main + web_main) in the engine it inherited from 2.6; v2.7 contains every 2.6 function. So:
  * take fwaudit_233.py (v2.7) as the engine,
  * apply 3.0's four changes to it,
  * append 3.0's web interface + server section unchanged.
Usage: python tools/merge_v27_into_v3.py OLD_SRC/fwaudit_233.py POLICYPULSE_3_0.py OUT.py
"""
import ast
import re
import sys

v27_path, v30_path, out_path = sys.argv[1:4]
v27 = open(v27_path, encoding="utf-8").read()
v30 = open(v30_path, encoding="utf-8").read()


def node_src(src, name):
    t = ast.parse(src)
    lines = src.splitlines(keepends=True)
    for n in t.body:
        if isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name == name:
            return "".join(lines[n.lineno - 1:n.end_lineno])
    raise KeyError(name)


def must_replace(s, old, new, count=1):
    if s.count(old) != count:
        raise SystemExit("expected %d occurrence(s) of %r, found %d" % (count, old[:80], s.count(old)))
    return s.replace(old, new)


# 1. header (docstring + imports + _xesc) from 3.0, plus the extra stdlib imports v2.7 needs
head_end = v30.index('VERSION = "3.0.0"')
head = v30[:head_end]
head = must_replace(head, "import zipfile\n", "import zipfile\nimport sqlite3\nimport concurrent.futures\nimport gc\n")
body = v27[v27.index('VERSION = "2.7.0-single"'):]
body = must_replace(body, 'VERSION = "2.7.0-single"', 'VERSION = "3.1.0"')

# 2. main -> engine_main with 3.0's changes (prog name, epilog, 'classic' alias for 'gui')
main27 = node_src(body, "main")
em = main27.replace("def main(argv=None):", "def engine_main(argv=None):", 1)
em = must_replace(em, 'prog="fwaudit.py",', 'prog="policypulse.py",')
em = re.sub(r'description=\(\s*"Offline firewall change audit: AlgoSec reports vs RFC "\s*"port sheets\. No network, no AI\."\s*\),',
            'description=(\n            "PolicyPulse firewall change audit: AlgoSec reports vs RFC "\n'
            '            "port sheets. No AI, no internet."\n        ),\n        epilog=(\n'
            '            "More commands: app (default: offline app window on this PC), "\n'
            '            "web (team server, see \'policypulse.py web -h\'), adduser, users."\n        ),', em, count=1)
if "epilog=" not in em:
    raise SystemExit("description block of main() not found")
em = must_replace(em, 'sub.add_parser("gui", help="open the window (default)")',
                  'sub.add_parser("classic", help="open the full desktop window (Tkinter): AlgoSec, Policy Tuner and all pages")')
em = must_replace(em, "    args = p.parse_args(argv)\n",
                  "    argv = list(sys.argv[1:] if argv is None else argv)\n    if argv[:1] == [\"gui\"]:\n"
                  "        argv[0] = \"classic\"\n    args = p.parse_args(argv)\n")
em = must_replace(em, '        if cmd == "gui":\n', '        if cmd in ("gui", "classic"):\n')
body = body.replace(main27, em, 1)

# 3. run_selftest: 3.0's network check (engine part must not import a network module; an audit run loads none)
old_chk = re.search(r'            pat = r"\^\\s\*\(\?:import\|from\)\\s\+\(%s\)\\b" % "\|"\.join\(\s*NETWORK_MODULES\s*\)\s*'
                    r'check\(\s*"no network modules imported", not re\.search\(pat, src, re\.M\)\s*\)\n', body)
if not old_chk:
    raise SystemExit("network check in run_selftest not found")
new_chk = ('            cut = src.find("\\n" + SERVER_MARKER)\n'
           '            pat = r"^\\s*(?:import|from)\\s+(%s)\\b" % "|".join(NETWORK_MODULES)\n'
           '            check(\n                "audit engine imports no network module",\n'
           '                cut > 0 and not re.search(pat, src[:cut], re.M)\n'
           '                and not re.search(r"^(?:import|from)\\s+(%s)\\b" % "|".join(NETWORK_MODULES), src, re.M),\n'
           '            )\n            check(\n                "no network module loaded by an audit run",\n'
           '                not any(m in sys.modules for m in ("socket", "ssl", "http.server", "urllib.request")),\n'
           '            )\n')
body = body[:old_chk.start()] + new_chk + body[old_chk.end():]
body = must_replace(body, 'check("no network modules imported", True)', 'check("audit engine imports no network module", True)')

# 4. user-facing file names in the desktop window
body = body.replace("python fwaudit.py run --algosec <folder>", "python policypulse.py run --algosec <folder>")
body = body.replace("in the same folder as fwaudit.py:", "in the same folder as policypulse.py:")

# 5. drop v2.7's entry point; append 3.0's web interface + server + main + entry point
ep = 'if __name__ == "__main__":'
body = body[:body.rindex(ep)].rstrip() + "\n\n\n"
web_start = v30.index("# ======================================================================\n# === WEB / APP USER INTERFACE")
web = v30[web_start:]
# 6. v2.7's _hash_pw returns (salt, hash, iterations) and defaults to 600,000 iterations; 3.0 team-server users were
#    stored with 120,000 and no iteration count. Store the count for new passwords; verify old records with 120,000.
web = must_replace(web, "            salt, h = _hash_pw(password)\n", "            salt, h, iters = _hash_pw(password)\n")
web = must_replace(web, '            us[name] = {"salt": salt, "hash": h, "role": role,\n',
                   '            us[name] = {"salt": salt, "hash": h, "iter": iters, "role": role,\n')
web = must_replace(web, '        _, h = _hash_pw(password or "", rec["salt"])\n',
                   '        _, h, _it = _hash_pw(password or "", rec["salt"], rec.get("iter", 120000))\n')
out = head + body + web
ast.parse(out)
with open(out_path, "w", encoding="utf-8", newline="\n") as f:
    f.write(out)
print("written %s (%d lines)" % (out_path, out.count("\n")))
