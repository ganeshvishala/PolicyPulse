"""python -m itsm <command> ...   (run from the repository root)

Commands
  discover  one-time: list every field of one ticket and suggest config lines
  creds     set | test | delete the portal password in Windows Credential Manager
  daily     the unattended daily run (ticket sheets + details -> daily workbook)
  report    AlgoSec rules vs tickets report (same as policypulse.report)
  fetch     download ticket sheets (same as policypulse.fetch / smax_fetch.py)

Use `python -m itsm <command> --help` for the options of each command.
"""
import sys


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__.strip())
        return 0
    cmd, rest = argv[0], argv[1:]
    if cmd == "discover":
        from .policypulse.discover import main as m
    elif cmd == "creds":
        from .policypulse.creds import main as m
    elif cmd == "daily":
        from .policypulse.daily import main as m
    elif cmd == "report":
        from .policypulse.report import main as m
    elif cmd == "fetch":
        from .policypulse.fetch import main as m
    else:
        print("Unknown command %r.\n\n%s" % (cmd, __doc__.strip()))
        return 1
    return m(rest)


if __name__ == "__main__":
    sys.exit(main())
