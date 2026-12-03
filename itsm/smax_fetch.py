#!/usr/bin/env python3
"""smax_fetch.py - drop-in replacement for the old SMAX downloader.

Same command line as before (the PolicyPulse desktop app's "Fetch missing
RFCs" button calls it this way):

    python smax_fetch.py --base-url URL --tenant ID --user U --out DIR --stdin-pw --rfc 253454567 ...

It now runs policypulse.fetch from the ITSM module: TLS verified
(--ca-bundle; --insecure only as a loud fallback), .part downloads with a
magic-byte check, strict 9-digit RFC ids, logout, audit.csv, no retry on
401. Standard library only.

Place it either inside the `itsm` folder, or next to policypulse.py with
the `itsm` folder beside it. The ITSM package is loaded by path, so the
desktop app's own policypulse.py in the same folder does not get in the way.
"""
import importlib.util
import os
import sys


def _load_package():
    here = os.path.dirname(os.path.abspath(__file__))
    for base in (here, os.path.join(here, "itsm")):
        init = os.path.join(base, "policypulse", "__init__.py")
        if os.path.isfile(init):
            spec = importlib.util.spec_from_file_location(
                "policypulse", init, submodule_search_locations=[os.path.dirname(init)])
            mod = importlib.util.module_from_spec(spec)
            sys.modules["policypulse"] = mod
            spec.loader.exec_module(mod)
            return
    print("smax_fetch.py: the ITSM 'policypulse' package was not found next to this file "
          "or in an 'itsm' folder beside it.")
    sys.exit(1)


if __name__ == "__main__":
    _load_package()
    from policypulse.fetch import main   # noqa: E402
    sys.exit(main(["--portal", "smax"] + sys.argv[1:]))
