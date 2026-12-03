# old-src – archive of PolicyPulse v2.7 (Bank pilot line)

Since version 3.1 the v2.7 code lives at the top level of the repository:

* `old-src/fwaudit_233.py` (v2.7 engine and desktop window) is now part of `policypulse.py`.
  It was combined with the 3.0 app and server by `tools/merge_v27_into_v3.py`.
  `tools/parity_v27.py` proves the verdicts and workbooks are identical.
* The add-on modules (`fwaudit_algosec.py`, `fwaudit_tightening.py`, `fwaudit_review.py` …) moved to the top level unchanged.
  The only change is that they now also find `policypulse.py` as the core.
* `perf/` and `quality/` moved to the top level.

What remains here are the v2.7 reports, the pre-change checkpoints, the pilot release ZIPs and sample runtime data.
They are kept for reference. The last commit with the runnable v2.7 tree is `e6abfea`.
Do not develop here.
