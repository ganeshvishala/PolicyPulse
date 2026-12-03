# PolicyPulse – Performance Engineering Report

> **All numbers in this report come from the built-in AlgoSec SIMULATOR (`fwaudit_mock.py`, scenario
> `massive_rulebase`) on a 4-core Linux cloud container.** They show *relative* improvement in client-side
> work (analysis, snapshot, Excel, GUI). They are **not** production measurements: real AlgoSec response
> times, rule shapes, object counts and network latency will differ. Fetch timings in particular are
> dominated by the simulator itself and say nothing about a real AlgoSec server.

Branch: `claude/relaxed-goldberg-m2pza8`. Baseline: commit `3a99112` (the original source), run from a
clean, separate worktree so that no edited code leaked into the "before" numbers.

---

## 1. Phase 1 – Profiling assessment (before any change)

Method: `perf/bench_tuner.py` runs the real Policy Tuner pipeline exactly as the GUI does
(`fetch_tightening_data` → `analyze_tightening` → review-store apply → `save_run_snapshot` → audit trail →
`write_tightening_custom`). Each size runs in a fresh process against a simulator subprocess. Measurements
were taken with cProfile (`--profile`), tracemalloc (`PP_BENCH_MEM=1`) and peak RSS. The raw results are in
`perf/results/` (`before_*.jsonl`, `baseline_profile_10k.jsonl`).

| # | Function / module | Time (baseline) | Memory (baseline) | Root cause (profiling evidence) | Recommendation | Risk |
|---|---|---|---|---|---|---|
| 1 | `analyze_tightening` (`fwaudit_tightening.py`) | 3.3 s @10k, 18.6 s @22k, **54.7 s @40k** (grows quadratically) | 535 MB traced peak @40k | cProfile @10k: **3.09 s of 5.25 s is self-time** in `analyze_tightening`. It came from `set(rids)` being rebuilt inside a per-item comprehension (`analysis_items_without_rule`), so the work is O(rules × items). Smaller hot spots: `_disp` (119k calls) and `_norm_key` regex (81k calls) recomputed for the same object names. | Build the set once. Cache object display names per firewall. Memoise key normalisation. | Low. Pure refactor of the same expressions. Verified byte-identical (see §3). |
| 2 | `save_run_snapshot` (`fwaudit_tightening.py`) | 2.1 s @10k, **9.5 s @40k** (22 s under the profiler @10k) | n/a | `json.dump(obj, file)` uses the **pure-Python** encoder: 26 M `_iterencode_dict` calls and **7.6 M `write()` calls** @10k. | Stream the top levels and encode list items with C-accelerated `json.dumps` in batches. Output bytes are unchanged. | Low. A fuzz test and full-snapshot comparison show identical bytes. |
| 3 | Excel writer `Sheet.put` → `_safe` (`fwaudit_233.py`) | Export 8.2 s @10k, **36.2 s @40k** | **2,354 MB traced peak @40k**, process RSS 4.4 GB | 60% of export time is in a per-character generator in `_safe` (**29 M generator steps, 85 M `ord()` calls** @10k) that checks for illegal XML characters. The memory comes from one `dict` per cell, each holding a `(value, style)` tuple, plus the whole sheet XML built as one string. | One precompiled regex (search first, substitute only when needed). Compact row-list cell storage. Stream sheet XML to the ZIP in 2,000-row batches. | Medium (core writer, used by every report). Mitigated by the writer and Offline-Audit byte-equivalence tests (§3). |
| 4 | Audit trail `AuditTrail.add` | 0.75 s @40k | small | One `open()`, `makedirs` and `stat` per record (5,671 opens @10k). | `add_many`: one append for all records, same line format. | Low. Output lines are identical apart from the timestamp. |
| 5 | GUI thread during Policy Tuner (`_rt_run` → `done`) | Review apply, 9.5 s snapshot, trail and Excel ran **on the Tk thread** | – | The worker returned the raw results. `done()` (GUI thread) then saved the snapshot and wrote the trail, and the Excel export also ran on the GUI thread. The window froze for the full duration (see §4.3). | Move snapshot, trail and export into the existing worker pattern. Add stage progress and a safe Cancel. | Medium (GUI). Mitigated by the GUI driver test under Xvfb. |
| 6 | Policy Tuner results filter | Full re-filter of up to 40k rows **on every keystroke** | – | Each `trace` callback on the search box called the full render. A 40k-row Treeview insert costs ~0.5 s under Xvfb. | Debounce (250 ms) the text and filter boxes. Keep the view switch immediate. | Low. |
| 7 | `fetch_tightening_data` (AlgoSec client) | 8.2 s @10k … 170 s @40k wall | small | Client CPU is only 0.27 s of 9.4 s @10k and 1.8 s of 170 s @40k (<2%). The rest is `recv_into`, i.e. waiting for the (simulated) server. | **No client-side change.** It is server/simulator bound. Added stage progress only (§4.4). | – |
| 8 | Daily AlgoSec sync (`run_daily`) | – | – | Reviewed: bounded worker pool (default 4, max 8), per-firewall isolation, transient-only retry pass with a longer timeout, last-good data preserved, PARTIAL SYNC detection, `SyncStatusStore`. | **No change.** Proposals in §5. | – |

---

## 2. Changes, stage by stage

### Stage 1 – Policy Tuner analysis hot spots
**Files:** `fwaudit_tightening.py`

* `rid_set = set(rids)` is built once instead of once per analysis item. This removed the quadratic term.
* `_disp(name, objects, cache)` uses a per-firewall display-name cache. `_object_states(..., disp_cache)` passes it through.
* `_norm_key` is memoised via `functools.lru_cache(maxsize=262144)` on the string form. The same regex and the same result.
* `analyze_tightening(..., progress=None)` reports progress every 2,000 rules. It is optional and the default behaviour is unchanged.
* `AuditTrail.add_many(events, by)` does one file append and writes the same JSON line format as `add()`.
* `save_run_snapshot` uses `_stream_json`, which produces the same bytes with C-encoded batches.

### Stage 2 – Excel writer and export
**Files:** `fwaudit_233.py` (`_safe`, `_colname`, `Sheet`, `Book._sheet_xml`, `Book.save`)

* `_safe`: one compiled character class (`_XML_BAD_CHARS`). Strings are only rewritten when a bad character is found. The truncation at 32,000 characters is kept.
* `_colname`: memoised column letters.
* `Sheet`: rows are stored as two parallel lists (values, styles) instead of one dict entry per cell. `cells`, `put`, `raw`, `val` and `restyle` keep their public behaviour. `cells` still exists as a compatibility property.
* `Book._sheet_xml` / `_sheet_parts`: generates the XML in 2,000-row batches with a fast path for inline strings.
* `Book.save`: registers styles in the same order as before, so `styles.xml` and the style indices are unchanged. Each sheet is then streamed into the ZIP entry, so the whole sheet XML is never held as one string.
* Layouts, column widths, styles, freeze panes, auto-filters and sheet order are unchanged. The saved XML is byte-identical.

### Stage 3 – GUI responsiveness and safe cancel
**Files:** `fwaudit_233.py` (GUI), `fwaudit_algosec.py` (stage callback only)

* `_pg_run(..., cancellable=False)`: Cancel is opt-in, so only the Policy Tuner uses it and every other page behaves exactly as before.
  * A Cancel button is added to the right of the existing progress bar and is disabled when idle. No other layout change.
  * Cancel is checked at each progress tick. It raises a private `BaseException` subclass that is caught in the worker.
  * **Commit point:** once the run starts saving its record (snapshot or audit trail), Cancel is disabled and ignored. A run is therefore either fully recorded or not recorded at all.
  * On cancel the screen keeps the previous results. It shows "Cancelled – nothing was changed; the previous results are still shown" and logs a CANCELLED system event.
  * A second run can't be started while one is active (existing `_pg_run` guard).
* Policy Tuner `_rt_run`:
  * The user name, review/trail paths and snapshot folder are read on the GUI thread before the work starts.
  * The worker then loads the review store at the same point in the flow as before, applies decisions, saves the snapshot and writes the trail.
  * `done()` only updates widgets.
  * Progress shows the current firewall and stage, e.g. "FW-01: reading network objects (40000 rules received)" and "Analysing FW-01: 18000/40000 rules".
* Policy Tuner Excel export (`_rt_export_custom`) runs in a worker with progress and a toast.
* The search and filter boxes are debounced by 250 ms.
* `fetch_tightening_data(..., stage=None)`: an optional callback names the next read before it happens.
  `AlgoSecClient.permissive_full(tree, page_done=None)`: an optional callback runs after each page that is already
  being fetched. Progress therefore shows "per-object usage …, page 12 of 55", and Cancel is checked between pages.
  The GUI measurement found the need for this: before it, Cancel at 22k rules took 46.6 s to take effect, because
  it waited for all 55 pages. The longest gap between cancel checks is now 0.84 s (SIMULATED).
  **No request, parameter, endpoint, page size or order was changed.**

---

## 3. Regression and accuracy verification

| Check | Result |
|---|---|
| `perf/equivalence.py`: old vs new `analyze_tightening` on 11 simulator scenarios plus imported-usage variants (75 datasets, 14,202 rules, 1.37 M report cells, 77.5 MB of snapshots). Compares results, summaries, report cell values and snapshot bytes. | **PASSED, identical** |
| `perf/writer_equivalence.py`: tricky values (control characters, surrogates, U+FFFE/FFFF, >32k strings, numbers, booleans, None, formulas) plus the full Policy Tuner report. Compares every XML entry of the saved .xlsx. | **IDENTICAL** |
| `perf/offline_audit_equivalence.py`: **Offline Audit** (Run Audit) on the same sample inputs, old vs new. | Verdicts (9 rules) **IDENTICAL**. Both workbooks (38 ZIP entries) **IDENTICAL** |
| Policy Tuner result kinds, before vs after, for each benchmark size and the 3-firewall run | **Identical** |
| `AuditTrail.add_many` vs `add` (22,000 events) | Identical apart from the timestamp. 0.457 s → 0.086 s |
| Core `selftest` (`fwaudit_233.py selftest`) on Python 3.8.20, 3.12.3, 3.13.18 | **PASSED** (0 failed) on all three |
| Audit decision QA (`fwaudit_233.py qa`), all three versions | **100.0% (142/142)** on all three |
| Module selftests (intel, analysis, ops, tightening, auto, health, review, decom, diag, mock, algosec) on 3.13 and 3.12. Tightening, review, algosec and mock also on 3.8. | **All PASSED** |
| `py_compile` of all changed files on Python 3.8 | OK |

Audit verdicts, PIR logic, address/service-object resolution and unresolved-data handling were **not changed**.
Online Audit and the sync path share only the unchanged connector requests, plus one optional stage callback.

---

## 4. Before / after benchmarks (SIMULATED)

### 4.1 Time per stage (seconds, wall clock; tracemalloc off; single firewall)

| Rules | Stage | Before | After | Speed-up |
|---:|---|---:|---:|---:|
| 1,000 | Fetch from AlgoSec simulator (wall, includes simulator) | 0.15 | 0.12 | – |
| 1,000 | Policy Tuner analysis | 0.08 | 0.09 | ≈ |
| 1,000 | Run snapshot (JSON) write | 0.21 | 0.04 | 5.2× |
| 1,000 | PolicyPulse Excel report | 0.76 | 0.29 | 2.6× |
| 1,000 | **Total wall / client CPU** | **1.2 / 1.1** | **0.6 / 0.5** | 2.2× CPU |
| 10,000 | Fetch (simulator) | 8.16 | 7.23 | – |
| 10,000 | Policy Tuner analysis | 3.31 | 0.90 | 3.7× |
| 10,000 | Run snapshot (JSON) write | 2.07 | 0.47 | 4.4× |
| 10,000 | PolicyPulse Excel report | 8.16 | 3.06 | 2.7× |
| 10,000 | **Total wall / client CPU** | **21.9 / 13.9** | **11.8 / 4.8** | 2.9× CPU |
| 22,000 | Fetch (simulator) | 41.58 | 37.63 | – |
| 22,000 | Policy Tuner analysis | 18.64 | 2.32 | **8.0×** |
| 22,000 | Run snapshot (JSON) write | 4.04 | 1.14 | 3.5× |
| 22,000 | PolicyPulse Excel report | 18.73 | 7.05 | 2.7× |
| 22,000 | **Total wall / client CPU** | **83.3 / 42.4** | **48.5 / 11.5** | 3.7× CPU |
| 40,000 | Fetch (simulator) | 169.84 | 141.21 | – |
| 40,000 | Policy Tuner analysis | 54.73 | 4.51 | **12.1×** |
| 40,000 | Run snapshot (JSON) write | 9.53 | 2.03 | 4.7× |
| 40,000 | PolicyPulse Excel report | 36.24 | 12.71 | 2.9× |
| 40,000 | **Total wall / client CPU** | **271.1 / 102.5** | **161.1 / 21.1** | **4.9× CPU** |

The fetch difference (–) is simulator variance. The client code for fetching was not changed.
The audit-trail stage in the benchmark still calls `add()` per record in both runs (0.75 → 0.57 s @40k).
The GUI now uses `add_many`, which is 5.3× faster on its own (§3).

### 4.2 Memory

| Rules | Analysis peak (traced MB) | Excel export peak (traced MB) | Peak process RSS (MB, tracemalloc on) | Peak RSS (MB, tracemalloc off) |
|---:|---|---|---|---|
| 10,000 | 134.6 → 130.4 | 598.7 → **232.7** | 1158 → 531 | 627 → **279** |
| 22,000 | 295.8 → 286.2 | 1336.0 → **455.2** | 2463 → 1026 | 1336 → **507** |
| 40,000 | 534.3 → 516.7 | 2354.0 → **789.8** | 4411 → 1824 | 2296 → **844** |

**Multiple firewalls (3 × 10,000 rules in one run):** client CPU 39.2 → 15.5 s, wall 61.4 → 38.6 s, peak RSS
1796 → 667 MB. Analysis 9.66 → 3.33 s, snapshot 5.15 → 1.35 s, Excel 23.4 → 9.8 s. All 30,000 rules were
analysed and the result kinds are identical.

### 4.3 GUI responsiveness (real Tk GUI under Xvfb, `perf/gui_responsiveness.py`)

The driver connects the real application to the simulator and clicks the real Policy Tuner buttons.
A 20 ms heartbeat timer on the Tk thread records every gap; the longest gap is the longest time the
window could not repaint or react to input.

| Rules | Action | Before: duration / longest freeze | After: duration / longest freeze |
|---:|---|---|---|
| 22,000 | Connect to simulator (unchanged code) | 1.1 s / 0.81 s | 1.2 s / 0.99 s |
| 22,000 | Policy Tuner **Analyze** (fetch + analysis + save) | 78.0 s / **5.07 s** | 59.5 s / **0.56 s** |
| 22,000 | Policy Tuner **Excel report** | 16.7 s / **16.64 s** (window frozen throughout) | 8.5 s / **0.67 s** |
| 22,000 | Analyze, then **Cancel** after 3 s | no Cancel button | stopped **1.0 s** after the click; 8,368 result rows kept unchanged; no error dialogs |
| 40,000 | Connect to simulator (unchanged code) | 1.8 s / 1.56 s | 2.0 s / 1.73 s |
| 40,000 | Policy Tuner **Analyze** | 239.7 s / **8.91 s** | 187.0 s / **1.06 s** |
| 40,000 | Policy Tuner **Excel report** | 30.0 s / **29.86 s** (window frozen throughout) | 14.8 s / **1.26 s** |
| 40,000 | Analyze, then **Cancel** after 3 s | no Cancel button | stopped **0.7 s** after the click; 15,085 result rows kept unchanged; no error dialogs |

Notes:
* Before the change, the Excel export and the end-of-run save (snapshot and audit trail) ran on the GUI thread. The
  window could not repaint or respond for the whole export (up to 30 s at 40k rules).
* After the change, no gap exceeds ~1.3 s. There are still short stutters of 0.2–1 s while the worker parses large
  AlgoSec responses and runs the analysis. These come from Python's GIL being shared between the worker and the
  Tk thread. Total time in such gaps during the 40k Analyze was 61 s (before: 67 s, plus the long freezes). Removing
  them would mean moving the work into a separate process, which is a larger architectural change and not done here.
* Connect (the first 1–2 s freeze) uses unchanged code and was not in scope.
* The first driver version could miss a long callback that ended just before a phase check, which
  under-reported the baseline. This was fixed before the numbers above were taken. Raw results are in
  `perf/results/gui_*.json`.

---

## 5. AlgoSec synchronisation – assessment and proposals (not implemented)

The sync already meets the stated reliability requirements: bounded concurrency (default 4 workers, maximum
8, never unbounded), independent per-firewall sync, a transient-only retry pass, last-good data preserved,
and partial-sync detection and reporting. Profiling shows the client uses under 2% of fetch time. Making the
client faster would not change the total, so **no sync code was changed**.

Options that would reduce wall time on a real system, and which need your decision:

1. **Reuse today's complete sync snapshot in the Policy Tuner.** The Policy Tuner currently fetches rules, objects
   and usage again, even when the daily sync already fetched them that day. Reusing a snapshot marked
   complete (not PARTIAL) would remove duplicate API calls. It would need a clear "data as of" label and a
   "refresh now" option.
2. **Re-fetch only the failed parts** of a partial sync, instead of the whole firewall.
3. **Incremental sync:** not proposed. The AlgoSec API used here does not document a change feed or
   "modified since" parameter, and none was invented.

---

## 6. Remaining limitations

* All figures are from the simulator. Real AlgoSec behaviour, especially server response time for large
  rule bases, must be measured on the target system. That is the next step before any production claim.
* At 40k rules on the simulator, fetching takes most of the wall time and is server-bound. The GUI stays
  responsive during it and shows the stage, but it can't be made shorter on the client side.
* The analysis peak (~517 MB traced @40k) is dominated by the fetched data itself (rules, objects, per-object
  usage), which must be kept in full so that no unresolved data is discarded. It was not reduced.
* The Excel export is still single-threaded CPU work (~12.7 s @40k). It now runs off the GUI thread.
* Cancel stops a run between progress steps and AlgoSec pages. A single HTTP request in progress always
  finishes (or times out) first. On a slow real server one page may take longer than in the simulator.
* Other pages (Online Audit, Health, etc.) still use their existing worker behaviour without Cancel, by design.

## 7. How to reproduce

```
cd old-src
PP_BENCH_MEM=0 python3 perf/bench_tuner.py 1000 10000 22000 40000 > after_time.jsonl
PP_BENCH_MEM=1 python3 perf/bench_tuner.py 10000 22000 40000      > after_mem.jsonl
python3 perf/bench_tuner.py --multi 10000 3                        > after_multi.jsonl
python3 perf/compare.py before_time.jsonl after_time.jsonl before_mem.jsonl after_mem.jsonl before_multi.jsonl after_multi.jsonl
python3 perf/equivalence.py
python3 perf/writer_equivalence.py
python3 perf/offline_audit_equivalence.py
xvfb-run -a python3 perf/gui_responsiveness.py <path-to-old-src> 22000
```
