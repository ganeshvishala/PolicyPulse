# PolicyPulse – Master Quality Assessment (Phase 1: inspection only, 03-Dec-2026)

> **Scope and evidence.** This is a read-only inspection of the `old-src` application (VERSION 2.7.0-single) on branch
> `claude/relaxed-goldberg-m2pza8`. **No source code was changed for this assessment.**
>
> All test runs used the built-in simulator or synthetic inputs (**SIMULATED**). Nothing was run against the Bank's
> AlgoSec or real Bank files. That access exists only inside the Bank. No production readiness is claimed, and no
> accuracy percentage is given, because no manually verified ground-truth dataset exists yet.
>
> Defect details are in `PolicyPulse_Defect_Register.md`. Reproductions are in `quality/phase1_repro.py`.

---

## 1. Application architecture map

```
                 ┌───────────────────────────── fwaudit_233.py (20,992 lines) ─────────────────────────────┐
 Windows user ─► │ Tk GUI (24 pages, worker thread + queue, _pg_run)   CLI: run / consolidate / decom /     │
                 │                                                      optimize / gui / selftest / qa     │
                 │ PIR ENGINE: build_rule → parse_addr_cell / parse_services / ServiceCatalog →            │
                 │   evaluate_rule (_evaluate_rule_core + multi-RFC / protocol fallbacks) → explain_verdict │
                 │   read_rfc_sheet / load_rfc_folder (RFC port sheets) · identify_references (RFC/CRQ)    │
                 │ run_audit → _run_audit_inner → write_daily / write_audit / compliance / consolidator    │
                 │ XLSX writer (Book/Sheet, stdlib zip) · overrides (maker-checker) · jobs + SHA-256 chain │
                 └───────┬─────────────────────────────────────────────────────────────────────────────────┘
                         │ loads add-on modules from the program folder (importlib, by file name)
   ┌─────────────────────┼─────────────────────────────────────────────────────────────────────────────┐
   │ fwaudit_algosec (4.2k)  ONLY module with network code: AlgoSec REST client (read-only), run_daily  │
   │                         sync, SyncStatusStore, snapshots, diff → generated Changes Summary         │
   │                         → run_audit (Online Run Audit), fetch_tightening_data (Policy Tuner input) │
   │ fwaudit_tightening (1.9k)  Policy Tuner + AlgoSec Optimization analysis, ReviewStore, AuditTrail   │
   │ fwaudit_intel (1.2k)      RuleIndex over snapshots, global search, Firewall Intelligence           │
   │ fwaudit_analysis (0.8k)   Advanced Analysis (risk, duplicate, shadowed, ANY, unused ...)           │
   │ fwaudit_ops (0.9k)        Traffic Flow (AlgoSec simulation query), RFC Intelligence, Cross-FW      │
   │ fwaudit_decom (0.7k)      Online IP Decommission + inventory sync records                          │
   │ fwaudit_review (1.3k)     Manual review store + FINAL DAILY REPORT / submission package            │
   │ fwaudit_health (1.2k)     AlgoSec Health Checkup from imported CLI output                          │
   │ fwaudit_auto (1.2k)       Automation Center: scheduled jobs, alerts, reminders (runs while open)   │
   │ fwaudit_diag (0.5k)       Tech-support ZIP                                                         │
   │ fwaudit_mock (2.5k)       AlgoSec simulator (HTTP server) - SIMULATED data only                    │
   └────────────────────────────────────────────────────────────────────────────────────────────────────┘
 Storage: JSON / JSONL / SQLite (fwaudit_history.db) / XLSX in the program and data folders. No external packages.
```

**Separate, older codebase in the same repository:** the top-level `fwaudit.py` (v2.6.0) + `fwaudit_web*.py`
(web front end). It has its own copy of the PIR engine without the accuracy work. CI builds and publishes only this
older copy (**D-03**).

---

## 2. Feature inventory (GUI page → backend)

| Section | Page (key) | Backend | Data source | Automated evidence today |
|---|---|---|---|---|
| Dashboards | Overview (`overview`) | core audit results | last audit | core selftest (indirect) |
| | Firewall Intelligence (`intel`) | `fwaudit_intel` | snapshots | intel selftest (38) |
| | Compliance (`comp`) | core `export_compliance_xlsx` | audit results | core selftest (indirect) |
| AlgoSec | AlgoSec Live (`algosec`) | `fwaudit_algosec.run_daily`, `SyncStatusStore` | AlgoSec API | algosec selftest (132), simulator (121) |
| | Global Firewall Search (`gsearch`) | `fwaudit_intel` / `algosec.global_search` | API + snapshots | intel selftest |
| | Advanced Analysis (`adv`) | `fwaudit_analysis` | snapshots / optimization runs | analysis selftest (24) |
| | Traffic Flow Analyzer (`traffic`) | `fwaudit_ops` + `algosec.traffic_query` | AlgoSec API | ops selftest (33) |
| | AlgoSec Health Checkup (`health`) | `fwaudit_health` | imported CLI text | health selftest (20) |
| Optimization | AlgoSec Optimization (`aopt`) | `fwaudit_tightening` (optimization) | AlgoSec API | tightening selftest |
| | **Policy Tuner** (`tight`) | `algosec.fetch_tightening_data` → `tightening.analyze_tightening` → `changes_required` | AlgoSec API / import CSV | tightening selftest (74), equivalence, perf + GUI driver |
| | Cross-Firewall Intel (`xfw`) | `fwaudit_ops` | snapshots | ops selftest |
| | Rule Optimiser (`opt`) | core optimizer | rulebase exports | core selftest (indirect) |
| Operations | RFC Intelligence (`rfcintel`) | `fwaudit_ops` | RFC sheets + snapshots | ops selftest |
| | **Online Run Audit** (`onaudit`) | `algosec` change reports → core `run_audit` | AlgoSec API | algosec selftest incl. offline/online parity on the same report |
| | Online IP Decommission (`ondecom`) | `fwaudit_decom` | snapshots | decom selftest (28) |
| | Automation Center (`auto`) | `fwaudit_auto` | jobs | auto selftest (40) |
| Audit | **Run Audit** (`dash`, frozen) | core `run_audit` | AlgoSec report files, RFC sheets, SMAX | core selftest (154), QA (142), offline equivalence |
| | Audit Results (`results`) | core + `fwaudit_review` | audit + review store | review selftest (30) |
| | Audit History (`jobs`) | core jobs / SHA-256 chain | history DB | core selftest (indirect) |
| | Consolidator (`master`) | core consolidate | daily sheets | core selftest (indirect) |
| | IP Decom (`decom`) | core decom scan | rulebase files | core selftest (indirect) |
| Set up | System Logs (`logs`) | core events / `fwaudit_diag` | local logs | diag selftest (8) |
| | Settings (`cfg`) | core config / auth | config files | core selftest (indirect) |

"(indirect)" means the backend functions are exercised by the core selftest, but no test drives that page.
**No page except the Policy Tuner has an automated GUI test** (**D-14**).

---

## 3. Engine-to-module dependency map

| Engine | Entry points | Depends on | Shared with |
|---|---|---|---|
| PIR (offline) | `run_audit` | `build_rule`, `parse_addr_cell`, `parse_services`, `ServiceCatalog`, `read_rfc_sheet`, `evaluate_rule`, `explain_verdict` | Online Run Audit (same function) |
| PIR (online) | GUI `onaudit` → `algosec` writes Changes Summary from snapshot diff → `run_audit` | `diff_snapshots`, `write_change_report`, `rendered` / `addr_tokens` / `svc_tokens` | Offline engine; daily sync (D-02 enters here) |
| Policy Tuner | `fetch_tightening_data`, `analyze_tightening`, `changes_required`, `write_tightening_custom` | AlgoSec rules, network objects, hit counts, unused, `tightenPermissive` | ReviewStore, AuditTrail, core XLSX writer |
| Address resolution | `parse_addr_cell`, `IPSet`, `address_name_hint`, `invalid_ipv4_text` | definitions from report pairs (`NAME:` + IPs) | PIR; Tuner uses `objects` only for display |
| Service resolution | `parse_services`, `expand_service_tokens`, `ServiceCatalog`, `identify_service_from_name` | report pairs, snapshot `services`, `service_objects.json` | PIR only (Tuner does not resolve services: D-07) |
| Sync | `run_daily`, `fetch_device`, `SyncStatusStore` | AlgoSec client (bounded workers, retry pass) | Intel, Decom, Analysis, Online audit, Tuner (separate fetch) |
| Manual review | `fwaudit_review` (store, validate, final report, submission package) | audit ctx (read-only) | Audit Results page |
| Health | `fwaudit_health` | imported CLI text only | Health page; does not touch PIR |

**Duplicate or conflicting logic found:**
1. The Policy Tuner decides twice, with different rules: `analyze_tightening` and `component_change` (**D-01**).
2. There are two PIR engines in the repository: top-level `fwaudit.py` v2.6.0 and `old-src/fwaudit_233.py` v2.7.0 (**D-03**).
3. RFC references are extracted twice: the bare-number regex sets `r.chain` (used for the verdict), and
   `identify_references` produces boundary-aware evidence (used only in the WHY) (**D-05**).

---

## 4. Current defect assessment

18 entries: 4 high, 7 medium, 6 low, 1 informational. 5 are reproduced, 8 verified in code, 1 suspected, 4 from
earlier reports. See `PolicyPulse_Defect_Register.md`. The most important:

* **D-01:** the Policy Tuner can propose a removal that its own implementation view rejects.
* **D-02:** a partial sync can create false "edited" rules that feed PIR.
* **D-03:** the published download is the older engine.
* **D-13:** client-identifying data is in a public repository.

---

## 5. False-positive / false-negative risks: probe results (current code, SIMULATED)

Probes with `run_pir_test_case` and the real parsers. "OK" means the current behaviour already matches the new requirement.

| # | Pattern from your list | Current result | Assessment |
|---|---|---|---|
| 1 | TCP/80 vs RFC UDP/80 (and reverse) | YES | OK: protocols never interchangeable |
| 2 | `UDP80,161,162` | parsed udp/80, udp/161-162; mixed `TCP/80,UDP/53` in one item → unresolved | OK |
| 3 | Object name `H_10.1.1.5` without definition | REVIEW (unresolved) | OK |
| 4 | Named object without definition | REVIEW | OK |
| 5 | Same source repeated across RFC rows | NO (no false mismatch) | OK |
| 6 | Destination ↔ service association | port of row 2 on row 1's destination → YES | OK (no cross product) |
| 7 | Multiple RFCs in one name | union approves → **NO** | **Conflict: D-04** |
| 8 | CIDR vs range | compared as address sets (/30 = .0-.3 → NO; one wider → YES) | OK |
| 9 | Missing hit counts | never read as zero (tightening selftest) | OK |
| 10 | Partial sync treated as complete | false "edited" rules after a partial sync | **Defect: D-02** |
| 11 | Stale data used as current | Tuner: stale → no proposals (selftest); sync rows: STALE DATA | OK. Online audit freshness gate not separately verified |
| 12 | Missing service definition | REVIEW (unresolved) | OK (with D-06 caveat for well-known names) |
| – | Bare 9-digit number as RFC | **NO** | **Conflict: D-05** |
| – | `SSH_1` identified from name | **NO** | **Conflict: D-06** |
| – | Invalid IP `10.1.1.256`, comma IP `10.1.1,5` | REVIEW | OK |
| – | Port range wider than RFC | YES | OK |

**False-negative risks** (things that could wrongly pass): D-04, D-05 and D-06 all turn uncertain evidence into PASS.
The Tuner's D-01 is the opposite direction: a removal proposal without full evidence.

---

## 6. Existing test coverage (run on Python 3.8, 3.12, 3.13 and 3.14, Linux; all passing)

| Suite | Checks | Kind |
|---|---:|---|
| Core selftest (`fwaudit_233.py selftest`) | 154 | unit + integration (includes 19 PIR accuracy checks) |
| QA benchmark (`fwaudit_233.py qa`) | 142 in 13 categories | synthetic regression cases (not ground truth: D-10) |
| algosec / mock | 132 / 121 | connector against the simulator; paging faults; offline/online parity on the same report |
| tightening | 74 | Tuner rules: zero-hit rule, missing data, stale, log gaps, inconsistent, imported usage |
| auto / intel / ops / review / decom / analysis / health / diag | 40 / 38 / 33 / 30 / 28 / 24 / 20 / 8 | module unit tests |
| `perf/equivalence.py`, `writer_equivalence.py`, `offline_audit_equivalence.py` | – | before/after equivalence for the performance work |
| `perf/gui_responsiveness.py` | – | real GUI under Xvfb, Policy Tuner only |

**Not tested anywhere:**
* Windows (the target platform) for `old-src`.
* GUI pages other than the Policy Tuner.
* Real Bank data.
* Any ground-truth accuracy set.

---

## 7. Missing test scenarios (to add as permanent regression tests in later phases)

1. Tuner: a field mixing zero-hit and no-data objects (D-01); per-component classification; unresolved object; TCP vs
   UDP service values in the Tuner.
2. Sync: a partial snapshot on a new day; a partial snapshot as baseline; a failed sync keeping last-good data across days.
3. PIR: multiple RFC + CRQ combinations with suffixes; a bare number; nested address groups with a missing member;
   service groups; a protocol-carry list with a range; IPv6 (currently not compared).
4. Offline/online parity when the evidence differs (definitions present online, absent offline: D-12).
5. Manual review: a re-run changing the automated result after a decision; export while a review is pending; concurrent
   editing of the JSON store.
6. Windows: a workbook open in Excel; a long path (>260 characters); a read-only folder; shutdown during a background job.
7. Health: unknown CLI lines, an old timestamp, a missing firewall.
8. GUI end-to-end smoke test per page (open page, run main action on simulator data, export).

---

## 8. Firewall synchronization gaps

Already in place (verified in code and selftests):
* bounded concurrency (default 4, max 8);
* per-firewall isolation and one transient-only retry pass;
* last-good data kept on failure;
* a same-day partial-snapshot guard;
* per-part completeness;
* inventory rows for never-synced firewalls;
* paging checks (page number, duplicates, totals).

Gaps against Part 7:
1. **D-02:** partial snapshots across days.
2. **D-08:** no separate CONNECTION status; a PARTIAL sync updates "last success".
3. No per-part recovery: a failed part (e.g. hit counts) re-fetches the whole firewall.
4. The Policy Tuner fetches again instead of reusing today's complete snapshot (duplicate API calls).
5. Cancel in the sync itself was not reviewed in this phase.
6. Nothing has been verified on the real AlgoSec (D-18).

---

## 9. Data integrity and security risks

| Risk | State |
|---|---|
| Client-identifying data in a public repository | **Open (D-13)**: repository still public |
| Credentials in logs/files | Password kept in memory only; session IDs redacted in URLs (earlier report). No credentials found in tracked files |
| API error text in messages | Up to 400 characters of the server's reply can appear in messages (earlier report) |
| Original automated result overwritten by review | Not possible: separate review store; FINAL refused while reviews are pending (verified in code + selftest) |
| Read-only towards firewalls | No write endpoints are called (connector design + selftest "never opens a network connection" for core) |
| Non-atomic workbook writes | **Open (D-09)** |
| Temporary files left in %TEMP% | **Open (D-15)** |
| Review store is a hand-editable JSON file | Known limitation: history can be bypassed by editing the file by hand |

---

## 10. Prioritized implementation roadmap (each phase: change → test → document → your approval)

| Phase | Work | Changes verdicts / proposals? | Needs your decision |
|---|---|---|---|
| **2. Policy Tuner** | Fix D-01 (one shared field decision, stricter rule). Add classifications SOURCE / DESTINATION / SERVICE / MULTIPLE / UNRESOLVED OBJECT, mapped from existing per-field results. Resolve services to protocol/ports from the firewall's service definitions, using the same read the daily sync already uses, not a new endpoint. Exact-evidence columns. | Removes some unsupported removal proposals; adds no new ones | – |
| **3. PIR accuracy** | Resolve D-04 / D-05 / D-06 by switching the defaults to the strict options. Build the False-Positive regression suite (your 12 patterns + the probes above) with TP/FP/TN/FN/unresolved counts. Relabel QA (D-10). | **Yes**: some NO become REVIEW | **Yes**: approve each of D-04, D-05, D-06 |
| **4. Address / service intelligence** | Per-firewall address catalog from snapshots (today only report pairs); nested groups; name hints only as labelled candidates. | Can turn REVIEW into NO/YES when a verified definition exists | – |
| **5. Sync** | Fix D-02. Separate CONNECTION status; PARTIAL never counts as "last complete" (D-08). Per-part retry. Tuner reuses today's complete snapshot. | Removes false change-report entries | Approve snapshot reuse |
| **6. Manual review** | Tests for the gaps in §7.5; no functional change expected | No | – |
| **7. Health / Intelligence** | Freshness labels, unknown-status tests | No | – |
| **8. Windows / GUI** | Atomic saves + clear "file is open in Excel" message (D-09); temp-file cleanup outside the frozen engine; Windows test run | No | – |
| **9. Acceptance** | GUI smoke test per page, full regression, remaining 6 documents, CI on `old-src` (D-03) | No | **Yes**: which codebase CI builds |

The remaining required documents (Accuracy Test Matrix, False Positive Regression Report, Sync Reliability Report,
Performance Benchmark Report, Implementation Changelog, Final Acceptance Report) are produced in the phases that
generate their evidence. The performance benchmarks already exist in `perf/PERFORMANCE_REPORT.md`.

**Separate milestones, outside this environment:**
* real Bank AlgoSec integration testing;
* a manually verified ground-truth dataset;
* security approval;
* production acceptance.
