# PolicyPulse — Final Engineering Remediation & Bank Pilot Preparation

**Report date:** 29-Nov-2026
**Scope:** Remediation of the read-only upgrade code, reviewed against `PolicyPulse_ReadOnly_Upgrade_Diffs.md`.
**Environment:** Offline only, using the mock AlgoSec provider.
- No live AlgoSec, Bank network, Bank firewall or real credential was used.
- The network guard in the GUI test recorded **0 non-local connection attempts**.

**Checkpoint:** `_checkpoint_2026-11-29_pre_remediation\` (all modules as they were before this work).
**Exact code changes:** `PolicyPulse_Remediation_Diffs.md`

---

## Final status

| Stage | Status |
|---|---|
| Offline Development | **Complete** |
| Offline Regression | **Complete** — 675 passed, 0 failed (final full run) |
| Data Protection Review | **Complete** (offline; see H for items only the Bank can confirm) |
| Pagination Validation | **Complete** against simulated and stubbed servers. The real server's paging contract is **unknown** (H). |
| Export Validation | **Complete** — 22 exports opened in Microsoft Excel |
| Mock Integration | **Validated** |
| Real AlgoSec Integration | **NOT TESTED – REQUIRES BANK NETWORK ACCESS** |
| Bank Validation | **Pending** |

This report does not claim production readiness.

---

## A. Review findings

| # | Area | Finding (reproduced against the checkpoint code) | Severity |
|---|---|---|---|
| 1 | Schema dump | `_mask_key` masked only IPv4 keys. Dictionary keys that are data (object, host, firewall or user names, IDs, FQDNs) were exported verbatim. | **High** |
| 2 | Schema dump | Exact list lengths, device count and response size were exported (they reveal rulebase and estate size). E-mail, MAC, FQDN and token values had no dedicated tag. Sub-trees under credential keys were described. Custom endpoint paths could carry a host. | Medium |
| 3 | Error / log | The page-task error handler wrote the **raw** error into the SQLite event log *before* cleaning it for the dialog. | **High** |
| 4 | Error / log | Cleaning did not cover JSON error bodies, query-string values, `user:pass@` in URLs, Basic/JWT/long encoded tokens, `username=…password=…` pairs, or inline Authorization headers. The diagnostic log and the AlgoSec activity panel were not redacted. | **High** |
| 5 | Pagination | Request parameter names were **assumed** from response field names (`currPageNumber` was even mapped to `pageNumber`). | **High** |
| 6 | Pagination | On an empty page the loop stopped silently. Repeated pages and duplicate IDs only produced a warning. With no total in the answer, "complete" could not be established, but nothing said so. | **High** |
| 7 | Snapshot fallback | When the requested dates had no snapshots, the **latest two snapshots were used silently**, even outside the requested period. The file was named after the requested dates. | **High** |
| 8 | Probe freshness | Any saved probe (any age, any server, any account, even legacy or malformed) could stop exportChanges from being tried. The probe file stored the raw server URL, and its error texts contained the host. | Medium |
| 9 | Provenance | Imported-data exports were made by temporarily swapping the shared module core (`set_core`). That is not thread-safe, and every offline upload was labelled simulated. | Medium |
| 10 | Benchmark | Memory was measured with the simulator in the same process, after its dataset was built, with tracemalloc only. The process figure was not supported by the measurement. | Medium |
| 11 | Inspection | Probe and schema dump ran without the operator seeing which endpoints would be queried. There was no role check in real mode. | Low |
| 12 | Regression found during remediation | The Policy Tuner briefly depended on `fwaudit_ops` for provenance labels and crashed on an install without it. **Fixed and re-tested.** | Medium (fixed) |

## B. Changes implemented

1. **Schema dump** (`sanitized_schema`, `_mask_key`, `_mask_str`, `schema_dump`, `_pagination_of`, `_merge_schemas`):
   - **Keys:** kept only if they look like API field names (camelCase or snake_case, a few documented upper-case names such as `SessionID`). Every other key becomes `<dynamic-key>`. Objects with mostly dynamic keys are recorded as type `map`.
   - **Values:** never exported. New tags `<email>`, `<mac>`, `<fqdn>`, `<token>`, `<empty>`; string lengths are reduced to short/medium/long.
   - **Credential sub-trees:** keys such as password, token, credentials, apiKey or secret are recorded only as `redacted`.
   - **Sizes:** list lengths, device count and byte size are recorded as ranges, for example `1001-10000`.
   - **Custom endpoint paths:** recorded as `<custom endpoint>`.
   - **Comparison:** `compare_schema_dumps` still works and was tested after masking.
2. **Errors and logs:**
   - **New `redact_secrets` in the connector:** removes Authorization, Basic/Bearer/Digest values, JWTs, `user:pass@`, session, sid, token, api-key, password, cookie and csrf values, user/password pairs and long encoded blobs.
   - **`_redact`:** masks every query value and removes credentials from URLs.
   - **`clean_error_text`:** extracts only the message fields from JSON error bodies and applies `redact_secrets`.
   - **Core:** a new `redact_event_text` is applied inside `record_system_event`, so nothing unredacted reaches SQLite.
   - **GUI:** errors are now cleaned before they are logged or shown. A redaction filter on the `fwaudit` logger also covers logged tracebacks, and the AlgoSec activity panel is redacted.
3. **Pagination** (`AlgoSecClient.rules`):
   - **Parameters:** a page or offset parameter is used only if configured (`algosec.rules_paging`) or proven by the server echoing the requested number. Otherwise the request stops with "PolicyPulse does not guess".
   - **Numbering:** one- and zero-based numbering is taken from the first answer, or from `first_page`.
   - **Validation:** echoed number, non-empty pages, no repeated page, no duplicate IDs across pages, and a final count equal to the server total. **Any failure raises an error**, and the firewall is reported as failed rather than incomplete.
   - **Completeness:** every rulebase records `rules_completeness`: verified, "pages complete but count not verifiable", or "single answer — not verifiable". When it is not verified, this is added as a warning on the snapshot.
   - **Off switch:** `mode: off` with a paged answer raises an error.
4. **Snapshot fallback** (`extract_changes`, `snapshot_pair`, `write_change_report`):
   - **Comparison kinds:** `exact` (the day before the period and its last day), `period` (closest snapshots bounding the period) and `out_of_range`.
   - **No substitution without confirmation:** out-of-range is never used without `allow_out_of_range=True`. The result returns `needs_confirmation` and the candidate dates.
   - **GUI:** Online Run Audit and AlgoSec Live show each firewall's requested and available dates and ask the operator. Declining audits only the in-range data.
   - **Labelling:** confirmed out-of-range reports are named by the **real** dates and labelled OUT-OF-RANGE FALLBACK. The report's GENERAL sheet gets Requested period, Compared dates, Comparison method and a red Warning. The Changes Index gains Requested/Compared From/To and Comparison columns.
   - **Engine check:** the PIR engine reads these reports unchanged (tested).
5. **Probe freshness:**
   - **Probe file contents:** `server_id`, `account_id` (non-reversible hashes) and `probed_at`. No URL, user, password or session. Error texts have the host replaced by `<server>`.
   - **Trust rule:** only a probe from the same server and account, no older than `probe_max_age_hours` (default 24) and showing an actual 403/404 may skip exportChanges. Stale, other-server, other-account, legacy and malformed files are ignored.
   - **Session result:** a 403 received in this session is remembered for later calls.
6. **Provenance:**
   - **Labels:** SIMULATED DATA / IMPORTED DATA / LIVE ALGOSEC DATA, or MIXED SOURCES.
   - **Per-input decision:** an uploaded rulebase is imported; stored snapshots follow the mode; a change-report audit counts as online or imported depending on where it came from.
   - **Where used:** RFC Intelligence (title, file prefix, a "Data provenance" line in the Summary sheet) and the Policy Tuner usage-CSV import.
   - **Thread safety:** the temporary `set_core` swap is replaced by a **per-thread** label read by a provenance-aware core wrapper (`_ProvCore`), so other threads are not affected.
   - **Fixtures:** synthetic only. The upload fixture `LAB-UPLOAD-FW` is generated by the test.
7. **Benchmark:**
   - `python fwaudit_mock.py serve <scenario>` runs the simulator in its own process.
   - `python fwaudit_mock.py benchmark` reports dataset, API response, normalisation, final snapshot, rulebase workbook, process working sets and times.
   - A separate measurement without tracemalloc gives the real process peaks (G).
8. **Inspection safeguards:**
   - Probe and schema dump show the exact read-only requests and need confirmation. In real mode they also need the Admin or Analyst role.
   - Nothing inspects the API at startup. Real mode stays switched off until an Admin switches it on and confirms.
9. **Test fixtures added:** schema leak cases (all categories in your list), error and log leak cases, a 16-case pagination matrix, snapshot accuracy, probe freshness, provenance, simulator paging faults, and GUI checks for confirmations, titles and log contents. **No existing test was removed.** Three old assertions that encoded the old behaviour (silent fallback, trusting any probe file, "memory bounded") were replaced by stricter ones. The 600 MB assertion was kept, with an accurate label.

## C. Files modified

| File | Purpose of the changes | Lines (+/−) |
|---|---|---|
| `fwaudit_algosec.py` | Schema masking, error/secret redaction, pagination, snapshot accuracy, probe freshness, endpoint lists, tests | +632 / −117 |
| `fwaudit_mock.py` | Paging faults, `serve`, `benchmark`, process memory, updated tests | +167 / −5 |
| `fwaudit_233.py` | GUI: log order and filter, confirmations, out-of-range dialogs, provenance wrapper and labels. Core: `redact_event_text` used by `record_system_event` | +202 / −53 |
| `fwaudit_ops.py` | Provenance helpers, provenance line in the PIR report, tests | +37 / −1 |
| `fwaudit_tightening.py` | Report data-source line follows the export's provenance | +3 / −0 |

## D. Files and areas preserved

- **Not changed:** `fwaudit_auto.py`, `fwaudit_intel.py`, `fwaudit_analysis.py`.
- **Offline Run Audit tab:** byte-identical to the version before Phase 1 (automated check).
- **PIR engine:** `evaluate_rule`, `_evaluate_rule_core`, `run_audit` and `_run_audit_inner` are unchanged.
- **Only core-level function changed:** `record_system_event`, which now redacts its detail text. It is shared logging infrastructure, not audit logic. QA remains 142/142.
- **Design:** GUI design and layout are preserved; the only additions are the confirmation dialogs.

## E. Testing results (final full run, executed 29-Nov-2026)

| Suite | Passed | Failed | Skipped |
|---|---:|---:|---:|
| Mock provider (incl. read-only fallback, out-of-range, schema dump, 65k paging, paging faults, proxy error) | 55 | 0 | 0 |
| AlgoSec connector (incl. schema leak, error leak, 16 pagination cases, snapshot accuracy, probe freshness) | 130 | 0 | 0 |
| Policy Tuner / tightening | 41 | 0 | 0 |
| Automation | 40 | 0 | 0 |
| Intelligence / search | 36 | 0 | 0 |
| Advanced analysis | 24 | 0 | 0 |
| Operations (incl. provenance) | 30 | 0 | 0 |
| Core self-test | 100 | 0 | 0 |
| Audit QA benchmark | 142 | 0 | 0 |
| Offline end-to-end GUI test (every AlgoSec page, 15 scenarios, confirmations, provenance, SQLite/log contents, network guard) | 68 | 0 | 0 |
| Older GUI regression suites | 8 | 0 | 0 |
| Frozen-code check (Run Audit page identical) | 1 | 0 | 0 |
| **Total** | **675** | **0** | **0** |
| Excel files opened in Microsoft Excel | 22 | 0 | — |
| Benchmark runs (5k and 65k; traced and untraced) | 4 | — | — |

**Failures found and fixed during the work:**

| Failing test | Root cause | Fix |
|---|---|---|
| Connector: field names kept | `ipv6` was treated as a dynamic key because it ends in a digit | Allow `ipv4`/`ipv6` explicitly |
| Connector: probe file privacy | Error texts still held the server host | Host replaced by `<server>` |
| Connector: re-login check | The test's own explicit login was counted | Test now accounts for it; assertion unchanged |
| Connector: audit on out-of-range | The test used a missing RFC folder | Test creates the folder |
| Older GUI suite `pages` | **Product regression:** the Policy Tuner gained an `fwaudit_ops` dependency | Labels moved into the GUI; full regression re-run |

**Not tested** (and why):
- **Everything in H:** NOT TESTED – REQUIRES BANK NETWORK ACCESS.
- **Fetch from SMAX:** `smax_fetch.py` is absent and SMAX is unreachable offline.
- **Real-mode Admin and confirmation dialogs:** no real server exists to reach.

## F. Security assessment

- **Schema export.** Fixtures with firewall names, FQDNs, IPv4/IPv6, ranges, e-mail, user names, MACs, object names, URLs, session IDs, JWTs, passwords, API keys, comments and dynamic keys produced **no leaked value**. Field names and structure are kept, and schema diffs still work.
  - **Residual risk:** a single-word lowercase key that is really a name (for example `webserver`) in a small object is kept as a field name. Review the dump before sharing it.
- **Logs:**
  - **SQLite event log:** redacted at write time.
  - **Diagnostic log:** redacted by a logger filter, including tracebacks.
  - **Dialogs:** cleaned. They keep the host and the message text for troubleshooting.
  - **GUI test:** confirmed that no cookie, session, password, stack trace or HTML reached SQLite, and no secret value reached `fwaudit.log`.
- **Credentials:**
  - **AlgoSec password:** in memory only (automatic re-login), cleared on logout, never written.
  - **Probe files:** hashed IDs only.
  - **SMAX credentials:** session memory only.
  - **Simulator:** fake credentials only.
- **Temporary files:**
  - **Frozen engine:** still leaves converted `.xls` copies (`fwaudit_xls_*.xlsx` + `.vbs`) in %TEMP%. Unchanged by design; reported.
  - **Simulator and benchmark:** they remove their own temporary files.
- **Read-only:** no write API exists or was added. POST calls are search, count and simulation queries only.

## G. Performance assessment (this machine; simulator in its own process)

| Measurement | 5,000 rules (single answer) | 65,000 rules (65 pages of 1,000) |
|---|---:|---:|
| Simulator dataset generation (simulator process, traced) | 10.7 MB, 0.9 s | 91.4 MB, 5.2 s |
| API response retained (traced) | 7.6 MB, 0.1 s | 99.7 MB, 2.4 s |
| Normalisation added (traced) | 4.1 MB, 0.05 s | 53.5 MB, 0.8 s |
| Final snapshot retained / JSON size | 8.4 MB / 2.1 MB | 108.4 MB / 27.3 MB |
| Rulebase workbook (Excel writer) peak, traced | 44 MB, 1.5 s | 586 MB, 15 s |
| **Application process peak, fetch only (no tracemalloc)** | **47.5 MB** | **204.7 MB** |
| **Application process peak, incl. rulebase workbook (no tracemalloc)** | **86.3 MB** | **651.4 MB** |
| Simulator process peak | 64.7 MB | 281.0 MB |
| Completeness | single answer — **not verifiable** | **verified** (65,000 = server total) |
| Total time (traced run) | 2.1 s | 26.9 s |

The process peak is driven by the Excel rulebase writer, which holds every cell in memory. No claim is made below 651 MB for a 65,000-rule Daily review. The GUI Daily review of 65,000 rules completed with the window responsive.

## H. Remaining risks (need human review or real-server validation)

1. **Real rule paging contract unknown.** Whether `/afa/api/v1/rules` pages, with which request parameters, and whether it reports a total. Check with the schema dump, then set `algosec.rules_paging` if needed. Without a total, rule counts are marked **not verifiable**.
2. **Real response schemas.** Field names, nesting, `tightenPermissive` object naming and error-body formats. Compare with `schema-diff`.
3. **exportChanges behaviour** for the read-only account (exact 403 text; whether a 404 is used).
4. **Schema-dump residual risk.** A single-word lowercase dynamic key in a small object is kept. Review the dump before sharing it under the Bank's data-sharing policy.
5. **Memory.** About 650 MB peak for a 65,000-rule Daily review because of the workbook writer, a frozen-core component.
6. **Temporary files.** `.xls` conversion copies are left in %TEMP% by the frozen engine.
7. **Pending decision.** The three earlier offline report-loading changes (keep or revert).

## I. Bank pilot readiness checklist (read-only account)

1. **Workstation.** Copy the project (all `fwaudit_*.py` files). Keep `_checkpoint_…` for rollback. Run `python fwaudit_233.py selftest` and `qa`, expecting PASSED and 142/142.
2. **Configure.** As Admin, switch Data source to Real AlgoSec and confirm. Enter the Bank AlgoSec URL and CA file, then Save connection settings. No password is stored.
3. **Connect** with the approved read-only API user (a local API account, not AD/SSO). Confirm the firewall inventory against the AlgoSec UI.
4. **Probe.** Select one approved firewall, then 🩺 Probe API. Review the endpoint list before confirming, then review the probe file.
5. **Schema dump.** On the same firewall, run Export Sanitized Schema Dump. Review the JSON under the data-sharing policy.
6. **Compare.** Run `python fwaudit_algosec.py schema-diff <real dump> <simulated dump>` offline. Note differences in rules paging, `tightenPermissive` and error formats.
7. **Paging.** If rules paging differs, set `algosec.rules_paging` (`page_param`, `size_param`, `first_page`) and re-check the rule count against the AlgoSec UI.
8. **Daily review** on 2–3 approved firewalls. Check the completeness status and rule counts against the AlgoSec UI.
9. **Daily review again the next day.** Then run Online Run Audit for that day. Expect the exportChanges 403 notice and an EXACT snapshot comparison. Compare the verdicts with an offline Run Audit of the same day's change reports.
10. **Policy Tuner** on one firewall. Cross-check two or three proposed removals in the AlgoSec UI. Confirm INSUFFICIENT EVIDENCE where usage is missing.
11. **Traffic Flow Analyzer.** Run one known allowed and one known blocked flow, and compare with the AlgoSec UI.
12. **Logs.** Review System Logs and `fwaudit.log` for any sensitive value before closing the pilot.
13. **Record results** per item in H. Do not switch any automation job to Real until steps 1–12 have passed.
