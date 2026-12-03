# PolicyPulse – Defect Register (Phase 1, 03-Dec-2026)

Status values:

* **REPRODUCED**: shown by running the current code (`quality/phase1_repro.py` or a named test).
* **VERIFIED IN CODE**: read in the source, not run.
* **FROM EARLIER REPORT**: listed by an earlier PolicyPulse report and not re-tested here.
* **SUSPECTED**: plausible from the code; needs a test.

All reproductions use synthetic (SIMULATED) inputs. Nothing here was tested against the Bank's AlgoSec or real Bank files.
**No defect has been fixed yet.** Fixes wait for approval (see the roadmap in the Master Quality Assessment).

| ID | Severity | Area | Status | Summary |
|---|---|---|---|---|
| D-01 | **High** | Policy Tuner | REPRODUCED | The decision engine and the "Firewall Changes Required" view give different answers for the same rule |
| D-02 | **High** | Sync → PIR | REPRODUCED | A partial sync on a new day makes unchanged rules appear "edited" in the generated change report |
| D-03 | **High** | Release / CI | **RESOLVED in 3.1** | CI tested and published the older engine (v2.6 / 3.0), not the v2.7 application. 3.1 combines both, and CI now runs every suite |
| D-04 | Medium (policy) | PIR | REPRODUCED | Multiple RFCs in a rule name: the union of their approvals gives PASS (NO), not manual review |
| D-05 | Medium (policy) | PIR | REPRODUCED | A bare 9-digit number without an "RFC" prefix is used as the approving RFC |
| D-06 | Medium (policy) | PIR / services | REPRODUCED | A port read from a service-object **name** (e.g. `SSH_1` → tcp/22) can produce a PASS (NO) verdict |
| D-07 | Medium | Policy Tuner | VERIFIED IN CODE | Services are not resolved to protocol/ports; no per-component or UNRESOLVED classifications |
| D-08 | Medium | Sync status | VERIFIED IN CODE | Connection and synchronization status are mixed into one status; a PARTIAL sync updates "last success" |
| D-09 | Medium | Windows / Excel | VERIFIED IN CODE | Workbooks are written in place (not atomic); a workbook open in Excel or a crash mid-write is not handled safely |
| D-10 | Low | Reporting | VERIFIED IN CODE | The QA benchmark prints "Audit Decision Accuracy: 100.0%" for a self-written synthetic benchmark |
| D-11 | Low | Policy Tuner | SUSPECTED | Object names are matched case- and whitespace-insensitively; two objects that differ only by case could merge |
| D-12 | Low | PIR offline/online | VERIFIED IN CODE | Online change reports carry object definitions that offline AlgoSec reports may not. The same rule can be NO online and REVIEW offline |
| D-13 | **High (data)** | Security | VERIFIED IN CODE | The public GitHub repository contains client-identifying material |
| D-14 | Medium | Testing | VERIFIED IN CODE | No automated end-to-end GUI tests for 23 of 24 pages; the `old-src` application is not tested on Windows |
| D-15 | Low | Offline engine | FROM EARLIER REPORT | `.xls` conversion copies and a `.vbs` helper are left in %TEMP% |
| D-16 | Low | Run Audit (frozen) | FROM EARLIER REPORT | "Copy missing RFC sheets" prints "RFC" before CRQ keys |
| D-17 | Low | SMAX | FROM EARLIER REPORT | `smax_fetch.py` is missing, so the direct SMAX fetch cannot run |
| D-18 | Info | AlgoSec contract | FROM EARLIER REPORT | Real rule paging, response field names and `tightenPermissive` object naming are still unverified on the Bank's AlgoSec |

---

## D-01 – Policy Tuner: two decision layers disagree (High)

* **Where:** `fwaudit_tightening.py`
  * `analyze_tightening` (sets `kind`, `removed`, `recommendation`; these feed the audit trail and review store).
  * `component_change` / `changes_required` (the "Firewall Changes Required" view in the GUI and report).
* **Reproduction:** in a rule's Source field, object A has zero hits and object B has *no usage data*.
  * The engine returns `Object tightening`: "remove 1 source object(s)".
  * The Changes view returns Source = `INSUFFICIENT DATA – no per-object usage for: B`.
* **Root cause:** the engine only checks "all objects at zero" (inconsistent) and removes any zero-hit object.
  The Changes view correctly refuses to propose anything for a field with any object lacking data. The rules were
  written twice, with different conditions.
* **Impact:** the report and the audit trail can record a removal proposal that the implementation view rejects.
  An engineer reading one column gets a different instruction from one reading the other.
* **Proposed fix (Phase 2):** one shared field-level decision used by both layers, with the stricter rule
  (no data for any object → INSUFFICIENT DATA for that field). Add a permanent regression test.
  * This changes Tuner proposals for affected rules: fewer removals, no new removals.

## D-02 – Partial sync creates false "edited" rules (High)

* **Where:** `fwaudit_algosec.run_daily` → `one()` → `diff_snapshots` / `write_change_report`.
* **Reproduction:** yesterday's complete snapshot resolves `WEB_SRV` to 10.1.1.5 and `HTTPS_1` to tcp/443. Today's
  snapshot is PARTIAL (network objects and services not received). The rule is unchanged, but `diff_snapshots` reports it
  as edited in `source` and `service`.
* **Root cause:**
  * The "never replace a complete snapshot with a partial one" guard only applies **within the same day folder**.
  * On a new day, the partial snapshot is compared with the last complete one, and the rendered values differ only
    because the definitions are missing.
  * A partial snapshot can also become the next day's comparison baseline.
* **Impact:** false entries in the daily Changes Summary, which the optional PIR audit reads. This can produce
  false YES/REVIEW verdicts (your false-positive pattern #10, "partial synchronization treated as complete").
* **Proposed fix (Phase 5):**
  * Do not generate a change report from a partial snapshot, or render it with the last complete definitions and label it.
  * Never use a partial snapshot as the comparison baseline.
  * Add a regression test.

## D-03 – CI builds the wrong application (High)

* **Evidence:** `.github/workflows/build.yml` runs `python fwaudit.py selftest` and `tests/test_web.py` and packages
  the **top-level** `fwaudit.py` (VERSION 2.6.0-single).
  * That file has none of the PIR accuracy work: `identify_references`, `ServiceCatalog`, `normalize_rfc_addr_text`,
    `identify_service_from_name` and `expand_service_tokens` occur 0 times.
  * The application under development is `old-src/fwaudit_233.py` (VERSION 2.7.0-single) plus 11 add-on modules,
    and CI never runs it.
* **Impact:** anyone using the "latest release" download gets the older PIR engine, without the false-positive fixes
  or the Policy Tuner. Regressions in `old-src` are not caught automatically.
* **Proposed fix (needs your decision):** state which codebase is the product. Then point CI at it (selftest, QA,
  module selftests on Windows and Linux) and stop publishing the other, or label it clearly.

## D-04 / D-05 / D-06 – Default PIR policies that conflict with the new requirements (Medium, need approval)

These are **deliberate current defaults**, documented in the config. Changing them changes verdicts, so each needs your
explicit approval.

| ID | Current default | Current result | Your new requirement | Option already in code |
|---|---|---|---|---|
| D-04 | `policy.multi_rfc = last`, `multi_rfc_fallback = union` | Two RFCs, only their union approves → **NO** (flag `multi_rfc_union`) | "Multiple conflicting references must produce an ambiguous/manual-review result" | `multi_rfc_fallback = review` |
| D-05 | Rule RFC chain = any bare 9-digit number in the name (`build_rule`, `fwaudit_233.py` line ~3525). `identify_references` marks it MEDIUM, but only in the WHY | `Allow_111111111_web` → approved by RFC 111111111 → **NO** | "Do not assume a bare number is a valid RFC or CRQ without sufficient evidence" | none: needs a new policy switch |
| D-06 | `policy.identify_service_ports_from_names = True` | `SSH_1` (no definition) vs RFC tcp/22 → **NO** (MEDIUM confidence in the full pipeline) | "Do not infer service ports from object names unless clearly identified as an unverified candidate"; "Unresolved service objects must remain unresolved" | set it to `False` (strict mode, already tested) |

## D-07 – Policy Tuner evidence gaps (Medium)

* `fetch_tightening_data` does not read service definitions, so Service values are shown as object names only
  (e.g. `HTTPS_1`). There is no protocol/port breakdown, and TCP/UDP is not shown per value.
* Missing classifications:
  * SOURCE / DESTINATION / SERVICE/PORT / MULTIPLE COMPONENTS OPTIMIZATION REQUIRED. The per-field data
    exists (`changes[field]`), but the rule status is just `CHANGE REQUIRED`.
  * UNRESOLVED OBJECT – MANUAL REVIEW. An object missing from the firewall's object list is shown by name only.
* What already exists: firewall, rule ID/name, original vs proposed values, per-object hits and last use, observation
  window, freshness, evidence class and reason.

## D-08 – Sync status model (Medium)

`SYNC_STATUSES` mixes connection outcomes (CONNECTION FAILED, AUTHENTICATION FAILED) with sync outcomes. There is no
separate CONNECTED / DISCONNECTED / NOT TESTED status. `SyncStatusStore.record` stores a PARTIAL SYNC as `last_success`.
`data_state` does show PARTIAL, but "last successful synchronization" can point to an incomplete run. Per-part status
(rules / objects / services / hits) exists in `completeness`.

## D-09 – Workbook saving on Windows (Medium)

`Book.save` opens the target path directly with `zipfile.ZipFile(path, "w")`.

* If the file is open in Excel, Windows raises `PermissionError`. Only the CLI catches it with a clear message.
* If writing fails midway, the previous good file is already destroyed and a truncated file remains.
* `fwaudit_tightening`, `fwaudit_algosec` and `fwaudit_review` have no `PermissionError` handling.
* Not reproduced: this environment is Linux.

## D-10 – Misleading accuracy label (Low)

`fwaudit_233.py qa` prints "Audit Decision Accuracy: 100.0% (142/142)". The 142 cases are synthetic and their expected
answers were written by the developers. That is a regression pass rate, not accuracy against verified ground truth.
Proposed wording: "QA regression cases passed: 142/142 (synthetic)".

## D-13 – Client-identifying data in a public repository (High, data)

Tracked files include:
* the Bank's service-portal URL and tenant ID as config defaults;
* Bank pilot release ZIPs;
* reminder and stale-data workbooks from a real run (`old-src/algosec_data/...`);
* a tech-support bundle;
* full checkpoint copies of the source.

No credentials were found: password fields are labels only, and the simulator password is a placeholder.
**Recommendation:** make the repository private (needs your yes). Then decide whether to remove these files from history.

## D-14 – Test coverage gaps (Medium)

There is no automated GUI test for 23 of 24 pages. The only one is `perf/gui_responsiveness.py`, which covers the
Policy Tuner. The `old-src` application has never been tested on Windows by CI.

Python 3.14, the runtime in your tech-support file, was not tested before. It is now: all selftests, QA and the
writer/offline-audit equivalence checks pass on 3.14.6 (Linux).
