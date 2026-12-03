# PolicyPulse – Addendum Phase 3: Sync completeness, Sync Status Report, Policy Tuner robustness, large-firewall benchmarks (02-Dec-2026, update 16)

**Status:** implemented and tested offline against the AlgoSec simulator. Real Bank AlgoSec: **NOT TESTED – REQUIRES BANK NETWORK ACCESS**. Benchmark timings are simulator timings: the Bank's AlgoSec will be slower to compute and send large answers.

## 1. Firewall synchronization: completeness per part + Synchronization Status Report

**Completeness:** every synchronized firewall records what AlgoSec actually returned, part by part (`data_completeness`).

| Part | Recorded |
|---|---|
| Rules | count + "verified against the AlgoSec total" **or** the exact reason it cannot be verified (e.g. "single answer – AlgoSec sent no rule total") |
| Objects / Services / Unused | count, or "NOT RECEIVED" (transient failure), or "none returned" |
| Hit counts | count, "NOT RECEIVED", or "none – no completed AlgoSec analysis" |
| **State** | **COMPLETE** (rule count verified) · **COMPLETE – RULE COUNT NOT VERIFIABLE** (AlgoSec gave no total; stated, never assumed) · **PARTIAL** |

**Sync details window** (Firewall Intelligence):
- New columns **Services** and **Data Completeness**.
- New summary line **"Current and complete data"**. Stale, partial and never-synchronized firewalls are excluded from it.
- New button **Export Sync Status Report…**, which writes `AlgoSec_Sync_Status_Report_<date>.xlsx` with three sheets:
  - **Summary**: every count, calculated from the records;
  - **Firewalls**: the complete inventory, one row per firewall, with Sync Status, Data State, Data Completeness, Last Successful Sync, Last Attempt, Rules, Objects, Services, Hit Counts, Duration, Retries and Failure Reason, colour-coded with labels;
  - **Sync History**.
- A firewall that never synchronized successfully shows **NOT SYNCED – "no synchronized data"**, never complete.

## 2. Policy Tuner

- **How it gets data:** the Tuner fetches **live** data for each firewall it analyses (rules, objects, hit counts, unused, per-object usage). Its recommendations therefore come from the current data, not from sync snapshots. A part it could not retrieve already becomes INSUFFICIENT DATA, per object.
- **Fixed:** one firewall whose rules could not be retrieved used to **stop the whole Tuner run**. Now each firewall is analysed independently:
  - **Some fail:** the others are analysed, and a warning names the firewalls that were **not analysed** (rules not retrieved → no recommendation, INSUFFICIENT DATA), with the reason. They are also logged.
  - **All fail:** the run ends with the same clear error dialog as before, with each reason.
- The recommendation logic is unchanged.

## 3. Large-firewall benchmarks (22,000 and 40,000 rules)

**Setup:** the real connector, sync pipeline, snapshot diff, PIR engine and Policy Tuner against the simulator. The simulator runs in its own process. The firewall size and an **unpaged single answer** are selected with simulator-only switches (`PP_SIM_MASSIVE_RULES`, `PP_SIM_UNPAGED`). The unpaged single answer is the Bank's most likely behaviour.

| Stage | 22,000 paged | 22,000 unpaged | 40,000 paged | 40,000 unpaged |
|---|---|---|---|---|
| Sync (rules + objects + services + hits + unused + rulebase xlsx) | 9.5 s, **COMPLETE** | 15.8 s, COMPLETE – count not verifiable | 17.4 s, **COMPLETE** | 17.0 s, COMPLETE – count not verifiable |
| Sync peak traced memory | 196 MB | 195 MB | 355 MB | 355 MB |
| Rulebase workbook | 3.6 MB | 3.6 MB | 6.5 MB | 6.5 MB |
| Snapshot diff (300 added, 200 edited) | 0.9 s | 1.6 s | 1.8 s | 1.6 s |
| PIR audit of the 500 changed rules | 2.3 s | 3.4 s | 2.5 s | 2.4 s |
| Policy Tuner: fetch + analysis (all rules, per-object usage) | 43 s + 55 s | 52 s + 40 s | 126 s + 79 s | 125 s + 86 s |
| Policy Tuner peak traced memory | 358 MB | 358 MB | 641 MB | 641 MB |

- **Process memory (Windows working set):** peaked at about **1.8–2.0 GB** during the 40,000-rule Policy Tuner run, and stayed around 0.9 GB afterwards. Python keeps freed memory. The four runs above ran in one process, so these figures are cumulative.
- **Recommendation:** run the Policy Tuner for the two 40K firewalls **one at a time**, on a PC with at least 8 GB RAM.
- **Every run received all rules** (22,000 / 40,000): nothing dropped or duplicated.
- **The real risk at the Bank is AlgoSec's response time for one unpaged 40K-rule answer.** That call uses `heavy_read_timeout` (300 s), then `retry_read_timeout` (600 s) in the retry pass. If the Bank's AlgoSec needs longer, raise those two settings. If the schema dump shows `/rules` honours paging parameters, set `algosec.rules_paging` and PolicyPulse pages and verifies the count.

## 4. Test results

- **Simulator suite: 121 of 121.** 5 new Phase-3 checks:
  - partial → PARTIAL with "hit counts NOT RECEIVED";
  - COMPLETE only when the count is verified, otherwise "RULE COUNT NOT VERIFIABLE";
  - the report's sheets and every row match the records;
  - never synchronized → NOT SYNCED "no synchronized data";
  - "Current and complete data" excludes stale / partial.
- **Offline GUI test: 85 of 85.** New: Services / Data Completeness columns and the export button. All Policy Tuner error scenarios still show a clear error.
- **Full regression:** see the package README status line.

## 5. Not covered / limitations

- **The partial-failure warning of the Policy Tuner** (some firewalls fail, others are analysed) is implemented but not exercised in a GUI test. The simulator inside the GUI cannot fail one firewall only. The all-fail path is tested.
- **Memory:** see §3 (≈2 GB peak for the 40K-rule Tuner analysis).
- **Benchmark timings are from the simulator, not the Bank.**
