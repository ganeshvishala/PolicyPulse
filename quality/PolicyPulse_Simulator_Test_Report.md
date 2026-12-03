# PolicyPulse - full feature test on SIMULATED data

> **SIMULATED DATA ONLY.** Every firewall is named `SIM-...`, every ticket and person is invented,
> and nothing connected to a real AlgoSec, BMC Helix, SMAX or bank system. These results show that
> the features work end to end on simulated data. They are **not** production performance figures
> and **not** accuracy percentages.

- Run: 03-12-2026 08:10 (full, 3 min)
- Machine: Linux-6.18.44-fc-v1157-x86_64-with-glibc2.39, Python 3.13.18; desktop window with /usr/bin/python3.12 under Xvfb
- Command: `python3 tools/simulator_full_test.py`

## Summary

| Result | Count |
|---|---|
| PASS | 88 |
| FAIL | 0 |
| KNOWN (open defect, reproduced on purpose) | 1 |
| SKIP | 0 |

| Area | Pass | Fail | Known | Skip |
|---|---|---|---|---|
| A. Offline audit engine | 10 | 0 | 1 | 0 |
| B. Web / app front end | 1 | 0 | 0 | 0 |
| C. AlgoSec (simulator) | 30 | 0 | 0 | 0 |
| D. Add-on modules | 12 | 0 | 0 | 0 |
| E. Desktop window | 25 | 0 | 0 | 0 |
| F. ITSM module | 10 | 0 | 0 | 0 |

## A. Offline audit engine

| Feature | Result | Time (s) | Detail |
|---|---|---|---|
| Engine selftest | PASS | 1.5 | SELFTEST PASSED (0 failed) |
| QA benchmark (synthetic cases) | PASS | 0.5 | 142/142 synthetic QA cases passed (not an accuracy figure) |
| Run Audit (offline, CLI) | PASS | 0.5 | 2 workbooks, 9 rule verdicts in JSON; Written: /tmp/pp_full_SIMULATED_tmyjf_o5/verdicts.json |
| Consolidator (30/60/90-day master) | PASS | 0.5 | 2 master workbook(s); Written: /tmp/pp_full_SIMULATED_tmyjf_o5/master/Master_Flat_All_Rules_03-12-2026.csv |
| Parity with v2.7 engine | PASS | 0.7 | RFC_900000006.xlsx has no RULES sheet. Sheets found: Sheet1. Is this an AlgoSec Changes Summary report? / RFC_900000007.xlsx has no RULES sheet. Sheets found: Sheet1. Is this an AlgoSec Changes Summary report? / RFC file skipped: No RFC number in the file name 172_16_188_15_vsys1_-_Changes_Summary_Report_Nov_08_2026_-_Nov_08_2026.xlsx (expected something like RFC_255862839.xlsx) / RFC file skipped |
| Excel writer equivalence | PASS | 18.4 | Policy Tuner report, saved .xlsx (entries + bytes): IDENTICAL / WRITER EQUIVALENCE PASSED |
| Offline audit equivalence | PASS | 0.6 | RFC file skipped: No RFC number in the file name 172_16_188_15_vsys1_-_Changes_Summary_Report_Nov_08_2026_-_Nov_08_2026.xlsx (expected something like RFC_255862839.xlsx) / RFC file skipped: No RFC number in the file name 172_16_188_16_vsys1_-_Changes_Summary_Report_Nov_08_2026_-_Nov_08_2026.xlsx (expected something like RFC_255862839.xlsx) |
| Policy Tuner equivalence | PASS | 43.9 | run snapshot bytes compared 77515440 / EQUIVALENCE PASSED: identical results, summaries and report cells (SIMULATED data) |
| Known-defect reproductions | KNOWN | 0.1 | 5 of 5 reproduced - open defects from the register (D-01, D-02, D-04, D-05, D-06) still present; fixes await your approval |
| IP Decom (on simulator rulebases) | PASS | 0.6 | IP 10.10.1.12 scanned across 8 simulated rulebases; Written: /tmp/pp_full_SIMULATED_tmyjf_o5/decom.xlsx |
| Rule Optimiser (on simulator rulebases) | PASS | 0.7 | Scanned 344 rule(s) -> Shadowed/Dup: 125 / Mergeable: 148 / Disabled/Unused: 67 / Written: /tmp/pp_full_SIMULATED_tmyjf_o5/optimize.xlsx |

## B. Web / app front end

| Feature | Result | Time (s) | Detail |
|---|---|---|---|
| Offline app + team server end-to-end | PASS | 3.6 | PASS app mode: override approved directly and marked single-user / WEB TEST PASSED (0 failed) |

## C. AlgoSec (simulator)

| Feature | Result | Time (s) | Detail |
|---|---|---|---|
| Connect + device inventory | PASS | 0.0 | 8 simulated firewalls (all named SIM-...), 0 non-firewall entries excluded; URL http://127.0.0.1:41401 |
| Daily sync - day 1 (baseline) | PASS | 0.2 | baseline: 8/8 firewalls synced, 8 rulebase workbooks, review Daily_Firewall_Review_2026-12-03.xlsx |
| Daily sync - day 2 (diff + change reports) | PASS | 0.2 | 8/8 synced, diff vs day 1: 8 change report file(s), review Daily_Firewall_Review_2026-12-04.xlsx |
| Online Run Audit (PIR on synced changes) | PASS | 0.2 | PIR audit on synced changes: status INCOMPLETE, 2 output(s) (expected: the simulated changes cite RFCs with no sheet in the sample RFC folder, so the completeness gate correctly refuses PASS) |
| AlgoSec Optimization workbook | PASS | 0.1 | workbook AlgoSec_Policy_Optimization_2026-12-03_0811.xlsx; counts {'Unused': 67, 'Covered (Shadowed)': 56, 'Disabled': 23, 'Over-Permissive': 137, 'Without Logging': 26, 'Risky': 66} |
| Global IP search (find-ip) | PASS | 0.0 | 10 rule(s) reference 10.10.1.12; workbook AlgoSec_IP_Search_2026-12-03_081147.xlsx |
| Change reports (AlgoSec + snapshots) | PASS | 0.2 | from AlgoSec change reports: 16 file(s); from stored daily snapshots: 8 file(s); 0 errors |
| Policy Tuner (rule tightening + drafts) | PASS | 0.1 | 180 rule field(s) to tighten, 58 FireFlow DRAFT(s) written, none submitted; AlgoSec_Rule_Tightening_2026-12-03_0811.xlsx |
| API probe | PASS | 0.1 | 19 endpoint(s) working, 0 not available (field names only saved) |
| Schema dump + schema diff | PASS | 0.1 | schema dump AlgoSec_Schema_Dump_SIMULATED_20261203_081148.json; self-diff 0 differences |
| Read-only + bounded concurrency | PASS | 0.0 | no PUT/DELETE/PATCH in the connector; 1 logins, peak 2 calls in flight (limit 2) |
| Logout | PASS | 0.0 | session cleared |
| Scenario: empty | PASS | 0.5 | handled: 0 firewalls, success 0, partial 0, failed 0, timeout 0, auth 0, conn 0; 0 error line(s) |
| Scenario: partial | PASS | 0.7 | handled: 8 firewalls, success 0, partial 8, failed 0, timeout 0, auth 0, conn 0; 0 error line(s) |
| Scenario: missing_fields | PASS | 0.7 | handled: 8 firewalls, success 8, partial 0, failed 0, timeout 0, auth 0, conn 0; 0 error line(s) |
| Scenario: malformed_json | PASS | 0.1 | handled: 8 firewalls, success 0, partial 0, failed 8, timeout 0, auth 0, conn 8; 8 error line(s) |
| Scenario: timeout | PASS | 12.6 | handled: 8 firewalls, success 0, partial 0, failed 8, timeout 8, auth 0, conn 0; 8 error line(s) |
| Scenario: connection_failure | PASS | 0.5 | clean error at login: Cannot reach http://127.0.0.1:42001 for 'login': connection dropped by the server or a proxy (Remote end closed … |
| Scenario: permission_denied | PASS | 0.6 | handled: 8 firewalls, success 0, partial 0, failed 8, timeout 0, auth 8, conn 0; 8 error line(s) |
| Scenario: auth_failure | PASS | 0.5 | clean error at login: AlgoSec login failed: HTTP 403 from http://127.0.0.1:33415/fa/server/connection/login: Login Failed: incorrect username … |
| Scenario: stale | PASS | 0.2 | handled: 8 firewalls, success 8, partial 0, failed 0, timeout 0, auth 0, conn 0; 0 error line(s) |
| Scenario: incomplete_usage | PASS | 0.7 | handled: 8 firewalls, success 8, partial 0, failed 0, timeout 0, auth 0, conn 0; 0 error line(s) |
| Scenario: no_recommendations | PASS | 0.7 | handled: 8 firewalls, success 8, partial 0, failed 0, timeout 0, auth 0, conn 0; 0 error line(s) |
| Scenario: unsupported_rules | PASS | 0.7 | handled: 8 firewalls, success 8, partial 0, failed 0, timeout 0, auth 0, conn 0; 0 error line(s) |
| Scenario: large | PASS | 1.3 | handled: 9 firewalls, success 9, partial 0, failed 0, timeout 0, auth 0, conn 0; 0 error line(s) |
| Scenario: massive_rulebase | PASS | 1.0 | handled: 9 firewalls, success 9, partial 0, failed 0, timeout 0, auth 0, conn 0; 0 error line(s) |
| Scenario: readonly_account | PASS | 0.7 | handled: 8 firewalls, success 8, partial 0, failed 0, timeout 0, auth 0, conn 0; 0 error line(s) |
| Scenario: proxy_error_html | PASS | 0.6 | handled: 8 firewalls, success 0, partial 0, failed 8, timeout 0, auth 0, conn 8; 8 error line(s) |
| Scenario: bank_shape | PASS | 0.8 | handled: 8 firewalls, success 8, partial 0, failed 0, timeout 0, auth 0, conn 0; 0 error line(s) |
| Per-firewall fault injection | PASS | 0.7 | SIM-DC-CORE-FW-01 failing with HTTP 503: other 7 firewalls synced, 1 reported as failed (1 error line(s)) |

## D. Add-on modules

| Feature | Result | Time (s) | Detail |
|---|---|---|---|
| AlgoSec connector | PASS | 1.4 | RFC file skipped: No RFC number in the file name 172_16_188_16_vsys1_-_Changes_Summary_Report_Nov_08_2026_-_Nov_08_2026.xlsx (expected something like RFC_255862839.xlsx) |
| AlgoSec simulator | PASS | 48.5 | MOCK PROVIDER SELFTEST PASSED (121 checks, 0 failed) |
| Policy Tuner engine | PASS | 0.3 | RULE TIGHTENING SELFTEST PASSED (0 failed) |
| Firewall Intelligence | PASS | 4.1 | INTEL SELFTEST PASSED (0 failed) |
| Advanced Analysis | PASS | 1.2 | ANALYSIS SELFTEST PASSED (0 failed) |
| Operations (RFC intel, online audit/decom) | PASS | 0.1 | OPS SELFTEST PASSED (0 failed) |
| Automation Center | PASS | 0.2 | RFC file skipped: No RFC number in the file name 172_16_188_16_vsys1_-_Changes_Summary_Report_Nov_08_2026_-_Nov_08_2026.xlsx (expected something like RFC_255862839.xlsx) |
| AlgoSec Health Checkup | PASS | 0.2 | HEALTH CHECKUP SELFTEST PASSED (20 checks, 0 failed) |
| Manual review / overrides | PASS | 0.4 | MANUAL REVIEW SELFTEST PASSED (30 checks, 0 failed) |
| Online IP Decommission | PASS | 0.2 | IP DECOMMISSION SELFTEST PASSED (28 checks, 0 failed) |
| Tech-support bundle | PASS | 0.1 | TECHSUPPORT SELFTEST PASSED (8 checks, 0 failed) |
| Tech-support command | PASS | 0.1 | command available (bundle content covered by the diag self-test) |

## E. Desktop window

| Feature | Result | Time (s) | Detail |
|---|---|---|---|
| Page: Overview | PASS | 0.0 | opened in 0.21s, screenshot 01_Overview.png |
| Page: Firewall Intelligence | PASS | 0.0 | opened in 0.19s, screenshot 02_Firewall_Intelligence.png |
| Page: Compliance | PASS | 0.0 | opened in 0.18s, screenshot 03_Compliance.png |
| Page: AlgoSec Live | PASS | 0.0 | opened in 0.21s, screenshot 04_AlgoSec_Live.png |
| Page: Global Firewall Search | PASS | 0.0 | opened in 0.18s, screenshot 05_Global_Firewall_Search.png |
| Page: Advanced Analysis | PASS | 0.0 | opened in 0.20s, screenshot 06_Advanced_Analysis.png |
| Page: Traffic Flow Analyzer | PASS | 0.0 | opened in 0.19s, screenshot 07_Traffic_Flow_Analyzer.png |
| Page: AlgoSec Health Checkup | PASS | 0.0 | opened in 0.18s, screenshot 08_AlgoSec_Health_Checkup.png |
| Page: AlgoSec Optimization | PASS | 0.0 | opened in 0.18s, screenshot 09_AlgoSec_Optimization.png |
| Page: Policy Tuner | PASS | 0.0 | opened in 0.20s, screenshot 10_Policy_Tuner.png |
| Page: Cross-Firewall Intel | PASS | 0.0 | opened in 0.16s, screenshot 11_Cross_Firewall_Intel.png |
| Page: Rule Optimiser | PASS | 0.0 | opened in 0.18s, screenshot 12_Rule_Optimiser.png |
| Page: RFC Intelligence | PASS | 0.0 | opened in 0.18s, screenshot 13_RFC_Intelligence.png |
| Page: Online Run Audit | PASS | 0.0 | opened in 0.23s, screenshot 14_Online_Run_Audit.png |
| Page: Online IP Decommission | PASS | 0.0 | opened in 0.16s, screenshot 15_Online_IP_Decommission.png |
| Page: Automation Center | PASS | 0.0 | opened in 0.19s, screenshot 16_Automation_Center.png |
| Page: Run Audit | PASS | 0.0 | opened in 0.24s, screenshot 17_Run_Audit.png |
| Page: Audit Results | PASS | 0.0 | opened in 0.20s, screenshot 18_Audit_Results.png |
| Page: Audit History | PASS | 0.0 | opened in 0.19s, screenshot 19_Audit_History.png |
| Page: Consolidator | PASS | 0.0 | opened in 0.15s, screenshot 20_Consolidator.png |
| Page: IP Decom | PASS | 0.0 | opened in 0.18s, screenshot 21_IP_Decom.png |
| Page: System Logs | PASS | 0.0 | opened in 0.16s, screenshot 22_System_Logs.png |
| Page: Settings | PASS | 0.0 | opened in 0.19s, screenshot 23_Settings.png |
| Desktop window tour (all pages) | PASS | 18.7 | connected to simulated AlgoSec in 1.1s; 23/23 pages opened without errors; 0 dialog(s): |
| Policy Tuner in the window (3,000 rules) | PASS | 14.0 | connect 0.6s, analyse 1.9s (longest UI pause 0.1s), export 1.4s, cancel stopped in 0.0s |

## F. ITSM module

| Feature | Result | Time (s) | Detail |
|---|---|---|---|
| Unit tests | PASS | 1.3 | 135 unit tests passed (mocked HTTP) |
| Discover fields (SMAX) | PASS | 0.1 | 17 fields listed, 10 mapping suggestions, attachments listed, config untouched |
| Credentials test (SMAX) | PASS | 0.2 | SMAX login OK for simulated (password from: simulated; SIMULATED mode). Logged out again. |
| Discover fields (BMC) | PASS | 0.1 | 12 fields listed, 8 mapping suggestions, attachments listed, config untouched |
| Credentials test (BMC) | PASS | 0.2 | BMC login OK for simulated (password from: simulated; SIMULATED mode). Logged out again. |
| Fetch sheets (SMAX + BMC) | PASS | 0.3 | sheets: CRQ000000008837.xlsx, RFC253454567.xlsx, RFC253454569_1.xlsx, RFC253454569_2.xlsx |
| AlgoSec rule-to-ticket report | PASS | 0.2 | rules 9, tickets 8, expired rows 3, expiring 1, no-ticket rules 1, 1 DRAFT e-mail(s) (not sent) |
| Daily run (+ cache, dry run) | PASS | 0.6 | workbook written (exit 3 = sample has a 10-digit RFC, as designed); second run from cache; dry run exit 0 |
| Daily lock file | PASS | 0.2 | second run refused while the lock is held (exit 1) |
| smax_fetch.py drop-in (desktop app button) | PASS | 0.1 | old command line works next to the desktop app's policypulse.py |

## What this does not cover

- Real AlgoSec, BMC Helix and SMAX servers: only the simulators were used. API endpoints, pagination
  and field names marked VERIFY must still be confirmed on the bank systems.
- The desktop window on real Windows (it was driven on Linux under Xvfb); Windows CI runs the
  automated tests, the exe build, `run_daily.bat` and a real Credential Manager round trip.
- Accuracy: the QA benchmark uses synthetic cases; no verified ground-truth dataset exists yet.
- KNOWN rows are open defects from `quality/PolicyPulse_Defect_Register.md` whose fixes wait for approval.
