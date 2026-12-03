# PolicyPulse — Full Tool Report

**Product:** PolicyPulse — DXC Firewall Audit & Compliance Console
**Version:** 2.7.0-single (core) · AlgoSec connector 1.0.0
**Report date:** 29-Nov-2026
**Status:** All built-in tests pass against the local mock AlgoSec server. The online features have **not yet been run against the production AlgoSec server** (see §10).

---

## 1. Executive summary

PolicyPulse is a desktop (Tkinter) tool for firewall rule review, PIR (post-implementation review) auditing, RFC verification and policy optimization. It works in two ways:

| Mode | Source of data | Needs network? |
|---|---|---|
| **Offline** | AlgoSec change-report exports, RFC port sheets, SMAX export, rulebase files | No |
| **Online** | AlgoSec ASMS REST API (read-only), using one shared login | Yes (AlgoSec only) |

The offline audit (Run Audit tab + PIR policy engine) is the trusted production path and is **frozen**: online features are separate pages and modules that *call* the engine but never change it.

What the tool does today:

1. **Audits firewall changes against RFCs** (PIR = YES / NO / REVIEW / N/A), offline or with changes pulled live from AlgoSec.
2. **Searches every firewall** for an IP, subnet, port, protocol, rule name or RFC.
3. **Shows the whole estate** on an intelligence dashboard with drill-down cards.
4. **Finds security and hygiene issues**: risky, duplicate, shadowed, ANY / overly permissive, disabled, unused rules, unused objects.
5. **Optimizes and tightens rules** from AlgoSec evidence: unused rules, unused IPs and ports inside rules, original vs proposed rule.
6. **Compares firewalls**: same policy across devices, DC vs DR differences.
7. **Verifies RFC implementation** against the current policy and change reports.
8. **Runs AlgoSec Traffic Simulation Queries** (allowed / blocked, path, NAT).
9. **Automates** scheduled analyses, reports, alerts, review reminders and trends.
10. **Exports** audit-ready Excel reports for every feature, plus AlgoSec's own report files unchanged.

---

## 2. Design principles (enforced in code)

- **Read-only.** No rule change, deletion, deployment or RFC approval anywhere. Every optimization result is a *proposal* for human review.
- **Offline core is frozen.** The Run Audit tab and PIR engine are not modified by online features.
- **Missing data is never zero.** Absent hit counts or usage show as *Not available / N/A* and never trigger a removal.
- **No invented data.** Traffic results come only from AlgoSec, RFC links only from rule names or descriptions, and duplicates are matched by normalized values, never by rule names.
- **Stale or incomplete data is labelled** (log days, gaps, analysis age, API not available).
- **Credentials:**
  - The AlgoSec password is never saved, logged or written to files.
  - The SMAX password is kept in memory for the session only.
  - Exported files contain no secrets (tested).
- **Append-only audit trail** for analyses, proposals, review decisions, exports, automation runs and acknowledgements.
- **AlgoSec API protection:**
  - one shared session
  - re-login only on session expiry
  - endpoint fallbacks only where the API guide documents them
  - rate limits for scheduled jobs

---

## 3. Architecture

### 3.1 Files

| File | Lines | Role |
|---|---:|---|
| `fwaudit_233.py` | 18,427 | **Core**: offline audit + PIR engine, Excel writer, GUI (all pages), CLI, self-test, QA benchmark. No network code. |
| `fwaudit_algosec.py` | 2,550 | AlgoSec REST connector, daily sync, change extraction, optimization/tightening fetch, search, traffic query, mock AlgoSec server for tests. |
| `fwaudit_intel.py` | 1,124 | Rule index from stored snapshots, global search engine, intelligence dashboard. |
| `fwaudit_analysis.py` | 799 | Advanced analysis: risk, duplicate/redundant, shadowed, ANY, disabled/unused, snapshot comparison. |
| `fwaudit_ops.py` | 790 | Traffic result normalization, RFC verification, cross-firewall and DC/DR comparison. |
| `fwaudit_tightening.py` | 1,146 | Rule tightening / Policy Tuner engine, optimization findings, review store, audit trail, reports. |
| `fwaudit_auto.py` | 1,193 | Automation engine: jobs, scheduler rules, history, alerts, trends. |
| `smax_fetch.py` | — | *Optional, not in the folder.* Needed only for the **Fetch from SMAX** button. |

Companion modules are loaded on demand next to the core. Every module except the connector is network-free and can be tested offline.

### 3.2 Data stored on disk (under `algosec_data/` unless noted)

| Folder / file | Content |
|---|---|
| `snapshots/<date>/<firewall>.json` | Daily read-only policy snapshots (rules, objects, services, hits, unused) |
| `rulebase/`, `changes/`, `reviews/` | Rulebase workbooks, change reports, Daily Firewall Review workbooks |
| `changes_by_date/` | Change reports pulled for a date range (+ index workbook) |
| `optimization/runs`, `tightening/runs` | Saved analysis runs (inputs + results) |
| `online_audit/` | Online Run Audit outputs |
| `automation/` | `jobs.json`, `history.jsonl` (append-only), `alerts.json`, `reports/<job>/` |
| `audit/review_trail.jsonl` | Append-only audit trail |
| `exports/` | User exports, AlgoSec standard files |
| `fwaudit_reviews.json` (tool folder) | Review decisions (kept only while the proposal is unchanged) |
| `fwaudit_history.db`, `fwaudit.log` (tool folder) | Audit history and system log |

---

## 4. Pages (sidebar)

### DASHBOARDS
| Page | Purpose |
|---|---|
| **Overview** | Compliance position after the latest audit |
| **Firewall Intelligence** | Estate-wide dashboard from stored snapshots and analyses. Every card drills down, and the counts reconcile with the detail rows. |
| **Compliance** | ISO 27001, PCI DSS and NIST 800-53 control scorecard |

### ALGOSEC
| Page | Purpose |
|---|---|
| **AlgoSec Live** | Connect (shared session), firewall inventory, Daily review sync, changes by date and firewall, optimization, IP search, API probe |
| **Global Firewall Search** | Search across all firewalls by source/destination IP, CIDR, port, protocol, rule, RFC, with AND/OR, saved searches and an Excel export. Searches the local index plus live AlgoSec advanced search (5,000 results maximum, flagged when reached). |
| **Advanced Analysis** | Risk, duplicate & redundant, shadowed, ANY / overly permissive (business context; deny rules are low), disabled, unused rules, unused objects, policy change history between snapshots |
| **Traffic Flow Analyzer** | AlgoSec Traffic Simulation Query: verdict, device path, matching rules and zones, NAT, explanation, query history, export, Open in AlgoSec |

### OPTIMIZATION
| Page | Purpose |
|---|---|
| **AlgoSec Optimization** | AlgoSec's optimization analytics per firewall (unused, covered, special-case, consolidation, disabled, no logging, no comment, permissive, risky, unattached objects) with review and two exports |
| **Policy Tuner** (Intelligence Policy Tuner – AlgoSec Rule Tightening) | Unused source / destination IPs and service ports from AlgoSec `tightenPermissive` evidence. Original vs proposed vs removed, AlgoSec recommended objects, data validity, 7 summary cards, 8 filters, vendor and DC/DR firewall filters, standard and customized exports. |
| **Cross-Firewall Intel** | Same policy on several firewalls (by values); DC vs DR: present on both, missing on DC/DR, different ports, covered differently, unused on both |
| **Rule Optimiser** | Offline shadowed / duplicate / mergeable / unused detection on rulebase files |

### OPERATIONS
| Page | Purpose |
|---|---|
| **RFC Intelligence** | Verifies RFC port sheets against the current policy (snapshots or uploaded rulebases) and the change-report audit. Results per RFC, per line, per firewall, DC/DR differences and "no implementation evidence", plus a PIR report. |
| **Online Run Audit** | Pulls change reports from AlgoSec for chosen firewalls and dates, then runs **the same PIR engine** and writes the same reports. It also has missing RFC detection, Copy Missing RFCs, Copy SMAX Downloader, Fetch from SMAX, re-run without new API calls, and an RFC issues tab. |
| **Automation Center** | 10 scheduled / on-demand jobs, alerts, run history, trends, review queue |

### AUDIT (offline core — unchanged)
| Page | Purpose |
|---|---|
| **Run Audit** | Offline PIR audit: AlgoSec report folder + RFC folder + SMAX export + operator |
| **Audit Results** | Filter, inspect, override false positives, export |
| **Audit History** | Previous runs, SHA-256 chain of custody, ZIP backups |
| **Consolidator** | Merge 30 / 60 / 90 days of Daily Consolidated sheets |
| **IP Decom** | Scan all-firewall rulebases for retiring server IPs |

### SET UP
| Page | Purpose |
|---|---|
| **System Logs** | Logins, feature usage, errors and failed actions |
| **Settings** | Policy controls, firewall patterns, login, built-in self-test |

**General GUI:**
- dark sidebar with a scrollable menu
- Ctrl+K command palette and F1 shortcuts
- toasts and a status bar
- sortable, filterable tables
- progress bars and background processing
- DPI scaling

---

## 5. Offline audit & PIR policy engine (frozen core)

**Inputs:**
- an AlgoSec Changes Summary report folder (`.xlsx` / `.xlsm`; `.xls` is converted)
- an RFC port sheets folder
- an optional SMAX export
- the operator ID

**How a rule is judged:**
- The RFC number(s) are taken from the rule name, or from the description as a fallback.
- The rule is then checked against the RFC port sheet lines: source, destination, ports, direction and protocol, using set mathematics on IPs and ports.

**Verdicts:**

| Verdict | When |
|---|---|
| **YES** | The change is fully covered by the RFC |
| **NO** | A deviation was found |
| **REVIEW** | Manual check needed (for example a missing sheet, a deny rule, an assumed protocol) |
| **N/A** | Not applicable |

The overall run status is PASS, INCOMPLETE or ATTENTION REQUIRED.

**Accuracy features added in the first session:**
- structured root-cause classification
- cross-product rules
- multi-RFC union fallback
- deny-rule deviation review
- assumed-protocol review
- merged-rule handling

These are configurable in Settings.

**Outputs:**
- Daily Consolidated workbook
- RFC Audit Report workbook
- HTML report
- audit history with chain of custody

**SMAX support:**
- missing RFC detection
- copy the missing list
- a browser downloader script
- a direct fetch through `smax_fetch.py`

**Changes made to the offline core since the AlgoSec work began.** All three are report-loading fixes; none touches the verdict logic.
1. `.xls` change reports are now read instead of skipped.
2. Several daily reports from the same firewall are kept, instead of day 2 onwards being dropped as an HA mirror.
3. Several reports from one firewall with no tab pattern share one tab.

The Run Audit page code itself has been verified byte-identical to the version before Phase 1.

---

## 6. AlgoSec integration

**Session handling:**
- Login is `/fa/server/connection/login`, giving a session cookie for `/afa/api/v1` and a session parameter for `/fa/server`.
- There is one shared session for all pages.
- The tool re-logs in only on HTTP 401 or a session-related 403.
- Logout happens on disconnect.

**Endpoints used (read-only), as documented for ASMS A33:**

| Area | Endpoint |
|---|---|
| Inventory | `GET /afa/api/v1/devices`, `allowedDevices`, `groups` (Early Availability) |
| Rules / objects / services | `GET /afa/api/v1/rules`, `GET /fa/server/network_objects/read`, `GET /afa/api/v1/network_services` |
| Usage | `POST …/ms-policy-optimizations/api/v1/rules/hit-count`, `GET …/rules/unused/{device}` |
| Optimization | `covered`, `consolidated`, `specialCase`, `tightenPermissive`, `objects/unattached`, `policy-optimization/{device}/disabledrules`, `withoutlogging`, `withoutcomment` |
| Risk | `GET /fa/server/risks/riskyRules` |
| Changes | `GET /afa/api/v1/device/exportChanges/xls` (**admin-only**), change journal |
| Search | `POST /afa/api/v1/rule/advancedsearch/full/{tree or ALL_FIREWALLS}` |
| Traffic | `POST /afa/api/v1/query`, `POST /afa/api/v1/query/routing` |
| Reports | `findAllReports`, PDF export of report pages, covered CSV |

**Limits and fallbacks:**
- Alternative paths are tried only where the API guide documents them.
- An unsupported category is reported as **"Not available"**; it is not hidden and not treated as 0.
- **🩺 Probe API** (AlgoSec Live) records which endpoints work on the installed server.
- Changes can come from AlgoSec's official report, which is admin-only, or from comparing stored snapshots, which works for any user on days that were synced.

---

## 7. Feature delivery history

| Stage | Delivered |
|---|---|
| PIR engine upgrade | More accurate PIR = YES; structured root causes; configurable policy |
| GUI redesign | Enterprise look, Rule Inspector, root-cause column, command palette, shortcuts |
| AlgoSec integration | Live connection, daily review, changes by date and firewall, optimization, IP search, tightening |
| Optimization & Tightening workflows | Two pages, standard + customized Excel, review / approval, audit trail |
| **Phase 1** | Global Firewall Search, Firewall Intelligence Center |
| **Phase 2** | Advanced AlgoSec Analysis (risk, duplicate, shadowed, ANY, disabled/unused, unused objects, change history) |
| **Phase 3** | Traffic Flow Analyzer, RFC Intelligence & change verification, Cross-Firewall / DC-DR comparison |
| **Phase 4** | Automation Center: scheduler, 10 jobs, alerts, reminders, trends, review queue |
| Online Run Audit | Live change pull + the same PIR engine, plus missing-RFC tools |
| Intelligence Policy Tuner | Upgraded Rule Tightening page and 4-sheet customized report |

---

## 8. Automation Center (Phase 4)

| Job | Data | Default |
|---|---|---|
| Daily policy sync & change extraction | AlgoSec | Off, daily 06:30 |
| Daily zero-hit rule analysis | Stored snapshots | Off, daily 07:00 |
| Firewall policy change comparison | Stored snapshots | Off, daily 07:05 |
| Daily risky-rule report | Stored + last optimization | Off, daily 07:10 |
| Weekly firewall optimization | AlgoSec | Off, Monday 07:30 |
| New optimization opportunities | Stored | Off, Monday 08:00 |
| Weekly DC/DR rule consistency | Stored | Off, Monday 08:15 |
| RFC implementation verification | Stored + RFC folder | Off, daily 08:30 |
| Pending review reminders (7-day SLA) | Review store | **On**, daily 09:00 |
| Stale analysis / data alerts | Stored | **On**, every 6 h |

**Per job:**
- enable / disable, firewall selection, schedule (daily, weekly, interval or manual) and options
- run now and retry failed
- last and next run shown
- an Excel report for every run

**Alerts:**
- de-duplicated
- acknowledgement requires a name
- cleared automatically when the condition goes away

**Trends** come from the run history; gaps mean no data, never zero.

**Safeguards:**
- The scheduler runs inside PolicyPulse and only while it is open. A missed run catches up once.
- AlgoSec jobs wait for a connection, because the password is never stored.
- Scheduled AlgoSec jobs run at least 60 minutes apart, at most 6 times per day, with intervals of at least 4 h.
- Failed jobs retry after 15, 30 and 60 minutes, then raise a High alert.

---

## 9. Reports & exports

| Feature | Exports |
|---|---|
| Run Audit / Online Run Audit | Daily Consolidated, RFC Audit Report, HTML, changes index |
| Global Search / Intelligence | Search results; dashboard drill-down workbooks |
| Advanced Analysis | Findings by category + change history |
| Traffic Flow Analyzer | Query, explanation, devices & rules, NAT & path, raw AlgoSec response |
| RFC Intelligence | Summary, RFC-wise, line verification, firewall-wise, DC-DR differences, no evidence |
| Cross-Firewall Intel | Summary + one sheet per DC/DR pair |
| AlgoSec Optimization | **Standard**: AlgoSec PDF/CSV unchanged + raw API data workbook · **Custom**: findings with review columns |
| Policy Tuner | **Standard**: AlgoSec report file unchanged + `PolicyPulse_Export_of_AlgoSec_API_Data.xlsx` (clearly labelled as *not* an AlgoSec report) · **Custom**: Summary, Rule Tightening Details (19 required columns), Object Usage Evidence, Data Validity, Audit Trail |
| Automation Center | Per-run reports; run history & alerts workbook |

All workbooks have:
- enterprise formatting
- filters and frozen headers
- a generation timestamp
- the original identifiers preserved

They are checked by opening them in Microsoft Excel.

---

## 10. Testing & quality

| Test | Result |
|---|---|
| Core self-test (offline audit, Excel, history) | **PASSED** (100 checks) |
| Audit QA & Validation benchmark | **142 / 142 (100 %)** |
| AlgoSec connector self-test (against the mock server) | **PASSED** (74 checks) |
| Rule tightening / Policy Tuner | **PASSED** (41 checks) |
| Automation engine | **PASSED** (40 checks) |
| Intelligence / search | **PASSED** (36 checks) |
| Operations (traffic, RFC, DC/DR) | **PASSED** (27 checks) |
| Advanced analysis | **PASSED** (24 checks) |
| GUI end-to-end tests (mock AlgoSec, every page group) | Passed |
| Excel files opened in Microsoft Excel | Passed |

**Verification still open:**

| Item | Status |
|---|---|
| Run against the production AlgoSec server | Connection confirmed via GUI; **🩺 Probe API not yet run**; features not yet run live |
| `exportChanges` (official change report) | Admin-only on AlgoSec; needs the admin flag on the API user, otherwise use snapshot comparison |
| Traffic Simulation Query availability | Depends on the installed version and permissions; to be confirmed by the probe |
| `tightenPermissive` field names | Matched to the documentation; first real run should confirm object names line up |
| FireFlow (change requests / RFC sheets from AlgoSec) | Not integrated; availability and licence not verified |
| `smax_fetch.py` | Not present in the tool folder; needed only for direct SMAX fetch |
| Older GUI tests after the Phase 4 change | Policy Tuner / Optimization re-tested; Phase 1–3 GUI tests not re-run since |

---

## 11. Known limitations

- The scheduler runs only while PolicyPulse is open. This is by design, because no stored password means no unattended AlgoSec login.
- Global advanced search on AlgoSec returns at most 5,000 results per query, with no paging; the tool flags when the cap is reached.
- The Traffic Flow Analyzer shows only what AlgoSec returns; PolicyPulse does not simulate traffic itself.
- DC/DR pairing relies on tab mappings or group / name conventions (DC_x / DR_x).
- Zones are not compared across devices in the cross-firewall comparison.
- Per-object usage exists only for rules in AlgoSec's permissive-rules analysis. Other rules get rule-level results, or you can supply your own usage CSV import.

---

## 12. Recommended next steps

1. **Run 🩺 Probe API** on AlgoSec Live against the production server and review which endpoints are available.
2. **Pilot on 2–3 approved firewalls:**
   - Daily review sync
   - Policy Tuner
   - Online Run Audit, with snapshot comparison if `exportChanges` is not allowed
3. **Compare an Online Run Audit with an offline Run Audit** for the same day and firewalls; the verdicts should match.
4. **Enable automation jobs gradually:** sync first, then zero-hit, changes and stale, then weekly optimization and DC/DR.
5. **Add `smax_fetch.py`** to the tool folder if direct SMAX download is wanted.
6. **Decide** whether to keep the three offline report-loading fixes, and whether to keep the review buttons on the Policy Tuner page.

---

## 13. Quick start

1. Start: `python fwaudit_233.py` (GUI). CLI commands include `run`, `selftest` and `qa`.
2. **Offline audit:** Run Audit → choose the AlgoSec report folder, RFC folder and SMAX export → Run.
3. **Online:** AlgoSec Live → enter the user and password → Connect, then use any AlgoSec, Optimization or Operations page.
4. **Daily routine:**
   - Daily review (or the sync job)
   - Firewall Intelligence
   - Online Run Audit
   - Policy Tuner / Optimization as needed
   - Export reports
5. **Health check:** Settings → Run Built-in Self-Test.
