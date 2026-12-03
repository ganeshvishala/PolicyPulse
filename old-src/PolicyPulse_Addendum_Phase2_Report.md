# PolicyPulse – Addendum Phase 2: AlgoSec Health Checkup + CRQ-named sheets (02-Dec-2026, update 15)

**Status:** implemented and tested offline. Real Bank data: **NOT TESTED – REQUIRES BANK NETWORK ACCESS**.

**Your decisions applied:**
- CRQ rules are matched to port sheets **named by the CRQ number**.
- Health data comes from **imported CLI output** (no SSH).
- SSH_1-style names keep identification with Medium confidence.
- Bare RFC numbers stay at Medium.
- The checklist's server IP is kept exactly as written.

## 1. CRQ-named port sheets (completes Phase 1)

- **Sheet files:** a sheet saved as `CRQ000000008837.xlsx` (also `CRQ_…`, `CRQ-…`, or inside a CRQ-named folder) is read like an RFC sheet and keyed `CRQ000000008837`.
- **Matching:** a rule with **no RFC number** but a CRQ (`CRQ000000008837_1`, `*CRQ000000008837-2*`, …) is compared with that sheet. If the name has both, the RFC sheet is used, as before; the CRQ is still shown.
- **Missing sheet:** REVIEW, with "missing CRQ000000008837". It is never matched to another sheet.
- **Labels:** every report, the WHY, the Manual Review screens and the Ops RFC check print the key correctly ("CRQ000000008837", never "RFCCRQ…"), through one shared helper `ref_label()`.
- **Setting:** `rfc.match_crq_sheets` (default on).
- **Tests:**
  - a CRQ sheet approves → NO;
  - a port that is not on the CRQ sheet → **YES** (genuine);
  - CRQ + RFC in one name → the RFC sheet is used;
  - no sheet → REVIEW.

## 2. AlgoSec Health Checkup (new module `fwaudit_health.py`, new page under ALGOSEC)

### Data sources (nothing is invented, nothing is executed on AlgoSec)

| Source | Fills |
|---|---|
| **Import CLI / UI output** (paste or load a .txt) | Service status: name + status columns, `httpd (pid …) is running…`, `name: status`, systemd `Active:` blocks. Server facts (the checklist's field names). The device table (Name, Host, Device Type, Analysis, Monitoring, Log Collection, Remarks). A **preview** counts what was recognised and lists the lines it did not understand before anything is saved. |
| **Import checklist workbook** (the team's 3-sheet format) | Sheet1 server facts, expiries, issue counts, 33 services + Backup. Sheet2 device table. Sheet3 issues & RCA, added to the issue register without duplicates. Values are taken exactly as written. Dates are read whether they are real dates, Excel numbers or text ("25th Jun 2025"). |
| AlgoSec firewall inventory (already read over the API) | The firewall list, host and type. **Analysis only** is derived from the age of the last completed AlgoSec analysis (≤ 26 h GREEN, ≤ 72 h YELLOW, older RED), always labelled "derived from AlgoSec API". |
| Issue register | Issues and vendor cases entered or imported by people. Status: Resolved (has a resolved date) / Pending vendor (case / TAC / INC number, not resolved) / Open. Severity only where the text states it ("Severity is critical"). RCA text is never generated. |

### Status rules

- **GREEN / YELLOW / RED** only from a recognised status word, or from the derived Analysis age.
  - RED words win over YELLOW over GREEN, so "not running" and "inactive (dead)" are RED.
  - Anything empty, unknown or unrecognised is **GREY – Unknown / manual check required**. Unknown is never GREEN.
- A firewall's **Overall** status is the worst of its three parts. A GREY part keeps it from showing as healthy.
- **Freshness:** an import older than **24 h** is **history**. Its values show as GREY "last recorded … not current", so yesterday's checklist "OK" is never today's status.
- **Each part comes from the newest import that contains it.** For example, a checklist without device rows does not wipe the device statuses of an earlier CLI import. Each part shows its own time.
- **Checklist services** missing from an import are GREY "MANUAL CHECK REQUIRED". Extra services found in the output are kept.
- **Server checks:**
  - licence / user / password expiry: ≤ 30 days YELLOW, expired RED;
  - newer hotfix available → YELLOW;
  - issue counts > 0 → RED;
  - licence fully used (e.g. 17 of 17) → YELLOW (informational);
  - Server IP and Host Name are shown exactly as recorded.

### Page

- **Tiles:**
  - firewalls: total onboarded, healthy, with Analysis / Monitoring / Log-Collection issues, unknown;
  - server and services: overall server health, services healthy, failed / unknown;
  - issues: open vendor issues, resolved.
- **Status line:** the health-data freshness line.
- **Tabs:**
  - **Firewall Health**: table plus a detail line per firewall with the source and evidence of each status;
  - **Server & Services**;
  - **Issues & RCA**: add / edit issue;
  - **History**: every import.
- Status labels are always written as text as well as shown in colour.

### Excel export (bank submission)

**Sheets:** Executive Summary · Firewall Health Status · AlgoSec Server Health · AlgoSec Services Status · Open Issues and RCA · Historical Health Check.

- It keeps the checklist's terms: Name, Host, Device Type, Analysis, Monitoring, Log Collection, Remarks - Action Taken, Issue description, SMAX-SR & algosec-TAC No, Issue from / resolved date, Details & RCA.
- It adds: Overall Status, Last Checked, Error Details, Data Source, Check Result; and for issues, Current Issue Status, Affected Firewall, Severity, Owner, Last Updated, Action Required.
- Coloured status cells with labels, filters, frozen headers and widths.
- A **preview** of the summary comes before saving.

## 3. Test results

- **`fwaudit_health.py selftest`: 20 of 20 pass.**
  - Status words, including unknown → GREY.
  - CLI parsing: 4 service formats, server facts, device table, not-understood lines listed.
  - Analysis / Monitoring / Log Collection GREEN and RED; overall worst; unknown → GREY.
  - Inventory firewall not imported → GREY, plus derived Analysis.
  - Missing services → GREY; failed service → RED.
  - Licence expiry warning / expired; hotfix; issue counts.
  - Stale import → GREY not current.
  - Checklist workbook: server, expiries, 34 services, issues with Resolved / Pending vendor / Open, stated severity only.
  - No duplicate issues; earlier-day checklist → not current; merge of parts.
  - Excel: 6 sheets, columns, no guessed status.
- **Health GUI test: 11 of 11 pass.** Page in the sidebar, "no health check yet", import preview, firewall and services tables, detail line, checklist import (issues, history), no wipe of device statuses, export with preview, no network.
- **Your real checklist (02-12-2026), imported read-only:**
  - all 14 server fields, 34 services (all OK) and 15 issues (10 resolved, 4 pending vendor, 1 open; 2 stated Critical);
  - every date read;
  - server shown YELLOW (newer hotfix A33.20.180.50 available; licence 17 of 17 fully used);
  - Sheet2 has no device rows, so firewall statuses need a CLI import (or derived Analysis from the inventory).
- **CRQ:** 4 new PIR checks (see §1). Core self-test and QA 142/142 unchanged.
- **Full regression:** see the package README status line.

## 4. Limitations

- **CLI formats:** the parser follows common formats (column lists, SysV `is running`, systemd `Active:`, `key: value`, delimited tables), because no sample of the Bank's exact CLI screen was available. Lines it does not understand are listed in the preview and never counted as OK. **A masked sample of the real output would let the parser be checked against it.**
- **Monitoring and Log Collection:** these come only from imported output. The AlgoSec API data seen so far has no such status.
- **No scheduling:** scheduled health checks are not added, because the import is a manual step by design. Derived Analysis refreshes whenever the inventory is synchronised.
- **Frozen Run Audit page:** its "copy missing RFC sheets" button still writes "RFC" in front of every key, because that page is kept unchanged. A missing **CRQ** sheet is therefore copied as "RFCCRQ…" there. Everywhere else it shows correctly.
