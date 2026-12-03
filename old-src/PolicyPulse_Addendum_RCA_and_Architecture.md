# PolicyPulse – Master Enhancement Addendum: Root-Cause Report & Proposed Architecture

**Date:** 02-Dec-2026
**Status:** analysis only. No code has been changed for this addendum; implementation starts after your approval.
**Inputs inspected:**
- the current code (PIR engine, connector, sync, Policy Tuner, reports);
- the addendum's examples, run through the current engine;
- `Algosec daily checklist (02-12-2026).xlsx`, all 3 sheets;
- the Bank schema findings of 30-Nov / 01-Dec.

---

## 1. Findings: what the current code does with your examples

### 1.1 Rule names (CRQ / RFC)

| Example | Today | Problem |
|---|---|---|
| `RFC565643234`, `_1`, `-1`, ` *`, `*…*`, `RFC_…`, `RFC-…` | RFC 565643234 found | none; boundaries are already enforced |
| `RFC5656432341` (10 digits), `RFC56564323` (8 digits) | nothing | correct: no partial match |
| `CRQ000000008837`, `_1`, `-1`, `*…*` | **nothing** | **CRQ is not supported at all.** These rules get "no RFC number" and become REVIEW. |
| `CRQ000000008837_RFC565643234` | RFC only | CRQ lost |
| `Allow_123456789_web` | RFC 123456789 | **any** standalone 9-digit number counts as an RFC, even without "RFC" |

**Root cause:** one regular expression, `(?<!\d)\d{9}(?!\d)`, finds RFC numbers by length only. There is no CRQ pattern, no "RFC" prefix awareness, no evidence and no confidence.

### 1.2 Address objects

| Example | Today |
|---|---|
| `172.16.5.5`, `10.1.0.0/24`, `172.15.45.30 to 172.15.45.60` | resolved |
| `H_172.16.5.5:` + `172.16.5.5` (name + definition, as in AlgoSec reports) | resolved |
| `H_172.16.5.5`, `h-172.16.5.5`, `H - 172.16.5.5`, `R_172.15.45.30-…`, `R-… to …` **with no definition** | UNRESOLVED (correct under "never guess") |
| `172.15.45,30-172.15.45.60` | UNRESOLVED, but without saying the IP is **invalid** (comma) |

**Root cause of the remaining false positives:**
- Where a report gives only the object **name**, PolicyPulse does not yet look the name up in the firewall's **AlgoSec object definitions**. Those definitions are already downloaded in the sync snapshots, but only service definitions are used today (update 9); there is no address catalog.
- The H_/R_ naming conventions are not recognised as *evidence* to cross-check against the definition.

### 1.3 Services and ports

| Example | Today | Problem |
|---|---|---|
| `TCP22,445`, `tcp22, 445`, `TCP/22, TCP/445`, `TCP_22…`, `TCP:22…` | tcp/22, 445 | correct (partly because TCP is the default) |
| RFC sheet **`UDP80,161,162`** with blank Port Type | **udp/80 + tcp/161, 162** | **BUG:** protocol not carried through the list. Wrong protocol, so a false YES. |
| AlgoSec token `TCP/22,443`, `UDP/80,161,162` | **UNRESOLVED** | lists inside one token are not split |
| `SSH`, `SSH_1`, `_ SSH _`, `HTTPS_1`, `HTTP_1`, `SMTP_1` | tcp/22, 443, 80, 25 | identified from the name (update 10), MEDIUM confidence; the AlgoSec definition wins when present |

**Note:** non-negotiable #2 in your addendum says "Never guess service ports". Update 10, which you asked for, identifies ports from names. It labels them `IDENTIFIED from the name` and lowers the confidence. **Please confirm which you want** (see §4, Q3).

### 1.4 AlgoSec Health Checkup

**Workbook structure:**

| Sheet | Contents | Notes |
|---|---|---|
| Sheet1 | Date; Server IP; Host Name; Device Setup (HA/DR); current and latest hotfix; firewall licence (17 of 17); licence expiry; user expiry (AFRAFFID); password expiry; issue counts (Analysis, Log Collection, Monitoring, Not-Placed); 33 services; Backup | Contains **"17.16.8.75"** as Server IP, although the connector targets 172.16.8.75. **Possible typo in the checklist; please check.** |
| Sheet2 | Header only: Name, Host, Device Type, Ananlysis *(sic)*, Monitoring, Log Collection, Remarks - Action Taken | no data rows |
| Sheet3 | 15 issues with SMAX/TAC numbers, from/resolved dates, RCA text | dates are partly real dates, partly free text ("25th Jun 2025") |

**Root cause of the gap:**
- The AlgoSec **REST** answers seen from the Bank (device list, rules, objects, hit counts, unused, traffic query) contain **no** Analysis / Monitoring / Log-Collection status, no service list, no hotfix/licence data.
- These come from the **AlgoSec CLI** (the `algosec_conf` / service-status screens your team uses today) or the AFA web UI. I have not seen these through the API, and per "never invent endpoints / CLI responses" I will not guess them.

**Signals the existing REST data does give, honestly labelled "derived":**
- per firewall, `lastReportTime` (last successful AFA analysis), so its age gives Analysis GREEN / YELLOW / RED;
- "failed to locate last completed report" means Analysis RED;
- hit-count and usage freshness hints at log collection. That alone can never prove GREEN; at most YELLOW "indicative".

### 1.5 Synchronization and large firewalls

- Update 13 already covers per-firewall status, retry, stale protection, the 17-firewall inventory and Sync Now / Retry Failed.
- **Missing per addendum:** the status table does not show service definitions retrieved or data completeness as separate columns.
- The rulebase is requested **unpaged** (AlgoSec's documented default). Paging is followed only if AlgoSec advertises it.
- The simulator test passes 65,000 rules in pages of 1,000, but **the Bank's paging behaviour for 22K / 40K firewalls is unverified**. If AlgoSec sends 40K rules in one answer, that answer may need minutes. This is the most likely reason for the read timeouts on the big firewalls.

### 1.6 Policy Tuner

- It already refuses verdicts from stale analysis (update 6) and per-object usage gaps.
- **Gap:** it does not check the **sync status** (PARTIAL SYNC / STALE DATA from update 13). It could analyse a firewall whose hit counts failed in the last sync.

---

## 2. Proposed architecture (integrated, no disconnected tools)

### A. Shared normalization library: `fwaudit_norm.py` (new)

One module of pure functions, used by **both Offline and Online Run Audit** through the existing core. Every function returns **(original, normalized value, evidence steps, confidence, status)**, never a bare value.

| Function | Rules |
|---|---|
| `identify_references(rule_name)` | Extracts every `RFC` + 9 digits and `CRQ` + 12 digits, boundary-aware. Separators `_ - space * .` and suffixes `_1`, `-2`, ` - 1` are recognised. Shorter or longer digit runs are never matched. Returns all candidates with evidence ("RFC prefix, 9 digits, suffix _1"). Confidence: **HIGH** = prefixed, **MEDIUM** = bare 9-digit number (today's behaviour kept, but flagged), **AMBIGUOUS** = several different RFCs/CRQs, sent to manual validation. |
| `parse_address_object(name, definition)` | Recognises the `H_ / h- / H - ` host and `R_ / R- … to …` range naming conventions. The name is **evidence only**; the address comes from the **definition** (report pair, snapshot catalog). Where name and definition agree, both are shown; where they disagree, the **definition wins** with a warning. A comma inside an octet (`172.15.45,30`) gives **INVALID – manual validation**; it is never auto-corrected, unless the AlgoSec definition proves the intended value (then corrected with an explicit warning). |
| `AddressCatalog` (like the update-9 service catalog) | Object definitions from the sync snapshots (per firewall first), learned report pairs, verified entries. Groups and nested groups are expanded with a cycle guard; an unresolved member keeps the whole object unresolved. |
| `normalize_service_list(text)` | Splits `TCP/22,443` and `UDP/80,161,162` inside one token. The protocol carries through the list **only within one unambiguous list** (fixes the `UDP80,161,162` bug). TCP/22 ≠ UDP/22 is kept. Ranges, groups and catalog definitions are supported. |
| WHY evidence | Every step is emitted as PASS / FAIL / INFO only when it was actually performed. For example: "H_ prefix recognised", "resolved from AlgoSec definition (DC_Core snapshot 02-12 07:00)", "protocol carried from 'UDP80' to 161, 162". |

**CRQ ↔ RFC correlation:**
- An RFC number in a rule matches the RFC port sheet as today.
- A **CRQ** number needs a source that links CRQ to RFC sheet(s). PolicyPulse does not have one today (see §4, Q1).
- Until then, CRQ-only rules are **identified and shown** (CRQ, evidence, confidence) and classified **REVIEW – CRQ without RFC mapping**, never matched by guessing.

### B. AlgoSec Health Checkup: `fwaudit_health.py` (new) + a new sidebar page "AlgoSec Health Checkup"

| Source | What it fills | Label |
|---|---|---|
| **1. CLI output import (recommended now).** The engineer pastes or uploads the text of the exact read-only CLI/UI screens they check today. PolicyPulse parses it: services and status, versions, licence, device Analysis / Monitoring / Log Collection. | Server health, services, per-firewall statuses | "CLI output imported <time> by <user>" |
| 2. Existing REST data (no new endpoint) | Inventory (17 firewalls), host, type, last analysis time, "no completed analysis" | "Derived from AlgoSec API" |
| 3. Optional, only if the Bank authorises it: a read-only SSH account and command list, run through Windows' own `ssh.exe` | Same as 1, automated | "Collected via read-only SSH" |
| 4. Issue register (Sheet3), imported once and maintained in PolicyPulse | Issues, SMAX/TAC, dates, RCA, plus status / affected firewall / severity / owner / last updated / action | entered by people, never generated |

**Health status rules:**
- GREEN, YELLOW and RED come only from a real source. Anything unparsed or missing is **GREY – UNKNOWN / MANUAL CHECK REQUIRED**.
- Every status cell carries its source and time.
- The previous checklist's "OK" is **history**, never today's status.
- Licence, password and user expiry generate YELLOW warnings (≤ 30 days) and RED (expired).

**GUI:**
- dashboard tiles: onboarded, healthy, Analysis / Monitoring / Log-Collection issues, server, services, open / resolved vendor issues;
- a firewall health table with a detail pane;
- services table, issue register, refresh, last-checked time;
- status labels shown **as text plus colour**.

**Excel export:** Executive Summary, Firewall Health Status, AlgoSec Server Health, AlgoSec Services Status, Open Issues and RCA, Historical Health Check. It keeps the workbook's own terms ("Remarks - Action Taken", "SMAX-SR & algosec-TAC No", …) and adds Overall Status, Last Checked, Error Details, Data Source and Check Result. A preview comes before the export.

### C. Synchronization and large firewalls (extends update 13)

- **New columns:** Services retrieved, Data completeness (rules verified / objects / services / hits), Stale.
- **New report:** a **Synchronization Status Report** Excel export for the full 17-firewall inventory.
- **Large rulebases:**
  - Use AlgoSec paging where the Bank's API proves it (the schema dump shows whether `/rules` honours paging parameters).
  - Otherwise, a single answer with a dedicated `rules_read_timeout` and streaming JSON parse to cap memory.
  - Benchmarks on simulated 22K / 40K rulebases: time and memory for sync, PIR and Policy Tuner.
  - Real Bank timings can only come from a Bank run.

### D. Policy Tuner, PIR, Audit Results, Daily Report

- **Policy Tuner:** refuses a firewall whose last sync is PARTIAL / STALE ("INSUFFICIENT DATA – sync incomplete"). It uses the resolved address/service catalogs. The recommendation logic is unchanged.
- **PIR Engine / Audit Results / Daily Report:**
  - the new reference columns (Extracted CRQ / RFC, Match Type, Confidence, Evidence);
  - the normalization evidence in the WHY.
- **Three separate bank exports:** Final Daily Report (exists), Health Check Report (new), Sync Status Report (new). Health status is never mixed into PIR verdicts.

### E. Tests (as listed in Part 10)

- unit tests for every normalization function, including negatives (unrelated / longer identifiers, comma IP, TCP vs UDP, unresolved);
- health parser tests on sample CLI text (GREEN / RED / unknown, service down, licence expiry, open / resolved issue, Excel export);
- integration tests: Offline + Online PIR, Intelligence, Tuner, Sync, Audit Results, Final Daily Report;
- large-rulebase benchmarks;
- a full regression;
- genuine-mismatch tests next to every false-positive fix.

---

## 3. Delivery plan (in order, each with its own tests and package)

| Phase | Content |
|---|---|
| 1 | Shared normalization (`fwaudit_norm.py`) + PIR integration: rule-name engine, address catalog + naming conventions, service-list fix (**fixes the UDP80,161,162 false positive**), WHY evidence |
| 2 | AlgoSec Health Checkup module + page + Excel export (CLI-import + REST-derived; SSH only if authorised) |
| 3 | Sync additions (services / completeness columns, Sync Status Report), large-rulebase handling + benchmarks, Policy Tuner sync-status gate |
| 4 | Final integration, full regression, Excel samples, limitations report |

---

## 4. Decisions needed from you before coding

1. **CRQ → RFC link:** how does a CRQ rule map to its approval sheet? Options:
   - the SMAX export;
   - a column in the RFC port sheet;
   - port sheets named by CRQ.

   Until a source is given, CRQ rules are identified but stay REVIEW.
2. **Health data source:**
   - (a) CLI output import now; or
   - (b) the Bank can provide a **read-only** CLI/SSH account and the exact commands your team runs.

   Please share one **masked** example of the CLI output you check today. That lets the parser follow the real format instead of a guessed one.
3. **Service names:**
   - keep update 10 (ports identified from names like SSH_1 when no definition exists, labelled MEDIUM); or
   - go strict, per addendum non-negotiable #2 (names without a definition = UNRESOLVED / REVIEW).
4. **Bare 9-digit numbers** without "RFC" (e.g. `Allow_123456789_web`):
   - keep them as RFC candidates (flagged MEDIUM); or
   - require the RFC prefix.
5. **Checklist Server IP "17.16.8.75":** typo for 172.16.8.75?
