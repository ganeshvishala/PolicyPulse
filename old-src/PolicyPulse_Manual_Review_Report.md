# PolicyPulse – Audit Results Manual Review & Final Daily Report (02-Dec-2026, update 11)

**Status:** implemented and tested offline, with simulated data and real engine runs. Not yet used with Bank data: **NOT TESTED – REQUIRES BANK NETWORK ACCESS**. This is for the pilot, not for production use.

---

## 1. What existed before (inspection)

| Question | Finding |
|---|---|
| Audit Results tab | One table of all rules: PIR ISSUE YES / NO / REVIEW, filters, Rule Inspector (WHY), Override Verdict (maker-checker), CSV/Excel export |
| How PIR deviations are stored | Verdict objects of the audit run (`ctx.verdicts`), status `YES` |
| How Pending to Review is stored | The same verdicts, status `REVIEW`. **Both categories share the same underlying records** (one verdict per rule). |
| Existing Daily Report | `write_daily`: one sheet per firewall tab in the bank's column layout (PIR ISSUE, RISKY, Asset Owner, Expiry, PIR DETAIL …) plus Summary |
| Review status | None per finding. Only overrides (`fwaudit_overrides.json`), which **replace** the verdict (the tool result is kept in `tool_status`) |

## 2. Architecture

- **New module `fwaudit_review.py`** (modular, like the other companion modules). It holds:
  - the review store;
  - the decision rules;
  - the summary and completion validation;
  - the Final Daily Report writer;
  - the review GUI;
  - its own self-test.
- **Core change (`fwaudit_233.py`)**, deliberately small:
  - the Audit Results page now has a notebook. The first tab, **All Audit Results**, is the existing view, unchanged.
  - the module adds **A – PIR ISSUE Deviations**, **B – Pending to Review** and **Final Daily Report**.
  - if the module file is missing, the results page still works and a notice tab is shown.
- **The PIR engine, `write_daily` and the override flow are not modified.**
- **Review store:**
  - file: `fwaudit_manual_reviews.json` next to the program (`…_SIMULATED.json` in offline mode); one session per report date;
  - one record per **finding = rule fingerprint** (what the rule does: tab, name, change, action, addresses, ports, RFCs). The same finding can never be two records, so there are no duplicates across categories or HA/duplicate rows;
  - each record holds the frozen **original automated result**, category, decision, final result, status, reviewer, timestamp, comment, evidence reference and the full **history**;
  - it is written atomically after every action.

## 3. Workflow

| Category | Decisions | Final PIR | Comment |
|---|---|---|---|
| A – PIR ISSUE Deviations (original YES) | Genuine PIR Issue | YES | optional |
| | False Positive | **NO** (original YES kept) | **required** (why the tool was wrong) |
| | No Change Required | YES (original unchanged) | optional |
| B – Pending to Review (original REVIEW) | PIR = YES | YES | **required** |
| | PIR = NO | NO | **required** |

**Statuses:** NOT REVIEWED → IN REVIEW (an explicit step) → REVIEWED – PIR YES / REVIEWED – PIR NO.

**Review rules:**
- Opening a finding never counts as reviewed; only a **saved** decision does.
- Every save asks for confirmation, showing Original → Decision → FINAL.
- The reviewer identity (Operator User ID) is required. When sign-in is enabled, the Admin or Analyst role is required.
- **A changed decision** keeps the previous one in the history (DECISION CHANGED), and the latest is used.
- **A re-run whose automated result changed** for a finding: the old decision is not reused (it stays in the history) and the finding must be reviewed again.

**The finding window shows:**
- the original automated PIR, the manual decision, the final PIR, the status, reviewer and time;
- Source, Destination, Service/Port, RFC, Confidence, Evidence reference (file / tab / row), Occurrences and any existing override;
- tabs: **Original Evidence (WHY)**, **RFC Details** (every RFC line, with the lines the check used marked), **Firewall Rule** (raw cells from the change report) and **Review History**.

## 4. Final Daily Report

**Completion validation** checks:
- every A and B finding has a saved decision;
- every decision agrees with its final result;
- there are no duplicates;
- the counts reconcile;
- the original results match the records.

The banner then reads either **FINAL DAILY REPORT – READY FOR EXPORT** or **FINAL DAILY REPORT – REVIEW INCOMPLETE – n outstanding item(s)**. **EXPORT FINAL DAILY REPORT** is disabled until it is READY. *Export Review Progress (draft)* is always available and is labelled REVIEW INCOMPLETE (DRAFT – NOT FOR SUBMISSION).

**Workbook `PolicyPulse_FINAL_Daily_Report_<date>.xlsx`:**
1. **Final Daily Report** (the primary submission sheet).
   - One row per unique finding, with these columns: S.No, Firewall Name, Firewall Vendor, Tab / Device Group, Rule Name, Change Type, Action, RFC Number, Source, Destination, Service/Port, Original PIR Result, Manual Review Category, Manual Review Decision, Final PIR Result, Final Classification, Review Status, Review Comments, Reviewer, Review Date, Risky Rule, Risky Ports, Asset Owner, Expiry, Confidence, Original PIR Detail, Occurrences, Evidence Reference, Finding ID.
   - Filters are on, the header row is frozen, column widths are set, and dates are shown as DD-MM-YYYY HH:MM.
2. **PIR Deviations Review**: every A finding with WHY evidence and the decision.
3. **Pending Review Details**: every B finding with the reason, evidence and decision.
4. **Review Summary**: the dashboard metrics and the completion checks.
5. **Review History**: every status change.

**Final Classification values:**
- Genuine PIR Issue
- False Positive – corrected YES to NO
- Pending Review – confirmed YES / NO
- Compliant (automated PIR NO)
- Not compared (N/A)

**Also written with a FINAL export:** `Daily_Consolidated_FINAL_<date>.xlsx`. This is the **existing Daily Report layout**, produced by the unchanged `write_daily` working on copies, with PIR ISSUE set to the final reviewed result and the manual decision added to PIR DETAIL. It keeps every column the bank team already uses.

**Summary metrics** are computed from unique records:
- total PIR deviations, reviewed, genuine, of which No Change, false positives corrected;
- total pending, reviewed, confirmed YES, confirmed NO;
- outstanding, of which IN REVIEW;
- final YES, final NO, N/A.

## 4a. Final results in every report – FINAL submission package (update 12)

Once the review is READY, **EXPORT FINAL DAILY REPORT** asks for a location. It then creates a new folder, `PolicyPulse_FINAL_Submission_<date>`. A second export goes to `_2` and so on, so a package is never overwritten.

**What goes into the folder:** every PolicyPulse report, regenerated from the **final** results by the unchanged report writers:

| File | Content |
|---|---|
| `Daily_Consolidated_FINAL_<date>.xlsx` | **Consolidated Daily Report for submission**: the existing layout (one sheet per firewall tab plus Summary). PIR ISSUE and the KPI counts are the final results; PIR DETAIL carries the manual decision. |
| `PolicyPulse_FINAL_Daily_Report_<date>.xlsx` | Final Daily Report, PIR Deviations Review, Pending Review Details, Review Summary, Review History |
| `RFC_Audit_Report_FINAL_<date>.xlsx` | Audit workbook. PIR = final; *Tool verdict (before review)* = automated; *Override reason / comment / Reviewed by* = the manual decision, comment and reviewer. RFC results and overall status are recalculated. |
| `Compliance_Audit_Report_FINAL_<date>.xlsx` / `.html` | ISO 27001 / PCI DSS / NIST mapping on the final results |
| `PolicyPulse_Summary_FINAL_<date>.html` | HTML summary on the final results |
| `Management_Report_FINAL_<date>.pdf` | Management PDF on the final results |
| `SUBMISSION_MANIFEST.txt` | Report date, generator, review status, final counts, overall status and the **SHA-256 of every file**. Any report that could not be generated is listed by name. |

**How it works:**
- The reports are built from a **copy** of the audit with the final verdicts.
- The audit in memory, its original output files and the All Audit Results view keep the automated results.
- The export is refused, and no folder is created, while any item is outstanding.

**In the app:**
- All Audit Results has a new last column, **Final PIR (Review)**. It shows the reviewed result, `PENDING` while a finding is outstanding, or the automated result where no review is needed.
- New filters: *Final YES / Final NO / Final PENDING*.
- The column refreshes after every saved decision.
- The automated **PIR ISSUE** column is unchanged.

**Tests added:**
- 8 module checks (30 in total):
  - package refused while incomplete;
  - every file generated;
  - manifest checksums match;
  - RFC Audit Report has final PIR + automated tool verdict + manual reason;
  - no REVIEW left in the final verdicts;
  - a second export does not overwrite;
  - the original audit is unchanged;
  - final value per rule row.
- 2 GUI checks (19 in total): the Final PIR column and the Final NO filter.

## 5. Test results – 14 mandatory scenarios

All 14 run against **real `run_audit` results** (RFC sheet plus AlgoSec change report), not stubbed data:
- `fwaudit_review.py selftest`: 22 checks, all passed;
- GUI test `shoot_review.py`: 17 checks, all passed. It drives Run Audit → review → export through the real windows.

| # | Scenario | Result |
|---|---|---|
| 1 | PIR deviation, genuine YES | PASS – FINAL YES, REVIEWED – PIR YES, reviewer + time |
| 2 | False positive corrected to NO | PASS – original YES kept, FINAL NO; empty reason refused (also in the GUI) |
| 3 | No correction required | PASS – stays YES, decision "No Change Required" |
| 4 | Pending confirmed YES | PASS (a deviation-only decision is refused for a pending item) |
| 5 | Pending confirmed NO | PASS |
| 6 | One item unreviewed | PASS – REVIEW INCOMPLETE – 1 outstanding |
| 7 | Reviews across sessions | PASS – decisions survive a restart; last item reviewed by another reviewer |
| 8 | Reviewer changes a decision | PASS – latest used; previous kept in history (DECISION CHANGED) |
| 9 | Duplicate findings | PASS – same rule twice = 1 record, Occurrences 2, counted once |
| 10 | Final report with everything reviewed | PASS – FINAL title, 4 required sheets in order + Review History |
| 11 | Final report blocked when items remain | PASS – error, no file written; GUI button disabled |
| 12 | Counts reconcile | PASS – genuine 2 / FP 1, pending YES 2 / NO 1, final YES 4 / NO 3, 7 unique of 8 rows |
| 13 | Export holds the latest decisions | PASS – changed decision appears in the export |
| 14 | Original automated results unchanged | PASS – verdict status and detail identical; All Audit Results tab identical after review |

Extra checks:
- the existing-layout Daily Report shows the final PIR;
- the re-run reset works;
- the draft is labelled INCOMPLETE;
- the store is persisted as JSON;
- the GUI makes no non-local network connection.

Full regression: see the package README status line.

## 6. Notes and limitations

- **Finding identity:** report date + rule fingerprint. Two rule rows with identical content in the same tab are one finding, by design (no double counting). The Final Daily Report shows them once with Occurrences = n. The existing-layout daily file still lists every row, each with the final result.
- **Relation to Override Verdict:** the existing override flow is unchanged. The manual review always starts from the **automated** result. An existing override is shown in the finding window, but it is not counted as a review decision.
- **Reviewer identity:** the Operator User ID (or the signed-in user). It is not a strong identity unless sign-in is enabled.
- **The review store is a local JSON file.** It should be backed up with the output folder. Editing it by hand would bypass the history.
