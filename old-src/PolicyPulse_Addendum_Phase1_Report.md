# PolicyPulse – Addendum Phase 1: Shared Normalization for the PIR Engine (02-Dec-2026, update 14)

**Scope:** Phase 1 of the approved plan in `PolicyPulse_Addendum_RCA_and_Architecture.md`.
**Status:** implemented and tested offline. Real Bank data: **NOT TESTED – REQUIRES BANK NETWORK ACCESS**.

**Defaults used while your answers are pending** (each is one setting to change later):
- CRQ-only rules are identified but stay REVIEW (no CRQ-to-RFC source yet).
- Service names keep the update-10 identification, labelled MEDIUM.
- A bare 9-digit number still counts as an RFC candidate, flagged MEDIUM.

## 1. What changed

**File modified:** `fwaudit_233.py` (PIR engine) only.

**Deviation from the plan:** the shared functions live **in the core** rather than in a new `fwaudit_norm.py`. That way the PIR engine never depends on an optional companion file. Offline and Online Run Audit both call `run_audit` → `build_rule`, so both use exactly the same functions.

| Area | Change |
|---|---|
| **Rule-name references** | `identify_references(name)`: RFC + 9 digits and CRQ + 12 digits, boundary-aware. Separators `_ - space * . : #`; copy suffixes `_1`, `-2`, `' - 1'` are kept as suffixes. Every reference carries type, number, normalized value, suffix, HIGH/MEDIUM confidence and evidence. Longer or shorter digit runs and letters glued before the prefix never match. Two different RFCs (or CRQs) give **AMBIGUOUS – manual validation** in the WHY. The RFC numbers used for matching (`rule.chain`) are unchanged, so existing results are identical. |
| CRQ-only rules | Stay REVIEW. The detail and WHY now name the CRQ and state that no CRQ-to-RFC mapping source is configured. |
| Bare 9-digit number (no "RFC") | Still used as before, but flagged **MEDIUM confidence** ("RFC number without the RFC prefix"). |
| **Address objects** | `address_name_hint(name)` recognises the naming conventions: H_ / h_ / H- / 'H - ' (host), R_ / R- / '… to …' (range), N_…_24 (network). The hint is **evidence only**; the address always comes from a **definition**. |
| Address catalog | The verified catalog (update 9, until now services only) also holds **address objects**: the firewall's AlgoSec object definitions from the sync snapshots (per firewall first), `NAME:` + address pairs learned from change reports, and entries an engineer marked VERIFIED in `service_objects.json`. A name-only object in a report is resolved from it, with the source shown. |
| Name vs definition | If they agree: "name convention agrees". If they **disagree**: the **definition is used**, a note appears in the WHY and confidence drops to Medium. |
| Invalid IPv4 | `172.15.45,30-…` is detected and **never converted**. The object stays UNRESOLVED ("INVALID IPv4 text … manual validation"), unless an AlgoSec definition for that object exists (then the definition is used and the invalid report text is noted). |
| Unresolved objects | Each now carries its reason in the WHY (no definition, name suggests X but not proven, invalid IPv4, conflicting definitions). Never a match. |
| **RFC port lists** | **Bug fixed:** `UDP80,161,162` with a blank Port Type was read as udp/80 + **tcp**/161-162, which caused false PIR findings. The protocol now carries through **one unambiguous list**: all prefixed items name the same protocol, and the Port Type column does not contradict it. Mixed protocols mean no carry. If the Port Type column contradicts the list, the column is used for bare ports and an "ambiguous" note appears. A fully typed list is no longer "protocol assumed", so a real TCP-vs-UDP difference is a clear YES. |
| **AlgoSec service items** | `TCP/22,443` and `UDP/80,161,162` written as **one** item were UNRESOLVED; they are now expanded per port, with the protocol carried (mixed protocols are not expanded). |
| **WHY evidence** | New steps, shown only when the check actually ran: *Rule name references (RFC / CRQ)*, *Address objects resolved* (object = address, source), *Object name vs definition*, *Service list normalized*, *RFC port list normalized*; plus unresolved reasons in *Addresses readable*. |

## 2. Test results

**Core self-test: all checks pass, including 25 new phase-1 checks.**

| Group | Checks |
|---|---|
| Rule names | All 17 addendum variants (CRQ and RFC) → exactly one HIGH reference each; suffixes recognised; CRQ + RFC in one name → both; 10/8-digit RFC, 13/11-digit CRQ, glued letters → no match; two RFCs → AMBIGUOUS; bare 9 digits → MEDIUM |
| Addresses | 7 host + 7 range spellings recognised; comma IP detected, not converted; non-conforming names give no hint; name-only → UNRESOLVED with reason; agreement / disagreement / invalid value handled |
| Services | 10 TCP/UDP list spellings normalize; UDP80,161,162 fixed; mixed protocols / contradicting Port Type handled; TCP/22 ≠ UDP/22; one-item lists TCP/22,443 and UDP/80,161,162 expanded |
| **PIR integration** (real `run_audit`, AlgoSec snapshot as the catalog) | H_ name-only object resolved from the AlgoSec definition → NO · **genuine:** name H_10.1.1.10 but defined 10.1.1.77 → YES · name without definition → REVIEW · comma IP → REVIEW · **false-positive fix:** `UDP514,161` approves udp/161 → NO (was YES) · **genuine:** udp/162 → YES; tcp/514 vs RFC UDP 514 → YES · `TCP/443,8443` item → NO (was REVIEW) · CRQ-only → REVIEW with CRQ shown · `RFC_…-2` + range object → NO |

Other results:
- QA benchmark 142/142, unchanged.
- Full regression: see the package README status line.
- No test was weakened.

## 3. Not in this phase

- **CRQ ↔ RFC matching:** needs your mapping source (Q1).
- **Health Checkup:** Phase 2; needs Q2 and a masked CLI sample.
- **Sync columns and report, large-rulebase benchmarks, Policy Tuner sync gate:** Phase 3.
- **Nested address groups:** resolved only as far as AlgoSec's object definitions list member addresses. A member that is itself an unresolved name keeps the object unresolved; nothing is guessed.
