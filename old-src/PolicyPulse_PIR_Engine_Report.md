# PolicyPulse – PIR Engine Accuracy Enhancement (02-Dec-2026, update 9)

**Scope:** False-positive `PIR ISSUE = YES` results in Offline and Online Run Audit.
**Status:** offline development and tests complete. Results against real Bank workbooks and AlgoSec reports: **NOT TESTED – REQUIRES BANK NETWORK ACCESS**. Not production-ready; this is for pilot validation.
**Backup of the code before this work:** `_checkpoint_2026-12-02_pre_pir_engine\`.

---

## 1. Root causes found

| # | Symptom (screenshot case) | Root cause |
|---|---|---|
| 1 | **B:** RFC range `172.16.58-201-172.16.58.203` → YES | A typing error in the RFC (`-` in place of `.`) was parsed as two broken tokens, so the range was lost and the AlgoSec addresses looked unapproved. |
| 2 | **D:** "RFC table not found" | The header detector expected two header rows (Source / Destination group row, then a column row). This sheet had **one** header row with two "Server IP Address" columns. Data also started at Excel row 16 with printed Sr 9, so row number and Sr number differed. |
| 3 | **E:** Source `.228` "not approved" | The sheet has *Existing IP* and *Change to* columns. Only *Existing IP* was read, so the new value approved by a Modification row was ignored. |
| 4 | **F:** `SSH_1` → tcp/1, `HTTP_1` → tcp/1 … | Service names were turned into ports by guessing (`NAME_<number>` read as port `<number>`). `ora_app_tcp_7004_43` was "passed" on a guess. |
| 5 | Address object names (`HOST-10.10.1.5`) read as IPs | The IP finder took any IP-looking text inside an object name, without the object's definition. |
| 6 | WHY gave too little detail | It did not show which RFC rows were used, Existing/Change-to choices, normalisation or where service definitions came from. |

Cases **A** and **C** were checked and found **correct before the change**. A is a genuine violation and still YES. C was already NO.

## 2. What changed (one engine for offline and online)

Online Run Audit (`fwaudit_algosec.py` and the GUI online pages) calls the same `run_audit()` in `fwaudit_233.py` as Offline Run Audit, so every fix applies to both. No second copy of the logic exists.

**File changed:** `fwaudit_233.py` only. No other module was edited for this work. The Run Audit GUI tab layout is unchanged.

| Area | Change |
|---|---|
| RFC rows | Each RFC line keeps its **Excel row** and its **printed Sr** separately (`RfcLine.sr_value`). WHY shows both, e.g. "Excel row(s) 16-23 (printed Sr 9-16)". |
| Header detection | New `_paired_layout`: one header row with two IP columns (first = source, second = destination). Port and protocol columns with blank headers are found from their values. The template layout also supports `src_change_to`, `dst_change_to` and `operation`. |
| Address text | `normalize_rfc_addr_text`: repairs `a.b.c-d-a.b.c.e` → `a.b.c.d-a.b.c.e` **only** when both ends share the first three octets and d ≤ e. Every repair is written to the WHY. Anything else is left as written. |
| Existing IP / Change to | Per row, the operation is read from a Status / Change type / Operation column, otherwise from the RFC's change kind. **Modification/New** → Change to. **Addition** → Existing IP + Change to. **Deletion** → the row never approves an added rule (it is checked only against removed rules). **Both filled, no operation** → verdict cannot be PASS: REVIEW with flag `rfc_change_unclear`. |
| IP comparison | Already interval-based (`IPSet`): CIDR, range and single IP are compared as address sets, never as strings. WHY now reports FULL / PARTIAL / NO MATCH per component. |
| Service objects | New `ServiceCatalog`. A name is resolved only from: (1) the definition in the AlgoSec report (`NAME:` + value), (2) the firewall's AlgoSec service definitions in snapshots (per firewall first, global only when every firewall agrees, conflicting definitions → unresolved), (3) entries in `service_objects.json`, learned from reports or marked VERIFIED by an engineer. Otherwise the result is **UNRESOLVED SERVICE OBJECT – MANUAL VALIDATION REQUIRED** → INSUFFICIENT DATA (REVIEW). Direct forms such as `tcp/443`, `TCP_4446`, `443/tcp` and ranges are still read. |
| Address objects | An object name without a definition is unresolved (**UNRESOLVED ADDRESS OBJECT…**), not read as an IP. |
| Destination ↔ service | Kept: ports are approved only together with **their own row's** source and destination ("Same RFC line approves src+dst+port"). There is no cross-product. |
| WHY | New steps: RFC rows extracted, requirement type, RFC address text normalised, Existing IP / Change to applied, approved value established, deletion rows, unresolved address/service messages, service definitions resolved (with source), FULL/PARTIAL/NO MATCH. The GUI detail view shows this text, since it comes from `explain_verdict`. |
| Policy flags | `infer_service_ports_from_names` and `infer_ip_from_object_names`, default **False**. With either one on, results are labelled INFERRED. |

## 2a. Service-name port identification (update 10, 02-Dec-2026, on request)

Your follow-up asked for ports to be identified from service names (SSH, SSH_1, `_ssh_`, tcp_22, tcp/22, tcp-22, -22, and Bank names such as `ora_app_tcp_7004_43`). That is now built as **one shared function**, `identify_service_from_name`, used by the AlgoSec report side and the RFC port sheet side.

**Order of trust (first hit wins):**
1. the definition in the AlgoSec report;
2. configured `named_services`;
3. verified catalog: firewall snapshot definitions, then `service_objects.json`;
4. direct forms (`tcp/443`, `TCP_4446`, `443/tcp`);
5. **identification from the name**;
6. otherwise UNRESOLVED.

**Name rules:**

| Rule | Examples | Result |
|---|---|---|
| Protocol + port written in the name | `ora_app_tcp_7004_43`, `OSA_39031_tcp_1099_2`, `Sql_access_tcp_1433_1`, `7004_tcp_app`, `udp_514_syslog` | tcp/7004, tcp/1099, tcp/1433, tcp/7004, udp/514 |
| Cisco `DM_INLINE_TCP_<n>_` prefix is a group counter, not a port | `DM_INLINE_TCP_401_tcp_7003_2` | tcp/7003 |
| Well-known service word (IANA standard port) | `SSH_1`, `SSH-1`, `ssh_22`, `app_ssh_gw`, `HTTP_1`, `SMTP_1`, `ms-rdp_2` | tcp/22, tcp/22, tcp/22, tcp/22, tcp/80, tcp/25, tcp/3389 |
| Trailing number ≤ 99, or the standard port itself, is an object copy number | `SSH_1` | tcp/22, **never tcp/1** |
| Port number only | `22` | tcp/22 (labelled "protocol not stated – TCP assumed") |
| **Ambiguous → UNRESOLVED, with the reason** | `HTTP_8080` (80 or 8080?), `OSA_39031_ssh`, `ssh_http_mix`, `app_tcp_80_udp_53`, `DM_INLINE_TCP_12` | REVIEW |
| No port information | `finnacle_cbi_app` | REVIEW – UNRESOLVED SERVICE OBJECT |

**How results are marked:**
- Every port read from a name is labelled `IDENTIFIED from the name: <rule>` in the WHY "Service definitions resolved" step.
- The rule's confidence becomes **MEDIUM** ("port read from service name"), so reviewers can see which verdicts rest on a name.
- A name-identified port outside the RFC (e.g. `ora_app_tcp_7005_1` against RFC tcp/7004) is still **YES**.

All 22 names in your screenshot resolve as expected. The `-` entry is an empty placeholder and is skipped.

**Strict mode:** set `policy.identify_service_ports_from_names = false` to go back to definitions-only.

## 3. Classification

- **NO = PASS:** every component fully matched, by verified data, on the same RFC line.
- **YES = FAIL:** a resolved component (address, port, protocol or line pairing) is outside the approved values.
- **REVIEW = INSUFFICIENT DATA:** a required value is unresolved, or the approved value cannot be established. Missing evidence is never treated as authorization.
- Component level: FULL / PARTIAL / NO MATCH in the WHY.

## 4. Before / after (reconstructed screenshot cases)

| Case | Before | After | Why |
|---|---|---|---|
| A – consolidated rule | YES | **YES** | Genuine: 172.16.126.59 approved only for tcp/25, opened for 443/8443 |
| B – RFC range typo | YES | **NO** | Range read as .201-.203; the repair is stated in the WHY |
| C – AlgoSec `/31` object with a 3-IP range | NO | NO | Compared by its resolved range (FULL MATCH) |
| D – single header row, Sr ≠ row | table not found | **NO** | Excel rows 16-23 / Sr 9-16 |
| E – Existing IP / Change to | source ".228 not approved" | source FULL MATCH; overall **YES** | Genuine: 20514 and 22/2022/8443 are each approved for a different destination; the rule mixes them |
| F – `SSH_1`, `SMTP_1`, `HTTP_1` | YES (tcp/1 guess) | **NO** when the RFC approves 22/25/80 (identified tcp/22, tcp/25, tcp/80; MEDIUM confidence) | Copy number `_1` is never a port |
| F – `ora_app_tcp_7004_43` | NO (guess) | NO: tcp/7004 from the AlgoSec definition, otherwise identified from the name | |
| F – `finnacle_cbi_app`, `HTTP_8080` | – | **REVIEW** with the reason | No port information / ambiguous |
| F – `SSH_1: tcp/22` in the report | REVIEW | **NO**, definition learned | |
| F – `TCP_4446`, `HTTPS_1` (configured) | NO | NO | Unchanged |

## 5. Genuine violations still caught (regression tests)

- Address outside the RFC range (B: 172.16.58.204) → YES
- Source not in any RFC row (D: 172.16.186.131) → YES
- Old Existing IP of a Modification row → YES
- Deletion row used to justify an added rule → YES
- Ports of one row given to another row's destination → YES
- UDP/443 vs RFC TCP/443, TCP/514 vs RFC UDP/514 → YES
- Consolidated rule A → YES

## 6. Tests

- **Update 10:** 8 more checks. They cover all screenshot names, ambiguous and port-less names, the RFC sheet side, strict mode, a name-identified genuine violation (tcp/7005 vs RFC tcp/7004 → YES), and SSH_1 never becoming tcp/1. The old "SSH_1 → REVIEW" PIR check now asserts tcp/22 identified and NO. The default-unresolved check still runs, now in strict mode.
- **19 new permanent checks** in the core self-test (`_pir_accuracy_tests`). They cover the A–F cases, genuine violations, typo-repair negative case, Existing/Change-to operations, deletion, uncertain → REVIEW, paired header, service catalog from snapshots, report-pair learning and persistence. Tests use a temporary catalog folder and leave nothing in the program folder.
- **Replaced tests (stricter, not weakened):** the old checks "Object names…" and "Custom named services…" asserted the guessing behaviour. They now assert the default is *unresolved*. The original assertions still run with the policy flags switched on, so the opt-in behaviour stays tested.
- Results: core self-test PASSED, QA 142/142, full regression – see the package README status line.

## 7. Limitations

1. The reconstructed D and E workbooks follow the screenshots. The real Bank files may differ (for example, hidden rows 8–15 in D). Confirm with the real files at the Bank.
2. Cases A and E remain **YES** by design: they are genuine violations according to the RFC rows shown.
3. IPv6 is not compared in the PIR core (IPv4 only, as before).
4. Address object definitions come from the AlgoSec report pairs. A snapshot-based address catalog was not added.
5. `service_objects.json` is written next to the program. An engineer can set `"status": "VERIFIED"` on entries; learned entries keep their source file name.
6. A port identified from a name is evidence from the name, not from the firewall's object definition. If an object's name and real definition differ (e.g. `ora_app_tcp_7004` actually defined as tcp/7010), only the AlgoSec definition shows it, which is why definitions win. Such verdicts carry MEDIUM confidence. REVIEW remains for ambiguous names and names without port information.
