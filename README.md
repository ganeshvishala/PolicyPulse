# PolicyPulse: firewall change audit

PolicyPulse checks every firewall rule change in the AlgoSec *Changes Summary* reports against the approved RFC port sheets. For each rule it gives one verdict:

* **PIR ISSUE = NO**: the change was implemented as approved.
* **YES**: the rule opens something that was not approved.
* **REVIEW**: the tool could not verify the rule.

Every verdict comes with a step-by-step explanation and the evidence behind it.

* **One file: `policypulse.py`.** It holds the audit engine, the app, the team server and the command line.
* **Pure Python 3.8+ standard library.** No pip installs and no internet access.
* **The audit engine never touches the network.** Only the server part at the bottom of the file opens a port, and the selftest checks this.

| Dashboard | Review: list + detail side by side |
|---|---|
| ![](docs/screenshots/09_dashboard.png) | ![](docs/screenshots/04_split_detail.png) |
| **Command palette (Ctrl+K)** | **Maker-checker approvals (dark theme)** |
| ![](docs/screenshots/06_command_palette.png) | ![](docs/screenshots/08_overrides_pending_dark.png) |

## Download (always the latest tested build)

Every push runs the tests on Windows and Linux (Python 3.8 and 3.12). If they pass, the build goes to the **[latest release page](../../releases/tag/latest)**:

* **PolicyPulse-&lt;version&gt;-&lt;commit&gt;.zip**: `policypulse.py` plus double-click start files. Needs Python 3.8+.
  * `1_PolicyPulse.bat`: offline app
  * `2_Classic_window.bat`: classic Tk window
  * `3_Selftest.bat`
  * `4_Team_server.bat`
* **PolicyPulse-windows-exe-&lt;commit&gt;.zip**: `PolicyPulse.exe`. No Python needed. Double-click it for the offline app.

`VERSION.txt` inside the ZIP shows the commit, the build date and the SHA-256 of every file.

## Commands

```bash
python policypulse.py
```

```bash
python policypulse.py selftest
```

```bash
python policypulse.py run --algosec ALGOSEC_DIR --rfc RFC_DIR --out OUT_DIR
```

```bash
python policypulse.py classic
```

```bash
python policypulse.py web --host 0.0.0.0 --port 8443 --cert server.pem --key server.key
```

```bash
python policypulse.py adduser priya --role reviewer
```

These commands, in order:
1. **Offline app** (the default). Opens PolicyPulse in an Edge or Chrome app window. It runs on 127.0.0.1 only, with no login. Data is kept in `policypulse_data/` next to the file.
2. **Built-in check.** It must print `SELFTEST PASSED`.
3. **Command-line audit**, for schedulers. Add `--json FILE` for every verdict with its evidence, and `--fail-on-issues` for exit code 3 when there's a final PIR ISSUE = YES.
4. **Classic desktop window** (Tkinter).
5. **Team server on the intranet** (HTTPS). On the first start it asks you to create an admin account.
6. **Add a team user.** Roles: viewer < analyst < reviewer < admin.

## Offline app vs team server

| | Offline app (`python policypulse.py`) | Team server (`policypulse.py web`) |
|---|---|---|
| Who | One analyst on their own PC | The whole team, in a browser |
| Network | 127.0.0.1 only, one-time launch link, no login | Intranet, HTTPS, user accounts, sign-in lockout |
| Audit, explanations, evidence, RFC read check | ✔ | ✔ |
| False-positive overrides | ✔ saved directly, recorded with your name ("single-user") | ✔ **maker-checker**: a second reviewer must approve |
| QA sample and measured accuracy | ✔ | ✔ shared across the team |
| Final report and evidence pack (SHA-256) | ✔ | ✔ |
| History, trends, comparison with the previous run | ✔ on this PC | ✔ shared |
| Audit trail | ✔ | ✔ with user and IP |
| Roles (viewer / analyst / reviewer / admin) | – | ✔ |
| Good for | Daily audit by one person, laptops, no server available | Formal sign-off, auditors, several analysts |

Possible next steps for the team server: scheduled daily runs from a share, email or Teams summary, SMAX API instead of the export, and AD/LDAP sign-in.

## The interface

* **Dashboard**
  * greeting and latest-run status;
  * KPI cards with the change against the previous run (▲▼) and trend lines;
  * a verdict donut and verdicts per run;
  * a breakdown by firewall;
  * a **Needs attention** list (highest risk first);
  * the confidence mix and false-positive causes.
* **Review**
  * the rule list and the full detail side by side on wide screens, or a drawer on narrow screens;
  * the detail shows the tool verdict → final verdict, the confidence, a **step-by-step "why"**, and the RFC evidence lines (green = overlaps, red = no overlap);
  * the override form and QA buttons sit in the same panel.
* **Keyboard**
  * `Ctrl+K`: search pages, runs and rules;
  * `/`: filter the list;
  * `j` / `k`: next / previous rule;
  * `Esc`: close.
* **Display**
  * light and dark themes and a compact-rows option, all remembered;
  * a collapsible sidebar;
  * works on a phone.
* **Mode badge** in the sidebar: *Offline · this PC* or *Team server*, so the user always knows where the data is.

## RFC sheets with merged cells and unusual layouts

* Header cells merged across columns or rows are detected. Examples: "Source" spanning five columns, or "Sr. No." spanning two rows.
* Header synonyms are accepted: *Source Details, Src, Destination Details, Dest, Target, IP Address, Port No., Protocol …*
* Headers can be one row, or a group header with one or two sub-header rows.
* **Every visible sheet** with a port table is read. Sheets named like *Sample / Instructions / Guideline / Read me* are skipped. To read only the first sheet, set `"read_all_sheets": false`.
* If the Sr. No. column is blank or missing, rows are numbered automatically.
* IPv6 addresses are flagged as "not checked".
* **Manual templates** cover layouts the detection can't read. Add them to `fwaudit_config.json`:

```json
{"rfc": {"templates": [
  {"name": "OldForm", "file_regex": "", "sheet": "Port",
   "header_row": 5, "data_start": 6,
   "columns": {"sr": "A", "src_ip": "C", "dst_ip": "G", "port": "J",
               "ptype": "K", "src_owner": "D", "dst_owner": "H"}}]}}
```

* The **RFC read check** tab lists the sheets read, the layout found, the line count and each warning for every RFC.

## False positives: overrides and the final report

* Choose the final PIR ISSUE, a reason and the evidence. An expiry date is optional.
* Overrides are keyed to a **fingerprint of the rule content**:
  * tomorrow's identical rule is cleared automatically;
  * if the rule changes, the override stops applying.
* **Re-run final report** produces a workbook with both the **Tool verdict** and the **Final verdict**. It also adds Confidence, Override reason and Approved-by columns, plus a **Reviewer Overrides** sheet.

## Trust: is the tool right?

* **Confidence** for every verdict (High / Medium / Low), with the reason.
* **Explanation, step by step**, and the **evidence view** for every rule.
* **QA sample**: a random share (5% by default) of the "implemented" rules for a human to re-check. The dashboard shows the measured accuracy.
* **Evidence pack**: one ZIP with the reports, verdicts, explanations, run log, QA checks, overrides, audit trail and SHA-256 checksums.

## Tests

```bash
python policypulse.py selftest
```

```bash
python tests/test_web.py
```

The selftest covers the engine, the RFC reader cases, overrides, confidence and the no-network rule. `tests/test_web.py` is an end-to-end check of the server API, covering:
* roles, upload, run and re-run;
* maker-checker and QA;
* the evidence pack;
* CSRF, path traversal and sign-in lockout;
* offline app mode (the launch link, single-user overrides).
