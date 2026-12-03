# PolicyPulse ITSM module

AlgoSec firewall rules matched against their BMC Helix (CRQ) and SMAX (RFC)
tickets: who owns each rule, whether the approval was **permanent or
temporary**, and which temporary rules have **expired** (cleanup candidates)
or expire soon.

- **Standard library only** (Python 3.8+): no pip on the bank laptop.
- **Read-only**: nothing changes a ticket or a firewall. Draft e-mails are
  written to files and never sent.
- Run every command from this `itsm` folder.

## Commands

### Download ticket sheets (successor of `smax_fetch.py`)

Try it without any portal (SIMULATED data):

```bash
python -m policypulse.fetch --portal smax --rfc 253454567 253454569 --mock
```

Live:

```bash
python -m policypulse.fetch --portal smax --rfc-file missing_rfcs.txt --out "RFC Port Sheets" --ca-bundle bank-ca.pem
```

```bash
python -m policypulse.fetch --portal bmc --ticket CRQ000000008837 CRQ8838 --details
```

- SMAX ids are exactly 9 digits. Digits inside CRQ numbers and 10+ digit
  numbers are never used.
- One Excel file per ticket is saved as `<TICKET>.xlsx`; several as
  `<TICKET>_1.xlsx`, `<TICKET>_2.xlsx` ... (same rule for BMC and SMAX).
  `.xlsm` / `.xls` keep their real type. Existing files are never overwritten.
- `--details` also writes `output/ticket_details.xlsx` and `output/cache.json`.
- `--out` is the sheets folder (as in `smax_fetch.py`); `audit.csv` and
  `cache.json` go to `output/` (config `output_dir`).
- Exit codes: 0 all done, 1 bad input, 2 login failed, 3 some tickets failed.

**Desktop app compatibility.** `smax_fetch.py` in this folder is a drop-in
replacement for your old script with the same command line
(`--base-url --tenant --user --out --stdin-pw --rfc/--rfc-file`), so the
desktop app's "Fetch missing RFCs" button keeps working. Put it next to
`policypulse.py` with this `itsm` folder beside it (or keep it inside
`itsm`). Differences from the old script: TLS is verified (add
`--ca-bundle`, or the bank CA to `http.ca_bundle` in the config;
`--insecure` still exists but warns loudly), a ticket that partly fails
returns code 3 (the app shows "finished with warnings"), and downloads are
checked before they are kept.

### Consolidated report

```bash
python -m policypulse.report --algosec export.xlsx --tickets list.txt --fetch-missing --days 30
```

| Option | Meaning |
|---|---|
| `--algosec FILE` | AlgoSec AFA policy export (CSV, XLSX, or HTML saved as .xls) |
| `--tickets FILE` | ticket numbers to include (CRQ…, RFC…, or bare 9-digit RFC ids) |
| `--fetch-missing` | fetch details + sheets for tickets not cached in the last 24 h (CRQ→BMC, RFC→SMAX), one login per portal, `workers` in parallel |
| `--refresh` | with `--fetch-missing`: ignore the cache age |
| `--days N` | "expiring soon" window (default 30) |
| `--drafts` | per-owner DRAFT e-mails for expired rules in `output/drafts/` (never sent) |
| `--mock` | SIMULATED portals, no network; output goes to `output_SIMULATED/` |
| `--ca-bundle PEM` | the bank's CA file for TLS verification |
| `--insecure` | **not recommended** – turns TLS checks off, with a loud warning |
| `--stdin-pw` | read passwords from stdin: one line for each portal that needs a login, BMC first |

Without `--fetch-missing` nothing touches the network: details come from
`output/cache.json` and expiry from local sheets.

Output `output/policypulse_ticket_report.xlsx`:

| Sheet | Content |
|---|---|
| Ticket_Summary | one row per ticket: owner, status, expiry type/date/source, days to expiry, rule count, rule names, devices, notes |
| Rule_Mapping | every rule: suffix, ticket(s), match source (NAME/COMMENT/NONE), tickets seen only in the comment |
| Expired_Temporary | TEMPORARY rules past their date – cleanup candidates. `all_rule_tickets_expired` = NO for merged rules where another ticket is still valid |
| Expiring_30d | TEMPORARY rules expiring within N days |
| No_Ticket_Rules | rules with no ticket reference (audit gap) |
| Ticket_Not_In_AlgoSec | tickets from `--tickets` with no matching rule |
| Run_Info | mode (LIVE/SIMULATED), inputs, counts, notes |

Also `output/ticket_details.xlsx` (all ticket metadata incl. raw fields).

## How things are decided

**Rule name → ticket.** `(?<![A-Z0-9])(CRQ|RFC)\s*0*?(\d+)(?!\d)`,
case-insensitive. The whole digit run is the ticket; text after `_ - . space`
is a suffix (`_1`, `-2`, `_A`, `_web`). CRQ is padded to 12 digits
(`CRQ8837` → `CRQ000000008837`); RFC digits are kept as written, so a typo
like `RFC2534545671` stays a 10-digit RFC (flagged "not 9 digits", never cut
to `RFC253454567`). All tickets in a merged name are returned. Rule name is
searched first, then the comment.

**Expiry.** First match wins and the source is recorded:

1. **FIELD** – the configured ticket field(s) (`fields.expiry_type`, `fields.expiry_date`).
2. **SHEET** – a column headed validity / expiry / expire / permanent /
   temporary / valid till / end date in any sheet of `<TICKET>.xlsx`
   (or `_1`, `_2` …); the latest date wins.
3. **TEXT** – title + description: "permanent" → PERMANENT; a temporary
   keyword (temporary, till, until, up to, valid upto, for N days) followed by
   a date → TEMPORARY.
4. **NONE** → UNKNOWN.

Dates are day-first (dd-mm-yyyy, dd/mm/yyyy, dd-Mon-yyyy, yyyy-mm-dd).
Nothing is guessed: conflicting evidence (e.g. "permanent" plus an end
date, or a sheet with both permanent and dated rows) gives **UNKNOWN** with a
note, and UNKNOWN tickets never appear in the cleanup lists. Legacy binary
`.xls` sheets cannot be read with the standard library – save them as
`.xlsx`; the report notes which ones were skipped.

## Configuration

Copy `config.yaml` to `my_config.yaml` in this folder (git-ignored) and
fill in the real base URLs, SMAX tenant ID, CA bundle, usernames and the
BMC field names. `my_config.yaml` is used automatically when `--config` is
not given (also by the `smax_fetch.py` shim); `POLICYPULSE_ITSM_CONFIG`
can point to a file elsewhere. **Every line marked `VERIFY` must be checked against your
portal before a live run**, especially:

- BMC owner e-mail / owner name / requested-by fields (left empty – no
  owner is invented when they are not configured);
- BMC attachment location (`CHG:WorkLog`, `z2AF Work Log01..03`);
- SMAX related-person layout names (`OwnedByPerson.Email` …), `CreateTime`,
  any custom `*_c` expiry fields, and the logout path (empty = the session
  is dropped locally; your old `smax_fetch.py` had no logout).

## Security

- TLS verification is always on; use `--ca-bundle` with the bank's CA file.
  `--insecure` exists only as a fallback and prints a large warning.
- Passwords are never stored: keyring if installed, otherwise a prompt (or
  `--stdin-pw` for GUI integration). Session tokens are never written anywhere.
- No retry on 401/403 (no account lockout); only connection errors and
  502/503/504 are retried, a few times. Redirects to another host are refused.
- Downloads go to `.part`, are checked by magic bytes (an HTML login page
  saved as `.xlsx` is rejected) and only then renamed.
- `output/audit.csv` records every login, lookup, download and logout.
  **owner_email is personal data**: it appears only in the local report,
  `ticket_details.xlsx` and `cache.json`, and is masked (`a***@domain`) on
  the console and in `audit.csv`. Keep the `output` folder inside the bank.
- Spreadsheet cells are written as text, so a rule name like `=cmd|...` can
  never run as a formula.

## Tests

```bash
python -m unittest discover -s tests -v
```

Covers the normalizer cases (padding, suffixes, merged names, the 10-digit
RFC), expiry (field / sheet / text / conflicts / dates), both connectors over
mocked HTTP (login keys, cookie/JWT, naming, `.part` + magic bytes, 401 not
retried, 503 retried, SSO page instead of JSON, logout, audit masking), the
AlgoSec parser (CSV, XLSX, HTML .xls, continuation rows) and the full report
in mock mode (cache reuse, stale refresh, failed refresh keeps cached data).
`pytest` also runs them if it is installed.
