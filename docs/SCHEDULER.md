# Running the PolicyPulse ITSM daily job with Windows Task Scheduler

This sets up `itsm\run_daily.bat` to run every day without anyone signed in.
The job is **read-only**: it reads tickets from BMC Helix and SMAX and writes
`itsm\output\<YYYY-MM-DD>\PolicyPulse_Daily_<YYYY-MM-DD>.xlsx`. It never changes
a ticket or a firewall.

> **Use a service account, not your personal login.** Bank policy expects
> unattended jobs to run under a dedicated service account that has read-only
> access to BMC and SMAX. Everything below - storing the password, testing it
> and the scheduled task itself - must be done **as that service account**,
> because Windows Credential Manager entries belong to one Windows account.

## 1. Before scheduling (once, signed in as the service account)

Do the setup steps in [itsm/README.md](../itsm/README.md) in this order:
`discover` -> fill `itsm\my_config.yaml` -> `creds set` -> `creds test`
-> `daily --dry-run`. Then check by hand that the batch file works:

```bat
cd C:\PolicyPulse
```

```bat
itsm\run_daily.bat --dry-run
```

```bat
echo %ERRORLEVEL%
```

and look at the newest `itsm\logs\daily_<date>.log`.

If `python` is not on the service account's PATH, set a system or user
environment variable `PYTHON` to the full path of `python.exe`
(for example `C:\Python312\python.exe`).

## 2. Create the task

1. Open **Task Scheduler** (Start -> type `taskschd.msc`).
2. **Action -> Create Task...** (not "Create Basic Task").
3. **General** tab
   - Name: `PolicyPulse ITSM daily`
   - **Change User or Group...** -> enter the service account.
   - Select **Run whether user is logged on or not**.
   - Leave **Do not store password** *unticked* (the task needs the account's
     Windows profile to read Credential Manager).
   - Tick **Run with highest privileges** only if your policy requires it;
     the job itself does not need admin rights.
   - Configure for: your Windows version.
4. **Triggers** tab -> **New...**
   - Begin the task: **On a schedule**, **Daily**.
   - Start time: choose the time you want (for example 07:30). This is the only
     place the start time is set - change it here later if needed.
   - Optionally tick **Stop task if it runs longer than** 2 hours.
   - Enabled: ticked.
5. **Actions** tab -> **New...**
   - Action: **Start a program**
   - Program/script: `C:\PolicyPulse\itsm\run_daily.bat` (your path)
   - Add arguments: leave empty (or e.g. `--tickets C:\PolicyPulse\inbox\today.txt`)
   - Start in: `C:\PolicyPulse` (the repository folder)
6. **Conditions** tab
   - Untick **Start the task only if the computer is on AC power** for laptops,
     if allowed.
   - Tick **Start only if the following network connection is available** ->
     *Any connection* (or the bank network).
7. **Settings** tab - retry on failure
   - Tick **Allow task to be run on demand**.
   - Tick **Run task as soon as possible after a scheduled start is missed**.
   - Tick **If the task fails, restart every:** `30 minutes`,
     **Attempt to restart up to:** `2` times.
   - **If the task is already running:** `Do not start a new instance`.
8. **OK** and enter the service account's Windows password when asked.

### Note on retries and exit codes

| Exit code | Meaning | Task Scheduler result |
|---|---|---|
| 0 | OK | `0x0` |
| 3 | Finished with warnings (some tickets failed / not found) | `0x3` |
| 2 | Authentication failure (password wrong or expired) | `0x2` |
| 1 | Fatal (bad config, no input, another run still active) | `0x1` |

Task Scheduler counts every non-zero code as a failure, so "restart on
failure" also re-runs after warnings. That is harmless: tickets already
fetched come from the 24-hour cache, so only the failed ones are retried.
For code **2** a retry will fail the same way - fix the password with
`python -m itsm creds set --portal smax|bmc` (as the service account) and
check with `creds test`. The job itself never retries a rejected login, so
the account is not locked out.

A lock file (`itsm\output\daily.lock`) stops two runs overlapping; a lock older
than 6 hours (config `daily.lock_stale_hours`) is assumed to be left over
from a crash and taken over.

## 3. Check the last result

- **Task Scheduler**: select the task -> **Last Run Time** and **Last Run Result**
  (`0x0` = OK, `0x3` = warnings, `0x2` = login problem, `0x1` = fatal).
  The **History** tab shows each run (enable it with *Enable All Tasks History*
  in the right-hand pane if it is empty).
- **Command line**:

```bat
schtasks /Query /TN "PolicyPulse ITSM daily" /V /FO LIST
```

  Look for `Last Run Time` and `Last Result`.
- **Log file**: `itsm\logs\daily_<YYYY-MM-DD>.log` - each run appends a start
  line, the full output and an `end: exit code N` line.
- **Workbook**: `itsm\output\<YYYY-MM-DD>\PolicyPulse_Daily_<YYYY-MM-DD>.xlsx`;
  the `Run_Info` sheet repeats the exit code, counts and start/end times (IST),
  and the `Failed` sheet lists tickets that could not be read.
- **Audit trail**: `itsm\output\audit.csv` (every login, lookup, download, logout).

Run it once by hand from Task Scheduler (**Run** in the right-hand pane) and
check the log before relying on the schedule.

## 4. Housekeeping

Dated output folders and `daily_*.log` files older than 30 days are deleted
at the end of each run (config `daily.keep_days`; `0` keeps everything).
Nothing else is deleted. Downloaded sheets (`itsm\output\sheets`) and the
cache are kept, so sheets are only downloaded once.
