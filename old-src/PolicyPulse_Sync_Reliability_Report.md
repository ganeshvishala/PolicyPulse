# PolicyPulse – Firewall Intelligence / AlgoSec Live Synchronization Reliability (02-Dec-2026, update 13)

**Status:** implemented and tested offline against the AlgoSec simulator, with per-firewall fault injection. Real AlgoSec: **NOT TESTED – REQUIRES BANK NETWORK ACCESS**. The root cause below comes from the code and the error text. One factor (server-side serialization of same-session calls) is likely but must be confirmed at the Bank (see §6).

---

## 1. Root cause of "Cannot reach https://<server>: The read operation timed out"

| Check | Finding |
|---|---|
| What the text means | `The read operation timed out` is Python's TLS **read** timeout. The TCP/TLS connection to AlgoSec **was established**; AlgoSec did not send the answer within the timeout. This is **not** a network-connectivity problem and **not** expired credentials. The same session synchronized DC-ALKP-CORE-FW2_vsys1 (303 rules, 7.6 s) at the same time. |
| Misleading message (code) | The old client reported every network error as "Cannot reach …": refused, unreachable, DNS, connect timeout and read timeout alike. |
| Timeouts (code) | One timeout (`algosec.timeout`, 120 s) applied to every call, including the largest: the **whole rulebase of a firewall in one unpaged request**, plus network objects, services, hit counts and unused rules. There was no separate connect timeout. |
| Concurrency (code) | `workers` = 4, so up to 4 firewalls synchronized in parallel. Each runs 5 heavy queries, all on **one AlgoSec session**, with **no limit on simultaneous API calls**. AFA's `/fa/server/...` endpoints (network objects) are session-based PHP. Requests on the same session are processed one after another on the server, and time spent waiting in that queue counts against each request's read timeout. The failure times in the screenshot (13:13:07, 13:13:40, 13:15:47) fit requests waiting behind each other on a busy server. |
| Retries (code) | Network errors were retried immediately (1.5 s, then 3 s) with the same timeout, while the same parallel load was still running. That is up to 3 × 120 s per call, and it **added** load. There was no exponential backoff, no jitter and no Retry-After handling. |
| Session (code) | Re-login on HTTP 401 was not coordinated between threads: 4 threads could each sign in and invalidate each other's session. This did not cause the screenshot errors, but it is a reliability defect. Read timeouts never triggered re-login (correct). |
| Partial data (code) | When hit counts / unused / services timed out, the firewall was still saved as fully synchronized. That snapshot **overwrote** an earlier complete one from the same day. |
| Status (code) | There was no per-firewall status, retry count, duration or last-success time. The failure was only a log line. |
| Inventory retrieval | Not the cause: the device list was read (the firewalls are named in the errors). |
| Connection pool | urllib opens one connection per call (no pool), so there is no pool exhaustion. The issue is concurrent server work. |
| Large responses | Contributing: the rulebase is requested unpaged (AlgoSec's documented default). Large firewalls such as a cluster produce the largest answers. |

**Conclusion:** AlgoSec was slow to answer heavy per-firewall queries, very likely because PolicyPulse sent several heavy queries at once on one session. The client gave each query only 120 s, retried into the same load, and labelled the result "Cannot reach". From now on, the error names the exact call and firewall (e.g. `did not answer 'rules' for 172.16.188.15_vsys1 within 300s`), so the next Bank run shows precisely which query is slow.

## 2. What changed

**Files modified:**
- `fwaudit_algosec.py` (connector + sync)
- `fwaudit_233.py` (Firewall Intelligence sync screen only)
- `fwaudit_mock.py` (simulator: per-firewall fault injection + tests)

The AlgoSec endpoint, credentials handling and other modules are unchanged.

### 2.1 Connection, timeouts, retries (`AlgoSecClient`)

| Setting (`algosec.*`) | Default | Purpose |
|---|---|---|
| `connect_timeout` | 20 s | TCP + TLS connection must be up within this |
| `timeout` | 120 s | read timeout for ordinary calls (existing setting) |
| `heavy_read_timeout` | 300 s | read timeout for rules, network objects, services, hit counts, unused |
| `retries` | 2 | extra attempts of **one call**, only for transient errors |
| `backoff_base` / `backoff_max` | 2 s / 30 s | exponential backoff 2, 4, 8 … s, ±20 % jitter, capped |
| `max_concurrent_requests` | 2 | API calls in flight at once, across all sync threads |
| `retry_failed_passes` | 1 | after all firewalls, retry the transiently failed ones **one at a time** |
| `retry_read_timeout` | 600 s | read timeout in that retry pass |

**Error classes** (a `kind` on every error):
- `TIMEOUT` = read timeout, connected
- `CONNECT_TIMEOUT`
- `CONNECTION_FAILED` = refused, reset, unreachable, DNS, dropped mid-answer
- `TLS`
- `AUTH`
- `RATE_LIMITED` = 429
- `SERVER_ERROR` = 5xx
- `HTTP_ERROR`

| Situation | Handling |
|---|---|
| Connect timeout, refused, reset | retried with backoff (DNS failure is not retried) |
| HTTP 502 / 503 / 504 | retried with backoff |
| HTTP 429 | waits for Retry-After (capped) and retries |
| HTTP 500 "no completed analysis report" | treated as a data condition, not retried |
| HTTP 401, or 403 that mentions the session | **one** thread signs in again (thread-safe); the other threads reuse the new session; the operation is repeated once |
| Other 401 / 403 | AUTHENTICATION FAILED, not retried |
| Read timeout | **not** retried inside the call (same load, same result); the firewall goes to the retry pass |
| TLS errors | not retried |

**Auth events and messages:**
- Auth events are recorded with a time and description only. Passwords and session IDs are never logged; the existing redaction is kept.
- Messages say what happened. "Read timeout: AlgoSec (server) accepted the connection but did not answer 'rules' for <firewall> within 300s"; "Cannot connect … no connection within 20s"; "Cannot reach … connection refused".

### 2.2 Per-firewall synchronization (`run_daily`, used by Sync All Firewalls, Retry failed and Daily review)

**Independence and live status:**
- Every firewall is synchronized independently. One failure never stops the others (17 firewalls: 12 OK + 3 timeout + 2 pending → all 17 are processed).
- Live statuses: CONNECTING → SYNC IN PROGRESS → SUCCESS / PARTIAL SYNC / TIMEOUT / AUTHENTICATION FAILED / CONNECTION FAILED, plus RETRYING in the retry pass.
- The screen and the stored data also use STALE DATA and NOT SYNCED.

**PARTIAL SYNC:** rules and objects were received, but hit counts, unused rules or service objects failed with a transient error. The missing parts are named. A missing AlgoSec analysis is a data condition, not a partial sync.

**Stale-data protection:**
- A failed attempt writes nothing. The last successful snapshot, its rule/object/hit counts and its time are kept.
- A partial result never replaces a complete snapshot taken earlier the same day. It is saved next to it as `.partial`.
- The firewall is shown as **STALE DATA** with the last-success time. Data older than 24 h is also STALE.
- Firewalls that failed are named in the log as **not** in today's change reports or audit, so stale data is never presented as current.

**Retry pass:** firewalls that failed with transient errors are retried after the others, sequentially, with a 600 s read timeout. Successful firewalls are not downloaded again. Auth and TLS failures are not retried.

**`sync_status.json`** (in the AlgoSec data folder) keeps, per firewall: name, IP, vendor, last attempt, last status, failure kind and reason, duration, retries; and from the last **success**: time, rules, objects, hit counts, partial parts, snapshot. It also keeps a history of every run (up to 300).

### 2.3 GUI (Firewall Intelligence → Sync details) – existing design kept

- **Summary**, calculated from the records:
  - total in AlgoSec inventory;
  - successfully synchronized, partial, failed (of which timed out / authentication / connection);
  - pending (never synchronized), stale;
  - plus the existing inventory metrics.
- **Firewall table:** Firewall, IP, Vendor, Sync Status, Data (CURRENT / PARTIAL / STALE DATA / NOT SYNCED), Last Successful Sync, Last Attempt, Rules, Objects, Hit Counts, Duration, Retries, Failure Reason. Failed rows are red; partial or stale rows are amber.
- **Controls:** Retry failed firewalls (only the failed ones), **Synchronize selected** (one or more), Sync all firewalls, **Synchronization history**.
- **Progress line:** "Synchronizing 5 of 17 – 4 OK, 0 partial, 1 timeout, 0 failed – <firewall>: RETRYING".
- **AlgoSec Activity:** one timestamped line per firewall, e.g. `13:12:57  SUCCESS DC-…_vsys1 – 303 rules, 655 objects, 53 hit counts (7.6s)`, `TIMEOUT <fw> – Read timeout … | last good data: … (now STALE)`, `RETRYING 3 failed firewall(s) one at a time …`, plus a final summary line.

## 3. Test results

**Mock self-test (`fwaudit_mock.py selftest`): 116 of 116 checks pass**, including 24 new SYNC-REL checks. They run against the simulator over real HTTP sockets with injected per-firewall faults.

| # | Scenario | Result |
|---|---|---|
| 1 | All firewalls connect | PASS – 8/8 SUCCESS, counts/duration recorded, live CONNECTING → SYNC IN PROGRESS → SUCCESS |
| 2 | One firewall times out | PASS – TIMEOUT with "Read timeout … accepted the connection", others SUCCESS |
| 3 | Multiple time out | PASS – 3 TIMEOUT, 5 SUCCESS; summary counts from the records |
| 4 | API temporarily unavailable | PASS – 503, 503 → backoff → SUCCESS (2 retries); persistent 503 → CONNECTION FAILED (SERVER_ERROR), others fine |
| 5 | Session expires | PASS – exactly one re-login, all SUCCESS, no password/session in logs |
| 6 | Slow firewall | PASS – answer just under the read timeout → SUCCESS, duration recorded |
| 7 | Large configuration | PASS – 5,000-rule firewall complete; heavy calls use the longer read timeout |
| 8 | One fails, others succeed | PASS – 7 of 8 synchronized, the failure listed alone |
| 9 | Retry succeeds after a temporary failure | PASS – TIMEOUT → RETRYING → SUCCESS |
| 10 | Retry fails after max attempts | PASS – stays TIMEOUT, retry counted, bounded time |
| 11 | Successful data preserved | PASS – snapshot, counts and last-success time unchanged after a failed sync |
| 12 | Stale data identified | PASS – failed last attempt → STALE DATA with last good time; > 24 h → STALE |
| 13 | Partial sync | PASS – hit counts 503 → PARTIAL SYNC naming "hit counts"; complete same-day snapshot kept, partial saved as `.partial` |

**Additional checks:**
- never more than 2 API calls in flight with 4 workers;
- HTTP 429 handled;
- 403 permission → AUTHENTICATION FAILED, not retried;
- connection refused → CONNECTION_FAILED, never "timeout";
- read timeouts never cause re-login;
- sync history recorded.

**Other suites:**
- Connector self-test: 131/131.
- Offline GUI test: 84/84. That includes 3 new checks: the per-firewall table columns and statuses, the summary counts, the retry / sync-selected / sync-all / history controls, and the timestamped activity lines.
- No existing test was weakened. The simulator's test settings now also apply their short timeout to heavy calls and the retry pass, so the existing timeout-scenario tests still exercise timeouts.

## 4. Limitations

- Connect and read timeouts are separated per socket. A server that streams a very large answer slowly but steadily can take longer than the read timeout in total without failing. That is intended: data is still arriving.
- PHP session serialization on AlgoSec is inferred from AFA's architecture and the failure timing, not measured. `max_concurrent_requests` = 2 limits it either way.
- The retry pass runs once by default (`retry_failed_passes`). A firewall that is still slow after 600 s stays TIMEOUT with its last good data marked STALE.

## 5. Recommended steps at the Bank

1. Run **Sync all firewalls** with the defaults. Then open **Sync details** and check whether the three firewalls now succeed (possibly via RETRYING).
2. If one still times out, the reason names the slow call, for example `'rules' for <fw> within 600s`. Select it and **Synchronize selected** alone, which means no parallel load.
3. If it still times out alone, the delay is on AlgoSec (busy analysis, very large policy). Raise `algosec.heavy_read_timeout` / `retry_read_timeout` in settings, or ask the AlgoSec admin about server load at that time.
4. Do not raise `max_concurrent_requests` above 2 without the AlgoSec admin's agreement.
