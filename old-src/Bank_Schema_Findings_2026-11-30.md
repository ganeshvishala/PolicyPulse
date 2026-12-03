# PolicyPulse: findings from the Bank's sanitized AlgoSec schema dump

| | |
|---|---|
| **Input** | `AlgoSec_Schema_Dump_REAL_20261130_120210` (source REAL, connector 1.0.0, 13 endpoints, no values) |
| **Compared with** | `docs\AlgoSec_Schema_Dump_SIMULATED_reference.json` (92 differences) |
| **Status** | The changes below were made and tested **offline only**. Real AlgoSec integration: **NOT TESTED – REQUIRES BANK NETWORK ACCESS**. |

## 1. What worked on the Bank's AlgoSec

| Endpoint | Result | Shape |
|---|---|---|
| `allowedDevices` | 200 | Array of camelCase devices (`name`, `displayName`, `treeName`, `brandDisplayName`, `deviceIp`, `type`, `deviceExtendedInfo`). The connector already read these keys. |
| `rules` | 200 | `[{name, type, rules:[…]}]`, one container. No paging fields; rule count is in the 11-100 range. |
| `network_services` | 200 | `entitiesReponses[].values[]` with `serviceDefinitions`, as expected. |
| `hit-count` | 200 | Spring page under `data.ruleIds`: `content[{ruleId,count}]`, `number`, `totalPages`, `totalElements`, `last`, `pageable`. |
| `unused` / `covered` / `tightenPermissive` | 200 | Paged, but every list was **empty** for this firewall. The item shape is still unknown. |
| `riskyRules` | 200 | As expected, plus `device`, `trafficCount` (string), `totalBySeverity`, `vulnerabilityScore`. |
| `groups` | 200 | As expected. |
| `network_objects` | 200 | Paging fields only; **no `entitiesReponses` key** (nothing matched, or key left out). |
| `query/routing` | 200 | **`message` only**, no `paths`. |

## 2. What did not work

| Endpoint | Result | Assessment |
|---|---|---|
| `/afa/api/v1/devices` | 403 | Expected for a non-admin account. The connector already falls back to `allowedDevices`. |
| `/afa/api/v1/query` (traffic simulation) | **400** | We sent an empty `queryTarget`, with `includeRulesZones` / `includeDevicesPaths` as URL parameters. AlgoSec's API guide (ASMS A33.10, *Traffic Simulation Query*) marks `queryTarget` **mandatory**. Both of its examples use `"ALL_FIREWALLS"` and put the two flags in the JSON body. Which of these caused the 400 is **not confirmed**. |

## 3. Changes made (offline)

| # | Change | File | Test |
|---|---|---|---|
| 1 | `schema-diff` CLI command added. README step 5 used it, but it did not exist. | `fwaudit_algosec.py` | run on the real dump: 92 differences listed |
| 2 | Traffic query uses the documented body: `queryTarget` defaults to `ALL_FIREWALLS`, and the flags go in the body (`resolveFqdn` stays a URL parameter). On HTTP 400 it retries **once** with only the mandatory fields, flags as URL parameters. The form used is recorded in `request_form`. | `fwaudit_algosec.py` | connector: documented body; 400 → minimal-body retry. simulator `bank_shape`: queryTarget mandatory |
| 3 | Hit counts follow the Spring pages, and each page number served is checked against the one requested. The checks reject a repeated rule and a total that does not match `totalElements`. On any fault **no** hit counts are used, never partial ones. A missing `count` is now *unknown*; before, it was set to 0. | `fwaudit_algosec.py` | `bank_shape`: capped pages read completely; ignore-page, duplicate and wrong-total faults detected |
| 4 | The Notes column / warnings now say: "rule list does not include: rule name, comment, zones, application". | `fwaudit_algosec.py` | `bank_shape` |
| 5 | `isNegateService` is captured (`neg_svc`) and flagged for manual review. Intelligence search marks such rules "negated". The frozen offline PIR engine is **not** changed or fed negated-service tokens. | `fwaudit_algosec.py`, `fwaudit_intel.py` | `bank_shape` |
| 6 | A missing object-list key is accepted as "no objects" only when `totalElements` is 0; otherwise it is an "unexpected structure" error. | `fwaudit_algosec.py` | `bank_shape` fault test |
| 7 | A routing answer with a message only is shown as "AlgoSec returned no path (AlgoSec: …) – NAT not evaluated". | `fwaudit_ops.py` | ops self-test |
| 8 | The schema dump now holds 14 entries (`query` + `query_minimal`), `request_form`, `pagination_ranges` (counts as ranges) and `error_message_masked`. The masked reason keeps only AlgoSec's wording and camelCase field names. Addresses, numbers, quoted values, dotted, underscored or hyphenated names, upper-case words, and the device and user names are masked. | `fwaudit_algosec.py` | leak tests (no IP, firewall name or session) on both scenarios |
| 9 | New simulator scenario `bank_shape`, mirroring the Bank's response shapes. | `fwaudit_mock.py` | 14 new checks |

One existing check was **replaced by a stricter one**. It asserted the old request form (flags as URL parameters), which the real server rejected. The new check asserts the documented body (`queryTarget` = `ALL_FIREWALLS`, flags in the body, `resolveFqdn` in the URL), and a further check covers the retry. The schema-dump endpoint check changed from 13 to 14 entries, and it now also checks both query forms. Run Audit and the PIR engine (`evaluate_rule`, `run_audit`) are unchanged.

## 4. Still unknown – to check on the next Bank run

1. Does `query` (or `query_minimal`) now return 200? If not, what does `error_message_masked` say?
2. `rules` sent no paging and held 11-100 rules. Is the full rulebase returned for a **large** firewall (1,000+ rules)? Compare the count with the AlgoSec UI (pilot step 7).
3. `hit-count`: does a large firewall return more than one page, and does `number` follow the requested page?
4. `network_objects`: is `totalElements` (`pagination_ranges`) 0? If objects exist but the list is missing, the request parameters (`entityType=device`) may be wrong.
5. `unused` / `covered` / `tightenPermissive` were empty, so their item fields are still unverified. Repeat the dump on a firewall that AlgoSec shows with findings.
6. Routing `message`: what does AlgoSec say (masked in `message_masked`)?
