# Cisco Firewall Expert Reuse Review (Step 2)

This document provides the Step 2 review of the frozen `fwexpert` codebase as required by WP-01 Task T3. It analyzes every file under `fwexpert/scripts/`, evaluates public classes and functions, assesses test coverage in `fwexpert/tests/`, notes identified risks, and details why GAI wraps `fwexpert.scripts.fmc_toolkit.py` rather than `fwexpert.scripts.replicate_config.py`.

---

## 1. Executive Summary & Architecture Decision: `fmc_toolkit.py` vs `replicate_config.py`

`fwexpert/scripts/fmc_toolkit.py` and `fwexpert/scripts/replicate_config.py` are near-duplicates that both define FMC interaction clients (`FMCToolkit` and `FMCReplicator`).

**Decision:** GAI wraps `fwexpert.scripts.fmc_toolkit.py` (`FMCToolkit`).

**Rationale:**
1. **Pagination Bug Fix:** `replicate_config.py` only inspects `data["links"]["next"]` (a single string), which live FMC 7.x endpoints never return; live FMCs return `data["paging"]["next"]` as a list of page URLs. `fmc_toolkit.py` incorporates the standalone fix (`_next_page_url`) checking `data["paging"]["next"]`, avoiding silent truncation of result sets over 1,000 items.
2. **ReadTimeout Backoff:** `replicate_config.py` only catches `requests.exceptions.ConnectionError`, skipping retries for `requests.exceptions.ReadTimeout`. `fmc_toolkit.py` catches the base `requests.exceptions.RequestException`, correctly retrying on read timeouts and transient HTTP transport drops.
3. **Re-authentication Hook:** `fmc_toolkit.py` supports the `reauth_password_fn` parameter in `FMCToolkit.__init__`, allowing GAI to supply a non-interactive callback (`lambda u, h: credential.password`) when token renewal occurs deep into a run. In `replicate_config.py`, re-authentication fallback was broken because passwords were wiped immediately after first login without a renewal mechanism.
4. **Endpoint Correction:** `fmc_toolkit.py` uses `/api/fmc_platform/v1/info/serverversion` rather than `/info/serverinfo` (which returns 404 on real FMCs).

---

## 2. Module Review Table (`fwexpert/scripts/`)

| File / Module | Public Functions / Classes Evaluated | GAI Use | Why | Covered by fwexpert tests? | Risks Seen |
| --- | --- | --- | --- | --- | --- |
| `fmc_toolkit.py` | `FMCToolkit`, `connect_interactive`, `get_all_items`, `_request_with_retry`, `_next_page_url`, `get_fmc_version`, `post_objects_bulk` | **Wrap** | Provides robust HTTP retry, token refresh, and pagination handling. Wrapped by `gai.fmc.client.FmcClient`. | Yes: `test_fmc_integration.py`, `test_pagination_and_nat_signature_fix.py`, `test_dta_batching.py` | Interactive CLI prompts (`input()`, `getpass()`) on stdin; write methods present; broad `except Exception` blocks in helper functions. |
| `replicate_config.py` | `FMCReplicator`, `connect_interactive`, `push_configuration` | **Not used** | Predecessor of `fmc_toolkit.py` lacking critical bug fixes (pagination truncation, timeout retry gaps, broken reauth). | Yes: `test_replication.py` | Unhandled `ReadTimeout`, broken re-auth fallback wiping credentials, missing `paging.next` pagination support. |
| `parse_cisco_config.py` | `CiscoConfigParser`, `parse_cisco_config`, `NetworkObject`, `ServiceObject`, `AccessRule`, `NatRule` | **Reuse as-is** (in ASA / parser tasks) | Robust AST and regex-based parser for Cisco ASA/FTD configuration text. | Yes: `test_parser_robustness.py` (31 tests) | High memory usage on 100k+ line configs; assumes well-formed syntax. |
| `extract_vpn_config.py` | `VpnConfigExtractor`, `extract_ikev1`, `extract_ikev2`, `extract_crypto_map` | **Not used** (WP-01) | Specific to site-to-site and remote-access VPN migration analysis; out of scope for WP-01 inventory/IPAM collectors. | Indirectly via parser tests | Regexes tailored for specific ASA firmware versions; potential unhandled VPN options. |
| `fetch_asa_vpn.py` | `fetch_vpn_config_via_ssh`, `run_command` | **Not used** (WP-01) | Standalone SSH fetcher using interactive prompts; GAI uses Netmiko with device locks and credentials provider. | No dedicated test | Interactive input prompts, hard-coded timeouts, no device locking. |
| `fetch_fmc_vpn.py` | `fetch_fmc_vpn_endpoints`, `get_vpn_topology` | **Not used** (WP-01) | FMC VPN topology retrieval; out of scope for WP-01 baseline inventory. | No dedicated test | Direct REST calls without rate-limiting token bucket or clean logout. |
| `generate_config_changes.py` | `ConfigChangeGenerator`, `diff_configurations` | **Not used** (WP-01) | Change generation for firewall migration; WP-01 collectors are strictly read-only. | Yes: `test_migrate_plan_apply.py` | Generates active configuration modifications. |
| `migrate_plan.py` | `create_migration_plan`, `MigrationPlanner` | **Not used** (WP-01) | Migration planning workflow; out of scope for WP-01 collectors. | Yes: `test_migrate_plan_apply.py` | Modifies plan files on disk, interactive approval flags. |
| `migrate_apply.py` | `apply_migration_plan`, `MigrationApplier` | **Not used** (WP-01) | Live write engine pushing changes to FMC; strictly prohibited in GAI read-only path. | Yes: `test_migrate_plan_apply.py` | Direct FMC writes, batch confirmation loops on stdin. |
| `migrate_wizard.py` | `MigrationWizard`, `main` | **Not used** (WP-01) | Interactive terminal wizard prompting the user on console; GAI is unattended. | Yes: `test_migrate_wizard.py` | Blocks indefinitely on `stdin`; interactive wizard UX. |
| `reconcile_migration.py` | `reconcile_results`, `ReconciliationReport` | **Not used** (WP-01) | Compares pre/post migration states. | Yes: `test_reconcile_migration.py` | Requires completed migration run data. |
| `__init__.py` | Package marker | **Not used** | Empty package marker. | N/A | None. |
| `standalone/` (all step scripts 1-7) | `step1_migrate_network_objects.py` through `step7_validate_migration.py` | **Not used** (WP-01) | CLI scripts for multi-step migration execution; superseded by GAI collector scripts and workflows. | Yes: `test_resume_batch_signature_fix.py`, `test_nat_unidirectional_fix.py` | Standalone CLI entrypoints with unmanaged stdin, write calls, no PostgreSQL advisory locking. |

---

## 3. Risks Identified and Mitigations in `gai/fmc/client.py`

| Risk in `fwexpert` | Manifestation | Mitigation in `Gai` / `FmcClient` |
| --- | --- | --- |
| **Interactive Prompts** | `getpass.getpass()` and `input()` called during token re-auth or batch pauses. | `_non_interactive()` context manager replaces `builtins.input` and `getpass.getpass` to immediately raise `NonInteractiveError`. `reauth_password_fn` supplies the stored password automatically. |
| **Accidental Writes** | Methods like `post_objects_bulk()`, `deploy()`, `apply_push_batches()` make POST/PUT/DELETE requests. `rollback()` and `trigger_deployment()` call `requests.delete`/`requests.post` directly, bypassing `_request_with_retry`, so a guard there alone is not enough. | `FmcClient.toolkit` exposes only `get_fmc_version`, `get_all_items` and `get_single_item`; any other attribute raises `ReadOnlyViolation`. While one of those runs, the toolkit module's `requests` is replaced by a guard that passes GETs and refuses every write except the token endpoints. `FmcClient`'s own write methods refuse too. The only permitted POSTs are `/generatetoken`, `/refreshtoken` and `/revokeaccess` on the client's own FMC, matched on the exact path (no query string), scheme and host:port. |
| **Rate Limit Overrun** | FMC drops or throttles connections if >120 req/min are issued. | `TokenBucket` rate limiter initialized with capacity 100 tokens and 1.5 tokens/sec refill rate (<100 req/min). HTTP 429 `Retry-After` headers are automatically honored. |
| **Session Orphanage** | API sessions left open indefinitely on FMC until timeout. | `FmcClient` context manager (`with FmcClient(...) as client:`) guarantees `POST /api/fmc_platform/v1/auth/revokeaccess` is called on normal completion, exception, and cancellation. |
| **Silent Session Loss** | FMC drops API sessions if the same user signs in via Web UI. | `FmcClient` tracks 401 re-authentications. If three re-authentications happen within 30 minutes (shorter than the token lifetime, so normal expiry in a long run never triggers it), it aborts with `FmcSessionLostError` (`api_session_lost`), instructing the operator to avoid web UI login with the GAI user. |
| **Unredacted stdout logging** | `fmc_toolkit` adds its own DEBUG `StreamHandler` on stdout at import. It bypasses GAI's redaction and breaks `--json` output (one JSON document on stdout). | `gai.fmc.client` removes that handler at import and adds `RedactingFilter`, so toolkit records go only to GAI's redacting stderr handler at the configured level. |
| **Broad `except Exception`** | `fwexpert` catches generic `Exception`, which could swallow signals or cancellation. | `JobCancelled` in `gai/script_common.py` inherits from `BaseException`, bypassing all `except Exception` blocks and guaranteeing clean unwinding of context managers. |
