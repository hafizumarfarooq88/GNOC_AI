# WP-01 — Toolkit packaging, collectors and IPAM

| | |
| --- | --- |
| Build plan steps | Step 1 exit gate, Step 2 (package Cisco Firewall Expert), Step 3 (collectors and IPAM) |
| Written by | Claude (R&D, plan, QA audit) |
| Built by | Antigravity CLI, with Hafiz approving each task plan |
| Audited by | Claude, against `docs/qa/QA_AUDIT.md`, after every PR and once at the end |
| Exit gate | NetBox and the `devices` / `device_licenses` tables match the lab firewalls exactly, on FMC 6.6.4 and 7.0.x, and a second run changes nothing |

## What this work package delivers

At the end of WP-01, one command reads every lab firewall and fills GAI with what it found,
without changing anything on a firewall:

```
scripts/run-all-collectors.py      # runs every collector script below, in order
```

Each job is also its own script with a self-explanatory name, so an engineer can run any one
of them by hand if GAI's automation or AI layer is unavailable (see `docs/scripts/README.md`).
No script calls an LLM.

- **Inventory:** every FMC and every FTD HA pair (with its access, NAT and prefilter policy
  UUIDs) and every ASA, in `gai.managers` and `gai.devices`.
- **Licenses:** a license check per device in `gai.device_licenses`, flagged when it changed.
- **Snapshots:** a canonical, hashed copy of each device's policy (FMC) or running-config (ASA),
  stored in a Git-backed snapshot store, recorded in `gai.snapshots` only when it changed.
- **IPAM:** NetBox holds each firewall, its interfaces, IP addresses, connected prefixes and
  security zones, tagged `gai-managed`.
- **Jira intake (off by default):** a poller that turns new FCR tickets into `gai.fcrs` rows.
  It is built and tested on recorded responses only, because the Jira discovery session has
  not happened yet.

Out of scope (later work packages): FTD CLI / packet-tracer, coverage analysis, FPA, plans,
any write to a firewall, the web portal, systemd timers and `gaictl` credential enrolment
(Claude adds those to the installer after WP-01 is audited).

## Scripts this work package creates

Every script follows the naming and help rules in `AGENTS.md` ("Scripts") and gets a row in
`docs/scripts/README.md`. None of them changes a firewall.

| Script | Task | What it does |
| --- | --- | --- |
| `fmc-api-responses-record.py` | T2 | Saves sanitized FMC API responses as test fixtures |
| `asa-command-outputs-record.py` | T2 | Saves sanitized ASA `show` outputs as test fixtures |
| `fmc-manager-register.py` | T4 | Adds an FMC to GAI's inventory |
| `fmc-inventory-collect.py` | T4 | Reads FTD HA pairs and their policy IDs from each FMC |
| `fmc-license-check.py` | T5 | Records each FTD's licences and flags changes |
| `fmc-policy-snapshot.py` | T6 | Saves each FTD's access, NAT and prefilter policy, versioned |
| `asa-firewall-register.py` | T7 | Adds an ASA to GAI's inventory |
| `asa-inventory-collect.py` | T7 | Reads an ASA's version, failover state and interfaces |
| `asa-running-config-snapshot.py` | T7 | Saves an ASA's running-config with secrets masked, versioned |
| `netbox-ipam-sync.py` | T8 | Puts every firewall, interface, IP, prefix and zone into NetBox |
| `jira-fcr-poll.py` | T9 | Reads new FCR tickets from Jira into GAI |
| `run-all-collectors.py` | T10 | Runs every collector above in order |

## Order and dependencies

```
T0 (Hafiz) ─┐
T1 ─ T2 ─ T3 ─┬─ T4 ─ T5 ─ T6 ─┐
              └─ T7 ───────────┼─ T8 ─ T10 ─ T11 (lab acceptance)
T1 ─────────── T9 ─────────────┘
```

Antigravity does T1 to T10 one PR at a time. Claude audits each PR before the next one starts
building on it (T4 may start while T3 is in audit if T3's interface is unchanged).

---

## T0 — Close the Step 1 gate (Hafiz, on the lab VM, before T11)

The foundation is only "done" when a fresh VM installs to a healthy stack twice in a row.

1. `sudo gaictl doctor` — every line must say OK. Save the output.
2. Run the installer a second time: `sudo ./install.sh --config gai.env`. It must finish with
   the health check passing and no data loss (NetBox admin login still works).
3. Copy `/etc/gai/openbao-init.json` off the VM (how-to guide Part C3) if not done yet.
4. `sudo gaictl support-bundle` and send the bundle to Claude in chat.

Claude audits the bundle (QA_AUDIT §D1) and fixes anything found in the installer itself.

Lab readiness for T11 (Hafiz): FMCv with one FTDv HA pair (or single FTDv) on 6.6.4 and one on
7.0.x, one ASAv, a read-only FMC API user, a read-only ASA user, both reachable from the lab VM.

---

## T1 — `gai` Python package skeleton and migration 0002

**Goal:** the shared foundation every later task imports.

**Files**
- `pyproject.toml` — package `gai`, Python `>=3.12`, console script `gai = gai.cli:main`.
  No console-script entry point: the runnable interface is the `scripts/` folder (below).
  Runtime deps pinned with `==`: `pydantic`, `psycopg[binary]`, `requests`, `netmiko`,
  `pynetbox` (check its release notes support NetBox 4.7 with v2 tokens; if not, use plain
  `requests` for NetBox and say so), `pyyaml`. Extra `dev`: `pytest`, `ruff`, `mypy`,
  `types-requests`, `types-PyYAML`, `responses`. Put `fwexpert` on the import path via
  `[tool.setuptools.packages.find]` or a thin `gai/_fwexpert.py` that imports
  `fwexpert.scripts.fmc_toolkit` — do not copy fwexpert code.
  Ruff: `select = ["E","F","W","I","B","UP","S","BLE","RUF"]`, line length 110.
  Mypy: `strict = true` for `gai.*`, `ignore_missing_imports` for `fwexpert.*`, `netmiko`.
- `gai/config.py` — `Settings` (Pydantic) from environment: `GAI_DATABASE_URL`,
  `GAI_SNAPSHOT_DIR` (default `/var/lib/gai/snapshots`), `NETBOX_URL`, `NETBOX_TOKEN_REF`,
  `GAI_SECRETS_BACKEND` (`openbao` | `env`), `BAO_ADDR`, `BAO_TOKEN_FILE`, `GAI_VERIFY_TLS`
  (`true` | `false` | path to CA bundle).
- `gai/secrets.py` — `Credential(username, password)` with `__repr__` that hides the password.
  `CredentialProvider` protocol, `get(ref: str) -> Credential`.
  - `EnvProvider`: `ref` `fmc-lab` reads `GAI_CRED_FMC_LAB_USERNAME` / `_PASSWORD`.
  - `OpenBaoProvider`: KV v2 at `secret/gai/creds/<ref>` with fields `username`, `password`,
    via the OpenBao HTTP API, token read from `BAO_TOKEN_FILE`. Never logs the token.
- `gai/logging.py` — `get_logger(name)` with a filter that redacts any value registered as a
  secret plus anything that looks like `password=…`, `X-auth-access-token: …`, `Bearer …`.
- `gai/db.py` — `connect()` context manager (psycopg 3), `audit(conn, actor, action,
  object_type, object_id, detail)` helper writing `gai.audit_log` with `actor_type='system'`.
- `gai/script_common.py` — what every script shares: `build_parser(description, epilog)`
  adding `--dry-run`, `--json`, `--device NAME` (repeatable), `-v`; `run(main_fn)` that sets up
  logging, prints the `RunResult` (JSON on stdout with `--json`, a readable table otherwise)
  and exits 0 / 1 / 2 as in `AGENTS.md`.
- `scripts/README.md` is **not** needed; the index lives in `docs/scripts/README.md` (create it
  here with the table header and add one row per script in each later task).
- `gai/results.py` — `DeviceResult(device, status: ok|failed|skipped, changes: list[str],
  error: str|None)` and `RunResult(collector, started_at, finished_at, results)`;
  `RunResult.exit_code()`.
- `db/migrations/versions/0002_collector_runs.py` — new table `gai.collector_runs`
  (`id`, `collector`, `started_at`, `finished_at`, `status` ok|partial|failed, `dry_run` bool,
  `summary jsonb`, `results jsonb`) and column `gai.devices.last_collected_at timestamptz`.
  Working `downgrade()`.
- `docs/database.md` — add the new table and column.
- `tests/unit/test_secrets.py`, `test_logging.py`, `test_cli.py`, `tests/db/test_collector_runs.py`.

**Acceptance criteria**
1. `pip install -e ".[dev]"` works in a fresh venv; a sample script built on
   `gai/script_common.py` shows `--help`, honours `--dry-run`/`--json` and returns the right
   exit codes (test it, then delete the sample before the PR).
2. `repr()`, `str()`, f-strings and log lines of a `Credential` never contain the password
   (test with a known password value and assert it is absent from captured logs).
3. `OpenBaoProvider` is tested with `responses` mocks: success, missing secret (clear error
   naming the ref, not the path contents), sealed/403 (clear error).
4. Migration 0002 passes up → down → up in `check.sh` G7, and `tests/db` still passes.
5. `ruff`, `mypy --strict` and all guards pass.

---

## T2 — Fixture recorder and sanitizer

**Goal:** real FMC and ASA responses become safe, committed test fixtures, so every later
test runs offline against what the lab actually returns on 6.6.4 and 7.0.x.

**Files**
- `tools/qa/sanitize_fixture.py` — reads a JSON or text file, writes a sanitized copy:
  - IPv4 addresses mapped consistently (same input → same output within a run) into
    `198.51.100.0/24` / `10.0.0.0/8`, keeping prefix lengths and the
    network/broadcast relationship; masks and wildcard masks unchanged.
  - Hostnames and FQDNs → `host-N.example.com`; object/rule/policy/zone names → stable
    `NAME_<6 hex of sha256>` **except** names on an allowlist of Cisco built-ins
    (`any`, `any-ipv4`, `HTTP`, `HTTPS`, `SSH`, etc.).
  - UUIDs mapped consistently to new UUIDs (references inside the file must still resolve).
  - Serial numbers, licence keys, smart account names, usernames, `lastUser`, descriptions,
    remarks, banners, `enable password`, `username … password`, SNMP communities, crypto keys,
    pre-shared keys → `REDACTED`.
  - Exits non-zero and refuses to write if, after sanitizing, any public IPv4 or anything
    matching the guard secret patterns remains.
- `gai/record.py` with two scripts: `scripts/fmc-api-responses-record.py --cred-ref REF --host
  HOST --out tests/fixtures/fmc/<ver>/` and `scripts/asa-command-outputs-record.py …` — GET each endpoint in `gai/fmc/endpoints.py` (T3 defines it; T2 can
  start with a list) / run each allowlisted ASA command, then sanitize before writing. Raw
  output never touches disk unsanitized.
- `tests/unit/test_sanitize.py` with a synthetic input containing every category above.

**Acceptance criteria**
1. Sanitizing is deterministic (same input, same output) and idempotent.
2. A UUID that appears as an `id` in one object and as a reference in another maps to the same
   new UUID.
3. The refusal check is tested: a file with a planted public IP or `password "x"` fails.
4. Hafiz records the lab and commits fixtures for **both** 6.6.4 and 7.0.x FMCs and the ASA;
   the guard tests pass on them.

---

## T3 — FMC read-only client

**Goal:** a non-interactive, read-only FMC client built on Cisco Firewall Expert's proven
`FMCToolkit` (authentication, token refresh, pagination, retry), safe to run unattended.

**Files**
- `gai/fmc/client.py` — `FmcClient(host, credential, verify, timeout=30)`:
  - Wraps `fwexpert.scripts.fmc_toolkit.FMCToolkit` (do not edit it). Pass a
    `reauth_password_fn` that returns the stored credential's password, so no prompt can ever
    appear. Any code path in the toolkit that would read stdin must raise
    `NonInteractiveError` instead (patch `input`/`getpass` only inside the wrapper's scope, with
    a test proving it).
  - **Read-only guard:** a `requests.Session`-level hook (or override of
    `_request_with_retry`) that raises `ReadOnlyViolation` for any method other than GET,
    except the token endpoints `/api/fmc_platform/v1/auth/generatetoken` and
    `/refreshtoken`. Tested by attempting a POST through every public method path.
  - `server_version() -> FmcVersion` (major, minor, patch, build, vdb, sru from
    `/api/fmc_platform/v1/info/serverversion`).
  - `get_all(path, expanded=True) -> list[dict]` (toolkit pagination, `limit=1000`).
  - `domain_uuid()` — single domain; error if more than one domain is returned.
  - Rate limiting: FMC allows 120 requests/minute; stay under 100 (token bucket) and honour
    HTTP 429 `Retry-After`.
  - **Context manager with clean logout:** `with FmcClient(...) as fmc:` revokes its token on
    exit, on an exception and on cancellation (`POST /api/fmc_platform/v1/auth/revokeaccess`;
    verify the path in the lab API Explorer and allow exactly this one extra POST in the
    read-only guard). A failed logout is logged, never raised.
  - **Session lost mid-run:** FMC logs an API session out, without warning, when the same user
    signs in to the FMC web interface. When a re-authentication follows a 401 more than twice in
    one run, the device result says `api_session_lost` with the hint "Is someone using GAI's FMC
    API user in the FMC web interface?".
- `gai/locks.py` — **one job per firewall at a time.** `device_lock(conn, kind, key, wait_s)`
  takes a PostgreSQL advisory lock on `kind:key` (for example `fmc:fmc-lab-01`,
  `asa:asa-lab-01`) through the open database connection, waiting up to `wait_s` seconds
  (default 300). The database releases it by itself if the process dies, so a crashed job can
  never leave a device locked. A lock not obtained in time gives the device the result
  `skipped`, reason `device_busy`, and the run continues with the next device. Scripts that run
  without a database (the T2 fixture recorders) do not lock, and their `--help` says so. A
  PostgreSQL lock is used rather than Valkey so that a script run by hand, with no portal or
  worker running, is protected the same way.
- `gai/script_common.py` (T1 file, extended here) — **clean cancel.** `run()` turns SIGTERM and
  SIGINT into a `JobCancelled` exception raised in the main thread, so every `with` block (FMC
  logout, ASA disconnect, database transaction rollback, device lock) unwinds normally. A
  cancelled run prints its partial `RunResult` with `"cancelled": true`, marks unfinished
  devices `cancelled`, and exits with code 1. Add `cancelled` to `DeviceResult.status` in
  `gai/results.py`; it counts as failed in `exit_code()`. The job worker (portal, later) sends
  SIGTERM, waits 10 seconds, then SIGKILL; the advisory lock still frees itself.
- `gai/fmc/endpoints.py` — one table of the paths GAI reads, per supported version family
  (`6.6`, `7.0`). Start from the list below and **verify every path in the lab FMC's API
  Explorer for both versions**; correct the table where the lab differs and note it in the PR.

  | Purpose | Path (relative to `/api/fmc_config/v1/domain/{domain}`) |
  | --- | --- |
  | Devices | `/devices/devicerecords?expanded=true` |
  | HA pairs | `/devicehapairs/ftddevicehapairs?expanded=true` |
  | Policy assignments | `/assignment/policyassignments?expanded=true` |
  | Interfaces | `/devices/devicerecords/{id}/physicalinterfaces`, `/subinterfaces`, `/etherchannelinterfaces`, `/redundantinterfaces` (all `expanded=true`) |
  | Security zones | `/object/securityzones?expanded=true` |
  | Access policy | `/policy/accesspolicies/{id}`, `/policy/accesspolicies/{id}/accessrules?expanded=true` |
  | NAT policy | `/policy/ftdnatpolicies/{id}/manualnatrules?expanded=true`, `/autonatrules?expanded=true` |
  | Prefilter | `/policy/prefilterpolicies/{id}/prefilterrules?expanded=true` |
  | Smart licence (platform) | `/api/fmc_platform/v1/license/smartlicenses` |

- `gai/fmc/models.py` — Pydantic models for what GAI keeps: `FmcDevice`, `HaPair`,
  `PolicyRefs`, `FmcInterface`, `SecurityZone`, `LicenseInfo`.
- `docs/fwexpert-reuse.md` — **the Step 2 review**: one row per fwexpert module and per public
  function GAI uses or will use, with columns *GAI use* (reuse as-is / wrap / not used),
  *Why*, *Covered by fwexpert tests?* (name the test), *Risks seen* (e.g. interactive prompts,
  global state, broad `except`). Note that `scripts/fmc_toolkit.py` and
  `scripts/replicate_config.py` are near-duplicates and state which one GAI wraps and why.

**Acceptance criteria**
1. Against the T2 fixtures for **both** versions, `server_version()`, `get_all()` and pagination
   (a fixture with >1 page) return the expected values.
2. `ReadOnlyViolation` is raised for POST/PUT/PATCH/DELETE through the client and through the
   wrapped toolkit object; token requests still work.
3. With stdin closed (`< /dev/null`) no call blocks; an expired token triggers a silent
   re-authentication using the stored credential (test with a mocked 401 then success).
4. No credential appears in any log line at DEBUG level (captured-log test).
5. `docs/fwexpert-reuse.md` covers every file in `fwexpert/scripts/`.
6. Device lock (database tests): a second holder of the same `kind:key` waits; with `wait_s=0`
   it gets `device_busy`; a different device is not blocked; a holder killed with SIGKILL frees
   the lock within 5 seconds.
7. Clean cancel: SIGTERM during a mocked slow GET makes the script send the revoke request,
   exit within 10 seconds with code 1 and `"cancelled": true`, and print no traceback.
8. The read-only guard still refuses every other POST, PUT, PATCH and DELETE (criterion 2), with
   `revokeaccess` the only new exception.

---

## T4 — FMC inventory collector

**Goal:** `scripts/fmc-inventory-collect.py` fills `gai.managers` and `gai.devices` from each FMC.

**Behaviour**
- FMCs to read come from `gai.managers` rows with `enabled = true` (seeded by
  `scripts/fmc-manager-register.py --name --host --cred-ref`; add that script here). `vault_path` holds the
  credential ref.
- For each FMC: update `sw_version`, `model`, `domain_uuid`, `last_seen_at`. The whole
  collection for one FMC runs inside `device_lock(conn, 'fmc', <manager name>)` and
  `with FmcClient(...)` (T3).
- **Dedicated API user.** `fmc-manager-register.py` tests the connection before saving and refuses
  to save unless `--dedicated-api-user` is given, after printing: "This FMC user must be used
  only by GAI. FMC ends its API session without warning whenever the same user signs in to the
  FMC web interface." `--help` explains why.
- One `gai.devices` row per **HA pair** (`ha_mode='ha_pair'`, `fmc_device_uuid` = HA pair id)
  and per standalone FTD (`ha_mode='standalone'`). Member devices of a pair are **not**
  separate rows; record member names/serial-free details in the run result instead.
- From policy assignments set `access_policy_uuid`, `nat_policy_uuid`,
  `prefilter_policy_uuid`. A device without an ACP or with two is reported as `failed` with a
  clear reason; the run continues.
- Upsert by `(manager_id, fmc_device_uuid)`. Never delete. A device that disappeared from FMC is
  reported as `missing` in the result and keeps its row; set nothing else.
- `role` is never guessed from names; it stays as stored (set by Hafiz or the later Excel import).
- `--dry-run` computes and prints the changes and writes nothing to the database.
- Writes one `collector_runs` row and one `audit_log` row per run (`action='collector.fmc'`).

**Acceptance criteria**
1. Fixture tests for 6.6.4 and 7.0.x: one manager, the expected device rows and policy UUIDs.
2. Running twice on the same fixtures produces zero changes the second time (`changes == []`).
3. A fixture with a device removed reports it as `missing` and leaves its row untouched.
4. A fixture where one FMC is unreachable gives exit code 2 and still collects the others.
5. `--dry-run` leaves every table's row count unchanged (test).
6. `fmc-manager-register.py` without `--dedicated-api-user` saves nothing and exits 1 with the
   message above; with it, a failing connection test also saves nothing.
7. Two runs started together against the same FMC never overlap (lock test with fixtures).

---

## T5 — License collector

**Goal:** `scripts/fmc-license-check.py [--trigger daily|per_fcr|manual]` records each device's
licences, as the build plan requires daily and before every FCR.

**Behaviour**
- For each FTD row: capabilities from the device record's licence fields
  (`license_caps` on device records; verify the field name on both versions in T2 fixtures) and
  the FMC's smart licence status. Normalise capability names to the set
  `BASE, THREAT, MALWARE, URLFilter, VPN` (store unknown ones as-is, upper-cased).
- For an HA pair use the primary member's capabilities; if the two members differ, record both
  in `raw` and set the result status `failed` with reason `ha_license_mismatch`.
- Insert a `gai.device_licenses` row every run; `changed = true` when `smart_status` or the
  capability set differs from the device's previous row.
- ASA: out of scope for licences in WP-01 (record `skipped` with reason).
- Function `ensure_fresh_license(conn, device_id, max_age_hours) -> LicenseRow` that re-checks
  live if the current row is older than the `license.recheck_max_age_hours` setting — used by
  the FCR pipeline later.

**Acceptance criteria**
1. Fixture tests: an internal FTD with no THREAT, a perimeter FTD with THREAT + URLFilter.
2. `changed` is false on an identical second run and true after a fixture changes a capability.
3. `ensure_fresh_license` does not call FMC when the row is fresh and does when it is stale
   (mocked clock).

---

## T6 — FMC snapshot collector

**Goal:** `scripts/fmc-policy-snapshot.py` stores a canonical copy of each FTD's policy, so later steps
(coverage, FPA, drift) analyse exactly what FMC holds, and so changes are visible over time.

**Behaviour**
- Per device: the ACP (policy + rules), NAT (manual + auto), prefilter rules, the security
  zones and every object/object-group those rules reference (resolve recursively; one GET per
  object type, not per object).
- **Canonical form:** one JSON document; keys sorted; lists of rules kept in rule order; other
  lists sorted by `id`; volatile fields removed: `links`, `metadata.timestamp`,
  `metadata.lastUser`, `metadata.lockingStatus`, `paging`. Document the full list in
  `gai/fmc/snapshot.py`.
- sha256 of the canonical bytes. If `(device_id, sha256)` exists, record `unchanged` and write
  nothing. Otherwise write `<GAI_SNAPSHOT_DIR>/<device-name>/fmc_api.json`, commit it to the
  Git repository in that directory (create it on first use, author `GAI collector`), and insert
  `gai.snapshots` with `storage_path` = path relative to the store plus `@<commit sha>`,
  `size_bytes`, and `versions` = FMC version, VDB, SRU.
- File permissions `0640`; the snapshot directory `0750`.

**Acceptance criteria**
1. Canonicalisation test: two fixtures that differ only in volatile fields hash the same; one
   that differs in a rule's destination port hashes differently.
2. A recursion test: a rule referencing a group that contains a group resolves every member.
3. Second run on unchanged fixtures adds no snapshot row and no Git commit.
4. `git log` in the store shows one commit per changed device per run.

---

## T7 — ASA read-only client and collector

**Goal:** the same inventory, snapshot and IPAM inputs for ASAs.

**Files and behaviour**
- `gai/asa/client.py` — `AsaClient(host, credential)` on netmiko `cisco_asa`, read-only:
  - Only commands matching an explicit allowlist may run: `show version`,
    `show running-config` (and `show running-config <section>`), `show failover`,
    `show nameif`, `show interface ip brief`, `show route`, `show ip address`, and
    `terminal pager 0`. Anything else raises
    `ReadOnlyViolation` before it is sent. Never `enable` unless the credential has an
    `enable_secret`; never `configure terminal`.
  - Multi-context ASAs: out of scope; detect and report `skipped` with reason `multi_context`.
  - Context manager: `with AsaClient(...) as asa:` always sends `exit` and closes the SSH
    session (netmiko `disconnect()`), on an exception and on cancellation (`JobCancelled`, T3),
    so no half-open session holds one of the ASA's few SSH slots.
  - Every ASA script holds `device_lock(conn, 'asa', <name>)` (T3) for the whole session.
- `scripts/asa-firewall-register.py --name --host --role --cred-ref` registers an ASA row.
- `scripts/asa-inventory-collect.py`: version, failover state (`ha_mode`), nameif/interface/IP
  data for T8.
- `scripts/asa-running-config-snapshot.py`: a running-config snapshot into the same store as T6
  (`asa_cli.txt`) with volatile lines
  removed (`: Saved`, `: Written by`, `Cryptochecksum:`, `ntp clock-period`, timestamps)
  and secrets masked **before** hashing and storing (`password … encrypted`, `pre-shared-key`,
  `snmp-server community`, `key` lines → `<masked>`).

**Acceptance criteria**
1. Allowlist test: `configure terminal`, `write mem`, `clear …`, `copy …`, `reload`, a command
   with `;` or a newline appended — all raise before anything is sent (mock the connection
   and assert `send_command` was never called).
2. Running-config fixture with secrets: stored file contains none of them; hash stable across
   two fixtures differing only in volatile lines.
3. Failover fixture maps to `ha_mode='ha_pair'`; single unit to `standalone`.
4. SIGTERM during a mocked slow `show running-config`: `disconnect()` is called, the script exits
   within 10 seconds with code 1 and `"cancelled": true`.
5. An exception inside the `with` block still calls `disconnect()` (mock assertion).

---

## T8 — NetBox sync

**Goal:** `scripts/netbox-ipam-sync.py` makes NetBox the IPAM view of every firewall GAI knows, from the
data T4 and T7 collected — the foundation for coverage analysis and the Excel import later.

**Behaviour**
- NetBox objects created if missing: tag `gai-managed`; manufacturer `Cisco`; device role
  `firewall`; platforms `cisco-ftd`, `cisco-asa`; one device type per model seen; custom field
  `gai_security_zone` (text, on `dcim.interface`) and `gai_device_id` (integer, on
  `dcim.device`); site from setting `netbox.default_site` (seed it as `"GAI-Unassigned"` in
  `db/seed/settings.sql` with `ON CONFLICT DO NOTHING`; create the site if missing).
- Per GAI device: one NetBox device (HA pair = one device named after the pair; members listed
  in comments), its interfaces (logical name/nameif as the NetBox interface name, hardware name
  in description), interface IPs, and a prefix for each connected network
  (`interface IP/len → network`). Zones go in `gai_security_zone`.
- Match existing NetBox objects by `gai_device_id`, then by exact name. **Only change objects
  tagged `gai-managed`.** An untagged object with the same name is reported as a conflict and
  left alone.
- Never delete. Objects tagged `gai-managed` that no longer exist on the firewall are reported
  as `stale` in the run result.
- Store the NetBox device id in `gai.devices.netbox_id`.
- NetBox token: ref from `NETBOX_TOKEN_REF` through `gai.secrets` (password field holds the
  token). NetBox 4.7 v2 tokens use `Authorization: Bearer nbt_…` — verify against the lab.

**Acceptance criteria**
1. Tests against a mocked NetBox API (`responses`): first run creates the expected objects;
   second run sends **no** POST/PATCH/DELETE.
2. An untagged pre-existing device with the same name is not modified (assert no PATCH).
3. Prefixes are correct for /24, /30, /31 and /32 interface addresses.
4. Lab check in T11: the NetBox UI shows every lab firewall with correct interfaces, IPs,
   zones and prefixes.

---

## T9 — Jira poller (off by default)

**Goal:** the intake end of the FCR pipeline, ready for when the Jira discovery session
confirms project, issue type and fields.

**Behaviour**
- Settings (seed with `ON CONFLICT DO NOTHING`): `jira.enabled` `false`, `jira.base_url` `""`,
  `jira.jql` `""`, `jira.cred_ref` `"jira"`. When `jira.enabled` is false,
  `scripts/jira-fcr-poll.py` exits 0 with status `skipped`.
- Jira Cloud REST v3 **enhanced search**: `GET /rest/api/3/search/jql` with `jql`,
  `fields`, `maxResults=100` and `nextPageToken` paging until no token is returned (the old
  `/rest/api/3/search` is deprecated — do not use it). Basic auth with email + API token from
  `gai.secrets`.
- Upsert `gai.fcrs` by `jira_key`: new tickets get status `received`, `summary`, `requester`,
  `priority`, `jira_url`, `jira_payload`. An existing FCR's status is **never** changed by the
  poller; only `jira_payload` and `updated_at` are refreshed, and only when the payload changed.
- Read-only: no comments, transitions or field updates on Jira in WP-01.

**Acceptance criteria**
1. Mocked tests: two pages joined via `nextPageToken`; new key inserted; existing key in
   `analyzing` stays `analyzing`.
2. 401/403/429/5xx produce a clear failed result; 429 honours `Retry-After`.
3. With `jira.enabled=false` no HTTP request is made (assert with `responses`).

---

## T10 — `scripts/run-all-collectors.py`, documentation

- `scripts/run-all-collectors.py` runs fmc-inventory-collect → fmc-license-check →
  fmc-policy-snapshot → asa-inventory-collect → asa-running-config-snapshot → netbox-ipam-sync →
  jira-fcr-poll as separate processes (so it proves each script works on its own), continues past a
  failing collector, and returns the worst exit code.
- `--json` output: one document with each collector's `RunResult`.
- `docs/collectors.md`: what each collector reads, writes and never does; how to register an
  FMC and an ASA; how to run each collector by hand; how to read a failed result.
- `docs/how-to/02-run-collectors-in-the-lab.md`: written for a reader new to Linux, every
  command with purpose, plain explanation, expected output and what to do if it fails. Covers
  creating the venv on the lab VM, setting `GAI_SECRETS_BACKEND=env` and the credential
  variables with `read -s` (so passwords never land in shell history), registering devices,
  running `scripts/run-all-collectors.py --dry-run`, then for real, and checking NetBox.
- Add both guides to `docs/how-to/README.md`.

**Acceptance criteria:** a dry run against fixtures prints a summary naming every collector;
the how-to follows the style of `docs/how-to/01-deploy-gai-on-a-new-vm.md`.

---

## T11 — Lab acceptance (Hafiz runs, Antigravity assists, Claude audits)

Run on the lab VM, following `docs/how-to/02-run-collectors-in-the-lab.md`:

1. `scripts/run-all-collectors.py --dry-run --json > wp01-dryrun.json`
2. `scripts/run-all-collectors.py --json > wp01-run1.json`
3. `scripts/run-all-collectors.py --json > wp01-run2.json` — must report zero changes and no new snapshots.
4. Compare with the FMC and ASA UIs and fill `docs/qa/evidence/WP-01/acceptance.md` (template
   in `QA_AUDIT.md` §D2): every device, policy UUID, licence capability, interface, IP and zone,
   marked match / mismatch.
5. Change one thing on a lab firewall (add a test object to the ACP, or change an interface
   description on the ASA), run again: exactly one new snapshot for that device.
6. Sanitize the three JSON files with `tools/qa/sanitize_fixture.py` and commit them under
   `docs/qa/evidence/WP-01/` with the acceptance sheet.

**Exit gate:** every row matches, run 2 changes nothing, step 5 produces exactly one snapshot,
and Claude's final audit (QA_AUDIT §C) has no open S1 or S2 findings.

---

## Kickoff prompt for Antigravity

Paste this to start each task, changing the task number and branch name. Antigravity runs
unattended (how-to 03, Part D4): you come back to a pull request, or to a **Blocked** note.

> Read `AGENTS.md`, `CLAUDE.md`, `docs/workpackages/WP-01-collectors-and-ipam.md` and
> `docs/qa/QA_AUDIT.md`. Work on **WP-01 task T1 only**, on branch `wp-01/t01-package-skeleton`.
> First write your implementation plan to `docs/workpackages/plans/WP-01-T01.md`: the files you
> will create or change, the tests you will write for each acceptance criterion, any decision the
> work package leaves open and what you chose, and anything that looks wrong or impossible.
> Commit it, then **proceed** without waiting: write the tests first, implement, and run
> `tools/qa/check.sh --quick` until it ends in `RESULT: PASS`. Push the branch and open a pull
> request using `.github/pull_request_template.md`, filled in completely. If you get stuck on
> something the work package can't resolve, record it under **Blocked** in the PR and stop.
> Do not start T2.

For a task you want to review before any code is written (T3, the FMC client, is the one worth
it), replace **proceed** with **wait for my approval**.
