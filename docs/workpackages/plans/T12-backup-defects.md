# Implementation Plan: WP-20 T12 Backup Defects Batch

**Branch:** `fix/t12-backup-defects-batch`
**Source report:** [WP-20-T12-results-2027-01-01.md](../../qa/lab/WP-20-T12-results-2027-01-01.md)
**Scope:** Fix only defects **D-5, D-6, D-7, D-8, D-9, D-12, D-13, D-15, D-18, D-19**.
**Out of scope / Do not touch:** `gai/worker/main.py` sandbox runner, `install.sh` password lines, `gaictl rotate-db-passwords`, `gai/api/read_store.py` `parse_backup_job_ref`, and defects D-10, D-11, D-14, D-16, D-17.

## Approach (Tests First)

Every defect below gets an offline/DB/frontend test that fails against the current code before the fix is applied.

### 1. D-5 — Incomplete FMC export must fail the device and never store
- **Root cause:** `gai/backups/runner.py:_run_fmc_config_backup` stores `export_obj` even when `export_obj.errors` is non-empty, `gai/fmc/export.py:run_fmc_export_batch` writes partial JSON and returns `ok`, and `gai/configstore/store.py:store_fmc_policy_export` accepts exports with errors.
- **Fix:**
  - Keep `export_fmc_policy()` returning `FmcPolicyExport.errors` for inspection, and add a bounded retry (1–2 retries on `requests.exceptions.Timeout` / `ConnectionError` for `GET` requests inside `FmcClient._request_get` after auth so transient read timeouts recover when possible).
  - In `_run_fmc_config_backup`: if `export_obj.errors` is non-empty, fail the device (`status="failed"`, `error_class="IncompleteFmcExport"`, sanitised summary) and **never** call `store.store_fmc_export(...)`.
  - In `run_fmc_export_batch`: if `export.errors` is non-empty, mark the FMC `failed` with a sanitised error summary and do **not** write partial JSON files.
  - In `store_fmc_policy_export`: refuse (`ValueError`) if `export.errors` (or JSON `"errors"`) is non-empty.
- **Tests:** `tests/unit/test_fmc_export.py`, `tests/unit/test_configstore.py`, `tests/worker/test_backups.py`.

### 2. D-6 — FMC/FTD policy changes checked for drift
- **Root cause:** `gai/configstore/store.py:447` runs drift detection only when `target_type == "device"`, skipping `target_type == "manager"` (`fmc_policy_export`), and `gai.worker_fcr_changes_for_device` only queries by `device_id`.
- **Fix:**
  - Add Alembic migration `0024_manager_fcr_drift_matching.py` (`down_revision = "0023"`) creating `SECURITY DEFINER` function `gai.worker_fcr_changes_for_manager(p_manager_id bigint, p_since timestamptz, p_until timestamptz)` (granted to `gai_worker` only) returning FCR artifacts and `plan_changes` for all `gai.devices` with `manager_id = p_manager_id`.
  - Update `gai/configstore/drift.py:detect_drift_for_device` to accept `target_type: Literal["device", "manager"] = "device"` and call `gai.worker_fcr_changes_for_manager` when `target_type == "manager"`.
  - Update `gai/configstore/store.py:447` to run drift detection whenever `changed_line_texts` is non-empty, passing `target_type=target_type`.
  - Update `docs/database.md`.
- **Tests:** `tests/db/test_configstore_db.py` (migration up/down/up, unmatched FMC change -> `drift=true`, FTD FCR matched -> `drift=false`, no `device_id`/`manager_id` collision) and `tests/unit/test_configstore.py`.

### 3. D-7 — Evidence report must not label `"fcr_matched"` when no FCR matched
- **Root cause:** `gai/configstore/report.py:319-321` assigns `status = "fcr_matched"` to every `drift=False` row even when `matched_fcrs` is empty.
- **Fix:**
  - Expand `ChangedVersionEvidence.status` to `Literal["fcr_matched", "resolved", "unresolved", "no_fcr_match"]`.
  - Assign `"fcr_matched"` **only** when `not is_drift and bool(matched)`; `"resolved"` when `resolutions` is non-empty; `"unresolved"` when `is_drift and not resolutions`; and `"no_fcr_match"` when `not is_drift and not matched and not resolutions`.
  - Render `"no_fcr_match"` with `badge-warn` (not `badge-ok`) in `render_evidence_html`.
- **Tests:** `tests/unit/test_configstore.py` and `tests/db/test_configstore_db.py`.

### 4. D-8 — Supported TLS verification / CA bundle for FMC in worker and CLI
- **Root cause:** `deploy/compose/docker-compose.yml` does not pass `GAI_VERIFY_TLS` or a CA certs directory to `worker`, `deploy/lib.sh` does not emit `GAI_VERIFY_TLS`, `scripts/device-backups-run.py` lacks `--ca-bundle` / `--insecure`, and `gai/fmc/client.py:62` names options that `device-backups-run.py` does not accept.
- **Fix:**
  - Never default to insecure (`GAI_VERIFY_TLS` defaults to `true` everywhere).
  - `deploy/lib.sh`: default `GAI_VERIFY_TLS="${GAI_VERIFY_TLS:-true}"`, write `GAI_VERIFY_TLS` to `/run/gai/stack.env` and bootstrap env, ensure `$GAI_JOBS_ETC/certs` exists (`0755`).
  - `install.sh` (outside password lines): ensure `$GAI_JOBS_ETC/certs` exists (`0755`, `root:$GAI_JOBS_GROUP`).
  - `deploy/compose/docker-compose.yml`: pass `GAI_VERIFY_TLS: ${GAI_VERIFY_TLS:-true}` to `worker` and mount `${GAI_JOBS_ETC:-/etc/gai-jobs}/certs:/etc/gai-jobs/certs:ro` (never mounting `/etc/gai/tls`, which can hold Caddy's `privkey.pem`).
  - `gai.env.example`: document `GAI_VERIFY_TLS` (default `true`, `/etc/gai-jobs/certs/<file>.pem` for CA bundle, `false` lab-only).
  - `gai/backups/cli.py`, `gai/backups/runner.py`, `gai/worker/allowlist.py`: add `--ca-bundle FILE` and `--insecure` to `device-backups-run.py` (`make_backups_parser`), thread `verify` to `_run_fmc_config_backup` (defaulting to `get_settings().gai_verify_tls`), and register `--ca-bundle` in `ALLOWED_SCRIPTS["device-backups-run.py"].path_flags`.
  - `gai/fmc/client.py`: update `_auth_error_cause` TLS hint so it names both CLI flags (`--ca-bundle FILE`, `--insecure` for lab only) and worker/env configuration (`GAI_VERIFY_TLS=/etc/gai-jobs/certs/fmc-ca.pem`, or `GAI_VERIFY_TLS=0` for a lab FMC with a factory self-signed cert).
- **Tests:** `tests/unit/test_fmc_client.py`, `tests/unit/test_portal_stack_config.py`, `tests/worker/test_backups.py`.

### 5. D-9 — Drift and FMC backup metrics writable by worker and jobs user
- **Root cause:** `deploy/compose/docker-compose.yml` does not mount `$GAI_JOBS/metrics` into `worker`, and `install.sh` / `deploy/lib.sh` / `bin/gaictl` create `$GAI_JOBS/metrics` as `0755 root:gai`, denying writes by `gai` and container `worker` (`uid=1000`, `group_add: gai`).
- **Fix:**
  - `deploy/compose/docker-compose.yml`: mount `${GAI_JOBS:-/var/lib/gai-jobs}/metrics:/var/lib/gai-jobs/metrics` in `worker.volumes`.
  - `install.sh`, `deploy/lib.sh`, `bin/gaictl` (outside password lines / `rotate-db-passwords`): create/chmod `$GAI_JOBS/metrics` as `2775` owned by `root:$GAI_JOBS_GROUP` so `root`, `gai`, and `worker` (`GAI_JOBS_GID`) can all write `.prom` files atomically while `alloy` reads them `:ro`.
- **Tests:** `tests/unit/test_observability_config.py` and `tests/unit/test_portal_stack_config.py`.

### 6. D-12 — Normalise IOS startup `Using N out of M bytes` header
- **Root cause:** `gai/drivers/ios.py:_CONFIG_STRIP_PATTERNS` does not strip IOS/IOS-XE startup-config size headers (`Using 1398 out of 524288 bytes` or `Using 909 out of 524288 bytes, uncompressed size = 1334 bytes`).
- **Fix:** Add `re.compile(r"^\s*Using\s+\d+\s+out\s+of\s+\d+\s+bytes?(?:\s*,.*)?\s*$", re.IGNORECASE)` to `_CONFIG_STRIP_PATTERNS` in `gai/drivers/ios.py`.
- **Tests:** `tests/unit/test_ios_driver.py` (both router and switch variants, verifying running and startup hash identically when only that header differs).

### 7. D-13 — FMC rule rename diff shows only changed fields
- **Root cause:** `gai/configstore/diff.py:_index_fmc_entities` keys entries by `f"access_rule:{pid}:{rid} ({rname})"` (including mutable `name`), so renaming any rule/policy/object produces a full delete + add instead of an in-place diff.
- **Fix:** Separate stable ID keys (`access_rule:{pid}:{rid}`, `access_policy:{pid}`, `nat_rule:...`, `prefilter_rule:...`, `object:{otype}:{oid}`, etc.) from display labels (`... ({name})`) in `gai/configstore/diff.py`, and match entities in `_diff_fmc_json` by stable ID while preserving human-readable section headers.
- **Tests:** `tests/unit/test_configstore.py`.

### 8. D-15 — Portal backs up `all` (running + startup) instead of `running` only
- **Root cause:** `web/src/features/backups/DevicesGridPage.tsx:211`, `BackupJobPanel.tsx:151`, `SchedulesPage.tsx:245`, `web/src/features/devices/FirewallDetailPage.tsx:265`, and `web/src/features/backups/api.ts:260` hard-code/default `backup_kind: "running"` instead of `"all"`.
- **Fix:** Change all five places to `"all"`, matching the API default and scheduled backups.
- **Tests:** `web/src/features/backups/backups.test.tsx` and `web/src/features/devices/devices.test.tsx`.

### 9. D-18 — Workflow fails loudly on unexpected per-device activity result type
- **Root cause:** `gai/worker/workflows.py:137-163` handles `BackupDeviceActivityOutput` and `BaseException` with no `else:` branch, silently dropping any other return type.
- **Fix:** Add an explicit `else:` branch that logs an error via `workflow.logger.error(...)` and records a `failed` `BackupDeviceActivityOutput` (`error_class="UnexpectedActivityResult"`) so `finalize_backup_job` marks the device and job failed instead of succeeding with `total_devices=0`.
- **Tests:** `tests/worker/test_backups.py`.

### 10. D-19 — Revert to an earlier identical config flagged as drift (decision per WP-20 spec)
- **Decision per WP-20 spec:** In `docs/workpackages/WP-20-device-config-management.md`, drift is `false` only when the changed lines match an FCR plan in the interval and `true` otherwise; drift resolutions are explicit, audited human actions (`fcr.review`) for PCI DSS 1.2.2 / 1.2.8 governance. Automatically clearing an open drift when a config reverts to a prior hash would allow an unauthorized change + manual rollback to silence itself without engineer review. Therefore, keeping `drift=true` on an unmatched revert version is intentional.
- **Action:** Document this workflow in `docs/how-to/11-device-backups.md` §8 (resolve the original drift as **Reverted on device** pointing to the revert version, and resolve the revert version itself as **Expected change**) and record the decision in the PR under **Decisions I made**, backed by a regression test in `tests/db/test_configstore_db.py`.

## Documentation Updates
Update in the same commit as the code/deploy changes:
- `docs/how-to/08-operate-the-portal.md` (metrics directory permissions/mount, `GAI_VERIFY_TLS` / `/etc/gai-jobs/certs` note, portal config backup collects `all` kinds).
- `docs/how-to/11-device-backups.md` (FMC incomplete export failure, FMC policy drift matching, `no_fcr_match` evidence status, `GAI_VERIFY_TLS` & `/etc/gai-jobs/certs`, `metrics` permissions, D-19 revert resolution procedure, portal `all` backup kind).
- `docs/how-to/13-run-each-script.md` (`device-backups-run.py` `--ca-bundle` / `--insecure`, `fmc-policy-config-backup.py` failure on partial errors & `GAI_VERIFY_TLS`, `device-drift-evidence-report.py` `no_fcr_match` status).
- `docs/database.md` (migration `0024`).

## Verification Plan
1. Activate `/home/umar/dev/gnoc_ai/.venv` and run targeted pytest suites with `PYTHONPATH=$PWD` before and after fixes.
2. Run `tests/db` against a throwaway Postgres container for migration `0024`.
3. Run `flock /tmp/gai-check.lock tools/qa/check.sh` until `RESULT: PASS` (if G18 times out locally while NetBox starts, record under **Blocked**).
4. Push `fix/t12-backup-defects-batch` and open a draft PR using `.github/pull_request_template.md`.
