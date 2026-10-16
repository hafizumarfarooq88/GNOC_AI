# GAI scripts: index and manual operation

GAI is built so that every step can run **without any AI**. The agents only call these scripts;
if AI is not allowed or not available, an engineer runs the same scripts in the same order and
gets the same result. Every script is in `scripts/` and explains itself with `--help`.

## How to read a script's name

`<platform>-<subject>-<action>.py`, for example `fmc-license-check.py`:

| Part | Meaning |
| --- | --- |
| platform | Where it acts: `fmc`, `ftd`, `asa`, `asa-to-fmc` (migration), `netbox`, `jira`, `fcr` (the change request), `gai` (the platform). `run-all-…` runs other scripts. |
| subject | What it works on: `static-nat`, `network-objects`, `access-rules`, `running-config`, `license` … |
| action | What it does (below) |

| Action | Changes a firewall? | Meaning |
| --- | --- | --- |
| `collect`, `check`, `snapshot`, `record`, `poll`, `export` | No | Reads and records |
| `sync`, `import`, `register` | No (writes GAI or NetBox only) | Updates GAI's own data |
| `plan`, `generate`, `validate` | No | Works out or verifies a change |
| `apply`, `rollback`, `migrate` | **Yes** | Dry run by default; needs `--execute` |

Every script supports `--dry-run`, `--json` and `--help`, and exits 0 (success), 1 (failure)
or 2 (some devices failed).

## Index

| Script | Changes firewalls | What it does | Run it when |
| --- | --- | --- | --- |
| `fmc-api-responses-record.py` | No | Saves sanitized FMC API responses as test fixtures | Recording offline test fixtures from an FMC |
| `asa-command-outputs-record.py` | No | Saves sanitized ASA `show` outputs as test fixtures | Recording offline test fixtures from an ASA |

## Manual FCR runbook without AI (target, filled in as scripts are built)

This is the order an engineer follows to implement an FCR by hand with GAI's scripts. Names
marked *planned* arrive in later work packages; the names are fixed now so docs and habits
don't change later.

| # | Script | Changes firewalls | Step |
| --- | --- | --- | --- |
| 1 | `jira-fcr-poll.py` | No | Pull the ticket into GAI (WP-01) |
| 2 | `fcr-intent-validate.py` *planned* | No | Check the request file: sources, destinations, ports, firewalls. Without AI, the engineer fills `fcr-intent-template.yaml` from the ticket, or GAI reads it from structured Jira fields |
| 3 | `fmc-license-check.py` / `fmc-policy-snapshot.py` / `asa-running-config-snapshot.py` | No | Fresh licences and policy (WP-01) |
| 4 | `asa-fcr-coverage-check.py`, `fmc-fcr-coverage-check.py` *planned* | No | Already allowed, partly allowed, or missing? |
| 5 | `asa-change-commands-generate.py`, `fmc-change-plan-generate.py` *planned* | No | Build the exact change and its undo |
| 6 | `fcr-reviewer-pack-export.py` *planned* | No | One file for the reviewing engineer |
| 7 | `asa-change-commands-apply.py`, `fmc-change-plan-apply.py` *planned* | **Yes** (`--execute`) | Push after approval |
| 8 | `asa-fcr-change-validate.py`, `fmc-fcr-change-validate.py` *planned* | No | Prove the traffic is now allowed and nothing else changed |
| 9 | `asa-change-commands-rollback.py`, `fmc-change-plan-rollback.py` *planned* | **Yes** (`--execute`) | Undo if validation fails |

ASA→FMC migration scripts from Cisco Firewall Expert get the same treatment in the migration
work package, for example `asa-to-fmc-network-objects-migrate.py`,
`asa-to-fmc-network-object-groups-migrate.py`, `asa-to-fmc-static-nat-migrate.py`. The original
`fwexpert/scripts/standalone/step*.py` files stay unchanged underneath, so their tests keep
passing.
