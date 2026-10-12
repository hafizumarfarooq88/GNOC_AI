# fwexpert — Cisco Firewall Expert toolkit (imported)

Hafiz's Cisco Firewall Expert scripts, imported from the `cisco_firewall_expert`
workspace on 2026-10-12. The code is **unchanged**, apart from removing customer
names from three test docstrings and one doc line.

GAI uses these scripts as its deterministic FMC/ASA layer. They contain **no LLM
calls**, and that must stay true.

| Path | What it is |
| --- | --- |
| `scripts/fmc_toolkit.py` | FMC client: auth, token refresh, retries, pagination, batched bulk POST, DTA_ tagging, lock/unlock, rollback, deploy |
| `scripts/parse_cisco_config.py` | ASA running-config to JSON |
| `scripts/standalone/step1..7` | Objects, groups, service objects, NAT migration, validation (step 6 is an intentional stub) |
| `scripts/migrate_plan.py`, `migrate_apply.py` | Plan / approve-each-batch / resumable apply |
| `scripts/replicate_config.py` | Older full migration engine (migration track only) |
| `tests/` | 203 tests, incl. `mock_fmc_server.py` |

Not imported: `input/`, `output/`, reports (customer data), `Standalone_Commands.txt`,
`tests/test_cisco_tools.py` and its helper (Word change-request parsing, not on the
FMC path).

## Run the tests

```
cd fwexpert
pip install -r requirements.txt
pytest -q
```

## Planned changes (build step 2)

See the GAI Build Plan, "Cisco Firewall Expert reuse":
non-interactive mode, JSON results with created IDs, one de-duplicated library
(`replicate_config.py` and `fmc_toolkit.py` share most code), parser additions for
`access-group`, service objects in ACLs, `any4/any6`, `remark`, `time-range`, and
FMC 6.6.4 / 7.0.x API tests.
