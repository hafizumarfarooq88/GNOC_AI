# GAI — GNOC AI Agent

Automates Firewall Change Requests (FCRs) from Jira Cloud. GAI plans each change on
Cisco ASA and FMC/FTD, an on-shift GNOC engineer approves it, and GAI deploys it and
proves the result. Deterministic scripts make every firewall change; LLMs only read,
plan and explain.

**Status:** build step 1 (foundation). Running the installer gives you secrets
(OpenBao), the database, IPAM (NetBox) and Batfish. The FCR pipeline, FTD Policy
Analyzer and web portal arrive in later steps.

## Install on a lab VM

**New to Linux or Docker?** Follow the full step-by-step guide:
[docs/how-to/01-deploy-gai-on-a-new-vm.md](docs/how-to/01-deploy-gai-on-a-new-vm.md).
The short version:

Use Ubuntu Server 24.04 with 8 vCPU, 32 GB RAM and 200 GB disk (minimum 4 vCPU,
16 GB, 50 GB).

```bash
sudo git clone git@github.com:hafizumarfarooq88/GNOC_AI.git /opt/gai   # needs the deploy key, see the guide
cd /opt/gai
sudo cp gai.env.example gai.env      # edit: bind address, NetBox port, firewalls to check
sudo ./install.sh --config gai.env
```

The installer:
- checks the VM;
- installs Docker;
- starts OpenBao and generates every password into it;
- creates the databases and runs migrations;
- starts NetBox and Batfish;
- finishes with a health check.

It is safe to run again; a second run repairs a broken install.

To upgrade later:

```bash
cd /opt/gai && git pull && sudo ./install.sh --upgrade
```

## Day-to-day

```
sudo gaictl status           # what's running
sudo gaictl doctor           # health checks, in plain language
sudo gaictl logs netbox      # logs for one service
sudo gaictl restart batfish  # restart one service
sudo gaictl support-bundle   # logs + health with secrets removed, to attach in chat
```

See [docs/operations.md](docs/operations.md) for reboots, unsealing, backups and
common faults.

## Repository layout

| Path | What it is |
| --- | --- |
| `install.sh`, `bin/gaictl`, `deploy/` | Installer, operations tool, Compose stack, pinned versions |
| `db/` | Alembic migrations and seed data for the `gai` schema ([docs/database.md](docs/database.md)) |
| `fwexpert/` | Cisco Firewall Expert toolkit (FMC/ASA scripts), imported unchanged |
| `tests/` | Database tests (real Postgres + pgvector) and repository guards (`tests/guards`) |
| `scripts/` | Every GAI job as a self-explanatory script, runnable by hand without AI ([index](docs/scripts/README.md)) |
| `tools/qa/check.sh` | The quality gate every change must pass |
| `docs/workpackages/`, `docs/qa/` | Build work packages, QA and audit process |
| `AGENTS.md` | Standing rules for coding agents (Antigravity CLI) |
| `.github/workflows/ci.yml` | CI: toolkit tests, migrations, installer lint |

Planned next: `fpa/` (FTD Policy Analyzer), `asa/` and `ftd/` change paths,
`collectors/`, `ipam_sync/`, `mcp/`, `api/` and the web portal.

## Rules

- Nothing in the firewall write path calls an LLM.
- No secrets in this repository or in `gai.env`; they live in OpenBao.
- No customer configurations in this repository. Test data is sanitized.
