# Cisco Firewall Expert Workspace

A portable, platform-agnostic toolkit and AI Agent customization package designed to extract, analyze, and modify Cisco ASA and Cisco Firepower (FTD/FMC) configurations. It is optimized for IPSec VPNs (policy-based and route-based VTIs), Access Control Lists (ACLs), and Network Address Translation (NAT).

This project can be loaded as a custom skill into Antigravity, OpenCode, Claude Code, or run directly as standalone command-line Python tools.

## Quick Start — No Python or JSON Knowledge Required

If you don't want to write JSON files or remember command-line flags, use the guided wizard
instead of the tools below:

- **Windows:** double-click `run_migration_wizard.bat` in this folder.
- **Any OS:** `python scripts/migrate_wizard.py`

It asks plain questions (pick a file by number, yes/no, pick a zone/policy by number — never a
UUID or JSON to type), always runs a safe dry-run first and shows you what it found, and only
writes anything to a live FMC after you type an explicit confirmation. See
`docs/lab_fmc_walkthrough.md` for the full walkthrough of what each step does.

Everything below this section documents the individual command-line tools the wizard is built on
top of, for anyone who wants more control.

## API-Deployment Safeguards (read this before any live FMC push)

The recommended path for any live FMC push -- `migrate_plan.py` + `migrate_apply.py` (or the
guided wizard, which uses the same engine for its live push) -- has these safeguards built into
the code itself, regardless of who or what is running the script:

- **Plan, then apply.** `migrate_plan.py` connects to the FMC read-only and computes a complete,
  frozen, ready-to-push configuration -- every batch, every object/group's exact wire name, every
  NAT rule -- and writes it to a JSON plan file plus a human-readable report (which of it is new
  vs. reused, and a full batch-by-batch "READY-TO-PUSH BATCHES" preview) for review and sign-off
  *before* anything is ever written to the FMC.
- **Batches of at most 10, and every batch is shown and approved BEFORE it is sent -- never
  after.** No single API call ever creates more than 10 objects/object-groups/NAT rules
  (`replicate_config.MAX_BATCH_SIZE`, fixed at plan time). `migrate_apply.py` shows each batch --
  a readable summary and the exact JSON it's about to POST, written to a file -- and requires an
  explicit approval for that specific batch before sending it. Declining any batch stops the
  *entire* apply run right there; nothing after that point is sent, and nothing already pushed is
  ever undone automatically.
- **Resumable, without re-deriving state from FMC object names.** Every batch's outcome is
  written immediately to a resumable state file (`output/apply_state_<plan>.json`). Re-running the
  same `migrate_apply.py` command later skips every already-pushed batch (no FMC contact for it)
  and picks up exactly where you stopped -- it never tries to detect "already exists" by matching
  FMC object names, which doesn't work reliably once objects carry the `DTA_` prefix.
- **`DTA_` name prefix + `Deployed_Through_API` description** on everything this tool actually
  *creates* (never on objects/groups it merely *reuses* by matching the existing FMC
  configuration -- those are left completely untouched).

`replicate_config.py`'s own standalone `--push` CLI (a lower-level, single-command tool with no
separate plan-review step) still applies the `DTA_`/batch-cap/reuse safeguards above, but uses an
older post-push "continue to the next batch?" prompt instead of the pre-push, resumable engine
described here -- use `migrate_plan.py` + `migrate_apply.py` (or the wizard) for the approve-
before-send, resumable workflow.

These are workflow safety gates (batch caps, review-before-write, audit tagging) -- not a
restriction on *who* invokes the scripts. Nothing in the code detects or blocks agent-driven
execution; this project also ships as an AI Agent skill/system prompt (see "AI Agent Integration"
below). Whether you run these scripts by hand at a terminal or orchestrate them through an agent
is entirely up to your own environment's policy.

**`docs/api_deployment_policy_runbook.md`** is written for the specific case of running each
script by hand, one at a time, from a terminal -- a step-by-step operator's guide (what each
script does, what it outputs, and how to review/approve before moving to the next one) for anyone
who wants a manual, mistake-resistant walkthrough of the full plan-review-apply sequence,
including how resume works.

## Folder Structure

```text
cisco_firewall_expert/
├── .agents/
│   └── skills/
│       └── cisco_firewall_expert/
│           └── SKILL.md                 # Antigravity skill wrapper
├── scripts/
│   ├── parse_cisco_config.py            # Parses ASA/FTD raw running configurations
│   ├── fetch_asa_vpn.py                 # Connects to Cisco ASA via SSH (Netmiko)
│   ├── fetch_fmc_vpn.py                 # Connects to Cisco FMC via REST API
│   ├── extract_vpn_config.py            # Extracts VPN-relevant config (crypto/VTI/NAT) between two sites
│   ├── analyze_change_request.py        # Compares change requests (.docx / .md) to configs
│   ├── generate_config_changes.py       # Generates ASA CLI commands or FMC REST API JSON
│   ├── replicate_config.py              # Full migration engine: ASA -> FMC/Terraform/Ansible, with live FMC push
│   ├── reconcile_migration.py           # Offline accuracy gate: proves every object/group/NAT rule survives the pipeline
│   ├── migrate_plan.py                  # Plan/apply workflow, step 1/2: read-only plan against the live FMC
│   ├── migrate_apply.py                 # Plan/apply workflow, step 2/2: applies an approved plan, batch by batch
│   └── migrate_wizard.py                # Guided, no-JSON/no-flags interactive wrapper around the tools above
├── run_migration_wizard.bat             # Double-click launcher for migrate_wizard.py (Windows)
├── docs/
│   ├── api_deployment_policy_runbook.md # Step-by-step plan/apply procedure + company policy detail
│   └── lab_fmc_walkthrough.md           # Full walkthrough of the wizard against a lab FMC
├── templates/
│   └── change_request_template.md       # Markdown template for change requests
├── examples/
│   ├── sample_asa_config.txt            # Mock ASA configuration text
│   ├── sample_change_request.docx       # Mock MS Word change request form
│   └── sample_fmc_api_response.json     # Mock FMC API response JSON
├── input/                               # PUT YOUR RAW CONFIGURATIONS HERE
├── output/                              # AGENT WILL STORE COMPLETED OUTPUTS HERE
├── tests/                               # Automated unit test suite
├── requirements.txt                     # Standard Python dependencies
├── SYSTEM_INSTRUCTIONS.md               # Portable system prompt / runbook for agents
└── README.md                            # Setup and usage instructions
```

## Setup Instructions

1. Ensure you have **Python 3.8+** installed.
2. Install the required dependencies:
   ```bash
   pip install -r requirements.txt
   ```

## Usage

### 1. Offline Mode: Parse Configuration Backups
If the device is not accessible, place your running-configuration text file inside the `input/` directory (e.g., `input/asa_running.txt`) and run:
```bash
python scripts/parse_cisco_config.py --file input/asa_running.txt --output output/parsed_config.json
```

### 2. Active Mode: Fetch Live Cisco ASA Configurations
To connect to an active Cisco ASA via SSH and extract configuration data. Omit `--password` to be
prompted securely via `getpass` instead of passing it on the command line (visible in `ps`/shell
history):
```bash
python scripts/fetch_asa_vpn.py --host 192.168.1.1 --username admin --output output/parsed_asa_live.json
```

### 3. Active Mode: Fetch Live FMC API Configurations
To retrieve Site-to-Site VPN settings and network objects from Cisco FMC. As above, omit
`--password` for a secure prompt. TLS certificate verification is on by default; use `--ca-bundle`
to trust a specific CA, or `--insecure` for lab FMCs with self-signed certificates:
```bash
python scripts/fetch_fmc_vpn.py --host fmc.domain.local --username admin --output output/parsed_fmc_live.json
```

### 4. Analyze a Firewall Change Request
To evaluate if a requested port/protocol flow is already whitelisted in the parsed configuration:
```bash
python scripts/analyze_change_request.py --config output/parsed_config.json --request examples/sample_change_request.docx
```

### 5. Generate Configuration Changes
To generate the necessary commands/payloads to whitelist a blocked flow:
```bash
python scripts/generate_config_changes.py --request examples/sample_change_request.docx --platform asa --output output/changes.txt
```

### 6. Replicate/Migrate a Full Configuration (ASA -> FMC / Terraform / Ansible)
`replicate_config.py` is the full migration engine. It parses a source ASA config, optimizes it
(deduplication, orphan removal), and generates output for the target platform. Add `--push` to
write live objects to an FMC instance instead of (or in addition to) generating static output.

```bash
# Offline: generate replicated ASA CLI, Terraform, or Ansible output
python scripts/replicate_config.py --source input/asa_running_config.txt --target-platform terraform --output output/replicated_config.tf

# Live push to FMC, with value-based dedup against existing objects, rollback on failure, and a dry run first
# (omit --fmc-pass to be prompted securely instead)
python scripts/replicate_config.py --source input/asa_running_config.txt --push \
    --fmc-host fmc.domain.local --fmc-user admin \
    --dry-run --rollback-on-fail --zone-map zones.json \
    --nat-policy-uuid YOUR_NAT_POLICY_UUID --acp-uuid YOUR_ACP_UUID --deploy
```
> **PowerShell users:** replace `YOUR_NAT_POLICY_UUID` / `YOUR_ACP_UUID` with the real UUID values
> (no angle brackets — PowerShell reserves `<`/`>` and errors out if you paste a literal
> `<placeholder>`). Also, PowerShell doesn't understand a trailing `\` for line continuation the
> way bash does — either paste the whole command as one line, or replace each trailing `\` with a
> backtick `` ` ``.
Key flags: `--dry-run` (simulate without writing to FMC), `--rollback-on-fail` (stack-based DELETE
rollback if a step fails), `--zone-map` (JSON mapping of ASA interface names to FMC security
zones), `--nat-policy-uuid` / `--acp-uuid` (target FMC policies for NAT/ACL rule migration),
`--deploy` (trigger FMC policy deployment after a successful live push), `--ca-bundle` / `--insecure`
(TLS verification against a specific CA bundle, or disabled entirely for lab/self-signed FMCs;
verification is on by default).

### 7. Reconcile a Migration Before Trusting It (Run This First)
`reconcile_migration.py` runs the exact same in-process pipeline `replicate_config.py --push`
uses (parse -> sanitize -> dry-run push) and reconciles, category by category, the count of
objects/object-groups/NAT rules in the source config against what the pipeline actually
processed. Any silent drop — an object that never made it into a create/skip bucket, a NAT rule
skipped because a referenced object couldn't be resolved — is printed individually with the raw
source line, instead of trusting a summary count. No network calls are made. Exit code is 0 on a
clean reconciliation, 1 otherwise, so it can gate further steps:
```bash
python scripts/reconcile_migration.py --source input/asa_running_config.txt --output output/reconciliation_report.txt
```
This does not by itself prove a live FMC will accept every object (schema quirks, existing-object
conflicts, etc. can only be caught by an actual lab run) — it proves the *translation* is
complete and internally consistent before you spend time on a lab FMC run at all.

### 8. Extract VPN-Relevant Configuration Between Two Sites
`extract_vpn_config.py` pulls out the crypto maps, VTI tunnels, NAT exemptions, and ACLs relevant
to a specific site-to-site VPN out of a larger running-config. It is a fully argument-driven CLI:
nothing about a specific customer or environment is hardcoded. Only `--peer-ip` is required —
the crypto map, ACL, IKEv2 proposal, and local/remote networks are auto-detected from the source
config; pass the other flags explicitly if auto-detection can't confidently resolve them (e.g. the
ACL uses object-groups instead of literal subnets):
```bash
python scripts/extract_vpn_config.py --source input/asa_running_config.txt --peer-ip 203.0.113.5
```
Optional overrides: `--crypto-map-name` / `--crypto-map-seq`, `--acl-name`, `--proposal-name`,
`--local-net` / `--remote-net` (repeatable), `--local-group` / `--remote-group` (only included in
the output if provided), and `--output` (default:
`output/extracted_vpn_config_<timestamp>.txt`).

---

## AI Agent Integration

This workspace contains instructions that turn any advanced LLM-based coding agent into a Cisco Firewall Expert.

* **Claude Code / OpenCode:** Simply point the agent to `SYSTEM_INSTRUCTIONS.md` or instruct it:
  > "Read the system instructions in SYSTEM_INSTRUCTIONS.md and act as the Cisco Firewall Expert. Read the config file in input/running-config.txt, analyze it, and write the outputs in the output/ folder."
* **Antigravity:** When you set this folder as your active workspace, it automatically detects and loads the custom skill defined in `.agents/skills/cisco_firewall_expert/SKILL.md`.

## Running Verification Tests
To run the automated tests locally:
```bash
python -m unittest discover -s tests -p "test_*.py"
```
