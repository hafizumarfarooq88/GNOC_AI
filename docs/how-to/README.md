# How-to guides

Step-by-step guides with every command explained, written for someone new to Linux
and Docker. They are updated with every release that changes how GAI is installed or run.

| Guide | Use it to |
| --- | --- |
| [00 – GAI in plain words](00-gai-in-plain-words.md) | Start here: what GAI does (firewall change requests, and backups, compare and drift for firewalls, switches and routers), the words you will see, the portal, how GAI keeps devices and secrets safe, all 40 scripts in plain words, what is coming next, and everyday tasks ([Word copy](00-gai-in-plain-words.docx)) |
| [01 – Deploy GAI on a new VM](01-deploy-gai-on-a-new-vm.md) | Build a GAI server from an empty VM: prepare Ubuntu, configure `gai.env`, certificates, backups, first admin login, `doctor` checks, and upgrades |
| 02 – Run the collectors in the lab | *Written in WP-01 task T10* |
| [03 – Set up the coding agents on the lab VM](03-set-up-coding-agents-on-the-lab-vm.md) | Install Antigravity CLI, Claude Code and their tools under a restricted user, lab VM only |
| [05 – Run the ASA FCR demo](05-run-the-asa-fcr-demo.md) | Show GAI logging in to an ASA, discovering it, updating NetBox, checking FCR flows, validating with packet-tracer and preparing the configuration |
| [06 – Run the FCR demos from a Word document](06-run-the-fcr-demos-from-word.md) | Read an FCR .docx and run GAI's scripts by hand (no AI), or let the GAI agent (Claude Code) do it, ending with the Word evidence report |
| [07 – Process FCRs automatically from an inbox folder](07-process-fcrs-automatically.md) | Drop FCRs in a folder and let GAI find the right firewalls in NetBox and prepare them on each, every minute, without AI; keep NetBox up to date from every device |
| [08 – Operate the GAI portal platform](08-operate-the-portal.md) | Check health (`doctor`), manage users & roles, reset MFA, renew/replace TLS certs, run encrypted backups/restore drills, read monitoring alerts, connect Jira Cloud, and check CI gates |
| [09 – Use the GAI portal](09-use-the-portal.md) | Sign in, read the home dashboard, search the FCR queue, inspect flows and deliverables, watch live runs, upload approved FCRs, check one flow, sync NetBox, use the Time Machine, and download evidence ZIPs |
| [10 – Add devices in NetBox for backup](10-add-devices-for-backup.md) | Prepare switches, routers, and firewalls in NetBox (custom fields, platform slugs, role mapping, OpenBao credential refs), run `netbox-device-inventory-export.py` (dry run and `--apply`), and fix any "not configured for backup" reason |
| [11 – Manage device backups, show commands, compare, and drift](11-device-backups.md) | Run fleet and single-device backups (portal and CLI), check SSH host keys (`tofu` vs `strict`), build selectors and schedules (`tz=site`), manage show-command sets, compare configs, resolve drift, restore by hand, check FMC system backups, apply retention, and handle alerts |
| [12 – Run the CI checks on your own machine](12-run-ci-on-your-own-runner.md) | Set up a self-hosted GitHub Actions runner VM so a private repository's checks run free on your own machine, switch CI to it with one repository variable, switch back, and keep it healthy |
| [13 – Run each GAI script by hand](13-run-each-script.md) | The user manual for all 40 scripts in `scripts/`: what each does, what it needs first, worked examples you can replay with no devices, every option, exit codes and output files, and what every error message means (wrong password, host key changed, unreachable, refused command, missing credential, database down), plus how to run a script inside the GAI worker container |

Also see [../operations.md](../operations.md) for day-to-day operations, backups and restore.
