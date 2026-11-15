# Network configuration management (NCM) and config backup tools, 2025–2026: feature inventory compared with GAI

Context: GAI's backup module covers CatTools-style config backup for Cisco IOS/IOS-XE, NX-OS, ASA, Mellanox Onyx, FTD running-config, FMC policy export and the FMC system-backup check. It runs scheduled backups and run-now (per device, multi-select, select-all). It stores a version only when the config changed, masks secrets, shows side-by-side diffs, and raises a drift alert when a change has no matching change request. It also runs read-only allowlisted show-command sets, scheduled and on demand, which are versioned and diffable.

Research date: 2026-11-15. The budget was about 18 searches and fetches, so several vendor claims rest on search snippets, not full-page reads. These are flagged where it matters.

## Q1. Feature inventory by tool: backup schedules, real-time change detection, diff, baseline, compliance, remediation, push/templates, firmware, vulnerability, inventory/EOL, restore, approval, RBAC, audit, vendor count, API

### Takeaway
Every commercial NCM tool has scheduled backup, diff, change alerts and restore. The paid differentiators in 2025–2026 are compliance policy packs (STIG/PCI/NIST), CVE matching against NVD or vendor feeds, firmware upgrade automation, template push with approval workflow, and now AI assistants. GAI's backup module matches the basic tier (backup, dedup, diff, drift). Its distinctive feature is tying drift to change requests, and no competitor found does that natively. It lacks compliance rules, CVE matching, firmware automation and restore-to-device.

### Cited Findings

**SolarWinds Network Configuration Manager (Observability Self-Hosted / Orion module)**
- Its product page lists scheduled automated backups and restore to last-known-good, real-time change alerts, side-by-side diffs and change history. It also lists compliance policy checks and audit reports (DISA STIG, NIST FISMA, HIPAA, PCI DSS, SOX), vulnerability correlation with the NIST NVD, out-of-the-box firmware upgrade templates, approval workflows for changes, device and custom templates and CLI scripts, and bulk deployment to device groups. No vendor list is published and the NCM section does not mention AI. — [SolarWinds NCM page](https://www.solarwinds.com/network-configuration-manager)
- It upgrades firmware on many devices at once, with parallel upgrade operations. — [AddictiveTips review](https://www.addictivetips.com/net-admin/solarwinds-network-configuration-manager/)
- The 2025 releases (2025.2.1, 2025.4.1) mostly fixed CVEs in the underlying SolarWinds Platform, for example an XSS in user-created URL fields. — [NCM 2025.2.1 release notes](https://documentation.solarwinds.com/en/success_center/ncm/content/release_notes/ncm_2025-2-1_release_notes.htm); [NCM 2025.4.1 release notes](https://documentation.solarwinds.com/en/success_center/ncm/content/release_notes/ncm_2025-4-1_release_notes.htm)

**SolarWinds Kiwi CatTools**
- Features: automated config backups, bulk changes, config comparison, change auditing, unauthorized-change alerts, rollback, IPv4/IPv6, a built-in TFTP server and reporting. It runs on Windows. — [Kiwi CatTools datasheet (8/22/2025)](https://www.solarwinds.com/resources/datasheet/kiwi-cattools-datasheet); [What's new](https://www.solarwinds.com/kiwi-cattools/whats-new)
- "Kiwi CatTools NG" is a rewrite on .NET with gRPC, a SQLite database and stronger encryption. SolarWinds keeps separate legacy docs for 3.12.7 and earlier. — [Legacy KCT docs](https://documentation.solarwinds.com/en/success_center/kct-legacy/content/kct_documentation.htm)
- The 3.12.5 release added Windows 11 support and 3.12.6 changed licensing. — [THWACK 3.12.5](https://thwack.solarwinds.com/discussion/150902/announcing-solarwinds-kiwi-cattools-3-12-5-is-generally-available); [THWACK 3.12.6](https://thwack.solarwinds.com/discussion/151722/announcing-solarwinds-kiwi-cattools-3-12-6-is-generally-available)
- rConfig, a competitor, says the current line is "Kiwi CatTools NG 2026.2.1" with docs updated in June 2026, so the product is still developed, not end-of-life. Its comparison says CatTools lacks EOL device management. — [rConfig: CatTools alternative](https://www.rconfig.com/kiwi-cattools-alternative) (interested party)

**ManageEngine Network Configuration Manager**
- Features: scheduled and on-demand backups, real-time change detection, rollback, "Configlets" automation, compliance management, support for 200+ vendors, and a distributed Enterprise edition for multiple sites. — [SourceForge listing](https://sourceforge.net/software/product/Network-Configuration-Manager-ManageEngine/); [Capterra](https://www.capterra.com/p/172274/Network-Configuration-Manager/)
- Its device templates define the backup commands per device type. — [ME NCM template list](https://www.manageengine.com/network-configuration-manager/templates/all-template.html); [Supported device models](https://www.manageengine.com/network-configuration-manager/view-device-models.html)

**BackBox (renamed "Kilter" platform, 2025–2026)**
- Supports 180+ network and security vendors. — [BackBox supported devices](https://backbox.com/supported-devices/)
- Cisco solution brief: validated backups, single-click restore and patching for Cisco. — [BackBox Cisco brief](https://info.backbox.com/hubfs/solution-brief/cisco-integrated-network-backbox-solution.pdf)
- Vulnerability lifecycle: aggregates CISA, NVD, NIST and vendor feeds, works out which devices are vulnerable, prioritizes by network risk, and provides pre-built automation to mitigate or upgrade. — [BackBox vulnerability blog](https://backbox.com/blog/managing-the-vulnerability-lifecycle-with-intelligence-and-speed/); [Introducing Kilter AI](https://backbox.com/blog/introducing-kilter-ai-unified-ai-powered-network-cyber-resilience/)

**Unimus**
- Supports 450+ device types from 160+ vendors. SSO and compliance are limited to the Advanced tiers. — [SourceForge Unimus](https://sourceforge.net/software/product/Unimus/); [Capterra Unimus](https://www.capterra.com/p/215100/Unimus/)
- Covers backup, change tracking, auditing and config push. One user says "it really works well to push configs and gather configs – you can see the changes for each config pull even across different devices". — [SaaSHub Unimus](https://www.saashub.com/unimus)

**Oxidized (open source, Ruby)**
- Positioned as a RANCID replacement, with 130+ OS types, an optional web UI, a REST API and git storage. It can read RANCID router.db files. — [ytti/oxidized README](https://github.com/ytti/oxidized); [claranet fork README](https://github.com/claranet/oxidized/blob/master/README.md)
- Users recommend the git backend for version control. — [SaaSHub DNA Center vs Oxidized](https://www.saashub.com/compare-cisco-dna-center-vs-oxidized)

**RANCID (open source)**
- Built on Perl, Expect and router.db, with no built-in web UI. Diffs go out by email through CVS/SVN/git. — [rConfig: Oxidized vs RANCID](https://www.rconfig.com/blog/oxidized-vs-rancid-a-feature-comparison)

**rConfig V8 (Core is free and open; Pro, Enterprise and Vector are paid)**
- V8 Core: free automated backups with "no artificial limits". — [rConfig V8 Core docs](https://v8coredocs.rconfig.com/getting-started/overview/)
- V8 Pro adds real-time change alerts, compliance policies, SAML SSO, RBAC, audit trails and priority support. — [rConfig V8 Pro](https://www.rconfig.com/products/v8pro)
- Roadmap: post-backup compliance checks shipped in v8.2.1, and compliance-driven automation is planned for v8.4. — [rConfig features and roadmap](https://docs.rconfig.com/getting-started/features-roadmap/)
- Claims "SOC 2, HIPAA, PCI-ready audit trails" (marketing, not a certification). — [rConfig V8 Core docs](https://v8coredocs.rconfig.com/getting-started/overview/)

**Auvik (SaaS)**
- Backs up API- and CLI-enabled devices from 700+ vendors (APs, routers, switches, firewalls), with backup and restore. — [Auvik backup and restore](https://www.auvik.com/network-management-software/backup-and-restore/)

**NetBrain (config parts only)**
- Licensed per node per year with modular add-ons. Change management is a separate module. — [checkthat.ai NetBrain pricing](https://checkthat.ai/brands/netbrain/pricing) (third-party)

**Cisco Catalyst Center (formerly DNA Center) 2.3.7.x / 3.3.x**
- Config drift: detected from syslog events, with a weekly backup archive as fallback. Each drift is labeled in-band (made by Catalyst Center) or out-of-band, based on the login IP in syslog. Drifts found by the weekly backup are always labeled in-band, even when the change was made outside Catalyst Center. It keeps 15 drifts per device by default (range 7–50). An archive identical to the previous one is discarded. — [Catalyst Center 2.3.7 user guide, compliance](https://www.cisco.com/c/en/us/td/docs/cloud-systems-management/network-automation-and-management/catalyst-center/2-3-7/user_guide/b_cisco_catalyst_center_user_guide_237/m-compliance-audit-for-network-devices.html); [Base Automation troubleshooting](https://www.cisco.com/c/en/us/td/docs/cloud-systems-management/network-automation-and-management/dna-center/tech_notes/b_cisco_dna_center_base_automation_services_troubleshooting_guide.html)
- Compliance covers only entities Catalyst Center manages. Checks cover the golden software image (golden vs running), CLI templates against the latest archive, and image compatibility for SD-Access fabric (release 2.3.7 patch 4 and later). — [Catalyst Center 2.3.7 compliance](https://www.cisco.com/c/en/us/td/docs/cloud-systems-management/network-automation-and-management/catalyst-center/2-3-7/user_guide/b_cisco_catalyst_center_user_guide_237/m-compliance-audit-for-network-devices.html); [Manage Software Images](https://www.cisco.com/c/en/us/td/docs/cloud-systems-management/network-automation-and-management/catalyst-center/2-3-7/user_guide/b_cisco_catalyst_center_user_guide_237/b_cisco_dna_center_ug_2_3_7_chapter_0100.html)
- Known bug CSCwn88469: drift is mislabeled as out-of-band during provisioning, fixed in the release 2.3.7 patch 9 SMU. — [Catalyst Center 2.3.7 release notes](https://www.cisco.com/c/en/us/td/docs/cloud-systems-management/network-automation-and-management/catalyst-center/2-3-7/release_notes/b_cisco_catalyst_center_237_release_notes.html)

### Inferences
- **Comparison matrix.** Y = confirmed in the sources above; ~ = partial or tier-limited; ? = not verified in this research.

| Feature | SW NCM | CatTools | ME NCM | BackBox | Unimus | Oxidized | RANCID | rConfig | Auvik | Cat. Center | GAI |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Scheduled backup | Y | Y | Y | Y | Y | Y | Y | Y | Y | Y (weekly + event) | Y |
| Change-triggered backup / real-time detection | Y | ~ (alerts) | Y | ? | Y (change tracking) | ? | ? | Y (Pro) | ? | Y (syslog) | no (scheduled + run-now) |
| Diff | Y | Y | Y | ? | Y | via git | Y (email diffs) | Y | ? | Y | Y |
| Store only on change | ? | ? | ? | ? | ? | via git | Y | ? | ? | Y | Y |
| Compliance packs (STIG/PCI/NIST) | Y | no | Y | ? | ~ (Advanced) | no | no | ~ (Pro) | ? | ~ (golden image/template) | no |
| CVE matching | Y (NVD) | no | ? | Y (CISA/NVD/vendor) | ? | no | no | ? | ? | ? | no |
| Firmware upgrade automation | Y | no | ? | Y (pre-built automations) | ? | no | no | ? | ? | Y (SWIM) | no |
| Template / bulk push | Y | Y | Y (Configlets) | Y | Y | no | no | Y (AI Agent) | ? | Y | no (read-only by design) |
| Approval workflow | Y | no | ? | ? | ? | no | no | ? | ? | ? | engineer approval on CRs (other module) |
| Restore to device | Y | Y (rollback) | Y (rollback) | Y (single-click) | ? | no | no | ? | Y | ? | no |
| Drift tied to a change request / ticket | ? | no | ? | ? | ? | no | no | ? | ? | in/out-of-band label only | Y |
| RBAC / SSO / audit | ? | ? | ? | ? | ~ (SSO Advanced) | no | no | Y (Pro) | ? | ? | ? |

- GAI's link from drift to a change request is closest to Catalyst Center's in-band vs out-of-band labeling. Catalyst Center bases the label on the login IP, and its weekly-backup fallback mislabels outside changes as in-band. Matching each drift to a Jira change request is a stronger, auditable control. This inference comes from the documented Catalyst Center behavior.
- Real-time detection triggered by syslog or SNMP traps is standard in Catalyst Center, ME NCM and SolarWinds NCM. GAI lacks it, so a change made between scheduled runs is not seen until the next run.
- GAI's read-only allowlist of show commands is a safety stance. Competitors sell push and remediation as features, and GAI deliberately does not offer them in this module.

### Gaps
- I did not verify whether SolarWinds NCM, ME NCM, Unimus or Auvik support syslog- or SNMP-trap-triggered backup specifically. ME and SolarWinds advertise "real-time change detection", but I did not read the mechanism docs.
- RBAC, audit and API details for SolarWinds NCM, ME NCM, Unimus and Auvik were not checked in this pass.
- I did not confirm inventory and EOL/EOS reporting for each tool. Only rConfig's own claim (CatTools lacks it) was found.
- I found no NetBrain feature page for config backup or diff, and the Unimus feature wiki was not fetched (the supported-devices URL I tried returned 404).

## Q2. Which vendors cover Mellanox/NVIDIA Onyx/Cumulus and Cisco FMC/FTD backup

### Takeaway
FTD and FXOS CLI backup is fairly common (Oxidized, Unimus, ME NCM). Real FMC policy and system backup is rare: BackBox is the only commercial NCM tool found that lists FMC itself. Mellanox is covered as MLNX-OS (Oxidized, ME NCM template) and Cumulus by Oxidized. No tool explicitly names "Onyx", although Onyx is the renamed MLNX-OS, so mlnxos models probably work. GAI's FMC policy export plus system-backup check sits in a real gap.

### Cited Findings
- Oxidized's supported OS list has Cisco ASA, IOS, IOSXR, NXOS, "FTD via HTTP" (model `ftd`), "FTD via SSH" (model `firelinuxos`), Mellanox "MLNX-OS" (model `mlnxos`), Mellanox Voltaire, and Cumulus Linux (model `cumulus`). It has no separate entry for FMC, Onyx or IOS-XE. — [Oxidized Supported-OS-Types.md](https://github.com/ytti/oxidized/blob/master/docs/Supported-OS-Types.md); [Oxidized CHANGELOG](https://github.com/ytti/oxidized/blob/master/CHANGELOG.md?plain=1)
- Unimus lists Cisco FirePOWER (FX-OS), implemented in 1.4.1. It also lists Cisco ASA FirePower, Cisco Fire Linux OS (FirePower TDM), and FirePOWER virtual on AWS, KVM, Azure, GCP and VMware. — [Unimus supported devices wiki](https://wiki.unimus.net/pages/viewpage.action?pageId=10092755); [Unimus forum: FXOS implemented](https://forum.unimus.net/viewtopic.php?t=234)
- Unimus fixes: 2.3.0 fixed FXOS backup in cluster mode, and 2.9.1 fixed discovery failing on Firepower devices rebranded as "Secure Firewall". I found no FMC entry. — [Unimus 2.3.0 release](https://forum.unimus.net/viewtopic.php?t=1615); [Unimus changelog](https://unimus.net/download/Changelog.txt)
- ManageEngine NCM has device templates for Cisco Firepower and FTD, and its release notes say FTD is supported by default. An earlier version had a bug where FTD configs were not saved. — [ME NCM release notes](https://www.manageengine.com/network-configuration-manager/release-notes.html); [ME community: Firepower support](https://pitstop.manageengine.com/portal/en/community/topic/can-ncm-support-cisco-firepower-series)
- ManageEngine NCM has a Mellanox Switch template covering backup, upload and change detection. — [ME NCM Mellanox template](https://www.manageengine.com/network-configuration-manager/templates/Mellanox_Switch.html)
- ManageEngine's FMC REST API integration belongs to a different product, Firewall Analyzer (rule analysis), not NCM. — [ME Firewall Analyzer: Cisco FMC rule management](https://www.manageengine.com/products/firewall/help/cisco-fmc-rule-management.html)
- BackBox lists Firepower Management Center, Firepower Threat Defense and Firepower Chassis Manager as supported, but does not say what it backs up. — [BackBox supported devices](https://backbox.com/supported-devices/)
- Cisco's own FMC backup scope varies by version: 6.6 covered physical FTD (standalone or HA) and FTDv on VMware but not clusters or container instances. 7.0 covers FMC, standalone FTD, native and container instances, HA pairs and FTDv on VMware. — [FMC 6.6 backup/restore](https://www.cisco.com/c/en/us/td/docs/security/firepower/660/configuration/guide/fpmc-config-guide-v66/backup_and_restore.html); [FMC 7.0 backup/restore](https://www.cisco.com/c/en/us/td/docs/security/firepower/70/configuration/guide/fpmc-config-guide-v70/backup_and_restore.html)
- The gap is filled by community tools that export FMC policies (access, NAT, prefilter, SSL) to CSV through the REST API. They are "not a replacement for the backup features from FMC" and skip associated objects and IPS/file policies. — [Cisco Code Exchange: csvExportFirepower](https://developer.cisco.com/codeexchange/github/repo/raghukul-cisco/csvExportFirepower/); [Cisco Community thread](https://community.cisco.com/t5/network-security/api-based-tool-to-save-the-access-control-policy-from-fmc-as-csv/td-p/3943079/page/4)
- Titania Nipper, an audit tool, builds its FMC input from FMC API responses. — [Titania Firepower guide](https://docs.titania.com/device-guides/cisco-devices/firepower)

### Inferences
- Most NCM tools back up FTD through the CLI (`show running-config` on LINA). That misses the FMC-managed policy objects, which GAI exports from FMC directly. GAI also checks that FMC's own system backup ran, which none of the tools found do.
- Onyx (formerly MLNX-OS) probably works with Oxidized `mlnxos` and the ME "Mellanox Switch" template, but none of these sources confirms Onyx by name.

### Gaps
- I did not confirm Cumulus or Onyx support for Unimus, SolarWinds NCM, BackBox, Auvik or rConfig.
- I found no SolarWinds NCM, Unimus or Auvik documentation for FMC (API-based) backup.
- BackBox's FMC backup depth (system backup trigger, policy export, or both) is undocumented in public sources.

## Q3. Pricing (per node) and known weaknesses from reviews

### Takeaway
Unimus is the cheapest commercial option, at about $7–10 per device per year. Oxidized, RANCID and rConfig Core are free. ManageEngine starts around $238 per year. SolarWinds, Auvik, NetBrain and BackBox are quote-based, and third-party numbers vary widely. The SolarWinds complaints are price, a dated and slow Orion platform, and security sign-off after the 2020 breach.

### Cited Findings
- **Unimus pricing (from Oct 1, 2025):** Standard $6.90 per device per year, Advanced $9.70 per device per year, unlimited Enterprise $9,900 or $16,900 per year. The free tier went from 5 to 10 devices. — [Unimus forum: pricing changes Oct 2025](https://forum.unimus.net/viewtopic.php?t=2221) (as surfaced by search; the direct fetch returned 403). Older figures ($5.90 per seat, $8,500 Enterprise) still circulate. — [Guideflow blog](https://www.guideflow.com/blog/network-automation-software)
- **SolarWinds NCM:** No public price list. Figures seen include $754 starting for the module, Observability Self-Hosted at $8 per node per month, and a DL50 (50-node) license with first-year maintenance at $2,845. Software Advice lists $1,738 per month subscription and $3,368 perpetual, and these sources conflict. — [rConfig: SolarWinds NCM cost 2026](https://www.rconfig.com/blog/how-much-does-solarwinds-ncm-cost); [Software Advice](https://www.softwareadvice.com/configuration-management/solarwinds-network-configuration-manager-profile/); [checkthat.ai SolarWinds pricing](https://checkthat.ai/brands/solarwinds/pricing); [itmanageworks reseller](https://www.itmanageworks.com/network-configuration-manager.asp)
- **ManageEngine NCM:** Professional edition from $238 per year. One aggregator says $238 per month, plus a $595 perpetual option. — [Capterra ME NCM pricing](https://www.capterra.com/p/172274/Network-Configuration-Manager/pricing/); [Crozdesk](https://crozdesk.com/software/manageengine-network-configuration-manager/pricing)
- **rConfig:** V8 Core is free. V8 Pro has flat-rate pricing up to 1,000 devices. Enterprise and Vector are custom-priced. GenAI and MCP features are free with no AI tier. — [rConfig V8 Pro](https://www.rconfig.com/products/v8pro); [rConfig AI launch](https://www.rconfig.com/blog/rconfig-launches-free-generative-ai-mcp-ai-for-network-configuration-zabbix-summit-2025)
- **Auvik:** Quote-based, billed by device (firewalls, switches, routers, wireless controllers). Third-party estimates conflict: $15 per device, $25–50 per device, and about $150–300 per month for 50 devices. — [Motadata: Auvik pricing](https://www.motadata.com/blog/auvik-pricing); [SaaSGenius](https://www.saasgenius.com/reviews/auvik/)
- **NetBrain:** Quote-based. One third-party source cites $54–136 per node per year plus $4,080–4,500 per floating seat, with change management as an extra module. — [checkthat.ai NetBrain](https://checkthat.ai/brands/netbrain/pricing)
- **SolarWinds NCM review cons:** price, called the "only real complaint" and too expensive for small businesses. Reviewers also cite a dated GUI, hard-to-search job logs, slow jobs, Orion slowing down as modules and nodes are added, weak if/then logic, the regex and scripting skill needed, heavy storage use, and AI features that "do not work well". The pros are backups, mass push and compliance reporting. — [Capterra reviews](https://www.capterra.com/p/216635/SolarWinds-Network-Configuration-Monitor/reviews/); [TrustRadius reviews](https://www.trustradius.com/products/solarwinds-network-configuration-manager/reviews/all); [PeerSpot pros/cons](https://www.peerspot.com/products/solarwinds-network-configuration-manager-pros-and-cons)
- **Breach effect:** One TrustRadius review says the security team may need to sign off on the product because of the hack. — [TrustRadius](https://www.trustradius.com/products/solarwinds-network-configuration-manager/reviews/all)
- **The platform's own CVE load:** NCM 2025 releases patch platform CVEs such as XSS. — [NCM 2025.4.1 release notes](https://documentation.solarwinds.com/en/success_center/ncm/content/release_notes/ncm_2025-4-1_release_notes.htm)
- **Kiwi CatTools aging:** It is Windows-only, with legacy 3.12.x docs split from the NG rewrite. Commonly named alternatives are NeDI, rConfig, Unimus, RANCID, ME NCM, SolarWinds NCM and Ansible (G2's top-ranked alternative). — [AlternativeTo CatTools](https://alternativeto.net/software/cattools); [G2 CatTools alternatives](https://g2.com/products/solarwinds-kiwi-cattools/competitors/alternatives); [rConfig](https://www.rconfig.com/kiwi-cattools-alternative)

### Inferences
- At Afiniti GNOC scale (hundreds of devices), Unimus would cost low thousands of USD per year. That is the realistic "buy" benchmark for GAI's backup module, and Unimus still does not cover FMC policy.

### Gaps
- I found no Reddit r/networking threads, since search did not surface them, and no Gartner Peer Insights or G2 review pages.
- I found no BackBox public pricing.
- I did not verify current Kiwi CatTools NG pricing.

## Q4. AI features, 2024–2026

### Takeaway
AI in NCM is now mainstream marketing. BackBox's Kilter AI and rConfig's Copilot, Agent and MCP server are the clearest examples. Both stress human-in-the-loop or governance, and reviewers of SolarWinds' AI are unimpressed. GAI keeps backup and validation deterministic and puts AI only in the agent layer, which matches the "advisory, human executes" position vendors now advertise.

### Cited Findings
- BackBox renamed its platform Kilter and added "Kilter AI", described as advisory, a "smart intern" that flags issues and recommends actions while engineers decide what runs. It verifies which devices are vulnerable, recommends upgrades, and turns recommendations into ready-to-run automation chains. — [BackBox press release: Kilter platform](https://backbox.com/press-release/backbox-introduces-the-kilter-platform-bringing-responsible-ai-to-network-operations/); [Network World](https://www.networkworld.com/article/4219771/backbox-brings-ai-to-network-automation-but-keeps-humans-in-control.html); [ChannelLife](https://channellife.news/story/backbox-launches-kilter-ai-for-network-operations)
- rConfig V8 adds AI Copilot and AI Agent for config review and compliance. The Agent can make policy checks, fixes and bulk changes across devices. rConfig also offers GenAI and an MCP AI server (launched at Zabbix Summit 2025), self-hosted, bring-your-own API keys and air-gapped AI support, all free. — [rConfig AI](https://www.rconfig.com/ai); [rConfig AI launch](https://www.rconfig.com/blog/rconfig-launches-free-generative-ai-mcp-ai-for-network-configuration-zabbix-summit-2025); [rConfig roadmap](https://docs.rconfig.com/getting-started/features-roadmap/)
- The SolarWinds NCM page links to general SolarWinds AI and "Avior" pages, with no NCM-specific AI feature. PeerSpot reviewers say its AI features don't work well. — [SolarWinds NCM page](https://www.solarwinds.com/network-configuration-manager); [PeerSpot](https://www.peerspot.com/products/solarwinds-network-configuration-manager-pros-and-cons)

### Inferences
- An MCP server over the config archive (rConfig) is a cheap feature GAI could match, for example a read-only query of backups and diffs for the LangGraph agents.

### Gaps
- I did not research AI features in ManageEngine NCM, Unimus, Auvik, NetBrain (NetBrain has "Next-Gen" AI marketing, unverified) or Catalyst Center (AI Assistant).
- I found no independent testing of any vendor's AI features.
