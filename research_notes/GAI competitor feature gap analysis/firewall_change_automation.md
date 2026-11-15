# Firewall policy and change management automation vendors (NSPM), 2025-2026, compared with GAI

Research date: 2026-11-15. Sources are mostly vendor docs, press releases and trade press, so treat feature claims as each vendor's own framing. Some vendor sites (Tufin Knowledge Center support matrix, BusinessWire AlgoSec A33.30 release) returned HTTP 403 and could not be read directly.

GAI reference scope (from the brief): Word-form FCR intake with email business approval; deterministic rule planning for Cisco ASA and FMC/FTD (already-allowed check, ASA packet-tracer verification, route-aware internet vs internal classification, coverage check, config plus rollback generation); engineer review, re-work and final approval bound to a plan sha256; change windows and scheduling; implementation status tracking; audit chain; manual apply in release 1, automated push later.

## Q1. What each vendor offers across the change lifecycle (ITSM workflow, risk/compliance, path analysis, already-allowed, rule design, push, verification, recertification, cleanup, decommissioning, application-centric connectivity, cloud)

### Takeaway
Tufin SecureChange and AlgoSec FireFlow are the two full lifecycle suites. Each covers ITSM intake, topology path analysis, "already permitted" detection, risk/USP checks, rule design, push, post-change verification and recertification. FireMon (Policy Planner on Security Manager) covers much of the same ground and is more visibility-first. Cisco Security Cloud Control and Palo Alto Strata Cloud Manager offer single-vendor subsets: cleanup or anomaly analysis, ticket-based approval, and pre-change "already covered" checks. Skybox no longer exists as a vendor (shut down February 2025).

### Cited Findings

**Skybox Security (status)**
- Skybox ceased operations on 24 February 2025, citing financial challenges, and laid off its whole workforce. Tufin bought a limited portion of its assets and kept some key staff — [SecurityWeek](https://securityweek.com/skybox-security-shuts-down-lays-off-entire-workforce); [SC Magazine UK](https://insight.scmagazineuk.com/skybox-security-announces-immediate-closure); [The Stack](https://www.thestack.technology/skybox-security-shuts-down-overnight-leaving-customers-staff-scrambling-for-answers/)
- Tufin launched an "ExpressPath" program to move former Skybox customers to the Tufin Orchestration Suite. One buyer's guide says Tufin took the technology but not the contracts or support obligations, and puts the layoffs at about 300 staff. The same guide says Tufin, AlgoSec and FireMon all run discounted migration programs (secondary source, unverified) — [GBHackers buyer's guide (2026)](https://gbhackers.com/firewall-management-tools-compared-pricing/amp/); [MSSP Alert](https://www.msspalert.com/news/mssp-market-update-skybox-security-shuts-down)

**Tufin Orchestration Suite (SecureTrack+, SecureChange+, SecureCloud)**
- SecureChange runs path analysis first. It confirms when a path already exists end to end and the traffic is already permitted, and a request can then be closed as "access already exists". This is the direct counterpart of GAI's already-allowed check — [Tufin SecureChange+ solution brief](https://lp.tufin.com/rs/769-ICF-145/images/Tufin-SecureChange-Plus-Solution-Brief.pdf?version=0)
- Risk analysis checks each request against the Unified Security Policy (USP), a zone-to-zone matrix of allowed traffic between segmentation zones, and against third-party risk data — [Tufin SecureChange page](https://tufin.com/tufin-orchestration-suite/securechange)
- Designer proposes the device changes for an approved access request. Verifier checks whether the access request is implemented in the actual device policies. With topology enabled, a manually chosen target device that is not on the path cannot get suggested or verified changes — [Tufin SecureChange brief](https://lp.tufin.com/rs/769-ICF-145/images/sb-securechange-en-print-101422.pdf); [Tufin KC Access Request Sections R25-2](https://forum.tufin.com/support/kc/R25-2/Content/Suite/2602.htm)
- ServiceNow integration comes as an app in the ServiceNow store, or can be built with the Tufin Workflow Integrator extension (free to SecureChange+ subscribers) — [Tufin ServiceNow partner page](https://www.tufin.com/partners/servicenow)
- R25-1 (April 2025): device coverage and visibility, Zscaler/SASE integration, Arista EOS — [BusinessWire, 2025-04-08](https://www.businesswire.com/news/home/20250408153843/en/Tufin-Expands-Cloud-Security-Enhances-Zscaler-and-SASE-Integration-and-Delivers-Coverage-for-Any-Device-with-Latest-Release); [Tufin blog R25-1](https://www.tufin.com/blog/tufin-orchestration-suite-r25-1)
- R25-2 (November 2025) added:
  - multi-vendor topology and troubleshooting for Palo Alto and Cisco rule sets and traffic paths; Palo Alto EDL visibility; Cisco FMC AppID and URL categories; Cisco ACI ESGs and PBR
  - end-to-end automation for Azure NSGs; proactive violation detection for AWS and GCP; org-level auto-onboarding of AWS and Azure accounts
  - an over-permissive-rule optimizer for AWS SGs, Azure NSGs and Zscaler ZIA; automated change design and risk analysis for ZIA
  — [Help Net Security, 2025-11-07](https://www.helpnetsecurity.com/2025/11/07/tufin-orchestration-suite-r25-2/); [Tufin blog R25-2](https://www.tufin.com/blog/r25-2-tufin-expands-unified-control-plane-for-cloud-and-sase)
- R25-2 Feature Release 2 added AI-assisted policy insights and a TufinAI Assistant "USP Exception Search" — [Tufin blog, R25-2 FR2](https://www.tufin.com/blog/whats-new-in-tufin-r25-2-feature-release-2)
- Rule recertification is now offered as an AI agent ("Policy Recertification Agent": maps rules to owners, requests approval, helps remove unnecessary access). See Q3 — [Help Net Security, 2026-03-18](https://www.helpnetsecurity.com/2026/03/18/tufin-agentic-network-security/)
- A buyer's guide calls Tufin the leader in change automation, citing request-to-verify workflows, a unified policy view across firewalls, cloud and security groups, and audit reporting — [GBHackers (2026)](https://gbhackers.com/firewall-management-tools-compared-pricing/amp/)

**AlgoSec (Horizon platform: Firewall Analyzer/AFA, FireFlow, AppViz/AppChange, Cloud)**
- AlgoSec Horizon launched on 11 February 2025, billed as an "application-centric" security management platform for hybrid networks. AI discovers business applications and their connectivity. FireFlow is the "automated security policy management" module — [AlgoSec press release](https://algosec.com/press-release/algosec-launches-algosec-horizon-platform); [GlobeNewswire 2025-02-11](https://www.globenewswire.com/news-release/2025/02/11/3024218/0/en/algosec-launches-algosec-horizon-its-most-advanced-application-centric-security-platform-for-converging-cloud-and-on-premise-environments.html)
- FireFlow request types are traffic change, rule removal (decommissioning), object change and recertification. In the Implement stage FireFlow builds an editable "work order" of recommendations. The user must click Recalculate to refresh a work order after device policies change. This is the counterpart of GAI binding approval to a specific plan hash — [AlgoSec techdocs: Implement changes A32.60](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/ff-ug/implementing-changes.htm)
- ActiveChange is FireFlow's push mechanism. For Cisco and Juniper it generates CLI commands from the work order, and the device must be supported and ActiveChange-enabled in AFA. Editing the generated CLI makes the work order stale, so it is ignored in the Validate stage — [AlgoSec techdocs: ActiveChange A32.50](https://techdocs.algosec.com/en/asms/a32.50/asms-help/content/ff-ug/implementing-changes-with.htm)
- After a manual or ActiveChange implementation, FireFlow's Validate stage checks that the change matches the request — [AlgoSec techdocs: Implement changes](https://techdocs.algosec.com/en/asms/a32.10/asms-help/content/ff-ug/implementing-changes.htm)
- A dedicated recertification request lifecycle exists — [AlgoSec techdocs: Re-certification workflow A32.20](https://techdocs.algosec.com/en/asms/a32.20/asms-help/content/ff-ug/recertification-request-lifecycle.htm)
- ITSM: FireFlow integrates with ServiceNow, BMC Remedy and HP — [AlgoSec FireFlow product page](https://algosec.com/products/fireflow)
- A33.20 (January 2026) added Horizon FireFlow support for Google Cloud Network Firewall Policy — [AlgoSec press release A33.20](https://www.algosec.com/press-release/algosec-security-management-solution-a33.20-removes-network-security-change-friction-across-hybrid-and-multi-cloud-networks)
- A33.30 (July 2026) is announced as automating policy management and reducing cyber risk. Details could not be read (BusinessWire returned 403) — [BusinessWire 2026-07-22](https://www.businesswire.com/news/home/20260722135607/en/AlgoSec-Horizon-A33.30-Eliminates-Security-Silos-Accelerates-Application-Delivery-Automates-Policy-Management-and-Continuously-Reduces-Cyber-Risk)
- Q4 2025 brought zero-trust workflows, features to find and tighten over-permissive access, expanded cloud integrations and compliance automation. A US financial institution reportedly found 1,800 previously unknown applications within two weeks (vendor claim) — [AlgoSec 2025 in review blog](https://www.algosec.com/blog/2025-in-review-what-innovations-and-milestones-defined-algosec-transformative-year-in-2025)

**FireMon (Security Manager, Policy Planner, Policy Optimizer, Lumeta/Asset Manager)**
- Policy Planner is an add-on that requires Security Manager. It covers the full change lifecycle (rule creation, analysis, staging, approvals, deployment) and pre-change risk and compliance checks against PCI DSS, NERC-CIP, NIST and DORA. It offers ServiceNow and Remedy integration (ticket tracking, comments, attachments, automated reviews), custom forms and workflows, custom rule-validation criteria, and covers rules plus network, service and group objects — [FireMon Policy Planner page](https://www.firemon.com/products/policy-planner)
- Policy Workbench was announced in January 2026 and is now part of Policy Planner. Engineers build or edit change plans manually or refine AI-assisted recommendations, using a live change-plan drawer, bulk removal and status badges. At GA it supports only Access Request workflows and must be enabled by FireMon Support — [FireMon Policy Planner page](https://www.firemon.com/products/policy-planner); [BusinessWire 2026-01-13](https://www.businesswire.com/news/home/20260113032969/en/)
- September 2025: support for NVIDIA Cumulus in AI data centers — [BusinessWire 2025-09-23](https://www.businesswire.com/news/home/20250923639840/en/FireMon-Unifies-Policy-Management-for-AI-Intensive-Data-Centers-with-NVIDIA-Cumulus-Support)
- FireMon also supports Palo Alto Strata Cloud Manager (site banner) — [FireMon Insights 2.0 press page](https://www.firemon.com/press/firemon-insights-2-0-launch)
- A buyer's guide describes FireMon as the "visibility-first counterpart" to Tufin's workflow-first model, citing continuous change detection, rule analytics and strong APIs — [GBHackers (2026)](https://gbhackers.com/firewall-management-tools-compared-pricing/amp/)

**Cisco Security Cloud Control (formerly CDO) and FMC**
- Scope: Cisco Secure Firewall (ASA and FTD), Multicloud Defense, Hypershield, Secure Workload, Secure Access, AI Defense — [Cisco SCC FAQ](https://www.cisco.com/c/en/us/products/collateral/security/security-cloud-control/security-cloud-control-faq.html)
- Policy Analyzer and Optimizer detects mergeable, expired, object-overlap, duplicate/redundant and shadowed rules. Through the AI Assistant it can disable, remove or merge redundant, shadowed and expired rules, and it alerts on expiring rules — [Cisco SCC docs: Policy Analyzer and Optimizer](https://docs.manage.security.cisco.com/c-policy-analyzer-and-optimizer.html); [Cisco lab: AI Assistant & Policy Analyzer](https://secure.cisco.com/secure-firewall/docs/advanced-lab-ai-assistant-and-policy-analyzer-optimizer)
- Existing on-prem FMC customers can create a free SCC tenant to use the cloud-assist features (AIOps, Policy Analyzer and Optimizer, AI Assistant for Firewall) — [Cisco SCC FAQ](https://www.cisco.com/c/en/us/products/collateral/security/security-cloud-control/security-cloud-control-faq.html)
- Change management in cloud-delivered FMC (feature dated 2024-05-14, minimum FMC/FTD "Any"):
  - off by default; once enabled, every configuration change needs a ticket
  - 1 to 5 required approvers per ticket
  - opening a ticket and editing a policy locks that policy until the ticket is approved or discarded
  - reviewers preview the changes; approved tickets become deployable, rejected tickets return to the submitter
  - config import is not supported
  — [Cisco cdFMC: Change management](https://docs.manage.security.cisco.com/cdfmc/c_about-change-management.html); [History](https://docs.manage.security.cisco.com/cdfmc/r_history-for-change-management.html); [Approving/rejecting](https://docs.manage.security.cisco.com/cdfmc/t_approving-or-rejecting-a-ticket.html); [Guidelines](https://docs.manage.security.cisco.com/cdfmc/r_guidelines-and-limitations-for-change-management.html)
- SCC also helps migrate ASA or third-party firewalls to FTD — [Cisco SCC at-a-glance](https://cisco.com/c/en/us/products/collateral/security/security-cloud/security-cloud-control-aag.pdf)

**Palo Alto Networks (Panorama / Strata Cloud Manager)**
- Policy Analyzer covers Panorama- or SCM-managed NGFW and Prisma Access. Panorama needs PAN-OS 10.2.3 or later and CloudConnector plugin 1.1.0 or later. Pre-change analysis checks whether a proposed rule's intent is already covered by an existing rule, with up to 10 new rules per analysis. Post-change analysis runs on Panorama commit, and SCM also re-analyzes every 4 hours. Anomaly types: shadows, redundancies, generalizations, correlations, consolidations — [PAN docs: Policy Analyzer](https://docs.paloaltonetworks.com/strata-cloud-manager/aiops/security-posture/policy-analyzer-overview); [Pre-change analysis](https://docs.paloaltonetworks.com/strata-cloud-manager/aiops/security-posture/policy-analyzer-overview/start-a-new-security-policy-pre-change-analysis); [Post-change analysis](https://docs.paloaltonetworks.com/strata-cloud-manager/aiops/security-posture/policy-analyzer-overview/post-change-policy-analysis)
- Policy Optimizer for Panorama-managed configurations (February 2026) recommends App-ID and User-ID replacements for broad "any" Layer 4 rules, based on historical logs. Changes are committed in Panorama, so existing change management stays in place — [PAN what's new Feb 2026](https://docs.paloaltonetworks.com/whats-new/new-features/february-2026/policy-optimizer-panorama); [SCM Policy Optimizer](https://docs.paloaltonetworks.com/content/techdocs/en_US/strata-cloud-manager/getting-started/configuration-scm/security-posture/policy-optimizer.html)

**Newcomers / mid-market**
- Opinnate NSPM:
  - policy analysis, cleanup of unused, expired and shadowed rules, a compliance dashboard and topology views
  - "30+ automation workflows" and "zero-touch policy change automation" with approvals (vendor claims); Lite, Standard and Enterprise tiers
  - Check Point is a partner
  — [Check Point/Opinnate solution brief](https://checkpoint.com/downloads/partners/sb-check-point-opinnate.pdf); [TrustRadius Opinnate](https://www.trustradius.com/products/opinnate-network-security-policy-manager); [G2 Opinnate](https://www.g2.com/sellers/opinnate)
- Other tools named in a 2026 buyer's guide: ManageEngine Firewall Analyzer (published per-device pricing, SMB, no enterprise change pipeline), Titania Nipper (point-in-time config audit), Indeni/BlueCat (device health) — [GBHackers (2026)](https://gbhackers.com/firewall-management-tools-compared-pricing/amp/)

### Inferences
- GAI's planning core (already-allowed check, path or route awareness, coverage check, config plus rollback) matches the Designer and Verifier of Tufin and the work order, ActiveChange and Validate stages of AlgoSec. GAI's live ASA packet-tracer verification is a narrower but more device-authoritative check than their model-based topology simulation.
- GAI's sha256-bound approval is stricter than anything documented here. AlgoSec relies on a manual "Recalculate" and flags work orders stale after a CLI edit. Cisco cdFMC locks the policy during the ticket. No vendor documents cryptographic binding.
- Main GAI gaps compared with the leaders:
  - ITSM connectors (ServiceNow/Remedy; GAI uses Jira)
  - USP/zone-matrix and compliance-framework (PCI/NIST/DORA) pre-change risk scoring
  - recertification and expiry workflows
  - rule cleanup and optimization (shadowed, redundant, unused by hit count)
  - rule-removal/decommission requests
  - application-centric connectivity
  - cloud security groups
  - automated push with post-push verification (planned for later GAI releases)
- Cisco SCC already provides free cleanup analysis and ticket-based change approval for FTD. GAI could use these rather than rebuild them, as long as Afiniti's FMCs can be onboarded to an SCC tenant (this depends on version and cloud connectivity, unverified).

### Gaps
- Whether Tufin or FireMon expose a Jira (rather than ServiceNow) connector out of the box: not found.
- FireMon's list of vendors for automated push, its post-change verification and its recertification module: not on the product page and not found elsewhere.
- No source directly confirmed whether FireMon has a "flow already allowed" check, though its access-request workflow implies one.
- Details of AlgoSec A33.30: the press release was blocked (403).
- Whether on-prem FMC 7.x (rather than cloud-delivered FMC) has the same ticket-based change management, and from which version: not confirmed.

## Q2. Which Cisco ASA and FMC/FTD versions and features they support

### Takeaway
All three NSPM leaders support Cisco ASA and FMC-managed FTD. Public, current version matrices are behind support portals. The newest public Tufin list found is dated (R21-3: FMC 6.2.x to 7.2). FMC 6.6.4 and 7.0.x, the versions GAI targets, fall inside that dated range.

### Cited Findings
- Tufin R21-3 supported devices: FMC 7.2 (from R21-3 HF5), 7.0.1, 6.3 to 6.7 and 6.2.x. FTD is managed through FMC. This list is dated (2021-2022) — [Tufin KC R21-3 Supported Devices](https://forum.tufin.com/support/kc/R21-3/Content/Suite/supported_devices.htm)
- Since TOS 5.1.00, Tufin resolves FMC FQDN objects for visibility and topology path analysis. The R25-2 release notes mention FMC-related provisioning fixes, so FMC provisioning exists in the current train — [Tufin KC 11198 (latest)](https://forum.tufin.com/support/kc/latest/Content/Suite/11198.htm) (page 403 on direct fetch; content from search snippets); [Tufin RN Bugs](https://forum.tufin.com/support/kc/latest/Content/ReleaseNotes/Common_RN_TOS/Bugs.htm)
- Tufin R25-2 added FMC AppID and URL category visibility, Cisco ACI ESG and PBR, and Cisco rule-set and path troubleshooting — [Help Net Security](https://www.helpnetsecurity.com/2025/11/07/tufin-orchestration-suite-r25-2/)
- AlgoSec ActiveChange generates CLI for Cisco devices. The FireFlow configuration guide has sections on ActiveChange for Cisco ASA and on implementation for Cisco Firepower. The authoritative device list is the Support Matrix on the AlgoSec portal (login required) — [AlgoSec ActiveChange docs](https://techdocs.algosec.com/en/asms/a32.10/asms-help/content/ff-ug/implementing-changes-with.htm); [FireFlow Configuration Guide A30.10 (PDF)](https://techdocs.algosec.com/en/asms/a30.10/PDFs/FireFlow-ConfigurationGuide.pdf)
- AlgoSec also integrates with Cisco ACI and Nexus Dashboard — [Cisco solution overview](https://www.cisco.com/c/en/us/products/collateral/networking/cloud-networking/nexus-platform/nb-06-algosec-sec-mgmt-sol-aci-so-cte-en.html)
- Cisco SCC manages ASA and FTD, and on-prem FMC can connect for cloud assist. Most Policy Analyzer material refers to FTD/FMC, so ASA coverage of the analyzer is unclear — [Cisco SCC FAQ](https://www.cisco.com/c/en/us/products/collateral/security/security-cloud-control/security-cloud-control-faq.html); [Cisco SCC docs](https://docs.manage.security.cisco.com/c-policy-analyzer-and-optimizer.html)
- One G2-sourced review summary says FireMon "does not support certain firewalls", without naming them — [SoftwareTestingHelp FireMon alternatives (2026)](https://www.softwaretestinghelp.com/?p=253268)

### Inferences
- FMC 6.6.4 is end-of-life on Cisco's side. Current NSPM releases may have dropped it, so a buyer would need to confirm support with each vendor. GAI's explicit support for 6.6.4 and 7.0.x is a practical advantage for the GNOC's legacy estate.
- ASA packet-tracer-based verification against the live device does not appear in any vendor's public material. They verify against imported configuration and topology models.

### Gaps
- Current (R25-2/R26) Tufin and AlgoSec A33.x Cisco version matrices: behind login or 403.
- FireMon's Cisco version support: not found publicly.
- Whether any vendor pushes to FMC through its REST API versus CLI for ASA: AlgoSec documents CLI for Cisco, but FMC push mechanics are not public.

## Q3. AI/LLM features announced 2024-2026

### Takeaway
Every leader shipped natural-language assistants in 2024-2025 and moved to "agentic" AI plus an MCP server in 2026 (Tufin in March 2026, FireMon in November 2026). All of them keep a human approval gate and none auto-deploys AI-proposed changes. This supports GAI's design of deterministic planning with an AI wrapper.

### Cited Findings
- Tufin, April 2024: TufinMate, a chatbot for network access troubleshooting — [BusinessWire 2024-04-09](https://businesswire.com/news/home/20240409969996/en/TufinMate-Launched-to-Accelerate-Network-Access-Troubleshooting)
- Tufin, 2025: TufinAI Assistant (natural-language rule search, R25-2). USP Exception Search followed in R25-2 FR2 — [Help Net Security](https://www.helpnetsecurity.com/2025/11/07/tufin-orchestration-suite-r25-2/); [Tufin blog FR2](https://www.tufin.com/blog/whats-new-in-tufin-r25-2-feature-release-2)
- Tufin, March 2026: four specialized TufinAI Assistants and a TufinAI Executive Dashboard (beta end of March 2026) — [BusinessWire 2026-03-04](https://www.businesswire.com/news/home/20260304226502/en/); [IT Brief](https://itbrief.news/story/tufin-unveils-ai-assistants-executive-security-hub)
- Tufin, March 2026 (RSAC): "Agentic Network Security" built on a "Dynamic Network Connectivity Graph", with four agents acting "under human-defined policies and oversight":
  - Compliance agent: continuous checks, flags violations, starts remediation
  - Network Security Posture agent: ranks vulnerabilities by real exposure
  - Application Deployment agent: defines app connectivity, checks it against policy and helps deploy access
  - Policy Recertification agent: maps rules to owners and requests approval
  The announcement also covered an MCP server and "Segmentation Intelligence" (upcoming). Availability dates and pricing were not given — [Help Net Security 2026-03-18](https://www.helpnetsecurity.com/2026/03/18/tufin-agentic-network-security/); [BusinessWire 2026-03-17](https://www.businesswire.com/news/home/20260317347448/en/Tufin-Unveils-Agentic-Network-Security-Built-on-the-World%E2%80%99s-Only-Dynamic-Network-Connectivity-Graph); [Tufin blog](https://www.tufin.com/blog/meet-tufin-security-agents-for-the-agentic-era)
- AlgoSec AlgoBot was an earlier standalone chatbot integrated with FireFlow. It creates traffic change requests (allow/deny) from natural language using FireFlow templates and checks request status — [AlgoSec techdocs AlgoBot](https://techdocs.algosec.com/en/asms/a32.10/asms-help/content/algobot/algobot-welcome.htm); [MSSP Alert](https://msspalert.com/news/automation-algosec-launches-algobot)
- AlgoSec "Algo" (v2) connects directly to the AlgoSec SaaS environment and requires ASMS A33.10 or later. It started as a Tech Preview in US East. Example prompt: "block outgoing FTP from guest network and create a change request" — [AlgoSec techdocs: Welcome to Algo](https://techdocs.algosec.com/en/algo/content/algo/algo-v2-welcome.htm); [Algo v2 A32.60](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/algobot/algobot-v2-welcome.htm)
- AlgoSec Horizon (February 2025) uses AI to discover business applications and their connectivity — [AlgoSec press release](https://algosec.com/press-release/algosec-launches-algosec-horizon-platform)
- FireMon, June 2026: Insights 2.0, "AI-driven policy intelligence" — [BusinessWire 2026-06-02](https://www.businesswire.com/news/home/20260602413827/en/); [FireMon press](https://www.firemon.com/press/firemon-insights-2-0-launch)
- FireMon, November 2026: Agentic AI and the FireMon MCP Server.
  - Agents: Intelligent Agent (writes and runs SIQL queries and explains results); Network Designer Agent (turns an access requirement into recommended changes); Policy Change Designer Agent (moves a request through discovery, recommendation and Policy Plan preparation, filling fields such as rule names and pausing when the practitioner must choose); custom agents and external agentic workflows are also supported.
  - Controls: no automatic deployment; accepted proposals go into workflow stages for approval; off by default; customers can restrict agents to device groups and bring their own approved LLM; access controls and audit trails; no extra charge for the initial release.
  - Policy Planner is required for change workflows.
  — [IT Brief UK 2026-11-11](https://itbrief.co.uk/story/firemon-launches-agentic-ai-for-network-security-policy); [Let's Data Science](https://letsdatascience.com/news/firemon-unveils-ai-agents-for-firewall-policy-changes-b7b05c00)
- FireMon Policy Workbench (January 2026) includes AI-assisted recommendations — [FireMon Policy Planner](https://www.firemon.com/products/policy-planner)
- Cisco: the AI Assistant for Firewall in SCC finds and fixes redundant, shadowed and expired rules and answers policy questions, and is free for FMC customers through an SCC tenant — [Cisco SCC FAQ](https://www.cisco.com/c/en/us/products/collateral/security/security-cloud-control/security-cloud-control-faq.html); [Cisco AI Assistant skills guide](https://www.cisco.com/c/ko_kr/td/docs/security/cdo/ai-assistant/cisco-ai-assistant-guide/m_cisco-ai-assistant-skills.html)
- Palo Alto: Policy Analyzer and Optimizer are delivered under AIOps for NGFW / SCM — [PAN docs](https://docs.paloaltonetworks.com/aiops/aiops-for-ngfw/security-posture/policy-analyzer-overview)

### Inferences
- The market pattern is "LLM front end over a deterministic policy or connectivity model, with a human approval gate". This matches GAI's rule that firewall logic stays deterministic Python while agents only call scripts.
- MCP servers (Tufin, FireMon) are becoming the standard way to plug NSPM data into external agents. A GAI MCP surface over its `scripts/` would be at parity.
- FireMon's agent pauses when there are several valid options, and its proposals pass through workflow approval. This mirrors GAI's engineer review and re-work loop.

### Gaps
- Tufin MCP server availability and release number: not stated.
- AlgoSec AI agent or MCP announcements in 2026: none found in this search (A33.30 content blocked).
- Reliability or accuracy data for any vendor AI feature: none found.

## Q4. Pricing model, customer size and known weaknesses

### Takeaway
All NSPM leaders sell on quote, priced per managed device, with enterprise implementation services, so they are costly for smaller estates. Recurring complaints are cost, complexity of setup and upkeep, support responsiveness and resource-heavy deployments. Reddit threads were not surfaced, so review evidence comes from aggregators.

### Cited Findings
- Tufin, AlgoSec and FireMon are all quote-based, per managed device, with demos or PoCs. Tufin adds program-level implementation services and is "costly for smaller estates". AlgoSec's accuracy depends on ongoing application-discovery upkeep. FireMon is enterprise-quoted, and its typical fit is large multi-vendor fleets. Opinnate has aggressive quote-based pricing but is a "younger vendor with thinner track record" and needs a pilot plus contract viability protections — [GBHackers buyer's guide (2026)](https://gbhackers.com/firewall-management-tools-compared-pricing/amp/)
- Cisco CDO/SCC is a per-device SaaS subscription. FMC customers get the SCC cloud-assist AI features free — [GBHackers](https://gbhackers.com/firewall-management-tools-compared-pricing/amp/); [Cisco SCC FAQ](https://www.cisco.com/c/en/us/products/collateral/security/security-cloud-control/security-cloud-control-faq.html)
- AlgoSec metrics (vendor):
  - more than 2,200 organizations
  - about 32% NSPM market share (cited by SC Award judges)
  - new ARR up 36% YoY in H1 2025; gross dollar retention above 90%
  - 4.5 stars on Gartner Peer Insights
  - 100+ Horizon customers within months of launch
  — [AlgoSec 2025 in review](https://www.algosec.com/blog/2025-in-review-what-innovations-and-milestones-defined-algosec-transformative-year-in-2025); [AlgoSec Horizon growth PR](https://www.algosec.com/press-release/algosecs-horizon-platform-fuels-company-growth-and-global-application-centric-security)
- AlgoSec reported 37% YoY new-business growth for full-year 2025 (vendor) — [AlgoSec press release](https://www.algosec.com/press-release/algosec-posts-37-percent-yoy-new-business-growth-in-2025-as-enterprises-prioritize-application-centric-security)
- Skybox claimed more than 500 customers before going offline — [Skybox press releases page (archived listing)](https://skyboxsecurity.com/company/press-releases)
- Tufin cons from review aggregation: higher cost, mixed reviews on support, incomplete API coverage. Another comparison reports good, responsive Tufin support (conflicting) — [SoftwareTestingHelp AlgoSec alternatives (2026)](https://www.softwaretestinghelp.com/best-algosec-competitors-alternatives/); [PeerSpot AlgoSec vs Tufin](https://www.peerspot.com/products/comparisons/algosec_vs_tufin)
- AlgoSec cons: support responsiveness, configuration complexity for stretched teams, a dated web GUI ("modernize the web GUI"), "not a cheap product" — [PeerSpot AlgoSec vs FireMon vs Tufin](https://www.peerspot.com/products/comparisons/algosec_vs_firemon-security-manager_vs_tufin-orchestration-suite); [PeerSpot Q&A](https://www.peerspot.com/questions/from-your-experience-what-are-the-technical-differences-between-algosec-and-firemon)
- FireMon cons: low accuracy of risk detection (G2 users), bugs, gaps in firewall support, heavy resource needs even on a basic VM. Price reports conflict: usually cited as the most expensive, but one reviewer found it cheaper than AlgoSec — [SoftwareTestingHelp FireMon alternatives](https://www.softwaretestinghelp.com/?p=253268); [PeerSpot Q&A](https://www.peerspot.com/questions/from-your-experience-what-are-the-technical-differences-between-algosec-and-firemon)
- Opinnate: few independent reviews (only a couple of ratings on TrustRadius) — [TrustRadius Opinnate reviews](https://www.trustradius.com/products/opinnate-network-security-policy-manager/reviews)
- The Skybox shutdown left customers without support overnight. This is a vendor-viability risk for any commercial NSPM — [The Stack](https://www.thestack.technology/skybox-security-shuts-down-overnight-leaving-customers-staff-scrambling-for-answers/)

### Inferences
- For a single-vendor (Cisco ASA/FTD) GNOC estate, the per-device enterprise pricing and implementation services of Tufin, AlgoSec or FireMon are hard to justify against an in-house tool. The main value they would add is breadth: multi-vendor, cloud, compliance reporting and recertification.
- Skybox's sudden shutdown is a concrete argument for owning the change pipeline (GAI) and possibly buying only analysis features (for example Cisco SCC's free cloud assist).

### Gaps
- No public list prices for Tufin, AlgoSec or FireMon.
- Gartner Peer Insights and G2 pages were not fetched directly; review points come from aggregators (PeerSpot, SoftwareTestingHelp) and may be dated.
- No Reddit r/networking threads were surfaced by search.
- Tufin and FireMon customer counts for 2025-2026: not found. Tufin is privately owned (taken private by Turn/River Capital in 2022, from prior knowledge, not re-verified here).
- No Gartner or Forrester 2025-2026 NSPM report was found or cited.
