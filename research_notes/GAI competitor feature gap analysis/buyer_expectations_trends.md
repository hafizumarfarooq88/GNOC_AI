# Buyer expectations and market trends for firewall change and network automation tools (2025–2026)

Research date: 2026-11-15. Most analyst detail comes from vendor summaries of paywalled Gartner reports. Where only a vendor summary was available, the notes say so.

## 1. Analyst views (Gartner/Forrester/IDC) on NSPM, network automation, digital twin and AI for NetOps; market size and leaders

### Takeaway
In 2025–2026 Gartner's framing moved from scripted automation ("automation islands") to platforms, and then to agentic NetOps under governance. The criteria it highlights are pre-execution validation, graded autonomy levels and explainable reasoning. Those are a close match for GAI's deterministic plan, packet-tracer proof and plan-hash approval. NSPM market-size estimates vary widely. Tufin, AlgoSec and FireMon remain the three incumbents, and Skybox has exited the market.

### Cited Findings
- **Gartner network automation guides.** Gartner published a Market Guide for Network Automation Platforms on 7 Apr 2025 and a new edition on 29 Apr 2026. The 2026 abstract says AI agents are disrupting the market. It tells heads of I&O with multivendor networks to invest in platforms so they move beyond basic tasks. — [Gartner abstract 6330879](https://www.gartner.com/en/documents/6330879); [Gartner abstract 7787453](https://www.gartner.com/en/documents/7787453)
- **Gartner agentic AI prediction (vendor summary only).** Vendor summaries of the 2026 guide say Gartner expects 80% of network automation platform vendors to have agentic AI capabilities by the end of 2027, up from under 20% in early 2026. I did not verify this against the report. — [Itential summary](https://www.itential.com/resource/analyst-report/gartner-market-guide-for-network-automation-platforms/); [NetBrain blog](https://www.netbrain.com/blog/network-automation-with-gartner/)
- **Gartner 2025 recommendations (Itential's reading).** The 2025 guide describes most organizations as stuck in "automation islands" of disconnected scripts. It recommends platforms that orchestrate across network, cloud, ITSM and security, and that cover the full lifecycle from provisioning to remediation. Such platforms should integrate with Ansible, Python, Terraform and ServiceNow, and use low-code or modular design. A figure of "67% of enterprise network activity remains manual" appears in the same post but is not clearly attributed to Gartner. — [Itential blog](https://www.itential.com/resource/blog/what-gartners-2025-market-guide-means-for-network-leaders-why-its-time-to-rethink-your-automation-strategy/)
- **First Gartner Market Guide for Agentic NetOps Software (19 May 2026).** The guide calls agentic NetOps a disruptive, early-stage market. — [Gartner abstract 7875077](https://www.gartner.com/en/documents/7875077); [Itential page](https://www.itential.com/resource/analyst-report/gartner-market-guide-for-agentic-netops-software/)
- **Agentic NetOps statistics (NetBrain's summary).** Gartner predicts that by 2030 AI agents will be the most common way network runtime activities are executed. In early 2026 they accounted for under 1% of network runtime execution. A vendor summary also says fewer than 2% of enterprises have invested in infrastructure-independent agentic NetOps software. — [NetBrain exchange post](https://exchange.netbrain.com/news-2/gartner-market-guide-for-agentic-netops-564)
- **Production-grade agentic NetOps criteria (NetBrain's summary of the Gartner guide).** The criteria are:
  - multivendor support
  - deep operational context (topology, paths, policy intent, knowledge)
  - multiple autonomy levels, from operator-driven to governed execution
  - **pre-execution validation of changes**
  - transparent, explainable reasoning

  — [NetBrain exchange post](https://exchange.netbrain.com/news-2/gartner-market-guide-for-agentic-netops-564)
- **Gartner Hype Cycle for Enterprise Networking.** The 2025 edition (30 Jun 2025) focuses on AI network fabrics and assistants, and says agentic NetOps is getting new attention. Network To Code says it highlights NetDevOps, digital twins and AI assistants. — [Gartner abstract 6593002](https://www.gartner.com/en/documents/6593002); [Network to Code](https://networktocode.com/inside-the-2025-gartner-hype-cycle-for-enterprise-networking/)
- **Network digital twin rating.** Gartner rated network digital twins "Transformational" in the 2024 Hype Cycle and, according to Forward Networks, again in the 2026 edition (G00846621). Forward is a sample vendor in that report. A Network World article is headlined "network digital twin technology faces headwinds"; I could not read the body. — [Forward 2024 blog](https://www.forwardnetworks.com/blog/2024/07/23/network-digital-twin-technology-identified-as-transformational-in-hype-cycle-for-enterprise-networking-2024); [vmblog](https://vmblog.com/news/forward-opens-free-30-day-access-to-its-award-winning-network-digital-twin/); [Network World mirror](https://kompas.wasmer.app/https_www_networkworld_com/article/4064999/network-digital-twin-technology-faces-headwinds_html)
- **ESG/NetBrain survey, Nov 2025 (vendor-sponsored).** The survey covered 400 networking professionals in North America.
  - Just under 50% of network tasks are automated on average.
  - 93% say automation will be essential.
  - 90% plan to increase NetDevOps spending.
  - Over 90% rate proactive outage prevention as important.
  - "Reduced human error in network changes" and "automated discovery of policy violations" are listed among priority capabilities.

  — [NetBrain press release](https://www.netbrain.com/news/ai-and-network-automation-essential-for-networking-professionals/)
- **EMA research on DIY automation.** 64% of enterprise teams use internally developed scripts or software for automation. 61% of those teams spend 6 or more hours a week maintaining and debugging them. Teams go DIY because of budget and the wish to control their own roadmap, and they struggle with skills gaps, tool complexity and usability. I could not confirm the date. — [EMA press release via AI Journal](https://aijourn.com/?p=343504)
- **Human error in change.** A Futurum survey (Sep 2025) found 57% of respondents attribute no more than a quarter of their incidents to human error, and another 19% put it at about a third. In an older AlgoSec survey, 66% named human error in device configuration as the most common cause of outages. — [Network World / summaries via search](https://www.networkworld.com/article/3705033/human-error-in-network-operations-and-how-to-deal-with-it.html); [automation.com](https://www.automation.com/en-us/articles/january-2025/network-automation-whats-holding-us-back)
- **NSPM market size.** Estimates for 2025 range from about $1.3B to $21.6B depending on how the market is defined. The cluster is roughly $2–3.3B at a 7–12% CAGR, for example $3.28B at an 11.64% CAGR to 2031, and $2.96B at a 9.36% CAGR to 2032. — [TechSci Research](https://techsciresearch.com/report/network-security-policy-management-market/3675.html); [GII/360iResearch](https://www.giiresearch.com/report/ires2011611-network-security-policy-management-market-by.html); [Market Research Future](https://www.marketresearchfuture.com/ja/reports/network-security-policy-management-market-7038)
- **Vendor landscape.** Skybox Security reportedly shut down in Feb 2025, and Tufin acquired its technology assets. These are secondary sources; I found no primary announcement. Independent ranking blogs place Tufin, AlgoSec and FireMon as the leaders. — [cybersecuritynews](https://cybersecuritynews.com/best-network-security-policy-management-tools/amp/); [cryptika](https://www.cryptika.com/top-10-best-network-security-policy-management-tools-in-2026/)
- **Gartner Peer Insights ratings (as AlgoSec presents them).** AlgoSec 4.5, Tufin 4.2. — [AlgoSec comparison](https://www.algosec.com/lp/horizon-foundation-vendor-comparison)
- **Tufin AI.**
  - Apr 2025: TufinAI/TufinMate, an LLM+RAG assistant for natural-language questions and how-to guidance. — [Help Net Security 2025-04](https://www.helpnetsecurity.com/2025/04/23/tufinai-network-security/)
  - Mar 2026: four agents (compliance, posture, application deployment, policy recertification) built on a "Dynamic Network Connectivity Graph". They operate "under human-defined policies and oversight", and the recertification agent asks rule owners for approval. An MCP server is on the roadmap. — [Help Net Security 2026-03](https://www.helpnetsecurity.com/2026/03/18/tufin-agentic-network-security/)
- **FireMon Agentic AI (Oct 2026, GA Nov 2026, no extra charge initially).**
  - Agents: Intelligent Agent (SiQL queries), Network Designer Agent, and Policy Change Designer Agent. The Policy Change Designer pauses when the practitioner must choose between valid alternatives.
  - An MCP Server exposes policy data and staged Policy Plan changes.
  - Nothing is saved until a human accepts it, and accepting does **not** auto-deploy.
  - AI is off by default, with RBAC, an audit trail, and a bring-your-own or approved LLM.

  — [Help Net Security 2026-10](https://helpnetsecurity.com/2026/10/27/firemon-agentic-ai); [IT Brief](https://itbrief.co.uk/story/firemon-launches-agentic-ai-for-network-security-policy)

### Inferences
- The "pre-execution validation + governed autonomy + explainability" criteria line up with GAI's deterministic plan, packet-tracer proof and plan-hash approvals. GAI can claim alignment with Gartner's production-grade agentic NetOps criteria now, without adding LLMs to the change path.
- An MCP server is becoming table stakes in NSPM: FireMon has shipped one and Tufin has one on its roadmap. Exposing GAI's `scripts/` as read-only and plan-only MCP tools would keep GAI comparable while preserving its no-LLM-in-change-path rule.
- The EMA finding (6+ hours a week maintaining DIY scripts) is the main risk for an in-house tool like GAI. Investing in tests, guards and documented scripts directly answers it.
- Digital-twin and "connectivity graph" path analysis is the incumbents' main differentiator. GAI's equivalent is packet-tracer on the live device plus route-following. Offline topology-wide path modelling is a likely gap.

### Gaps
- I could not read the Gartner reports directly; the 80%-by-2027 and 2030 predictions come from vendor summaries.
- I found no Forrester or IDC 2025–2026 report specific to NSPM or firewall change automation.
- I found no Gartner Magic Quadrant for NSPM; Gartner covers the area through Market Guides and Peer Insights.
- The 2025 NetDevOps Survey results were not retrieved.

## 2. Top user pain points with Tufin, AlgoSec, FireMon, SolarWinds NCM and similar tools

### Takeaway
Users consistently report the same complaints: high per-device licensing cost and modular, function-by-function pricing; complex initial setup and architecture; a learning curve and dated or limited GUIs; slowness at scale; weak API and ITSM (ServiceNow) integration; and uneven vendor support. Users accept the cost when the firewall estate and audit burden are large.

### Cited Findings
- **Tufin cost.** Reviewers call Tufin expensive and say device licensing is hard to afford in complex environments. PeerSpot's summary says it is "generally considered expensive, especially for small to medium enterprises." — [PeerSpot Tufin reviews](https://www.peerspot.com/products/tufin-orchestration-suite-reviews/page-2); [PeerSpot AlgoSec vs Tufin](https://peerspot.com/products/comparisons/algosec_vs_tufin)
- **Tufin setup.** "The initial setup of Tufin was complex. We had some issues with the architecture." — [PeerSpot Tufin page 3](https://origin.peerspot.com/products/tufin-orchestration-suite-reviews/page-3)
- **Tufin workflow limits.** Its GUI is limited in how far you can develop and visualize the workflow, and one reviewer wants more focus on automation. Reviewers praise ServiceNow-integrated rule requests and emails to business approvers. — [PeerSpot Tufin page 8](https://www.peerspot.com/products/tufin-orchestration-suite-reviews/page-8); [PeerSpot Tufin page 9](https://peerspot.com/products/tufin-orchestration-suite-reviews/page-9)
- **AlgoSec pricing and usability.** AlgoSec bills each function separately and is pricier than competitors, with complex licensing. Reviewers report a learning curve and a complicated interface. It is slow when loaded with many firewalls and policies. Setup is complex for large or customized environments. — [PeerSpot AlgoSec pros and cons](https://origin.peerspot.com/products/algosec-pros-and-cons); [PeerSpot AlgoSec page 5](https://www.peerspot.com/products/algosec-reviews/page-5)
- **AlgoSec integration and support.** Reviewers want better API integration with third-party firewall management and better ServiceNow / cloud ITSM integration. One customer moved from AlgoSec to Tufin over poor support and difficult change processes. — [PeerSpot AlgoSec vs Tufin](https://www.peerspot.com/products/comparisons/algosec_vs_tufin); [ITCentralStation comparison](https://www.Itcentralstation.com/products/comparisons/algosec_vs_tufin-orchestration-suite)
- **Reported value.** AlgoSec users report 60–70% less time on change and risk analysis, and much less time on audits. — [AWS Marketplace reviews](https://aws.amazon.com/marketplace/reviews/reviews-list/B08KS9XXSK?page=2)
- **Pricing model across NSPM.** Tufin, AlgoSec and FireMon all price per device. Annual costs run from tens of thousands to six figures for large estates, plus services. — [gbhackers pricing comparison](https://gbhackers.com/firewall-management-tools-compared-pricing/amp/)
- **A recent critical review.** A November 2025 Tufin review on Gartner Peer Insights scored it 3.0. — [Gartner Peer Insights Tufin](https://www.gartner.com/reviews/market/network-security-microsegmentation/vendor/tufin)
- **SolarWinds NCM.**
  - Licensing is expensive (one reviewer gives price 4/10).
  - License activation needs an internet connection, which is a problem for on-prem or air-gapped sites.
  - It sometimes runs slowly when adding nodes.
  - The newer node-based licensing is said to bundle all features, but that reads like vendor-side messaging.

  — [PeerSpot NCM pricing Q&A](https://www.peerspot.com/questions/what-is-your-experience-regarding-pricing-and-costs-for-solarwinds-network-configuration-manager); [Capterra NCM](https://www.capterra.com/p/216635/SolarWinds-Network-Configuration-Monitor/reviews/); [GetApp](https://www.getapp.co.uk/software/2043475/solarwinds-network-configuration-manager)
- **Skybox customers.** Secondary sources say Skybox customers were stranded after its 2025 shutdown, with no transfer of support. — [cybersecuritynews](https://cybersecuritynews.com/best-network-security-policy-management-tools/amp/)

### Inferences
- GAI can compete on cost (no per-device licence), on-prem self-containment (no internet activation, unlike NCM) and workflow flexibility (Tufin's GUI-limited workflows). GAI should keep the FCR-to-deploy workflow configurable without code.
- The Skybox exit shows that buyers worry about vendor viability. For an in-house tool, the parallel risk is losing the people who know it. Strong docs (`docs/how-to/`) and scripts that run by hand reduce that risk.
- ServiceNow/ITSM integration comes up repeatedly as both a praise point and a complaint. GAI's Jira Cloud intake is the equivalent, but a generic ITSM connector or webhook would widen its fit.

### Gaps
- I found no Reddit r/networking or r/sysadmin threads through search. Practitioner sentiment there is not captured and would need direct Reddit browsing.
- I did not retrieve FireMon-specific complaints, CatTools reviews or G2 pages.
- I could not confirm reports of inaccurate path analysis in reviews; only "slow at scale" was substantiated.

## 3. Table-stakes versus differentiating features for firewall change management

### Takeaway
The table-stakes features are: a request portal or ITSM-linked workflow with multi-level approvals; multivendor policy visibility; rule cleanup and optimization (shadowed, unused and overly permissive rules); rule recertification with owners and expiry for temporary rules; compliance reports (PCI and others); risk analysis of a proposed change; and an audit trail. The differentiators in 2025–2026 are: topology and path-aware analysis (digital twin or connectivity graph); application-centric connectivity; agentic or MCP interfaces with human gates; and end-to-end zero-touch provisioning.

### Cited Findings
- **Rule lifecycle features.** Tufin documents rule lifecycle management covering recertification, expiration, and owner contact for expired rules. It recommends native expiry mechanisms such as Cisco rule expiration and Check Point Time Objects. — [Tufin rule recertification docs](https://forum.tufin.com/support/kc/mkt/rlm/latest/Content/Marketplace/RLM/ConfiguringRuleRecertification.htm); [Tufin rule lifecycle blog](https://tufin.com/blog/tufin-firewall-expert-tip-9-the-lifecycle-of-a-firewall-rule)
- **Recertification as an agent.** Tufin's policy recertification agent maps rules to owners, asks them for approval, and helps remove unneeded access. — [Help Net Security 2026-03](https://www.helpnetsecurity.com/2026/03/18/tufin-agentic-network-security/)
- **Expiry in practice.** UCL gives every permanent rule a 24-month expiry in its ticketing system, followed by recertification reminders. — [UCL firewall rules recertification](https://www.ucl.ac.uk/isd/firewall-rules-recertification)
- **ITSM as system of record.** Temporary rules should be tagged with the ServiceNow change ID and given an expiry date. ServiceNow holds approvals and business context but is not a policy engine, because it does not understand network paths. — [FitGap guide](https://us.fitgap.com/stack-guides/maintaining-network-security-controls-with-centralized-policy-management-and-change-validation)
- **Expiry checks.** An expiry-notification report is a standard feature even in mid-market tools. Audit checklists pass only if no temporary rule is past its expiry, and suggest a monthly sweep for rules about to expire. — [ManageEngine Firewall Analyzer](https://www.manageengine.com/products/firewall/help/firewall-rule-expiry-notification-report.html); [NHI firewall review checklist](https://nhimg.org/firewall-rule-review-checklist)
- **Vendor positioning.** Tufin is recognized for automation and workflow; AlgoSec for policy optimization, risk management and application-centric automation; FireMon for real-time change detection. — [PeerSpot comparison](https://origin.peerspot.com/products/comparisons/algosec_vs_tufin); [cybersecuritynews](https://cybersecuritynews.com/best-network-security-policy-management-tools/amp/)
- **Typical use cases.** Users cite multivendor support, change workflow integrated with ticketing, rule cleanup and audit-report time savings as the main value. — [PeerSpot reviews summary](https://www.peerspot.com/products/comparisons/algosec_vs_tufin)
- **Survey priorities.** Buyers' top capabilities are proactive outage prevention, automated discovery of vulnerabilities and policy violations, reduced human error in changes, and centralized visibility. — [NetBrain/ESG](https://www.netbrain.com/news/ai-and-network-automation-essential-for-networking-professionals/)
- **What Gartner wants from platforms.** Integration with ITSM, Ansible, Terraform and Python, plus low-code design. — [Itential blog](https://www.itential.com/resource/blog/what-gartners-2025-market-guide-means-for-network-leaders-why-its-time-to-rethink-your-automation-strategy/)

### Inferences (mapped to GAI)
- **Likely GAI gaps against table stakes:**
  - rule recertification campaigns with owner assignment
  - time-bound or expiring rules tied to the FCR ID, with an expiry sweep
  - rule cleanup analytics (shadowed, redundant, unused, overly permissive; hit counts)
  - a risk score for a proposed change against a policy matrix or zone-to-zone baseline
  - compliance report templates (PCI 1.2.7 six-month review pack)
  - SLA metrics (request-to-implement time, approval latency, failure and rollback rate)
  - a self-service request portal beyond Word/Jira intake
  - a generic ITSM connector (ServiceNow)
- **GAI strengths matching differentiators:**
  - packet-tracer proof before and after a change (pre-execution validation)
  - approvals bound to a plan hash (tamper-evident governance, stronger than most vendor workflows, which approve a ticket rather than an exact change set)
  - a hash-chained audit log
  - backup, diff and drift across six platforms
  - NetBox IPAM integration
- **Gaps against differentiators:** topology-wide offline path analysis (digital twin) and multivendor beyond Cisco. Every incumbent markets 10 or more vendors; GAI's Cisco-only scope is fine in-house but limits any external "compete" story.

### Gaps
- I found no actual RFP documents or procurement templates for NSPM; the table-stakes list is inferred from vendor docs, reviews and checklists.
- I found no published SLA benchmark, such as the industry-average time to implement a firewall change.

## 4. Compliance and audit requirements for change-management evidence

### Takeaway
PCI DSS 4.0.x 1.2.2 links firewall (NSC) changes to the 6.5.1 change process. That process requires recording the reason, security impact, approval, testing and back-out. Requirement 1.2.7 requires a configuration review every six months, and 1.2.8 requires config files to be secured and consistent with running config. ISO 27001:2022 A.8.32 auditors look for policy, approvals, testing, rollback, emergency-change handling and post-implementation review. NIST 800-53 CM-3, CM-4 and CM-5 require formal approval, security impact analysis before implementation, and restrictions on who can carry out approved changes. GAI's evidence model covers most of this. What remains is to package it as auditor-ready reports.

### Cited Findings
- **PCI DSS 1.2.1–1.2.8.**
  - 1.2.1: NSC ruleset configuration standards are defined.
  - 1.2.2: "All changes to network connections and to configurations of NSCs are approved and managed" under the change process in 6.5.1.
  - 1.2.3 and 1.2.4: accurate network and data-flow diagrams are maintained.
  - 1.2.5: every allowed service, protocol and port is identified, approved and has a defined business need.
  - 1.2.6: insecure services have defined security features.
  - 1.2.7: NSC configurations are reviewed at least every six months, and also after significant changes.
  - 1.2.8: NSC config files are secured from unauthorized access and kept consistent with the active configuration.

  — [WithPCI 1.2](https://withpci.pages.dev/requirements/1/1.2)
- **PCI DSS 6.5.1 change record contents.** A change record must hold the reason and description, the documented security impact, approval by authorized parties, testing that shows no adverse security impact, and back-out procedures. — [WithPCI 6.5.1](https://withpci.pages.dev/requirements/6/6.5/6.5.1)
- **1.2.7 evidence.** Assessors expect documented review procedures and evidence that reviews took place. Each review confirms every rule still has a business need and removes those that don't. NSCs include cloud security groups, not just firewalls. Teams with high change volumes may need to review more often. The 1.2.7 wording clarified 3.2.1's 1.1.7. — [OneUptime 2026 guide](https://oneuptime.com/blog/post/2026-09-25-pci-dss-firewall-six-month-review-evidence/view); [Vanta change log](https://help.vanta.com/en/articles/11345805-pci-requirement-changes); [myctrl.tools 1.2.7](https://www.myctrl.tools/frameworks/pci-dss-v4/1-2-7)
- **ISO 27001:2022 A.8.32 audit evidence (practitioner guides; the ISO text is paywalled).**
  - Auditors look for a formal change policy, defined approval workflows, evidence of testing, rollback procedures, and audit trails of what changed, when and by whom.
  - Records typically include change requests, CAB approvals, risk assessments, test results, deployment records, rollback plans, emergency change logs, post-implementation reviews (PIR) and closure.
  - Auditors verify that the process runs in practice, not just on paper.
  - Emergency changes need documentation after the fact.
  - Auditors expect testing outside production before production deployment.

  — [HighTable auditor guide](https://hightable.io/how-to-audit-iso-27001-annex-a-8-32/); [UpGuard 8.32](https://www.upguard.com/compliance/iso-27001/8-32/); [ISO-docs](https://iso-docs.com/blogs/iso-27001-controls-catalog/control-of-production-changes-iso-27001)
- **NIST 800-53 Rev 5.**
  - CM-3 (Moderate/High baselines): changes are formally proposed, evaluated, approved and documented.
  - CM-4: changes are analyzed for security impact **before** implementation.
  - CM-5 (all baselines): physical and logical access restrictions on change are defined, documented, approved and enforced. Examples include workflow automation and change windows. CM-5 enforces separation of duties.

  — [UpGuard CM-3](https://www.upguard.com/compliance/nist-sp-800-53/cm/cm-3); [UpGuard CM-4](https://www.upguard.com/compliance/nist-sp-800-53/cm/cm-4); [CSF Tools CM family](https://csf.tools/reference/nist-sp-800-53/r5/cm/); [Tenable CM-4](https://tenable.com/audits/references/800-53/CM-4)
- **PCI recurring-task checklist.** LBMC's 2025 checklist lists the 6-month NSC review among PCI 4.0 recurring tasks. — [LBMC checklist PDF](https://www.lbmc.com/wp-content/uploads/2025/10/PCI-4-0-Recurring-Task-Checklist.pdf)

### Inferences (GAI mapping)
- **6.5.1 / CM-3 / CM-4 / A.8.32.** GAI's FCR captures the reason. The plan with packet-tracer proof covers impact and testing. Engineer plus senior approval bound to the plan hash covers approval and separation of duties (CM-5). The hash-chained audit log covers the audit trail. Likely gaps:
  - an explicit **security impact / risk field** in each plan
  - an explicit **back-out plan** stored with each change and tested where possible
  - **post-implementation review** sign-off
  - an **emergency change** path with documentation after the fact
- **1.2.8.** GAI's backup, diff and drift directly evidences "config files kept consistent with active configuration". A drift report tied to approved changes (unexplained drift = an unauthorized change) would be strong evidence.
- **1.2.5 / 1.2.7.** GAI needs business-justification metadata per rule (FCR ID and owner written into the rule remark) and a six-month review workflow or report. This is the same feature as recertification.
- **1.2.3.** NetBox plus collectors could generate the network diagrams that 1.2.3 requires.

### Gaps
- I did not fetch the text of PCI DSS 6.5.2 (confirming PCI requirements after a significant change) or 10.x logging requirements. From general knowledge, not verified here: 6.5.2 requires confirming that applicable PCI requirements are in place after a significant change. The future-dated 4.0 requirements became mandatory on 31 Mar 2025. Verify both against the PCI SSC document library.
- I did not research SOC 2 CC8.1 (change management) evidence expectations.

## 5. Safe AI patterns in network change

### Takeaway
Commercial vendors converge on four patterns. AI proposes and humans approve. AI output goes into a staged plan and is never deployed directly. AI is opt-in, permission-scoped and audit-logged, with customer-chosen models. Validation happens before execution. Gartner's agentic NetOps criteria reinforce this: graded autonomy, pre-execution validation and explainable reasoning. GAI's deterministic core with plan-hash approvals already goes further than most.

### Cited Findings
- **FireMon's guardrails.**
  - Practitioners keep authority at decision and approval points.
  - Nothing is saved until reviewed and accepted.
  - Accepting a proposal does not deploy it to firewalls.
  - The agent pauses when valid alternatives exist.
  - AI is off by default.
  - Permissions are scoped to device groups, with RBAC and credentials on the MCP server, an audit trail, and a choice of approved LLM.

  — [Help Net Security](https://helpnetsecurity.com/2026/10/27/firemon-agentic-ai)
- **Tufin's oversight model.** Agents act "under human-defined policies and oversight"; the platform is a "control layer to govern autonomous change"; recertification is owner-approved. — [Help Net Security](https://www.helpnetsecurity.com/2026/03/18/tufin-agentic-network-security/)
- **Gartner criteria (via NetBrain).** Multiple autonomy levels from operator-driven to governed execution, pre-execution validation, and transparent, explainable reasoning. — [NetBrain exchange](https://exchange.netbrain.com/news-2/gartner-market-guide-for-agentic-netops-564)
- **Tufin's early assistants.** In 2025 these were scoped to knowledge and how-to (RAG), not to execution. — [Help Net Security 2025](https://www.helpnetsecurity.com/2025/04/23/tufinai-network-security/)

### Inferences
- GAI's architecture matches the safe-AI consensus and exceeds it in places:
  - no LLM in `fwexpert/`, `fpa/`, `asa/` or `ftd/`
  - every agent action is a standalone deterministic script
  - approvals are bound to a plan hash, so an approved plan cannot be altered silently
  - packet-tracer proof is captured before and after the change
- Possible additions:
  - an explicit autonomy-level setting per change type (for example, auto-approve only low-risk rule additions that pass policy checks; never auto-deploy)
  - AI disabled by default per tenant
  - showing the agent's reasoning next to the deterministic plan, kept separate from the plan
  - a read-only and plan-only MCP server
  - automatic rollback when post-change verification fails

### Gaps
- I found no independent (non-vendor) incident data on AI-caused network change failures.
- I found no NIST or industry standard specifically on AI in network change; the NIST AI RMF was not researched here.
