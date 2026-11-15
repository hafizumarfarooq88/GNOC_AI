# Network digital twin / assurance and automation orchestration platforms (2025-2026), compared with GAI

Scope: Forward (formerly Forward Networks), IP Fabric, NetBrain, Itential, Gluware, Cisco NSO, Red Hat Ansible Automation Platform (AAP), Batfish. Research date 2026-11-15. Most of the sources are vendor material. Independent sources (trade press, review sites) are marked where they were used.

## 1. Pre-change verification, multi-hop path analysis, intent/compliance checks, post-change verification and snapshot diffs

### Takeaway
Digital-twin vendors (Forward, IP Fabric, NetBrain) model the whole network and run path and intent queries over it. Only Forward and Batfish say they can simulate a proposed change across the whole network before deployment, and Forward Predict only reaches general availability in fall 2026. For a firewall change tool, Batfish's three-step `searchFilters` method is the clearest deterministic pattern to adopt. It is a formal check over the whole flow space, stronger than testing single flows with packet-tracer, but it does not cover FTD.

### Cited Findings
**Forward**
- Forward Predict was announced on 2026-05-20. It runs each proposed change against a "production equivalent network digital twin" and flags security, connectivity and compliance risks and policy conflicts before deployment, with "deterministic evidence of the outcome". It is in beta now, with general availability in fall 2026. Clouds named: AWS, Azure, Google Cloud, IBM Cloud. — [Forward press release](https://www.forwardnetworks.com/blog/press-release/forward-launches-forward-predict-to-unlock-autonomous-networking/)
- When a change proposed by an AI agent fails verification, the agent receives specific failure feedback and iterates until it finds a change that passes ("closed loop"). The company now goes by "Forward". — [Forward press release](https://www.forwardnetworks.com/blog/press-release/forward-launches-forward-predict-to-unlock-autonomous-networking/)
- An IG Group engineer said Predict caught test scenarios that would have isolated network segments if pushed live. — [IT Brief](https://itbrief.news/story/forward-launches-predict-to-test-network-changes-safely); [Converge Digest](https://convergedigest.com/forward-adds-predictive-change-validation-to-network-digital-twin-platform/)
- Forward AI answers return "the underlying path, policy, or configuration line". For CVE exposure it shows "every reachable path from an exposure point". Each answer is "grounded in the mathematically accurate digital twin". — [Forward AI page](https://www.forwardnetworks.com/ai)
- AI Assist (January 2024) turns natural-language questions into Network Query Engine (NQE) searches and explains existing queries. — [Forward blog 2024-01-25](https://www.forwardnetworks.com/blog/2024/01/25/forward-networks-unveils-generative-ai-features-and-strategic-roadmap-for-digital-twin-platform/)

**IP Fabric**
- IP Fabric 7.0 (February 2025) added automated intent verification, shareable snapshots and BGP route insights. It has more than 160 automated intent verification checks for compliance, configuration and maintenance risks. — [SecurityBrief UK](https://securitybrief.co.uk/story/ip-fabric-unveils-version-7-0-to-boost-network-security); [IP Fabric 7.0 release notes](https://docs.ipfabric.io/latest/releases/release_notes/7.0)
- End-to-end path lookup in 7.0 added AWS Network Load Balancer and Direct Connect Transit VIF routing. Path lookup through AWS PrivateLink was not yet supported, and a known bug broke path lookup between cloud-native gateways by IP. — [IP Fabric 7.0 release notes](https://docs.ipfabric.io/latest/releases/release_notes/7.0)
- IP Fabric's model is periodic discovery snapshots of the live network. I found no evidence that it simulates a proposed config before deployment (see Gaps).

**NetBrain**
- NetBrain R12 (2025) added AI-driven auto-diagnosis and auto-remediation and a natural-language copilot for change management and troubleshooting. "Triple Defense" change management assesses impact before, during and after a change, and the pre-change step compares the new config with Golden Configurations to detect drift. — [NetBrain R12 blog](https://www.netbrain.com/blog/netbrain-r12/); [Silicon UK press release](https://www.silicon.co.uk/press-release/netbrain-updates-next-gen-platform-to-deliver-ai-powered-proactive-network-operations)
- The change management page lists these features:
  - AI pre-change check for "downstream risk and blast radius"
  - Approved plans run through a templated Change Runbook ("not open-ended AI action"), and Ansible playbooks can be plugged in
  - Monitoring during execution, with application and service health confirmed afterwards
  - Before/after comparison of performance data
  - Golden-config drift detection
  - One-step rollback
  - Every step logged and exportable for compliance

  — [NetBrain Change Management](https://www.netbrain.com/product/change-management/)
- Next-Gen Runbooks (April 2025) bundle intent policies, CLI, maps and AI insights into templated workflows for one-click change and remediation. — [NetBrain news 2025-04-15](https://www.netbraintech.com/news/accelerates-innovation)

**Batfish (open source)**
- Batfish verifies an ACL or firewall change in three `searchFilters` steps:
  1. On the current snapshot, check that the intended traffic is not already permitted.
  2. On the candidate snapshot, check that no intended flow is denied.
  3. Run a differential search with `invertSearch=True` to show that nothing outside the intended flow space changed.

  Because it searches the full flow space, an empty result is a guarantee, not a sample. In the docs' example, step 3 caught a /26 typed where a /27 was intended. — [Batfish: provably safe ACL and firewall changes](https://batfish.readthedocs.io/en/stable/notebooks/linked/provably-safe-acl-and-firewall-changes.html)
- `searchFilters` finds flows in a flow space that match permit, deny or a specific line. `testFilters` shows what filters do with one particular flow and why, like packet-tracer but offline. — [Batfish filters notebook](https://batfish.readthedocs.io/en/latest/notebooks/filters.html)
- Batfish publishes lessons from years of deployment. — [SIGCOMM'23 paper](https://foci.uw.edu/papers/sigcomm23-batfish-lessons.pdf)

**Gluware**
- Gluware Titan validates in stages. It establishes the current topology and state before the AI recommends anything, and checks AI-suggested changes before implementation, with audit and reversal. Its DIAL validation layer has been tested at up to 450,000 nodes. — [IT Brief UK](https://itbrief.co.uk/story/gluware-titan-brings-verified-ai-automation-to-enterprise-networks); [Network World via mirror](https://kompas.wasmer.app/https_www_networkworld_com/article/4094565/gluware-tackles-ai-agent-coordination-with-titan-platform_html)
- Gluware describes drift auto-correction as an earlier phase ("configuration drift triggers instant automated correction"). — [Network World via mirror](https://kompas.wasmer.app/https_www_networkworld_com/article/4094565/gluware-tackles-ai-agent-coordination-with-titan-platform_html)

**Itential**
- Itential can call Forward verification before a change runs. A failed verification triggers automatic rollback, and the full verification result goes into the audit trail. — [Itential: Forward Networks integration](https://www.itential.com/cloud-platform/integrations/forward-networks/)

### Inferences
- GAI's packet-tracer check tests one sample flow per rule. It shows that a flow passes now. It does not show that the plan permits exactly the intended traffic and nothing else. GAI could add a Batfish-style "no collateral change" check for ASA, which Batfish parses: an offline differential over the current config and the candidate config. That would be a strong, deterministic, LLM-free addition to `fpa/` or `asa/`.
- None of these platforms appear to do what GAI does: route-aware classification of a firewall change request, followed by approval bound to the hash of a deterministic plan. They verify networks generically. GAI's narrow scope on firewall change requests is its differentiator.
- A useful pattern from NetBrain and Itential is a before/after diff of operational state: routes, connection or hit counts, and health. GAI's post-check could take snapshots before and after apply and diff them, not just re-run packet-tracer.
- Forward and IP Fabric are possible integration targets. A GAI plan step could call their path-search APIs to confirm the multi-hop path beyond the firewall (routers, switches, cloud), which GAI does not model.

### Gaps
- I found no vendor source that shows IP Fabric simulating a change before deployment. IP Fabric appears to be limited to snapshots plus intent checks and snapshot comparison. I did not fetch the snapshot-comparison docs.
- I did not retrieve Forward Enterprise's existing "change verification" workflow from before Predict (comparing snapshots, NQE checks in CI).
- I did not find whether Batfish's differential `searchFilters` handles ASA NAT and object-groups correctly in all cases.

## 2. Change workflow integration (ServiceNow, Jira), self-service portals, approvals, rollback

### Takeaway
ServiceNow is the default integration across the market. The ITSM tool owns the approvals and the automation platform executes, validates and writes the evidence back to the ticket. I found little about Jira in these vendors' 2025-2026 material. Rollback is commonly advertised as automatic on a failed post-check.

### Cited Findings
- Itential and ServiceNow: "Every ServiceNow change request triggers a governed Itential workflow that executes the change, updates the ticket in real time, and closes it with full execution evidence". Service modifications flow through ServiceNow approval chains. "Human approval enforced wherever you define it". Pre- and post-validation with rollback. — [Itential ServiceNow integration](https://www.itential.com/cloud-platform/integrations/servicenow/); [Itential governed change management](https://www.itential.com/initiatives/governed-change-management/)
- Itential's ServiceNow app ("Build flows, not tickets") lets users request infrastructure changes from the ServiceNow catalog, which acts as the self-service portal. — [Itential resource](https://www.itential.com/resources/build-flows-not-tickets-how-itentials-latest-servicenow-app-enables-infrastructure-changes-to-be-requested-delivered-instantly/)
- NetBrain: ServiceNow is used for ticketing and change workflow, with NetBrain adding governance and verification. The upcoming Change Agent (roadmap Q4 2026) will create runbooks from natural-language requests and route them through Triple Defense human-approval gates. One-step rollback. — [NetBrain Change Management](https://www.netbrain.com/product/change-management/)
- NetBrain (February 2026) added "Agentic NetOps" and automated change remediation with optional pre-approval workflows. — [NetBrain news 2026-02-10](https://www.netbrain.com/news/new-ai-capabilities-to-accelerate-for-agentic-netops/)
- Gluware Titan integrated with ServiceNow and NetBox at launch (November 2025). — [IT Brief UK](https://itbrief.co.uk/story/gluware-titan-brings-verified-ai-automation-to-enterprise-networks)
- Forward AI coordinates "multi-step workflows across ServiceNow, Slack, and other third-party agents". — [Forward AI page](https://www.forwardnetworks.com/ai)

### Inferences
- GAI binds engineer and senior approval to the plan hash. That is stricter than the generic "approval in ServiceNow" model, where the approved ticket text and the change that is executed can drift apart. GAI should keep this as a selling point.
- What GAI could borrow:
  - Write execution evidence back to the ticket automatically and close it (GAI uses Jira, the same pattern).
  - A catalog-style self-service intake.
  - Automatic rollback when the post-check fails, once automated push exists.
- NetBox is a common source of truth (Gluware, and AAP's Nautobot collection). That supports GAI's NetBox IPAM choice.

### Gaps
- I found no Jira-specific integration claims in 2025-2026 material from Forward, IP Fabric, NetBrain or Gluware. They may exist, but I did not search for them specifically.
- I found no details on how these vendors bind an approval to an exact config payload, like GAI's plan hash. That suggests they don't, but it is unconfirmed.

## 3. Supported vendors, especially Cisco ASA, FTD/FMC, Mellanox

### Takeaway
ASA is widely supported. FTD is weaker: most tools read it through the FMC API, with partial feature coverage. Batfish does not list FTD at all. Mellanox/NVIDIA Onyx is largely absent, and only Cumulus is mentioned.

### Cited Findings
- Batfish's supported-device list includes Cisco ASA, IOS, IOS-XE, IOS-XR and NX-OS, as well as Arista, Check Point, F5, Fortinet, FRR, iptables, Juniper, Palo Alto, SONiC, Cumulus and AWS constructs (VPC, Security Groups, NACLs, gateways). It does not list Cisco FTD/Firepower or Mellanox. — [Batfish supported devices](https://batfish.readthedocs.io/en/latest/supported_devices.html)
- IP Fabric's feature matrix, v7.11, covers 31 vendors and 61 families:

  | Feature | Cisco ASA | Cisco FTD |
  |---|---|---|
  | ACL | Fully integrated | Not yet integrated |
  | Zone firewall | Not available | Fully integrated |
  | NAT44 | Supported | Supported |
  | Routing table | Supported | Supported |
  | Routing policies | Supported | Not yet integrated |
  | OSPF | Supported | Not yet integrated |
  | Config backup (saved/current/startup) | Supported | Supported |

  No Mellanox/NVIDIA Onyx or Cumulus family is listed. — [IP Fabric matrix 7.11.0](https://matrix.ipfabric.io/api/7.11.0/markdown)
- IP Fabric collects firewall data for Firepower only through the FMC API. FTDs not managed by FMC are discovered over SSH with no security information. API key authentication for FMC has been available since 6.7. — [IP Fabric docs: Cisco FMC](https://docs.ipfabric.io/7.5/IP_Fabric_Settings/Discovery_and_Snapshots/Discovery_Settings/Vendors_API/Cisco_FMC/)
- Cisco NSO has a Cisco-provided FMC NED (README v1.7.2, 2025-09-16) and an FXOS NED. NSO 6.5 was a short-lived release (FIPS mode, YANG-Push over RESTCONF), and 6.6 followed in fall 2025. — [NSO FMC NED](https://nso-docs.cisco.com/neds/cisco-provided-neds/cisco-fmc/cisco-fmc); [NSO 6.5 announcement](https://community.cisco.com/t5/crosswork-automation-hub-blogs/release-announcement-introducing-nso-6-5/ba-p/5288995)
- NetBrain's (older) multi-vendor support list includes a Mellanox Switch entry and Cumulus OS. — [NetBrain multi-vendor support list](https://www.netbrain.com/docs/ie80/help-ja/multi-vendor-support-list.htm)
- AAP 2.6 networking collections named in the release blog: Arista, Cisco, Cisco Meraki, Nautobot. — [Red Hat blog: what's new in AAP 2.6](https://www.redhat.com/en/blog/whats-new-in-ansible-automation-platform-2.6)

### Inferences
- GAI's deep FTD/FMC support, at the level of access, NAT and prefilter policy, fills a gap. Batfish cannot model FTD, and IP Fabric does not yet integrate FTD ACLs. This is a real differentiator, and it means GAI cannot hand FTD pre-change verification to Batfish.
- For ASA, GAI could use Batfish as an extra offline verifier. For FTD, GAI's own model is required.
- Mellanox coverage across these tools is poor. If GAI's network includes Mellanox switches, path context for those hops will need GAI's own collector, or NetBrain.

### Gaps
- I could not find Forward's public supported-device list (docs at fwd.app need a login or did not surface), so I could not confirm Forward's ASA, FTD/FMC or Mellanox support.
- I found no 2025 release notes for the NSO ASA NED.
- I did not confirm Gluware's or Itential's vendor lists for ASA and FTD. Itential typically reaches devices through Ansible, NSO or adapters.

## 4. AI/LLM features 2024-2026 (natural language, agentic workflows, MCP) and how they keep them safe or deterministic

### Takeaway
Every vendor shipped an MCP server or agent layer in 2025-2026, and all of them use the same safety pattern: the LLM reasons and plans, and execution goes only through deterministic, pre-authorized tools (workflows, runbooks, verified plans), checked against a model, logged, and gated by RBAC and human approval. GAI's rule that firewall logic is deterministic Python called by agents as scripts follows this industry pattern.

### Cited Findings
- **Forward AI**
  - Natural-language questions such as "Is this change safe to deploy?"
  - "Every automated action is verified against the digital twin before execution"
  - Bring your own LLM, and connect custom agents through the Forward MCP Server

  — [Forward AI page](https://www.forwardnetworks.com/ai); [EMA ImpactBrief](https://www.forwardnetworks.com/wp-content/uploads/2026/01/EMA-ImpactBrief-Forward-AI.pdf)
- **IP Fabric:** Release 7.11 introduced a hosted MCP server. — [IP Fabric datasheet 7.11 (PDF)](https://ipfabric.io/wp-content/uploads/2026/04/IPF-Datasheet-7.11_EDITED.pdf). Only the search snippet was read, because the PDF could not be parsed.
- **Itential FlowAI**
  - Timeline: private preview at AutoCon 4 (November 2025), GA announced at Cisco Live 2026, generally available from 2026-07-01.
  - Three-layer design: Agentic Reasoning, Deterministic Execution, and Integration & Connectivity.
  - Agents can invoke only the tools that builders authorize at design time. Agent Projects form the security boundary, with Owner, Editor and Viewer roles.
  - Gateway Manager executes every tool call, and "every tool call is logged". Agent Sessions keep a trace of reasoning steps and tool calls.
  - The Model Registry controls which LLM provider and models are available (bring your own or Itential-managed).
  - FlowMCP Gateway brings in external MCP servers, and the Itential MCP Server exposes the Platform to external assistants.
  - Workflows can call an agent for one decision (the "Run Agent" task) and then continue deterministically.

  — [Itential FlowAI docs](https://docs.itential.com/itential-platform/flowai/overview); [Itential press release](https://www.itential.com/news/itential-unveils-flowai-delivering-agentic-orchestration-for-infrastructure-operations/); [Futuriom (independent)](https://www.futuriom.com/articles/news/itential-launches-flowai-as-agentic-ops-come-to-the-fore/2026/06)
- **Gluware Titan** (announced 2025-11-19)
  - Intelligent MCP Server links Gluware automation with external AI agents, and the Gluware Agent does the device-level work.
  - DIAL validation engine, a Co-Pilot assistant and an IDE.
  - Claim: "every network change is verifiable, reversible, and compliant".
  - Gluware cites a September 2025 Gartner survey: only 15% of organizations are considering, piloting or deploying fully autonomous AI agents.

  — [IT Brief UK](https://itbrief.co.uk/story/gluware-titan-brings-verified-ai-automation-to-enterprise-networks); [Network World via mirror](https://kompas.wasmer.app/https_www_networkworld_com/article/4094565/gluware-tackles-ai-agent-coordination-with-titan-platform_html); [Gluware blog](https://gluware.com/why-network-leaders-arent-ready-to-hand-the-keys-to-ai-agents-yet/)
- **NetBrain**
  - AI builds the change plan, but execution runs through a templated Change Runbook ("not open-ended AI action").
  - AI-generated audit documentation.
  - Change Agent from natural language is on the Q4 2026 roadmap.
  - Agentic NetOps (February 2026).

  — [NetBrain Change Management](https://www.netbrain.com/product/change-management/); [NetBrain news 2026-02-10](https://www.netbrain.com/news/new-ai-capabilities-to-accelerate-for-agentic-netops/)
- **Ansible AAP 2.6**
  - Lightspeed intelligent assistant, with model connectivity to Red Hat AI.
  - The AAP MCP server is a Technology Preview from 2.6.4, acting as a bridge between an AI agent of choice and AAP.

  — [AAP 2.6 tech preview notes](https://docs.redhat.com/en/documentation/red_hat_ansible_automation_platform/2.6/html/release_notes/tech-preview); [Red Hat blog](https://www.redhat.com/en/blog/whats-new-in-ansible-automation-platform-2.6)
- **Cisco NSO:** AI chatbots feeding NSO to provision Cisco next-generation firewalls appear only as a community talk, not a product feature. — [Cisco community NSO hub](https://community.cisco.com/t5/crosswork-automation-hub-knowledge-articles/tkb-p/5672j-docs-dev-nso/page/15)

### Inferences
- GAI could expose its `scripts/` as an MCP server with a short list of allowed tools. That would let an external agent (or Forward, Itential or Gluware) call GAI's deterministic plan and verify steps, which matches the market direction.
- Forward's closed loop is worth copying in GAI's agent layer. When a plan fails verification, the agent gets structured failure reasons and proposes a revised plan, while the deterministic validator stays the only gate.
- Two things the market emphasizes that GAI should keep auditable are a full trace of each agent session and a registry of allowed models.

### Gaps
- I did not examine whether any vendor publishes its rate of LLM hallucination or verification failures. None was seen.

## 5. Pricing and customer feedback / weaknesses

### Takeaway
None of these vendors publishes prices. Forward, IP Fabric and NetBrain license per device per year by subscription, and Itential uses consumption-based pricing. Common complaints are cost (Forward), and setup effort and a steep learning curve (NetBrain).

### Cited Findings
- **Forward**
  - Annual subscription by number of devices. G2 rates its perceived cost "$$$$$" (the highest tier).
  - A G2 reviewer said the pricing model is hard for cloud-heavy organizations, and that building the initial data model needs careful planning.
  - Gartner Peer Insights shows 4.9 from 36 ratings. Forward offered a $25 gift card for reviews in 2024, which may push the sample towards favorable reviews.

  — [G2 Forward pricing](https://www.g2.com/products/forward-enterprise/pricing); [Gartner Peer Insights](https://www.gartner.com/reviews/product/forward-enterprise); [Forward community post](https://community.forwardnetworks.com/product-discussions-38/we-value-your-feedback-share-your-experience-and-receive-a-25-gift-card-441)
- **Forward ROI claim:** IDC figure of $14.2M average annual benefit per customer. This is vendor-cited and should be treated cautiously. — [IT Brief](https://itbrief.news/story/forward-launches-predict-to-test-network-changes-safely)
- **IP Fabric**
  - Priced per active network device per year, with a lower cost per device at higher volume. No public price.
  - Third-party summaries note complex licensing for small networks and an initial setup effort.

  — [IP Fabric pricing page](https://ipfabric.io/?p=21410); [G2](https://www.g2.com/products/ip-fabric/pricing); [Aidoos](https://aidoos.com/products/ip-fabric/)
- **NetBrain**
  - Gartner Peer Insights: 4.5 from 218 reviews.
  - Complaints: deployment and day-to-day management "require considerable effort" (June 2026 review), "big learning curve", each device must be configured to allow polling, no PCAP capability.
  - Subscription priced by tier and network size. No reliable public price.

  — [Gartner NetBrain](https://www.gartner.com/reviews/vendor/netbrain); [Capterra](https://www.capterra.com/p/163422/NetBrain/reviews/); [PeerSpot review](https://peerspot.com/product_reviews/netbrain-review-2206769-by-shairaz-khan)
- **Itential:** consumption-based pricing, and AWS Marketplace pricing depends on contract terms. — [Itential AWS Marketplace](https://aws.amazon.com/marketplace/pp/prodview-zefkio2odw442); [Why Itential](https://itential.com/why-itential)

### Inferences
- These platforms are priced per device across the whole network, typically into six figures (inferred from G2's "$$$$$" rating, not confirmed). A narrow, self-hosted firewall change tool like GAI is positioned to complement them, not to compete on whole-network assurance.
- The heavy setup that reviewers report (full discovery, data-model building) is a reason GAI's narrow, firewall-focused intake can be faster to value.

### Gaps
- No public dollar pricing for any vendor. Gluware pricing and reviews, and Batfish community health (release cadence after Intentionet joined AWS), were not researched for lack of budget.
