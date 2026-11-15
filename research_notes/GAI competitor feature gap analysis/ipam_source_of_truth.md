# IPAM / DDI and Network Source-of-Truth Products (2025-2026) vs GAI IPAM module

GAI IPAM reference scope (for comparison): (1) free VLAN IDs per data centre in a range (1-1000 / 1-3000), cross-checked against VLANs seen in device backups; (2) free subnets of a given length inside a parent, cross-checked against device routes/interfaces/ACL/NAT objects, each paired with a free VLAN; (3) reserve subnet + VLAN in NetBox under a lock with re-check, tagged, with expiry; (4) public IP tracker: used on interfaces/NAT/ACL/VPN peers vs NetBox-only vs device-only (drift) vs free.

Note on source quality: most feature claims below come from vendor pages and docs (self-reported). Review-site figures are aggregator data with small samples. Research budget was ~20 tool calls, so several products are covered more thinly than others (see Gaps).

## Q1. Feature inventory: discovery/reconciliation, conflicts, next-available APIs, reservations/approvals, self-service, public IP/NAT, VLANs across sites, cloud IPAM, DNS/DHCP, drift, capacity alerts, audit

### Takeaway
Every commercial DDI suite offers next-available subnet/IP/VLAN allocation plus some form of discovery-vs-IPAM reconciliation (Infoblox Network Insight / Universal Asset Insights, EfficientIP NetChange, BlueCat Cloud Discovery), but reconciliation is based on L2/L3 discovery (ARP/MAC/SNMP/scans/cloud APIs), not on parsing firewall configs. None of the sources found claims a "free subnet that is also absent from firewall routes, ACL objects and NAT rules" check, or a public-IP tracker split by NAT/ACL/VPN-peer usage. Those are where GAI's firewall-backup cross-check stands out.

### Cited Findings

**Infoblox (NIOS, Universal DDI / ex-BloxOne, Network Insight, Universal Asset Insights)**
- Universal DDI can return the next available IPv4 network or IP inside a parent block/subnet. Tags and DHCP options are disabled during next-available creation and can be added afterwards. The search skips the Recycle Bin. **If two users request the same free range at the same time, the same range is returned to both and the first save wins**, so it has no reservation lock. — [Infoblox docs (Universal DDI next-available)](https://infoblox-docs.atlassian.net/wiki/x/aY4fCw)
- NIOS VLAN management: VLAN views and VLAN ranges as parents. "Next Available VLAN ID" picks the lowest unused ID in the view/range. VLANs with status Assigned or Reserved are skipped, and a "reserved" checkbox excludes a VLAN from proposals. A network can be assigned a specific or next-available VLAN in the IPAM network workflow. — [Infoblox NIOS 8.5 Configuring VLAN Objects](https://infoblox-docs.atlassian.net/wiki/spaces/nios85/pages/35481101/Configuring+VLAN+Objects); [VLAN Management in NIOS 8.4 deployment guide](https://infoblox.com/resources/deployment-guides/vlan-management-in-nios-8-4)
- Ansible `infoblox.nios_modules.nios_next_vlan_id` lookup returns the next free VLAN ID for a view/range and accepts an exclude list. `nios_next_network` returns the next available network in a network container. — [Ansible docs nios_next_vlan_id](https://docs.ansible.com/ansible/11/collections/infoblox/nios_modules/nios_next_vlan_id_lookup.html); [Ansible docs nios_next_network](https://docs.ansible.com/ansible/2.8/plugins/lookup/nios_next_network.html)
- Network Insight automates network discovery and gives a unified view of L2-L3 devices (routers, switches, load balancers, SDN/SD-WAN). Discovery appliances can be deployed in AWS from NIOS 8.6.3. — [AWS Marketplace Network Insight listing](https://aws.amazon.com/marketplace/pp/prodview-rzhgqajom6s7c). PeerSpot lists "Infoblox Network Insight" with an [EOL] tag. — [PeerSpot Network Insight EOL](https://peerspot.com/products/infoblox-network-insight-eol-reviews)
- Universal Asset Insights is the discovery product in the Universal DDI suite. It discovers assets as they connect and is integrated with Universal DDI for IPAM context. — [Infoblox Universal Asset Insights datasheet](https://www.infoblox.com/resources/datasheets/infoblox-universal-asset-insights)
- The Universal DDI Suite (launched Sept 2024) targets unified multicloud DNS/DHCP/IPAM for NetOps, SecOps and CloudOps. — [SiliconANGLE, 25 Sep 2024](https://siliconangle.com/2024/09/25/infoblox-launches-universal-ddi-suite-simplify-multicloud-network-management); [Moor Insights research paper](https://moorinsightsstrategy.com/research-papers/research-paper-infoblox-reimagines-universal-ddi-management/)
- Infoblox's Axonius integration reports per-network conflict counts and unmanaged IP counts, which shows Infoblox tracks "conflicts" and "unmanaged" (discovered but not in IPAM) addresses. — [Axonius Infoblox DDI docs](https://docs.axonius.com/pl/docs/infoblox)
- Hybrid/multi-cloud IPAM solution note. — [Infoblox solution note](https://www.infoblox.com/resources/solution-notes/simplify-ip-address-management-across-hybrid-multi-cloud-environments/)

**BlueCat (Integrity / Address Manager, Edge, LiveAssurance, Micetro)**
- Integrity is a centralized DDI platform (DNS, DHCP, IPAM as one source of truth). Its Cloud Discovery & Visibility app discovers on-prem and multicloud footprint and streams it to Address Manager. It has RESTful APIs, a UI built on them, and RBAC. EMA named it a 2025 Value Leader for DDI. — [BlueCat Integrity product page](https://bluecatnetworks.com/products/integrity/); [Integrity data sheet Sept 2025](https://bluecatnetworks.com/wp-content/uploads/2025/09/bluecat-data-sheet-integrity.pdf); [Integrity data sheet Apr 2026](https://bluecatnetworks.com/wp-content/uploads/2026/04/integrity-data-sheet.pdf)
- LiveAssurance (formerly Infrastructure Assurance) is cloud-native monitoring/assurance for the DDI platform itself: Address Manager to BDDS connectivity checks, DHCP failover breakage, backup posture, xHA validation, configuration drift checks and ML anomaly detection. Live DDI Analytics is built on LiveAssurance 25.1 and covers Integrity and Edge. — [BlueCat LiveAssurance data sheet](https://bluecatnetworks.com/resources/bluecat-data-sheet-liveassurance/); [Five ways to avert issues with LiveAssurance](https://bluecatnetworks.com/blog/five-ways-to-avert-issues-with-bluecat-infrastructure-assurance/); [Live DDI Analytics blog](https://bluecatnetworks.com/blog/get-insight-into-your-ddi-environment-with-live-ddi-analytics)
- Integrity 9.6 release. — [BlueCat blog Integrity 9.6](https://bluecatnetworks.com/blog/get-fast-resilient-and-flexible-ddi-management-with-integrity-9-6/)
- Micetro (ex-Men&Mice) is an overlay that orchestrates DNS, DHCP and IPAM across on-prem, cloud and distributed networks, with RBAC and alerting. PeerSpot rates Micetro 9.0, the same as Infoblox IPAM. — [PeerSpot Infoblox IPAM vs Micetro](https://www.peerspot.com/products/comparisons/infoblox-ipam_vs_micetro); [Slashdot Micetro vs Device42](https://slashdot.org/software/comparison/BlueCat-Micetro-vs-Device42/)

**EfficientIP SOLIDserver**
- NetChange discovers devices and their IP/MAC/VLAN connections and can push discovered VLANs into the IPAM VLAN manager, so planned and deployed VLANs can be compared. — [NetChange datasheet 2024](https://efficientip.com/wp-content/uploads/2024/09/ds-NetChange-EN-240905.pdf)
- Device Manager links IPs, VLANs, DNS and device interfaces, fed by NetChange-IPLocator. — [DDI Device Manager datasheet](https://efficientip.com/wp-content/uploads/2022/10/ds-DDI-Device-Manager-EN-20220611.pdf)
- A built-in reconciliation engine compares discovery with the "Network Source of Truth" and flags discrepancies (unknown MACs, duplicate IPs) with suggested remediation. — [EfficientIP IPAM data reconciliation demo](https://efficientip.com/resources/efficientip-ipam-data-reconciliation-demo/)
- SOLIDserver 9.1 extends reconciliation to a network layer (VPCs, subnets, segments), building on the IP/MAC matching added in 8.4. It also adds cloud/edge governance. — [SOLIDserver 9.1 cloud-edge governance](https://efficientip.com/resources/solidserver-9-1-cloud-edge-governance/)
- Unified Asset Discovery (Oct 2025) continuously compares live network data with IPAM records to surface drift and unauthorized changes. — [EfficientIP blog: Unified Asset Discovery](https://efficientip.com/blog/enhance-visibility-and-control-with-unified-asset-discovery/)
- EfficientIP has Cisco ACI/SDN integration. — [EfficientIP blog DDI + Cisco ACI](https://efficientip.com/blog/ddi-cisco-aci-sdn/)

**SolarWinds IPAM / ManageEngine OpUtils**
- OpUtils is IP address and switch-port management with 30+ tools. ManageEngine's (biased) comparison page says SolarWinds IPAM pricing starts at $1,995 with year-one maintenance, and that figure may be dated. — [ManageEngine "alternative to SolarWinds IPAM"](https://www.manageengine.com/products/oputils/alternative-to-solarwinds-ipam.html)
- Review data: SolarWinds IPAM is ranked 3rd in the IPAM category at 8.2 (10 reviews) on PeerSpot/ITCentralStation, with OpUtils 6th (1 review). TrustRadius gives SolarWinds 8.0 likelihood-to-recommend (94 ratings). Reviewers call SolarWinds simple to use but its installation complex, with IPAM "one fairly simplistic piece". OpUtils is praised for features but criticised for having no cloud version. — [PeerSpot OpUtils vs SolarWinds IPAM](https://www.peerspot.com/products/comparisons/manageengine-oputils_vs_solarwinds-ipam); [TrustRadius comparison](https://www.trustradius.com/compare-products/manageengine-oputils-vs-solarwinds-ipam)

**phpIPAM (open source)**
- NAT module since 1.3 (source, static, destination NAT; subnets linkable to NAT entries). NAT is still listed on the homepage. — [phpIPAM 1.3 release](https://phpipam.net/news/phpipam-v1-3-released/); [phpIPAM homepage](https://phpipam.net/)
- VLAN management with L2 domains (since 1.2) grouping VLANs. Remote scan agents (since 1.2) for host status and new-host discovery. AD/LDAP/RADIUS auth. REST API. — [phpIPAM 1.2 release](https://phpipam.net/phpipam-v1-2-released/); [phpIPAM changelog](https://phpipam.net/documents/changelog); [OneUptime phpIPAM install guide, Mar 2026](https://oneuptime.com/blog/post/2026-03-20-install-phpipam-ipv4-management/markdown)
- 1.7 release was mainly bug fixes (NAT entry add fix, duplicates tool fix). — [phpIPAM 1.7 released](https://phpipam.net/news/phpipam-v1-7-released/)
- phpIPAM lacks the topology/DCIM modelling of NetBox/Nautobot. — [IndustrialMonitorDirect NetBox vs Nautobot vs phpIPAM](https://industrialmonitordirect.com/blogs/knowledgebase/netbox-vs-nautobot-vs-phpipam-network-ipam-database-comparison)

**Device42**
- Device42 IPAM offers subnet trees, VRF groups, REST APIs and utilisation charts. By its own description it is **not** a DDI product (no DNS/DHCP server management), but it integrates with DNS servers for discovery. — [Device42 vs BlueCat IPAM](https://www.device42.com/vs/bluecat-vs-device42-ipam/); [Device42 vs Infoblox](https://www.device42.com/vs/infoblox/)

**Nautobot (Network to Code)**
- Golden Config app covers backup, intended config, compliance (actual vs intended per "compliance feature"), remediation generation and deployment. This is config-level drift, not IPAM allocation. — [Nautobot Golden Config docs](https://docs.nautobot.com/projects/golden-config/); [Golden Config app overview](https://docs.nautobot.com/projects/golden-config/en/latest/user/app_overview/); [NTC Golden Config page](https://networktocode.com/nautobot/nautobot-apps/golden-configuration/)
- NTC training models VLANs and VLAN groups in Nautobot as source of truth and renders interface config from it. — [NTC ONUG 2025 design workshop](https://networktocode.github.io/onug2025-design-workshop/45.fun_with_config_compliance_and_remediation_pt.2.html)

### Inferences
- **Next-available APIs are table stakes.** Infoblox, NetBox and phpIPAM all have them. GAI's differentiator is not "find free" but "find free *and* verified absent from live firewall config (routes, interfaces, ACL objects, NAT) and device-backup VLANs", plus pairing subnet + VLAN in one atomic reservation.
- **Concurrency gap in incumbents.** Infoblox Universal DDI explicitly documents a race ("first save wins"). GAI's lock + re-check before commit is a concrete, defensible improvement worth stating in comparisons.
- **Discovery in DDI suites is L2/L3 inventory-centric** (ARP/MAC/VLAN/SNMP/scans/cloud VPCs). None of the sources describes parsing ASA/FTD NAT/ACL objects to mark public IPs as used. A public-IP tracker by usage type (interface / NAT / ACL / VPN peer) and drift class (NetBox-only, device-only) seems to be uncommon. This is an inference from the absence of evidence, not a verified negative.
- Reservation expiry/TTL and approval workflows for IP requests were not documented in any source found for these products. Infoblox's "Reserve IP in Range Workflow" page exists ([Infoblox docs](https://infoblox-docs.atlassian.net/wiki/x/y4APAQ)) but was not read.

### Gaps
- No verified detail found on IP-request self-service portals or approval workflows (Infoblox, BlueCat Gateway workflows, EfficientIP). Not researched within budget.
- Cloud IPAM (AWS/Azure) depth per vendor (e.g. Infoblox/BlueCat/EfficientIP AWS VPC IPAM sync, AWS VPC IPAM native) was not verified beyond the vendor statements above.
- Capacity/utilisation threshold alerts and audit-log specifics were not verified for any product.
- Device42 discovery depth (whether it reads firewall NAT) was not verified.
- Nautobot's native IPAM (namespaces, VLAN groups, "get next available" APIs) was not fetched.

## Q2. NetBox ecosystem: Discovery, Assurance, VLAN/prefix finders, Copilot AI, Branching/change requests, and overlap with GAI

### Takeaway
NetBox core already provides `available-prefixes`, `available-ips` and `available-vlans` (per VLAN group) APIs, which GAI can and probably should build on. NetBox Discovery (orb-agent + Diode) and NetBox Assurance (intended vs actual drift, commercial only) overlap conceptually with GAI's "device but not NetBox / NetBox but not device" reconciliation, but they are generic (device/inventory/config-level) and not firewall-object aware. Branching plus Change Management give a git-like staged-change and approval model that could host GAI's reservations. Copilot (GA Feb 2026) is an NL assistant with write support, not a deterministic allocator.

### Cited Findings

**Core NetBox allocation APIs**
- pynetbox documents `prefix.available_prefixes` (list free child prefixes; create a child with a required `prefix_length`, single or bulk), `available_ips` on prefixes and IP ranges, and `vlan_group.available_vlans` (list unused VIDs; create picks the lowest free VID unless a specific free `vid` is given). The page says nothing about locking or concurrency. — [pynetbox IPAM docs](https://netboxlabs.com/docs/sdks/pynetbox/ipam)
- VLAN group available VIDs = union of the group's configured VID ranges minus VIDs already used in the group. — [NetBox VLAN Groups model docs](https://netboxlabs.com/docs/netbox/models/ipam/vlangroup); Terraform/Pulumi `netbox_available_vlan` resource: [Pulumi registry](https://www.pulumi.com/registry/packages/netbox/api-docs/availablevlan/)
- Community plugin `netbox-vlan-manager` exists for VLAN management. — [GitHub miyuk/netbox-vlan-manager](https://github.com/miyuk/netbox-vlan-manager); [PyPI](https://pypi.org/project/netbox-vlan-manager)

**NetBox Discovery**
- Runs on the open-source (Apache-2.0) `orb-agent`, a containerised Go app configured in YAML. It uses ICMP/TCP/UDP/SSH and supports "network discovery" (NMAP scans for IPs) and "device discovery" (logs into devices). Results flow to NetBox through Diode. Cloud/Enterprise need a Discovery entitlement. — [NetBox Discovery docs](https://netboxlabs.com/docs/discovery); [orb-agent docs](https://netboxlabs.com/docs/orb-agent/); [network discovery backend](https://netboxlabs.com/docs/orb-agent/backends/network_discovery/)
- At public preview NetBox Labs said the agent was *not* meant for crawling the whole network, server inventory, SNMP collection, controllers or vulnerability detection. Newer docs list SNMP and gNMI backends too (sources conflict over time). — [Discovery agent public preview blog](https://netboxlabs.com/blog/netbox-discovery-agent-available-public-preview/); [NetBox Discovery docs](https://netboxlabs.com/docs/discovery)
- Announcement of Discovery + Assurance. — [NetBox Labs blog](https://netboxlabs.com/blog/announcing-netbox-discovery-netbox-assurance/); [Computer Weekly, Apr 2025](https://www.computerweekly.com/news/366621766/NetBox-looks-to-offer-Assurance-on-network-operational-drift)

**NetBox Assurance**
- Builds an operational model from Discovery data and continuously compares it with NetBox design intent. It flags (a) devices discovered but not documented, (b) config deviating from intent, (c) infrastructure documented but missing from the network, and (d) data-quality issues. Each deviation carries change analysis, proposed remediation, history, and team review/approval. Closed-loop auto-correction is described as future. — [NetBox Assurance docs (console)](https://netboxlabs.com/docs/console/netbox-assurance/); [Assurance product page](https://netboxlabs.com/products/netbox-assurance/); [Assurance availability announcement](https://netboxlabs.com/news/netbox-assurance-availability-announcement)
- Data sources: Discovery agents (Orb, managed via Fleet Management), controller integrations (VMware vCenter, HPE Mist, Cisco Catalyst Center, others) and the Diode API (Python/Go SDKs for custom integrations). — [NetBox Assurance docs](https://netboxlabs.com/docs/console/netbox-assurance/)
- Editions: an optional licensed plugin in NetBox Enterprise, and an add-on for Cloud Starter/Professional/Premium. **Not available in Community**, although Diode is available separately. — [NetBox Assurance docs](https://netboxlabs.com/docs/console/netbox-assurance/)
- The public docs do not name specific object types (IPs/prefixes/VLANs) for drift. — same source.

**NetBox Branching and Change Management**
- `netbox-branching` is a git-like branching plugin. Merge supports a dry run (`commit=False`). Merge/revert run as background jobs. Revert undoes the specific changes on the "Merged Changes" tab and returns the branch to its pre-merge state. — [NetBox Branching docs](https://docs.netboxlabs.com/netbox-extensions/branching); [pynetbox branching](https://netboxlabs.com/docs/sdks/pynetbox/branching); [Reverting a branch](https://netboxlabs.com/docs/branching/using-branches/reverting-a-branch/)
- v0.6.2 enforces a maximum NetBox version of 4.3 (repeated in the v0.7 changelog). Check compatibility with GAI's NetBox version. — [Branching v0.6.2 changelog](https://netboxlabs.com/docs/extensions/branching/v0.6.2/changelog/); [v0.7 changelog](https://netboxlabs.com/docs/branching/v0.7/changelog)
- NetBox Labs' Change Management builds on branching to add policy and review before merge. The third-party `netbox-branch-review` gates merges on an approved Change Request, with an optional two-approval rule. — [NetBox Change Management docs](https://netboxlabs.com/docs/changes/); [PyPI netbox-branch-review](https://pypi.org/project/netbox-branch-review/)
- The NetBox Cloud Free plan includes 2 operational branches. — [Free plan features](https://netboxlabs.com/docs/cloud/console-administration/free-plan-features)

**NetBox Copilot**
- GA on 10 Feb 2026 after about 6 months of preview. It is embedded in NetBox and available on Community, Cloud and Enterprise, with extension to Discovery/Assurance/Observability planned. Bring-your-own-model and data-sovereignty controls, models not trained on customer data, SOC2 Type II. — [GlobeNewswire GA release](https://www.globenewswire.com/news-release/2026/02/10/3235154/0/en/NetBox-Labs-Announces-General-Availability-of-NetBox-Copilot-Delivering-Enterprise-Ready-AI-Grounded-in-Accurate-Infrastructure-Data.html); [NetBox Copilot GA blog](https://netboxlabs.com/blog/netbox-copilot-now-generally-available/)
- Supports write operations (approved changes applied in NetBox). It is interactive only today, with autonomous agents announced as in development. — [Teaching Copilot to write](https://netboxlabs.com/blog/teaching-copilot-to-write-how-netbox-copilot-goes-beyond-read-only/); [Network World](https://www.networkworld.com/article/4130122/netbox-labs-ships-ai-copilot-designed-for-network-engineers-not-developers.html)

**NetBox ↔ Infoblox**
- NetBox Labs publishes an Infoblox NIOS integration (sync into NetBox). — [NetBox Infoblox NIOS integration docs](https://netboxlabs.com/docs/integrations/infoblox-nios/)

### Inferences
- **Reuse, don't rebuild:** GAI's free-VLAN and free-subnet finders can call NetBox `available-vlans` (VLAN group per DC with VID range 1-1000/1-3000) and `available-prefixes` (with `prefix_length`), then filter the candidates against firewall-derived used sets. GAI's added value is that cross-check, the subnet+VLAN pairing, and expiry.
- **Locking:** pynetbox docs say nothing about concurrency. From training knowledge (not verified in this session), NetBox core takes a PostgreSQL advisory lock on the available-prefixes/IPs/VLANs POST endpoints. Even so, GAI's own lock + re-check is still needed because GAI's cross-check against device data happens outside NetBox's transaction.
- **Assurance overlap:** Assurance's "discovered but not documented" and "documented but missing" classes are the same shape as GAI's public-IP drift buckets ("device but not NetBox", "NetBox only"). But Assurance is commercial-only, generic, and fed by scans/controllers, while GAI derives usage from ASA/FTD configs (NAT/ACL/VPN peers). GAI could feed its findings *into* NetBox via the Diode SDK if the customer licenses Assurance, rather than competing.
- **Branching as a reservation vehicle:** a GAI reservation could be written into a NetBox branch and merged only on engineer approval, matching GAI's approval flow. The 4.3 version cap and plugin maturity are risks.
- **Copilot is not a substitute** for GAI's deterministic allocation (CLAUDE.md forbids LLMs in the firewall/validation path). It could be a UI convenience for querying GAI-tagged reservations.

### Gaps
- Exact object types Assurance checks (prefixes/IPs/VLANs?) are not documented publicly.
- No public NetBox plugin found that does "free subnet + free VLAN pair" or a public-IP NAT/ACL tracker. Only a short search was done, so absence is not confirmed.
- Whether NetBox Discovery's device-discovery backend (NAPALM-based) supports Cisco ASA/FTD NAT/ACL extraction was not verified.
- Current netbox-branching support beyond NetBox 4.3 was not verified.

## Q3. Pricing and weaknesses from reviews

### Takeaway
Commercial DDI (Infoblox, BlueCat, EfficientIP) is quote-only, token- or appliance-based and widely seen as expensive. Infoblox's most consistent complaint is price and appliance cost. NetBox Labs commercial tiers start around $7.5k/yr (Starter) and $33k/yr (Professional) per a mirror of its pricing page. Open source (NetBox Community, phpIPAM, Nautobot) is free but lacks native discovery/assurance.

### Cited Findings
- Infoblox Universal DDI uses token-based licensing. Prices come from a rep and no list prices are published. — [Infoblox docs](https://infoblox-docs.atlassian.net/wiki/x/aY4fCw)
- Infoblox NIOS reviews: average about 4.4/5 on PeerSpot. Reviewers say pricing is "somewhat higher compared to competitors" and that pricing and setup costs are high, especially for physical appliances. Some report weak customer support. Licensing models are described as flexible. — [PeerSpot NIOS pros and cons](https://www.peerspot.com/products/infoblox-nios-pros-and-cons); [DNSFilter Infoblox review 2025](https://www.dnsfilter.com/blog/infoblox-review) (competitor-authored, so treat with caution)
- Infoblox DDI is rated 7.9/10 on TrustRadius, with a mostly large-enterprise user base. — [TrustRadius Infoblox DDI vs phpIPAM](https://www.trustradius.com/compare-products/infoblox-ddi-vs-phpipam)
- NetBox Labs pricing: Starter from $7,500/yr and Professional from $33,000/yr, Enterprise custom. These figures are from a third-party proxy of the pricing page and need checking. The official page shows tiers as contact-sales. — [NetBox Labs pricing](https://netboxlabs.com/pricing/); [proxy mirror](https://https-netboxlabs_com.proxy.bugsmash.io/pricing)
- AWS Marketplace NetBox Cloud add-on devices cost $100 or $125 per 1,000 devices per month depending on tier. — [AWS Marketplace NetBox Cloud](https://aws.amazon.com/marketplace/pp/prodview-m47brkiticifc)
- NetBox Cloud Free covers 100 devices, 500 IPs, 10k API requests/month and 2 branches. — [NetBox Cloud free plan](https://netboxlabs.com/docs/cloud/console-administration/free-plan-features)
- SolarWinds IPAM is from $1,995 including year-one maintenance (competitor-sourced, possibly dated). Reviewers call it simple to use but complex to install, and its IPAM limited. OpUtils has no cloud version. — [ManageEngine comparison](https://www.manageengine.com/products/oputils/alternative-to-solarwinds-ipam.html); [PeerSpot](https://www.peerspot.com/products/comparisons/manageengine-oputils_vs_solarwinds-ipam)
- Positioning (2026 guide): NetBox first for smaller estates. Infoblox/EfficientIP for large integrated DDI. phpIPAM/BlueCat for IPAM-only. — [OneUptime: How to choose an IPAM tool for IPv6, Mar 2026](https://oneuptime.com/blog/post/2026-03-20-choose-ipam-tool-ipv6/view)
- NetBox vs phpIPAM: "NetBox for scale, phpIPAM for simplicity". NetBox pays off at 20+ devices, multiple VLANs and API-driven automation. — [dev.to selfhostingsh](https://dev.to/selfhostingsh/netbox-vs-phpipam-ip-address-management-49fo)
- A Dec 2024 r/networking thread, "What's happening with NetBox?", shows community unease about NetBox's commercial direction. Only snippets were visible. — [r/networking mirror](https://reddit.birdcat.cafe/r/networking/comments/1hqhh50/whats_happening_with_netbox/m4qwgka/?context=3)

### Inferences
- GAI's cost position: built on NetBox Community (free) and adds firewall-aware allocation and drift that would otherwise need Assurance (paid add-on) plus custom Diode integrations, or a full DDI suite (quote-only, appliance or token cost).
- The main weaknesses GAI shares with NetBox-based tools: no DNS/DHCP service management and no L2 MAC/ARP discovery. If the team asks for DDI parity, those are the gaps.

### Gaps
- No current verified list price for BlueCat, EfficientIP, Micetro, Device42 or OpUtils.
- No 2025-2026 Reddit practitioner threads were retrieved directly. Reddit search did not surface usable 2025 content.
- No G2/Gartner Peer Insights weaknesses were gathered for BlueCat or EfficientIP.
