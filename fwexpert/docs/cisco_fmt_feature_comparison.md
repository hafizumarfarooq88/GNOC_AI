# Cisco FMT vs. Our Agent: Feature Comparison

## Feature Matrix

| Feature | Cisco FMT | Our Agent | Notes |
|---------|-----------|-----------|-------|
| **Config Extraction** | Manual upload + live ASA connect | Manual upload + SSH (Netmiko) | Parity |
| **Interactive Zone Mapping** | UI with Auto-Create (`{nameif}_sz`, `{nameif}_ig`) | CLI `--zone-map` + interactive prompt | Added to match FMT |
| **Interface Mapping** | ASA nameifs to FTD interfaces | Via zone mapping | Equivalent |
| **Network Objects Migration** | Yes | Yes + value-based deduplication | We exceed FMT |
| **Object Groups Migration** | Yes | Yes + member-signature dedup | We exceed FMT |
| **Service Objects Migration** | Yes | Yes (TCP/UDP port objects) | Parity |
| **NAT Migration** | Yes (Auto NAT + Twice NAT) | Yes (Twice NAT / Identity NAT) | Parity |
| **ACL Migration** | Yes | Yes (extended ACLs) | Parity |
| **ACP Rule Migration** | Yes (ACL to Access Control Policy) | Yes (access rule creation via API) | Added to match FMT |
| **Site-to-Site VPN** | Crypto map to point-to-point topology | Yes (IKEv1/v2, crypto maps, VTI) | Parity |
| **Pre-Migration Report** | Yes (config items: migrated/partial/unsupported/ignored) | Yes (audit report with CREATED/SKIPPED/FAILED) | Parity |
| **ACL Optimization** | Yes (redundant/shadow ACL detection) | Yes (dedup + orphan cleanup) | Parity |
| **Object Optimization** | Yes (unreferenced object exclusion) | Yes (`--optimize` flag) | Parity |
| **Dry-Run / Demo Mode** | Yes (Demo mode) | Yes (`--dry-run`) | Parity |
| **Multi-Context Support** | Yes (single or merged) | No | FMT advantage |
| **Third-Party Migration** | Yes (Palo Alto, Fortinet, Check Point, Azure) | No (Cisco-only) | FMT advantage |
| **Terraform Output** | No | Yes | We exceed FMT |
| **Ansible Output** | No | Yes | We exceed FMT |
| **Multi-Target Replication** | No (FMC only) | Yes (ASA CLI, FMC JSON, Terraform, Ansible) | We exceed FMT |
| **Transactional Rollback** | No | Yes (`--rollback-on-fail`) | We exceed FMT |
| **Bulk API Operations** | No (GUI-driven) | Yes (chunked bulk POST with pagination) | We exceed FMT |
| **Deployment Orchestration** | Manual via FMC GUI | Yes (API task polling) | We exceed FMT |
| **Change Request Analysis** | No | Yes (4-check workflow: Route/VPN/NAT/ACL) | We exceed FMT |
| **CDO (Cloud) Support** | Yes (standalone + CDO) | No (on-prem FMC API only) | FMT advantage |

## Summary

Our agent matches Cisco FMT on all core migration features and exceeds it in automation capabilities (Terraform/Ansible output, transactional rollback, bulk API, deployment orchestration, change request analysis). FMT advantages are multi-context support, third-party firewall migration, and CDO cloud integration.

## Sources

- [Cisco Secure Firewall Migration Tool](https://www.cisco.com/c/en/us/support/security/secure-firewall-migration-tool/series.html)
- [FMT FAQ - Cisco Community](https://community.cisco.com/t5/security-knowledge-base/firewall-migration-tool-fmt-faq/ta-p/5219833)
- [FMT Best Practices Guide](https://www.cisco.com/c/en/us/td/docs/security/firepower/migration-tool/b_secure-firewall-migration-tool-best-practices-guide.html)
- [FMT Release Notes 10.0](https://www.cisco.com/c/en/us/td/docs/security/firepower/migration-tool/fp-migtool-release-notes-10-0.html)
