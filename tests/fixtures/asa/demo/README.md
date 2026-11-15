# Synthetic ASA lab: FW-DC1-EDGE01

Made-up outputs of one ASAv (9.16) for tests and the offline demo. No real device, customer or
address: private ranges and RFC 5737 (`198.51.100.0/24`, `203.0.113.0/24`) only. File names follow
`gai.asa.session.command_filename`, so `ReplaySession` answers commands from them.

| Interface | nameif | Security | Network | In ACL | Out ACL | Policy route |
| --- | --- | --- | --- | --- | --- | --- |
| Gi0/0 | outside | 0 | 198.51.100.0/24 | `outside_access_in` | - | - |
| Gi0/1 | inside | 100 | 10.10.0.0/24 (and 10.0.0.0/8, 10.40.0.0/16 routed) | `inside_access_in` | - | - |
| Gi0/2.210 | dmz-web | 50 | 10.20.10.0/24 | `dmz-web_access_in` | - | `PBR_DMZ_WEB_BACKUP`: tcp/873 to 10.50.0.0/16 via 198.51.100.50 (outside) |
| Gi0/2.220 | dmz-app | 60 | 10.20.20.0/24 | - (security levels) | `dmz-app_access_out` | - |
| Mgmt0/0 | management | 100 | 192.168.255.0/24 | - | - | - |

`RM_STATIC_TO_OSPF` is a route-map used by OSPF redistribution, not policy routing.

Demo flows, all with recorded packet-tracer outputs:

| Flow | Expected |
| --- | --- |
| 10.10.0.25 -> 10.20.10.10 tcp/443 | Already allowed, `inside_access_in` line 2 |
| 10.10.0.25 -> 10.20.20.30 tcp/8443 | New rules in `inside_access_in` (above line 4) and `dmz-app_access_out` (above line 3) |
| 10.10.0.25 -> 10.20.20.50 tcp/1521 | Explicitly denied, `inside_access_in` line 3 |
| 203.0.113.10 -> 10.20.20.30 tcp/8443 | Allowed in on outside, dropped out on dmz-app: new rule in `dmz-app_access_out` only |
| 10.20.10.10 -> 10.20.20.30 tcp/8443 | Already allowed in both directions |
| 10.20.10.10 -> 10.50.1.10 tcp/873 | Policy-routed out `outside` (the routing table says inside); new rule in `dmz-web_access_in` |
| 10.40.5.5 -> 10.10.0.30 | Both inside: does not cross this firewall (no trace) |
