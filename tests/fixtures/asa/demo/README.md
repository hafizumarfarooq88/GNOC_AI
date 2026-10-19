# Synthetic ASA lab: FW-DC1-EDGE01

Made-up outputs of one ASAv (9.16) for tests and the offline demo. No real device, customer or
address: private ranges and RFC 5737 (`198.51.100.0/24`) only. File names follow
`gai.asa.session.command_filename`, so `ReplaySession` answers commands from them.

| Interface | nameif | Security | Network |
| --- | --- | --- | --- |
| Gi0/0 | outside | 0 | 198.51.100.0/24 |
| Gi0/1 | inside | 100 | 10.10.0.0/24 (and 10.0.0.0/8, 10.40.0.0/16 routed) |
| Gi0/2.210 | dmz-web | 50 | 10.20.10.0/24 |
| Gi0/2.220 | dmz-app | 60 | 10.20.20.0/24 |
| Mgmt0/0 | management | 100 | 192.168.255.0/24 |

Demo flows: 10.10.0.25 -> 10.20.10.10 tcp/443 (already allowed, line 2), -> 10.20.20.30
tcp/8443 (needs a new rule), -> 10.20.20.50 tcp/1521 (explicitly denied, line 3), and
10.40.5.5 -> 10.10.0.30 (both inside: does not cross this firewall).
