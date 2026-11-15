# Sample FCR documents

`FCR-2001-sample.docx` is a made-up firewall change request in Word, for the tests and both demos
in `docs/how-to/06-run-the-fcr-demos-from-word.md`. Its flows cross the synthetic ASA in
`../asa/demo/` (private ranges and RFC 5737 only). `make_sample_fcr.py` rebuilds it.

| Row | Flow | On the demo ASA |
| --- | --- | --- |
| 1 | 10.10.0.25 -> 10.20.20.30 tcp/8443 | New rules inbound and outbound |
| 2 | 10.10.0.25 -> 10.20.10.10 HTTPS | Already allowed |
| 3 | 203.0.113.10 -> 10.20.20.30 tcp/8443 | Outbound rule only |
| 4 | 10.20.10.10 -> 10.50.1.10 rsync (873) | Policy-routed out `outside`; new rule |
| 5 | 10.10.0.25 -> 10.20.20.50 Oracle (1521) | Previously denied (line 3): permit prepared above it, the deny quoted |
| 6 | jump-host01 -> 10.20.10.10/.11 SSH | A host name: not imported, needs the requester |
| Notes | 10.10.0.40 -> 10.20.10.10 tcp/22 | Free text: only a person or the AI agent adds it |

Real FCRs go in `input/fcr/`, which git ignores.
