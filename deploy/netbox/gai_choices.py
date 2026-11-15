"""NetBox configuration added by GAI: a "Shut down" status for prefixes, IP addresses and VLANs.

The NetBox image loads every .py file in /etc/netbox/config/; docker-compose.yml mounts this one
there. GAI's NetBox sync writes ``shutdown`` for an interface that is shut down on the firewall
(``reserved`` if NetBox does not have this choice). The ``+`` keeps NetBox's own statuses and adds
this one. Removing the file later is safe only after no object uses the status any more.
"""

_SHUT_DOWN = (("shutdown", "Shut down", "orange"),)

FIELD_CHOICES = {
    "ipam.Prefix.status+": _SHUT_DOWN,
    "ipam.IPAddress.status+": _SHUT_DOWN,
    "ipam.VLAN.status+": _SHUT_DOWN,
}
