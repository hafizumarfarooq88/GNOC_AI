"""FMC REST API endpoint paths for versions 6.6 and 7.0."""

from typing import Final

# Platform endpoints (not scoped to a domain)
ENDPOINT_SERVER_VERSION: Final[str] = "/api/fmc_platform/v1/info/serverversion"
ENDPOINT_AUTH_GENERATE: Final[str] = "/api/fmc_platform/v1/auth/generatetoken"
ENDPOINT_AUTH_REFRESH: Final[str] = "/api/fmc_platform/v1/auth/refreshtoken"
ENDPOINT_AUTH_REVOKE: Final[str] = "/api/fmc_platform/v1/auth/revokeaccess"
ENDPOINT_SMART_LICENSES: Final[str] = "/api/fmc_platform/v1/license/smartlicenses"

# Domain-scoped endpoint paths (relative to /api/fmc_config/v1/domain/{domain})
CONFIG_ENDPOINTS: Final[dict[str, str]] = {
    "devices": "/devices/devicerecords",
    "ha_pairs": "/devicehapairs/ftddevicehapairs",
    "policy_assignments": "/assignment/policyassignments",
    "security_zones": "/object/securityzones",
    "access_policies": "/policy/accesspolicies",
    "nat_policies": "/policy/ftdnatpolicies",
    "prefilter_policies": "/policy/prefilterpolicies",
}

# Policy metadata / settings endpoints (names and settings exported in WP-20 T7b)
POLICY_NAME_ENDPOINTS: Final[dict[str, str]] = {
    "intrusion_policies": "/policy/intrusionpolicies",
    "file_policies": "/policy/filepolicies",
    "platform_settings": "/policy/ftdplatformsettingspolicies",
}

# Sub-resources requiring device or policy ID formatting
DEVICE_INTERFACE_ENDPOINTS: Final[dict[str, str]] = {
    "physical": "/devices/devicerecords/{id}/physicalinterfaces",
    "subinterfaces": "/devices/devicerecords/{id}/subinterfaces",
    "etherchannel": "/devices/devicerecords/{id}/etherchannelinterfaces",
    "redundant": "/devices/devicerecords/{id}/redundantinterfaces",
}

DEVICE_ROUTING_ENDPOINTS: Final[dict[str, str]] = {
    "virtual_routers": "/devices/devicerecords/{id}/routing/virtualrouters",
    "vr_ipv4_static_routes": "/devices/devicerecords/{id}/routing/virtualrouters/{vr_id}/ipv4staticroutes",
    "vr_ipv6_static_routes": "/devices/devicerecords/{id}/routing/virtualrouters/{vr_id}/ipv6staticroutes",
    "ipv4_static_routes": "/devices/devicerecords/{id}/routing/ipv4staticroutes",
    "ipv6_static_routes": "/devices/devicerecords/{id}/routing/ipv6staticroutes",
}

POLICY_RULE_ENDPOINTS: Final[dict[str, str]] = {
    "access_rules": "/policy/accesspolicies/{id}/accessrules",
    "manual_nat": "/policy/ftdnatpolicies/{id}/manualnatrules",
    "auto_nat": "/policy/ftdnatpolicies/{id}/autonatrules",
    "prefilter_rules": "/policy/prefilterpolicies/{id}/prefilterrules",
}

# Mapping from FMC object ``type`` (as returned inside rule references) to /object/<segment> path.
OBJECT_ENDPOINTS: Final[dict[str, str]] = {
    "Host": "/object/hosts",
    "Network": "/object/networks",
    "Range": "/object/ranges",
    "FQDN": "/object/fqdns",
    "NetworkGroup": "/object/networkgroups",
    "NetworkAddress": "/object/networkaddresses",
    "TCPPortObject": "/object/tcpportobjects",
    "UDPPortObject": "/object/udpportobjects",
    "ProtocolPortObject": "/object/protocolportobjects",
    "PortObjectGroup": "/object/portobjectgroups",
    "ICMPV4Object": "/object/icmpv4objects",
    "ICMPV6Object": "/object/icmpv6objects",
    "AnyProtocolPortObject": "/object/anyprotocolportobjects",
    "Port": "/object/ports",
    "SecurityZone": "/object/securityzones",
    "InterfaceGroup": "/object/interfacegroups",
    "VlanTag": "/object/vlantags",
    "VlanGroupTag": "/object/vlangrouptags",
    "URL": "/object/urls",
    "Url": "/object/urls",
    "URLGroup": "/object/urlgroups",
    "UrlGroup": "/object/urlgroups",
    "Geolocation": "/object/geolocations",
    "Country": "/object/countries",
    "Continent": "/object/continents",
    "VariableSet": "/object/variablesets",
    "DynamicObject": "/object/dynamicobjects",
    "TunnelTag": "/object/tunneltags",
    "SecurityGroupTag": "/object/securitygrouptags",
    "SGT": "/object/securitygrouptags",
    "TimeRange": "/object/timeranges",
    "Ikev1Policy": "/object/ikev1policies",
    "Ikev2Policy": "/object/ikev2policies",
    "Ikev1IpsecProposal": "/object/ikev1ipsecproposals",
    "Ikev2IpsecProposal": "/object/ikev2ipsecproposals",
    "KeyChain": "/object/keychains",
    "KeyChainObject": "/object/keychains",
    "ExtendedAccessList": "/object/extendedaccesslists",
    "StandardAccessList": "/object/standardaccesslists",
}

# Endpoint differences between FMC 6.6.4 and FMC 7.0.x:
# - Routing: 6.6.4 exposes static routes directly under /routing/ipv4staticroutes and
#   /routing/ipv6staticroutes without requiring VRF virtualrouters traversal; 7.0.x introduces
#   multi-VRF virtualrouters (/routing/virtualrouters -> per-VR ipv4/ipv6staticroutes) with direct
#   endpoints as fallback when virtualrouters are unused.
# - Dynamic objects: /object/dynamicobjects (DynamicObject) was introduced in FMC 7.0 and is absent
#   in 6.6.4.
# - Intrusion policies: 7.0.x includes Snort 3 fields (snortEngine) alongside Snort 2 policies.
VERSION_ENDPOINT_DIFFERENCES: Final[dict[str, dict[str, str]]] = {
    "6.6": {
        "routing_mode": "direct",
        "ipv4_static_routes": DEVICE_ROUTING_ENDPOINTS["ipv4_static_routes"],
        "ipv6_static_routes": DEVICE_ROUTING_ENDPOINTS["ipv6_static_routes"],
        "dynamic_objects": "unsupported",
        "intrusion_engine": "snort2",
        "platform_settings": POLICY_NAME_ENDPOINTS["platform_settings"],
    },
    "7.0": {
        "routing_mode": "virtualrouters",
        "virtual_routers": DEVICE_ROUTING_ENDPOINTS["virtual_routers"],
        "ipv4_static_routes": DEVICE_ROUTING_ENDPOINTS["vr_ipv4_static_routes"],
        "ipv6_static_routes": DEVICE_ROUTING_ENDPOINTS["vr_ipv6_static_routes"],
        "fallback_ipv4_static_routes": DEVICE_ROUTING_ENDPOINTS["ipv4_static_routes"],
        "fallback_ipv6_static_routes": DEVICE_ROUTING_ENDPOINTS["ipv6_static_routes"],
        "dynamic_objects": "/object/dynamicobjects",
        "intrusion_engine": "snort2_or_snort3",
        "platform_settings": POLICY_NAME_ENDPOINTS["platform_settings"],
    },
}

# Endpoints mapping by version family (6.6 and 7.0 supported)
ENDPOINTS_BY_VERSION: Final[dict[str, dict[str, str]]] = {
    "6.6": {
        **CONFIG_ENDPOINTS,
        **POLICY_NAME_ENDPOINTS,
        "smart_licenses": ENDPOINT_SMART_LICENSES,
    },
    "7.0": {
        **CONFIG_ENDPOINTS,
        **POLICY_NAME_ENDPOINTS,
        "dynamic_objects": "/object/dynamicobjects",
        "smart_licenses": ENDPOINT_SMART_LICENSES,
    },
}
