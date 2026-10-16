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

# Sub-resources requiring device or policy ID formatting
DEVICE_INTERFACE_ENDPOINTS: Final[dict[str, str]] = {
    "physical": "/devices/devicerecords/{id}/physicalinterfaces",
    "subinterfaces": "/devices/devicerecords/{id}/subinterfaces",
    "etherchannel": "/devices/devicerecords/{id}/etherchannelinterfaces",
    "redundant": "/devices/devicerecords/{id}/redundantinterfaces",
}

POLICY_RULE_ENDPOINTS: Final[dict[str, str]] = {
    "access_rules": "/policy/accesspolicies/{id}/accessrules",
    "manual_nat": "/policy/ftdnatpolicies/{id}/manualnatrules",
    "auto_nat": "/policy/ftdnatpolicies/{id}/autonatrules",
    "prefilter_rules": "/policy/prefilterpolicies/{id}/prefilterrules",
}

# Endpoints mapping by version family (6.6 and 7.0 supported)
ENDPOINTS_BY_VERSION: Final[dict[str, dict[str, str]]] = {
    "6.6": {**CONFIG_ENDPOINTS, "smart_licenses": ENDPOINT_SMART_LICENSES},
    "7.0": {**CONFIG_ENDPOINTS, "smart_licenses": ENDPOINT_SMART_LICENSES},
}
