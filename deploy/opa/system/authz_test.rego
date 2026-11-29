package system.authz_test

import rego.v1

import data.system.authz

test_authz_allows_health_and_approval_queries if {
	authz.allow with input as {"method": "GET", "path": ["health"]}
	authz.allow with input as {"method": "GET", "path": ["v1", "data", "gai", "approval", "allow"]}
	authz.allow with input as {"method": "POST", "path": ["v1", "data", "gai", "approval", "allow"]}
	authz.allow with input as {"method": "POST", "path": ["v1", "data", "gai", "approval", "deny"]}
	authz.allow with input as {"method": "POST", "path": ["v1", "data", "gai", "integrations", "allow"]}
}

test_authz_denies_policy_put_and_delete if {
	not authz.allow with input as {"method": "PUT", "path": ["v1", "policies", "evil"]}
	not authz.allow with input as {"method": "DELETE", "path": ["v1", "policies", "gai", "approval"]}
	not authz.allow with input as {"method": "GET", "path": ["v1", "policies"]}
	not authz.allow with input as {"method": "PUT", "path": ["v1", "data", "gai", "approval"]}
	not authz.allow with input as {"method": "PATCH", "path": ["v1", "data", "gai", "approval"]}
	not authz.allow with input as {"method": "POST", "path": ["v1", "compile"]}
	not authz.allow with input as {"method": "POST", "path": ["v1", "data", "system", "authz"]}
}
