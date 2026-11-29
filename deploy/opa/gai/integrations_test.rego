package gai.integrations_test

import rego.v1

import data.gai.integrations

test_admin_and_auditor_can_view_others_denied if {
	integrations.allow with input as {
		"action": "integration.view",
		"actor": {"roles": ["gai-admin"], "step_up_valid": false},
	}
	integrations.allow with input as {
		"action": "integration.view",
		"actor": {"roles": ["gai-auditor"], "step_up_valid": false},
	}
	not integrations.allow with input as {
		"action": "integration.view",
		"actor": {"roles": ["gai-engineer"], "step_up_valid": true},
	}
	not integrations.allow with input as {
		"action": "integration.view",
		"actor": {"roles": ["gai-hod"], "step_up_valid": true},
	}
}

test_auditor_never_manages_integrations if {
	not integrations.allow with input as {
		"action": "integration.manage",
		"sensitive": false,
		"actor": {"roles": ["gai-auditor"], "step_up_valid": true},
	}
	count(integrations.deny) > 0 with input as {
		"action": "integration.manage",
		"sensitive": false,
		"actor": {"roles": ["gai-auditor"], "step_up_valid": true},
	}
}

test_sensitive_manage_requires_step_up_mfa if {
	integrations.allow with input as {
		"action": "integration.manage",
		"sensitive": false,
		"actor": {"roles": ["gai-admin"], "step_up_valid": false},
	}
	not integrations.allow with input as {
		"action": "integration.manage",
		"sensitive": true,
		"actor": {"roles": ["gai-admin"], "step_up_valid": false},
	}
	integrations.allow with input as {
		"action": "integration.manage",
		"sensitive": true,
		"actor": {"roles": ["gai-admin"], "step_up_valid": true},
	}
}
