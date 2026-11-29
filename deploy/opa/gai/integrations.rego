package gai.integrations

import rego.v1

# Authorization policy for Admin -> External Integrations (WP-10 T11).
# Viewers: gai-admin, gai-auditor (strictly read-only for auditor).
# Managers: gai-admin only, with fresh step-up MFA required on sensitive mutations
# (saving/replacing API tokens, changing site URLs, or enabling an integration).

default allow := false

_has_role(roles, wanted) if {
	some r in roles
	r == wanted
}

_is_viewer if {
	_has_role(input.actor.roles, "gai-admin")
}

_is_viewer if {
	_has_role(input.actor.roles, "gai-auditor")
}

_is_admin if {
	_has_role(input.actor.roles, "gai-admin")
}

allow if {
	input.action == "integration.view"
	_is_viewer
}

allow if {
	input.action == "integration.manage"
	_is_admin
	not object.get(input, "sensitive", false)
}

allow if {
	input.action == "integration.manage"
	_is_admin
	object.get(input, "sensitive", false) == true
	input.actor.step_up_valid == true
}

deny contains msg if {
	input.action == "integration.manage"
	_has_role(input.actor.roles, "gai-auditor")
	msg := "Auditors have read-only access to External Integrations."
}

deny contains msg if {
	input.action == "integration.manage"
	_is_admin
	object.get(input, "sensitive", false) == true
	not input.actor.step_up_valid
	msg := "Step-up MFA confirmation (gai-step-up) is required for credential or enable changes."
}
