package gai.approval_test

import rego.v1

import data.gai.approval

test_review_allowed_for_engineer if {
	approval.allow with input as {
		"action": "review",
		"actor": {"username": "alice.eng", "roles": ["gai-engineer"]},
		"change": {"uploader": "bob.eng"},
		"schedule": {"mode": "scheduled"},
	}
}

test_review_denied_for_uploader if {
	not approval.allow with input as {
		"action": "review",
		"actor": {"username": "alice.eng", "roles": ["gai-senior", "final-approver"]},
		"change": {"uploader": "alice.eng"},
		"schedule": {"mode": "scheduled"},
	}
}

test_review_denied_for_non_review_roles if {
	not approval.allow with input as {
		"action": "review",
		"actor": {"username": "audit.user", "roles": ["gai-auditor"]},
		"change": {"uploader": "bob.eng"},
		"schedule": {"mode": "scheduled"},
	}
	not approval.allow with input as {
		"action": "review",
		"actor": {"username": "cm.user", "roles": ["gai-change-manager"]},
		"change": {"uploader": "bob.eng"},
		"schedule": {"mode": "scheduled"},
	}
	not approval.allow with input as {
		"action": "review",
		"actor": {"username": "no.group", "roles": []},
		"change": {"uploader": "bob.eng"},
		"schedule": {"mode": "scheduled"},
	}
}

test_final_approve_allowed_for_senior_principal_hod_admin if {
	every role in ["gai-senior", "gai-principal", "gai-hod", "gai-admin"] {
		approval.allow with input as {
			"action": "final_approve",
			"actor": {"username": "approver.one", "roles": [role, "final-approver"]},
			"change": {"uploader": "alice.eng", "reviewer": "bob.eng"},
			"schedule": {"mode": "maintenance"},
		}
	}
}

test_final_approve_denied_for_engineer if {
	not approval.allow with input as {
		"action": "final_approve",
		"actor": {"username": "alice.eng", "roles": ["gai-engineer"]},
		"change": {"uploader": "other.eng", "reviewer": "bob.eng"},
		"schedule": {"mode": "scheduled"},
	}
}

# Decision of 2027-01-01: gai-admin may approve, but the four-eyes rule still binds it.
test_admin_may_review_and_approve_but_never_its_own_change if {
	approval.allow with input as {
		"action": "review",
		"actor": {"username": "sys.admin", "roles": ["gai-admin"]},
		"change": {"uploader": "bob.eng"},
		"schedule": {"mode": "scheduled"},
	}
	not approval.allow with input as {
		"action": "final_approve",
		"actor": {"username": "sys.admin", "roles": ["gai-admin", "final-approver"]},
		"change": {"uploader": "sys.admin", "reviewer": "bob.eng"},
		"schedule": {"mode": "scheduled"},
	}
	not approval.allow with input as {
		"action": "final_approve",
		"actor": {"username": "sys.admin", "roles": ["gai-admin", "final-approver"]},
		"change": {"uploader": "alice.eng", "reviewer": "sys.admin"},
		"schedule": {"mode": "scheduled"},
	}
}

test_final_approve_denied_for_uploader_or_reviewer_sod if {
	not approval.allow with input as {
		"action": "final_approve",
		"actor": {"username": "alice.eng", "roles": ["gai-hod", "final-approver"]},
		"change": {"uploader": "alice.eng", "reviewer": "bob.eng"},
		"schedule": {"mode": "scheduled"},
	}
	not approval.allow with input as {
		"action": "final_approve",
		"actor": {"username": "bob.eng", "roles": ["gai-principal", "final-approver"]},
		"change": {"uploader": "alice.eng", "reviewer": "bob.eng"},
		"schedule": {"mode": "scheduled"},
	}
}

test_second_approve_allowed_for_immediate_distinct_final_approver if {
	approval.allow with input as {
		"action": "second_approve",
		"actor": {"username": "hod.two", "roles": ["gai-hod", "final-approver"]},
		"change": {
			"uploader": "alice.eng",
			"reviewer": "bob.eng",
			"final_approver": "senior.one",
		},
		"schedule": {"mode": "immediate"},
	}
}

test_second_approve_denied_for_routine_or_duplicate_approver if {
	not approval.allow with input as {
		"action": "second_approve",
		"actor": {"username": "hod.two", "roles": ["gai-hod", "final-approver"]},
		"change": {
			"uploader": "alice.eng",
			"reviewer": "bob.eng",
			"final_approver": "senior.one",
		},
		"schedule": {"mode": "scheduled"},
	}
	not approval.allow with input as {
		"action": "second_approve",
		"actor": {"username": "senior.one", "roles": ["gai-senior", "final-approver"]},
		"change": {
			"uploader": "alice.eng",
			"reviewer": "bob.eng",
			"final_approver": "senior.one",
		},
		"schedule": {"mode": "immediate"},
	}
	not approval.allow with input as {
		"action": "second_approve",
		"actor": {"username": "hod.two", "roles": ["gai-hod", "final-approver"]},
		"change": {
			"uploader": "alice.eng",
			"reviewer": "bob.eng",
			"final_approver": "",
		},
		"schedule": {"mode": "immediate"},
	}
}

test_empty_or_invalid_input_denied if {
	not approval.allow with input as {}
	not approval.allow with input as {"action": "unknown"}
	not approval.allow with input as {
		"action": "review",
		"actor": {"username": "", "roles": ["gai-engineer"]},
		"change": {"uploader": "alice.eng"},
	}
}

test_missing_uploader_or_reviewer_fails_closed if {
	not approval.allow with input as {
		"action": "review",
		"actor": {"username": "alice.eng", "roles": ["gai-engineer"]},
	}
	not approval.allow with input as {
		"action": "final_approve",
		"actor": {"username": "sam.senior", "roles": ["gai-senior", "final-approver"]},
		"change": {},
	}
	not approval.allow with input as {
		"action": "final_approve",
		"actor": {"username": "sam.senior", "roles": ["gai-senior", "final-approver"]},
		"change": {"uploader": "alice.eng"},
	}
	not approval.allow with input as {
		"action": "second_approve",
		"actor": {"username": "hod.two", "roles": ["gai-hod", "final-approver"]},
		"change": {"uploader": "alice.eng", "final_approver": "sam.senior"},
		"schedule": {"mode": "immediate"},
	}
}

test_separation_of_duties_ignores_username_case if {
	not approval.allow with input as {
		"action": "review",
		"actor": {"username": "Alice.Eng", "roles": ["gai-engineer"]},
		"change": {"uploader": "alice.eng"},
	}
	not approval.allow with input as {
		"action": "final_approve",
		"actor": {"username": "BOB.ENG", "roles": ["gai-senior", "final-approver"]},
		"change": {"uploader": "alice.eng", "reviewer": "bob.eng"},
	}
	not approval.allow with input as {
		"action": "second_approve",
		"actor": {"username": "Sam.Senior", "roles": ["gai-hod", "final-approver"]},
		"change": {"uploader": "alice.eng", "reviewer": "bob.eng", "final_approver": "sam.senior"},
		"schedule": {"mode": "immediate"},
	}
}
