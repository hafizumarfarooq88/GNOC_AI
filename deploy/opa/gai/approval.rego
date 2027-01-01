package gai.approval

import rego.v1

# Release 1 fixed approval and separation-of-duties policy.
# The database triggers remain the last line of defence.
default allow := false

review_roles := {"gai-engineer", "gai-senior", "gai-principal", "gai-hod", "gai-admin"}
final_approver_roles := {"gai-senior", "gai-principal", "gai-hod", "gai-admin"}

# Usernames compare case-insensitively ("Bob" and "bob" are the same person for separation of duties).
actor_username := lower(object.get(object.get(input, "actor", {}), "username", ""))

actor_roles := {r | some r in object.get(object.get(input, "actor", {}), "roles", [])}

uploader := lower(object.get(object.get(input, "change", {}), "uploader", ""))

reviewer := lower(object.get(object.get(input, "change", {}), "reviewer", ""))

first_approver := lower(object.get(object.get(input, "change", {}), "final_approver", ""))

schedule_mode := object.get(object.get(input, "schedule", {}), "mode", "")

has_review_role if {
	some r in actor_roles
	r in review_roles
}

has_final_approver_role if {
	some r in actor_roles
	r in final_approver_roles
}

deny contains "unsupported approval action" if {
	not object.get(input, "action", "") in {"review", "final_approve", "second_approve"}
}

deny contains "actor username is required" if {
	actor_username == ""
}

# Fail closed: separation of duties can't be checked without the people it compares.
deny contains "change uploader is required" if {
	input.action in {"review", "final_approve", "second_approve"}
	uploader == ""
}

deny contains "change reviewer is required before final or second approval" if {
	input.action in {"final_approve", "second_approve"}
	reviewer == ""
}

deny contains "reviewer must hold a review role" if {
	input.action == "review"
	not has_review_role
}

deny contains "separation of duties: uploader cannot review own change" if {
	input.action == "review"
	actor_username != ""
	actor_username == uploader
}

deny contains "final approver must hold a final-approver role (senior, principal, hod, or admin)" if {
	input.action == "final_approve"
	not has_final_approver_role
}

deny contains "separation of duties: uploader cannot final-approve own change" if {
	input.action == "final_approve"
	actor_username != ""
	actor_username == uploader
}

deny contains "separation of duties: reviewer cannot final-approve own review" if {
	input.action == "final_approve"
	actor_username != ""
	actor_username == reviewer
}

deny contains "second approver must hold a final-approver role (senior, principal, hod, or admin)" if {
	input.action == "second_approve"
	not has_final_approver_role
}

deny contains "second approval applies only to immediate changes" if {
	input.action == "second_approve"
	schedule_mode != "immediate"
}

deny contains "first final approver is required before second approval" if {
	input.action == "second_approve"
	first_approver == ""
}

deny contains "separation of duties: second approver cannot match uploader, reviewer, or first approver" if {
	input.action == "second_approve"
	actor_username != ""
	actor_username in {uploader, reviewer, first_approver}
}

allow if {
	object.get(input, "action", "") in {"review", "final_approve", "second_approve"}
	count(deny) == 0
}
