package system.authz

import rego.v1

# Restrict OPA's REST API so peer containers on the core network cannot mutate policies
# or data at runtime.
default allow := false

allow if {
	input.method == "GET"
	input.path == ["health"]
}

allow if {
	input.method in {"GET", "POST"}
	count(input.path) >= 4
	input.path[0] == "v1"
	input.path[1] == "data"
	input.path[2] == "gai"
	input.path[3] in {"approval", "integrations"}
}
