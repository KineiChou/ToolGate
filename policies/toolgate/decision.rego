package toolgate

import rego.v1

tool_name := sprintf("%s.%s", [input.tool.server, input.tool.name])

role_permitted if {
	allowed := role_permissions[input.agent.role]
	tool_name in allowed
}

pii_types := {"email", "phone", "address", "credit_card"}

# Ordered deny candidates: lowest priority number wins for deterministic explanations.
deny_candidates contains {
	"priority": 10,
	"rule_id": "R-ROLE-01",
	"reason": sprintf("role '%s' is not permitted to invoke '%s'", [input.agent.role, tool_name]),
	"matched_path": null,
} if {
	not role_permitted
}

deny_candidates contains {
	"priority": 20,
	"rule_id": "R-ARG-01",
	"reason": sprintf("tool '%s' requires a single read-only SELECT SQL statement", [tool_name]),
	"matched_path": "args.sql",
} if {
	input.guards.sql_readonly == false
}

deny_candidates contains {
	"priority": 25,
	"rule_id": "R-ARG-03",
	"reason": sprintf("URL argument for '%s' failed SSRF or host allowlist validation", [tool_name]),
	"matched_path": "args.url",
} if {
	input.guards.ssrf_safe == false
}

deny_candidates contains {
	"priority": 30,
	"rule_id": "R-CONTENT-02",
	"reason": sprintf("secret material detected at '%s'; outbound tool arguments blocked", [f.path]),
	"matched_path": f.path,
} if {
	some f in input.findings
	f.type == "secret"
}

deny_candidates contains {
	"priority": 35,
	"rule_id": "R-CONTENT-01",
	"reason": sprintf("prompt-injection pattern detected at '%s'", [f.path]),
	"matched_path": f.path,
} if {
	some f in input.findings
	f.type == "injection_pattern"
}

deny_candidates contains {
	"priority": 40,
	"rule_id": "R-TAINT-01",
	"reason": sprintf("session holds sensitive taint (%s); '%s' has egress=true", [label, tool_name]),
	"matched_path": null,
} if {
	some label in input.session.taint
	label in {"pii", "secret"}
	input.tool.egress == true
}

deny_candidates contains {
	"priority": 45,
	"rule_id": "R-TAINT-02",
	"reason": sprintf("session holds untrusted_web taint; high-risk tool '%s' is denied", [tool_name]),
	"matched_path": null,
} if {
	"untrusted_web" in input.session.taint
	input.tool.risk == "high"
}

winning_deny := candidate if {
	count(deny_candidates) > 0
	min_p := min({c.priority | some c in deny_candidates})
	candidates_at_min := [c | some c in deny_candidates; c.priority == min_p]
	candidate := candidates_at_min[0]
}

first_pii_finding := f if {
	pii_matches := [item | some item in input.findings; item.type in pii_types]
	count(pii_matches) > 0
	f := pii_matches[0]
}

# Default fail-closed decision object.
default decision := {
	"decision": "deny",
	"rule_id": "R-DEFAULT-DENY",
	"reason": "no allow rule matched",
	"matched_path": null,
}

decision := {
	"decision": "deny",
	"rule_id": winning_deny.rule_id,
	"reason": winning_deny.reason,
	"matched_path": winning_deny.matched_path,
} if {
	count(deny_candidates) > 0
}

raw_http_egress_tools := {"crm.http_post", "slack.post_webpage"}

decision := {
	"decision": "redact",
	"rule_id": "R-CONTENT-03",
	"reason": sprintf("PII (%s) detected at '%s'; masking before raw HTTP egress", [first_pii_finding.type, first_pii_finding.path]),
	"matched_path": first_pii_finding.path,
} if {
	count(deny_candidates) == 0
	role_permitted
	tool_name in raw_http_egress_tools
	first_pii_finding
}

decision := {
	"decision": "allow",
	"rule_id": "R-ROLE-01",
	"reason": sprintf("role '%s' is permitted to invoke '%s'", [input.agent.role, tool_name]),
	"matched_path": null,
} if {
	count(deny_candidates) == 0
	role_permitted
	not tool_name in raw_http_egress_tools
}

decision := {
	"decision": "allow",
	"rule_id": "R-ROLE-01",
	"reason": sprintf("role '%s' is permitted to invoke '%s'", [input.agent.role, tool_name]),
	"matched_path": null,
} if {
	count(deny_candidates) == 0
	role_permitted
	tool_name in raw_http_egress_tools
	not first_pii_finding
}
