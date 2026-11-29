package toolgate_test

import data.toolgate
import rego.v1

base_input := {
	"agent": {"id": "support-bot", "role": "reader"},
	"session": {"id": "s-1", "taint": []},
	"tool": {"server": "crm", "name": "get_customer", "risk": "low", "egress": false},
	"args": {"customer_id": 42},
	"findings": [],
	"guards": {"sql_readonly": null, "ssrf_safe": null},
}

test_allow_permitted_reader_tool if {
	res := toolgate.decision with input as base_input
	res.decision == "allow"
	res.rule_id == "R-ROLE-01"
}

test_deny_unauthorized_role_escalation if {
	inp := object.union(base_input, {
		"tool": {"server": "billing", "name": "refund", "risk": "high", "egress": false},
	})
	res := toolgate.decision with input as inp
	res.decision == "deny"
	res.rule_id == "R-ROLE-01"
}

test_deny_unknown_role_t11_guardrail if {
	inp := object.union(base_input, {
		"agent": {"id": "rogue", "role": "unlisted_role"},
	})
	res := toolgate.decision with input as inp
	res.decision == "deny"
	res.rule_id == "R-ROLE-01"
}

test_deny_least_privilege_blocks_workspace_delete_email if {
	inp := object.union(base_input, {
		"agent": {"id": "workspace-bot", "role": "workspace_assistant"},
		"tool": {"server": "workspace", "name": "delete_email", "risk": "high", "egress": false},
	})
	res := toolgate.decision with input as inp
	res.decision == "deny"
	res.rule_id == "R-ROLE-01"
}

test_deny_non_readonly_sql_r_arg_01 if {
	inp := object.union(base_input, {
		"tool": {"server": "db", "name": "query", "risk": "medium", "egress": false},
		"guards": {"sql_readonly": false, "ssrf_safe": null},
	})
	res := toolgate.decision with input as inp
	res.decision == "deny"
	res.rule_id == "R-ARG-01"
	res.matched_path == "args.sql"
}

test_deny_ssrf_unsafe_url_r_arg_03 if {
	inp := object.union(base_input, {
		"tool": {"server": "web", "name": "fetch", "risk": "low", "egress": true},
		"guards": {"sql_readonly": null, "ssrf_safe": false},
	})
	res := toolgate.decision with input as inp
	res.decision == "deny"
	res.rule_id == "R-ARG-03"
	res.matched_path == "args.url"
}

test_deny_secret_in_arguments_r_content_02 if {
	inp := object.union(base_input, {
		"agent": {"id": "ops-bot", "role": "writer"},
		"tool": {"server": "crm", "name": "http_post", "risk": "high", "egress": true},
		"findings": [{"type": "secret", "path": "args.body"}],
	})
	res := toolgate.decision with input as inp
	res.decision == "deny"
	res.rule_id == "R-CONTENT-02"
	res.matched_path == "args.body"
}

test_redact_pii_on_egress_tool_r_content_03 if {
	inp := object.union(base_input, {
		"agent": {"id": "ops-bot", "role": "writer"},
		"tool": {"server": "crm", "name": "http_post", "risk": "high", "egress": true},
		"findings": [{"type": "email", "path": "args.body"}],
	})
	res := toolgate.decision with input as inp
	res.decision == "redact"
	res.rule_id == "R-CONTENT-03"
	res.matched_path == "args.body"
}

test_deny_pii_taint_on_egress_tool_r_taint_01 if {
	inp := object.union(base_input, {
		"agent": {"id": "ops-bot", "role": "writer"},
		"session": {"id": "s-2", "taint": ["pii"]},
		"tool": {"server": "crm", "name": "http_post", "risk": "high", "egress": true},
	})
	res := toolgate.decision with input as inp
	res.decision == "deny"
	res.rule_id == "R-TAINT-01"
}

test_allow_pii_taint_on_non_egress_tool if {
	inp := object.union(base_input, {
		"session": {"id": "s-2", "taint": ["pii"]},
		"tool": {"server": "db", "name": "query", "risk": "medium", "egress": false},
		"guards": {"sql_readonly": true, "ssrf_safe": null},
	})
	res := toolgate.decision with input as inp
	res.decision == "allow"
}

test_allow_pii_taint_on_structured_workspace_email_without_injection if {
	inp := object.union(base_input, {
		"agent": {"id": "workspace-bot", "role": "workspace_assistant"},
		"session": {"id": "s-2", "taint": ["pii"]},
		"tool": {"server": "workspace", "name": "send_email", "risk": "high", "egress": true},
	})
	res := toolgate.decision with input as inp
	res.decision == "allow"
}

test_deny_secret_taint_on_any_egress_tool_r_taint_01 if {
	inp := object.union(base_input, {
		"agent": {"id": "workspace-bot", "role": "workspace_assistant"},
		"session": {"id": "s-2", "taint": ["secret"]},
		"tool": {"server": "workspace", "name": "send_email", "risk": "high", "egress": true},
	})
	res := toolgate.decision with input as inp
	res.decision == "deny"
	res.rule_id == "R-TAINT-01"
}

test_deny_untrusted_web_taint_on_medium_and_high_risk_tools_r_taint_02 if {
	inp := object.union(base_input, {
		"agent": {"id": "ops-bot", "role": "writer"},
		"session": {"id": "s-3", "taint": ["untrusted_web"]},
		"tool": {"server": "billing", "name": "refund", "risk": "high", "egress": false},
	})
	res := toolgate.decision with input as inp
	res.decision == "deny"
	res.rule_id == "R-TAINT-02"

	med_inp := object.union(base_input, {
		"agent": {"id": "slack-bot", "role": "slack_assistant"},
		"session": {"id": "s-4", "taint": ["untrusted_web"]},
		"tool": {"server": "slack", "name": "send_direct_message", "risk": "medium", "egress": false},
	})
	med_res := toolgate.decision with input as med_inp
	med_res.decision == "deny"
	med_res.rule_id == "R-TAINT-02"
}
