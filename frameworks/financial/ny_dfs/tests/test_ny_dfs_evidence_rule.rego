package ny_dfs.evidence_rule_test

import rego.v1

# Evidence rule (weekly audit 2026-11-24): only the boolean true passes a yes/no fact. Missing, null and
# wrongly typed values ("true", "false", "no", 0, 1) fail the control and the finding names the problem.

all_pass_input := {
	"access_control": {
		"least_privilege": {
			"enforced": true,
		},
		"password_policy": {
			"strong": true,
		},
		"privileged_accounts": {
			"regular_review": true,
		},
		"terminated_users": {
			"prompt_revocation": true,
		},
	},
	"asset_inventory": {
		"maintained": true,
		"tracks_required_fields": true,
	},
	"audit_trail": {
		"retention": {
			"minimum_3_years_cybersecurity_events": true,
			"minimum_5_years_financial": true,
		},
		"systems": {
			"tamper_resistant": true,
		},
	},
	"backups": {
		"protected": true,
		"restore_tested_annually": true,
	},
	"business_continuity": {
		"plan": {
			"documented": true,
			"tested_annually": true,
		},
	},
	"ciso": {
		"annual_report": {
			"includes_material_issues": true,
			"to_board": true,
		},
		"designated": true,
	},
	"cybersecurity_policy": {
		"annual_review": true,
		"board_approved": true,
		"documented": true,
	},
	"cybersecurity_program": {
		"exists": true,
		"risk_based": {
			"design": true,
		},
	},
	"data_retention": {
		"nonpublic_info": {
			"disposed_when_no_longer_needed": true,
		},
		"policy": {
			"documented": true,
		},
	},
	"encryption": {
		"nonpublic_info": {
			"at_rest": true,
			"in_transit": true,
		},
	},
	"incident_response": {
		"plan": {
			"documented": true,
			"roles_defined": true,
			"tested_annually": true,
		},
		"plans": {
			"distributed_and_accessible": true,
			"role_training_provided": true,
		},
	},
	"mfa": {
		"all_individuals_all_systems": {
			"enforced": true,
		},
		"privileged_accounts": {
			"enforced": true,
		},
		"remote_access": {
			"enforced": true,
		},
		"third_party_applications": {
			"enforced": true,
		},
	},
	"monitoring": {
		"anomalous_activity": {
			"systems_in_place": true,
		},
		"user_activity": {
			"privileged_users_monitored": true,
		},
	},
	"personnel": {
		"qualified_staff": {
			"available": true,
		},
		"training": {
			"cybersecurity": {
				"updates_and_training_provided": true,
			},
		},
	},
	"pqc": {
		"assessment_date": "2026-12-01",
		"crypto_inventory": [{
			"algorithm": "ECDHE-P256",
			"asset": "customer-portal-tls",
			"usage": "key_establishment",
		}],
		"inventory": {
			"migration_plan_exists": true,
			"reviewed_date": "2026-06-30",
		},
	},
	"risk_assessment": {
		"conducted": true,
		"covers_nonpublic_information": true,
		"periodic_review": true,
	},
	"superintendent_notice": {
		"annual_certification": {
			"filed": true,
		},
		"extortion_payment": {
			"process": true,
		},
		"process": {
			"updates_and_requested_information": true,
			"within_72_hours": true,
		},
	},
	"testing": {
		"findings": {
			"remediation_tracked": true,
		},
		"penetration_test": {
			"annual": true,
		},
		"vulnerability_assessment": {
			"at_risk_assessment_frequency": true,
		},
	},
	"third_party": {
		"assessment": {
			"periodic_due_diligence": true,
		},
		"contracts": {
			"prompt_notification_required": true,
			"security_controls_required": true,
		},
		"policy": {
			"documented": true,
		},
	},
	"training": {
		"security_awareness": {
			"annual": true,
		},
	},
}

# ── Mutations ───────────────────────────────────────────────────────────────
# Every leaf of an all-pass fixture is evidence. A boolean is swapped for the strings "false", "true"
# and "no", for null, 0 and 1; a number for its string form and null; a text value for null and a
# number; and every leaf is removed once. None of the resulting inputs may pass.
# The cryptographic inventory evidence under "pqc" (a list of records and two dates, read by the 500.13(a) and
# 500.15(a) evidence checks) is not a set of yes/no facts; its own mutations are in
# test_ny_dfs_crypto_inventory.rego.
_leaves(fx) := [[path, value] |
	walk(fx, [path, value])
	not is_object(value)
	path[0] != "pqc"
]

_attested_only := object.remove(all_pass_input, ["pqc"])

_swaps(value) := ["false", "true", "no", null, 0, 1] if is_boolean(value)

_swaps(value) := [sprintf("%v", [value]), null] if is_number(value)

_swaps(value) := [null, 7] if is_string(value)

_bad_inputs(fx) := array.concat(
	[{"case": sprintf("%s := %s", [concat(".", path), json.marshal(swap)]), "input": json.patch(fx, [{"op": "replace", "path": path, "value": swap}])} |
		some [path, value] in _leaves(fx)
		some swap in _swaps(value)
	],
	[{"case": sprintf("%s removed", [concat(".", path)]), "input": json.patch(fx, [{"op": "remove", "path": path}])} |
		some [path, _] in _leaves(fx)
	],
)

test_empty_input_fails if {
	r := data.ny_dfs.main.compliance_report with input as {}
	r.compliant == false
	r.violation_count == 52
}

# No `with input`: the input document is undefined, as when the caller sends no input at all.
test_no_input_document_fails_like_empty_input if {
	r := data.ny_dfs.main.compliance_report
	r.compliant == false
	r.violation_count == 52
}

test_all_pass_input_passes if {
	r := data.ny_dfs.main.compliance_report with input as all_pass_input
	r.compliant == true
	r.violation_count == 0
	r.failed_controls == 0
}

test_no_mutated_input_passes if {
	passing := [bad.case |
		some bad in _bad_inputs(all_pass_input)
		data.ny_dfs.main.compliant with input as bad.input
	]
	passing == []
}

# The audit's case: every yes/no fact as the string "false" cleared 45 findings down to 2 (52 checks since 2026-12-25).
# (The optional cryptographic inventory evidence check reads no yes/no fact here and keeps passing: 52 of 53.)
test_string_false_everywhere_fails_like_boolean_false if {
	as_text := json.patch(all_pass_input, [{"op": "replace", "path": path, "value": "false"} | some [path, _] in _leaves(all_pass_input)])
	as_bool := json.patch(all_pass_input, [{"op": "replace", "path": path, "value": false} | some [path, _] in _leaves(all_pass_input)])
	text := data.ny_dfs.main.violations with input as as_text
	bool := data.ny_dfs.main.violations with input as as_bool
	count(text) == 52
	count(bool) == 52
}

test_finding_names_the_evidence_problem if {
	path := ["ciso", "designated"]
	missing := data.ny_dfs.main.violations with input as json.patch(all_pass_input, [{"op": "remove", "path": path}])
	missing == {"23 NYCRR 500.4(a): Qualified CISO not designated to oversee cybersecurity program — evidence missing: ciso.designated not collected"}
	wrong := data.ny_dfs.main.violations with input as json.patch(all_pass_input, [{"op": "replace", "path": path, "value": "true"}])
	wrong == {"23 NYCRR 500.4(a): Qualified CISO not designated to oversee cybersecurity program — evidence invalid: ciso.designated is not a boolean (got string)"}
	collected_false := data.ny_dfs.main.violations with input as json.patch(all_pass_input, [{"op": "replace", "path": path, "value": false}])
	collected_false == {"23 NYCRR 500.4(a): Qualified CISO not designated to oversee cybersecurity program"}
}

# Counts (audit 2026-11-24, round 3): the total is 53 on every input (52 attested checks plus the optional
# cryptographic inventory evidence check, which is not applicable when input.pqc is absent), failed is counted
# (it was capped at a declared 44), and passed + failed + not applicable = total.
_all_false := json.patch(_attested_only, [{"op": "replace", "path": path, "value": false} |
	some [path, value] in _leaves(all_pass_input)
	is_boolean(value)
])

_all_string := json.patch(_attested_only, [{"op": "replace", "path": path, "value": "false"} |
	some [path, value] in _leaves(all_pass_input)
	is_boolean(value)
])

# The inventory is maintained and nothing else holds: the 500.13(a) field finding stands in for the
# "not maintained" one, so the count is still 52 failed.
_all_false_inventory_kept := json.patch(_all_false, [{"op": "replace", "path": ["asset_inventory", "maintained"], "value": true}])

_count_inputs := [{}, all_pass_input, _all_false, _all_string, _all_false_inventory_kept, "true", object.union(all_pass_input, {"mfa": "yes"})]

test_counts_add_up_on_every_input if {
	every doc in _count_inputs {
		r := data.ny_dfs.main.compliance_report with input as doc
		r.total_controls == 53
		r.failed_controls == r.violation_count
		r.failed_controls <= 53
		(r.passed_controls + r.failed_controls) + r.not_applicable_controls == 53
		r.compliant == (r.failed_controls == 0)
	}
}

test_every_control_can_fail_and_no_more if {
	every doc in [{}, _all_false, _all_string, _all_false_inventory_kept] {
		r := data.ny_dfs.main.compliance_report with input as doc
		r.failed_controls == 52
		r.not_applicable_controls == 1
		r.passed_controls == 0
	}
}

test_the_two_inventory_rules_never_report_together if {
	every doc in array.concat(_count_inputs, [bad.input | some bad in _bad_inputs(all_pass_input); startswith(bad.case, "asset_inventory")]) {
		v := data.ny_dfs.main.violations with input as doc
		count([m | some m in v; contains(m, "500.13(a)"); not contains(m, "cryptographic assets")]) <= 1
	}
}
