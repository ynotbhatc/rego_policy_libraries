package swift_csp.evidence_rule_test

import rego.v1

# Evidence rule (weekly audit 2026-11-24): only the boolean true passes a yes/no fact. Missing, null and
# wrongly typed values ("true", "false", "no", 0, 1) fail the control and the finding names the problem.
#
# CSCF v2026: applicability depends on the architecture type (input.user_type), so there is one all-pass
# fixture per type holding only the facts of the controls that are MANDATORY for that type. Advisory facts
# are added by a function (_all_facts), never inside a fixture rule: an advisory fact does not decide
# `compliant`, and scripts/check_bad_input_fails.py expects every mutated leaf of a fixture rule to do so.
#
# The expected scope below is written out here from the document's summary table (p.28) and the per-control
# headers, independently of the module's own table.

# Controls that apply to each type as mandatory / advisory (the document's own lists).
expected := {
	"A1": {
		"mandatory": ["1.1", "1.2", "1.3", "1.4", "2.1", "2.2", "2.3", "2.4", "2.6", "2.7", "2.8", "2.9", "2.10", "3.1", "4.1", "4.2", "5.1", "5.2", "5.4", "6.1", "6.2", "6.3", "6.4", "7.1", "7.2"],
		"advisory": ["2.5A", "2.11A", "5.3A", "6.5A", "7.3A", "7.4A"],
		"not_applicable": ["1.5"],
	},
	"A2": {
		"mandatory": ["1.1", "1.2", "1.3", "1.4", "2.1", "2.2", "2.3", "2.4", "2.6", "2.7", "2.8", "2.9", "2.10", "3.1", "4.1", "4.2", "5.1", "5.2", "5.4", "6.1", "6.2", "6.3", "6.4", "7.1", "7.2"],
		"advisory": ["2.5A", "2.11A", "5.3A", "6.5A", "7.3A", "7.4A"],
		"not_applicable": ["1.5"],
	},
	"A3": {
		"mandatory": ["1.1", "1.2", "1.3", "1.4", "2.1", "2.2", "2.3", "2.4", "2.6", "2.7", "2.8", "2.9", "2.10", "3.1", "4.1", "4.2", "5.1", "5.2", "5.4", "6.1", "6.2", "6.4", "7.1", "7.2"],
		"advisory": ["2.5A", "2.11A", "5.3A", "6.5A", "7.3A", "7.4A"],
		"not_applicable": ["1.5", "6.3"],
	},
	"A4": {
		"mandatory": ["1.2", "1.3", "1.4", "1.5", "2.2", "2.3", "2.4", "2.6", "2.7", "2.8", "2.9", "3.1", "4.1", "4.2", "5.1", "5.2", "5.4", "6.1", "6.4", "7.1", "7.2"],
		"advisory": ["2.5A", "2.11A", "5.3A", "6.2", "6.3", "6.5A", "7.3A", "7.4A"],
		"not_applicable": ["1.1", "2.1", "2.10"],
	},
	"B": {
		"mandatory": ["1.4", "2.2", "2.3", "2.6", "2.8", "2.9", "3.1", "4.1", "4.2", "5.1", "5.2", "5.4", "6.1", "6.4", "7.1", "7.2"],
		"advisory": ["1.2", "1.3", "2.7", "2.11A", "5.3A", "7.3A", "7.4A"],
		"not_applicable": ["1.1", "1.5", "2.1", "2.4", "2.5A", "2.10", "6.2", "6.3", "6.5A"],
	},
}

# Ids of the 32 controls as the document lists them (ids only).
document_ids := [
	"1.1", "1.2", "1.3", "1.4", "1.5",
	"2.1", "2.2", "2.3", "2.4", "2.5A", "2.6", "2.7", "2.8", "2.9", "2.10", "2.11A",
	"3.1", "4.1", "4.2", "5.1", "5.2", "5.3A", "5.4",
	"6.1", "6.2", "6.3", "6.4", "6.5A", "7.1", "7.2", "7.3A", "7.4A",
]

types := ["A1", "A2", "A3", "A4", "B"]

# Facts of each control, all true, including the flags that switch a control's detail on.
facts := {
	"1.1": {"environment": {"secure_zone": {"defined": true, "network_segmentation": true}}},
	"1.2": {"os_security": {"admin_accounts": {"not_used_for_daily_tasks": true}, "privileged_accounts": {"restricted": true}}},
	"1.3": {"infrastructure": {"virtualisation": {"host_hardened": true, "swift_vms_isolated": true}, "virtualised": true}},
	"1.4": {"network": {"internet_access": {"restricted_from_swift_zone": true}, "outbound_filtering": {"enabled": true}}},
	"1.5": {"environment": {"customer_zone": {"defined": true, "network_segmentation": true}}},
	"2.1": {"data_security": {"internal_flows": {"encrypted": true, "integrity_authenticated": true}}},
	"2.2": {"patch_management": {"security_updates": {"within_timelines": true}, "swift_components": {"current": true}}},
	"2.3": {"hardening": {"swift_systems": {"baseline_applied": true}, "unnecessary_services": {"disabled": true}}},
	"2.4": {"back_office": {"data_flows": {"encrypted": true}}, "environment": {"data_flow": {"documented": true}}},
	"2.5A": {"external_transmission": {"backups": {"encrypted_in_transit": true}, "data_outside_zone": {"protected": true}}},
	"2.6": {"sessions": {"operator": {"encrypted": true}}},
	"2.7": {"vulnerability_scanning": {"findings": {"remediated_timely": true}, "swift_zone": {"annual_or_after_change": true}}},
	"2.8": {"outsourcing": {"service_provider": {"cscf_compliant": true}, "swift_activities": true}},
	"2.9": {"environment": {"transaction_business_controls": {"implemented": true}}},
	"2.10": {"application_hardening": {"applications": {"hardened": true}, "interfaces": {"swift_compatible": true}}},
	"2.11A": {"rma": {"business_controls": {"implemented": true}}},
	"3.1": {"physical_security": {"hardware": {"access_restricted": true}, "removable_equipment": {"protected": true}}},
	"4.1": {"authentication": {"passwords": {"lockout_on_failed_attempts": true, "strong_policy": true}}},
	"4.2": {"access_control": {"privileged_access": {"mfa": true}}, "authentication": {"mfa": {"interactive_access": true}}},
	"5.1": {"access_control": {"access_reviews": {"periodic": true}, "swift_systems": {"least_privilege": true, "role_based": true, "separation_of_duties": true}}},
	"5.2": {"token_management": {"tokens": {"in_use": true, "lifecycle_managed": true, "secure_storage": true}}},
	"5.3A": {"staff_screening": {"operators": {"screened_periodically": true}}},
	"5.4": {"credential_storage": {"access_need_to_know": true, "repository_protected": true}},
	"6.1": {"malware_protection": {"swift_systems": {"antimalware_deployed": true, "signatures_current": true}}},
	"6.2": {"software_integrity": {"origin_verified": true, "swift_components": {"verified": true}}},
	"6.3": {"database_integrity": {"checks_regular": true, "in_scope": true}},
	"6.4": {"logging": {
		"monitoring": {"reviewed": true},
		"retention": {"interface_and_system_logs_12_months": true, "operator_pc_firewall_database_logs_31_days": true},
		"swift_systems": {"all_events_captured": true},
		"swift_transactions": {"logged": true},
	}},
	"6.5A": {"intrusion_detection": {"network": {"deployed": true}}},
	"7.1": {"incident_response": {"plan": {"swift_notification_included": true, "swift_specific": true, "tested": true}, "swift_notification": {"process_exists": true}}},
	"7.2": {"training": {"social_engineering": {"included": true}, "swift_staff": {"annual": true}}},
	"7.3A": {"penetration_testing": {"performed_regularly": true}},
	"7.4A": {"scenario_risk_assessment": {"performed_regularly": true}},
}

# The advisory component of a mandatory control (2.4 legacy direct flows).
legacy_flows := {"back_office": {"legacy_direct_flows": {"protected": true}}}

_merge(type, ids) := object.union_n(array.concat([{"user_type": type}], [facts[id] | some id in ids]))

# The all-pass fixture of each type: only the facts of the controls that are mandatory for it.
fixture_a1 := _merge("A1", expected.A1.mandatory)

fixture_a2 := _merge("A2", expected.A2.mandatory)

fixture_a3 := _merge("A3", expected.A3.mandatory)

fixture_a4 := _merge("A4", expected.A4.mandatory)

fixture_b := _merge("B", expected.B.mandatory)

fixture(type) := {"A1": fixture_a1, "A2": fixture_a2, "A3": fixture_a3, "A4": fixture_a4, "B": fixture_b}[type]

# Advisory facts, per type (the advisory controls plus the 2.4 legacy flows where 2.4 applies).
advisory_facts(type) := object.union_n(array.concat([{}], array.concat(
	[facts[id] | some id in expected[type].advisory],
	[legacy_flows | type != "B"],
)))

# A function, not a rule (see the header): mandatory plus advisory facts, every control evidenced.
_all_facts(type) := object.union(fixture(type), advisory_facts(type))

# ── Mutations ───────────────────────────────────────────────────────────────
# Every leaf of an all-pass fixture is evidence. A boolean is swapped for the strings "false", "true"
# and "no", for null, 0 and 1; a text value for null and a number; and every leaf is removed once.
# None of the resulting inputs may pass.
_leaves(fx) := [[path, value] |
	walk(fx, [path, value])
	not is_object(value)
]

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

# The selector is the one leaf that is not a yes/no fact; a bad value for it is tested on its own below.
_fact_leaves(fx) := [[path, value] | some [path, value] in _leaves(fx); path != ["user_type"]]

_bad_fact_inputs(fx) := array.concat(
	[{"case": sprintf("%s := %s", [concat(".", path), json.marshal(swap)]), "input": json.patch(fx, [{"op": "replace", "path": path, "value": swap}])} |
		some [path, value] in _fact_leaves(fx)
		some swap in _swaps(value)
	],
	[{"case": sprintf("%s removed", [concat(".", path)]), "input": json.patch(fx, [{"op": "remove", "path": path}])} |
		some [path, _] in _fact_leaves(fx)
	],
)

# One eighth of a type's bad inputs (every eighth case from offset k), so each test stays fast on the oldest
# supported OPA.
_passing_mutations(type, k) := [bad.case |
	some i, bad in _bad_fact_inputs(fixture(type))
	i % 8 == k
	data.swift_csp.main.compliant with input as bad.input
]

# An advisory fact that is missing or wrongly typed is an advisory finding that names the problem, and the
# input is still compliant on the mandatory side.
_silent_advisory(type) := [bad.case |
	some bad in _bad_fact_inputs(_all_facts(type))
	not _is_mandatory_leaf(type, bad.case)
	found := data.swift_csp.main.advisory_violations with input as bad.input
	count([m | some m in found; contains(m, "evidence")]) == 0
]

# A case belongs to the mandatory fixture when the same leaf path is in the type's fixture rule.
_is_mandatory_leaf(type, case) if {
	some [path, _] in _fact_leaves(fixture(type))
	startswith(case, concat(".", path))
}

# ── The ids ──────────────────────────────────────────────────────────────────

# The module's control list equals the list derived from the document (ids only).
test_control_ids_equal_the_document_list if {
	data.swift_csp.main.control_ids == document_ids
	count(document_ids) == 32
	count({id | some id in document_ids}) == 32
}

# 26 mandatory and 6 advisory controls (document p.8): the "A" suffix marks the advisory ones.
test_document_counts_are_26_mandatory_and_6_advisory if {
	count([id | some id in document_ids; not endswith(id, "A")]) == 26
	count([id | some id in document_ids; endswith(id, "A")]) == 6
}

test_expected_scope_partitions_the_32_controls_for_every_type if {
	every t in types {
		ids := array.concat(array.concat(expected[t].mandatory, expected[t].advisory), expected[t].not_applicable)
		sort(ids) == sort(document_ids)
	}
}

test_every_control_has_facts_in_the_fixture_table if {
	{id | some id, _ in facts} == {id | some id in document_ids}
}

# ── Totals per architecture type ─────────────────────────────────────────────

test_totals_per_type_on_empty_evidence if {
	every t in types {
		r := data.swift_csp.main.compliance_report with input as {"user_type": t}
		r.total_controls == 32
		(r.passed_controls + r.failed_controls) + r.not_applicable_controls == 32
		r.mandatory_controls_in_scope == count(expected[t].mandatory)
		r.advisory_controls_in_scope == count(expected[t].advisory)
		r.not_applicable_controls == count(expected[t].not_applicable)
		r.compliant == false
	}
}

test_totals_per_type_are_the_derived_numbers if {
	r1 := data.swift_csp.main.compliance_report with input as {"user_type": "A1"}
	[r1.mandatory_controls_in_scope, r1.advisory_controls_in_scope, r1.not_applicable_controls] == [25, 6, 1]
	r3 := data.swift_csp.main.compliance_report with input as {"user_type": "A3"}
	[r3.mandatory_controls_in_scope, r3.advisory_controls_in_scope, r3.not_applicable_controls] == [24, 6, 2]
	r4 := data.swift_csp.main.compliance_report with input as {"user_type": "A4"}
	[r4.mandatory_controls_in_scope, r4.advisory_controls_in_scope, r4.not_applicable_controls] == [21, 8, 3]
	rb := data.swift_csp.main.compliance_report with input as {"user_type": "B"}
	[rb.mandatory_controls_in_scope, rb.advisory_controls_in_scope, rb.not_applicable_controls] == [16, 7, 9]
}

test_not_applicable_rows_are_the_expected_controls_per_type if {
	every t in types {
		r := data.swift_csp.main.compliance_report with input as {"user_type": t}
		na := {row.id | some row in r.control_results; row.type == "none"}
		na == {id | some id in expected[t].not_applicable}
		mand := {row.id | some row in r.control_results; row.type == "mandatory"}
		mand == {id | some id in expected[t].mandatory}
		adv := {row.id | some row in r.control_results; row.type == "advisory"}
		adv == {id | some id in expected[t].advisory}
	}
}

test_control_results_follow_document_order_and_cover_32 if {
	r := data.swift_csp.main.compliance_report with input as {"user_type": "A1"}
	[row.id | some row in r.control_results] == document_ids
}

# ── The all-pass fixture of each type ────────────────────────────────────────

test_each_type_fixture_is_compliant_with_no_mandatory_finding if {
	every t in types {
		r := data.swift_csp.main.compliance_report with input as fixture(t)
		r.compliant == true
		r.mandatory_violation_count == 0
		r.mandatory_failed_controls == 0
		(r.passed_controls + r.failed_controls) + r.not_applicable_controls == 32
	}
}

# Advisory controls whose facts are absent are failed advisory controls, never silently passed.
test_missing_advisory_evidence_is_counted_failed_not_passed if {
	every t in types {
		r := data.swift_csp.main.compliance_report with input as fixture(t)
		r.advisory_failed_controls == count(expected[t].advisory)
		r.failed_controls == r.advisory_failed_controls
		r.advisory_violation_count > 0
	}
}

test_all_facts_true_passes_every_applicable_control_for_every_type if {
	every t in types {
		r := data.swift_csp.main.compliance_report with input as _all_facts(t)
		r.compliant == true
		r.violation_count == 0
		r.failed_controls == 0
		r.passed_controls == 32 - count(expected[t].not_applicable)
		r.not_applicable_controls == count(expected[t].not_applicable)
	}
}

# ── No mutated fact passes (one test per type so each stays fast) ────────────

test_no_mutated_mandatory_fact_passes_a1_0 if _passing_mutations("A1", 0) == []

test_no_mutated_mandatory_fact_passes_a1_1 if _passing_mutations("A1", 1) == []

test_no_mutated_mandatory_fact_passes_a1_2 if _passing_mutations("A1", 2) == []

test_no_mutated_mandatory_fact_passes_a1_3 if _passing_mutations("A1", 3) == []

test_no_mutated_mandatory_fact_passes_a1_4 if _passing_mutations("A1", 4) == []

test_no_mutated_mandatory_fact_passes_a1_5 if _passing_mutations("A1", 5) == []

test_no_mutated_mandatory_fact_passes_a1_6 if _passing_mutations("A1", 6) == []

test_no_mutated_mandatory_fact_passes_a1_7 if _passing_mutations("A1", 7) == []

test_no_mutated_mandatory_fact_passes_a2_0 if _passing_mutations("A2", 0) == []

test_no_mutated_mandatory_fact_passes_a2_1 if _passing_mutations("A2", 1) == []

test_no_mutated_mandatory_fact_passes_a2_2 if _passing_mutations("A2", 2) == []

test_no_mutated_mandatory_fact_passes_a2_3 if _passing_mutations("A2", 3) == []

test_no_mutated_mandatory_fact_passes_a2_4 if _passing_mutations("A2", 4) == []

test_no_mutated_mandatory_fact_passes_a2_5 if _passing_mutations("A2", 5) == []

test_no_mutated_mandatory_fact_passes_a2_6 if _passing_mutations("A2", 6) == []

test_no_mutated_mandatory_fact_passes_a2_7 if _passing_mutations("A2", 7) == []

test_no_mutated_mandatory_fact_passes_a3_0 if _passing_mutations("A3", 0) == []

test_no_mutated_mandatory_fact_passes_a3_1 if _passing_mutations("A3", 1) == []

test_no_mutated_mandatory_fact_passes_a3_2 if _passing_mutations("A3", 2) == []

test_no_mutated_mandatory_fact_passes_a3_3 if _passing_mutations("A3", 3) == []

test_no_mutated_mandatory_fact_passes_a3_4 if _passing_mutations("A3", 4) == []

test_no_mutated_mandatory_fact_passes_a3_5 if _passing_mutations("A3", 5) == []

test_no_mutated_mandatory_fact_passes_a3_6 if _passing_mutations("A3", 6) == []

test_no_mutated_mandatory_fact_passes_a3_7 if _passing_mutations("A3", 7) == []

test_no_mutated_mandatory_fact_passes_a4_0 if _passing_mutations("A4", 0) == []

test_no_mutated_mandatory_fact_passes_a4_1 if _passing_mutations("A4", 1) == []

test_no_mutated_mandatory_fact_passes_a4_2 if _passing_mutations("A4", 2) == []

test_no_mutated_mandatory_fact_passes_a4_3 if _passing_mutations("A4", 3) == []

test_no_mutated_mandatory_fact_passes_a4_4 if _passing_mutations("A4", 4) == []

test_no_mutated_mandatory_fact_passes_a4_5 if _passing_mutations("A4", 5) == []

test_no_mutated_mandatory_fact_passes_a4_6 if _passing_mutations("A4", 6) == []

test_no_mutated_mandatory_fact_passes_a4_7 if _passing_mutations("A4", 7) == []

test_no_mutated_mandatory_fact_passes_b_0 if _passing_mutations("B", 0) == []

test_no_mutated_mandatory_fact_passes_b_1 if _passing_mutations("B", 1) == []

test_no_mutated_mandatory_fact_passes_b_2 if _passing_mutations("B", 2) == []

test_no_mutated_mandatory_fact_passes_b_3 if _passing_mutations("B", 3) == []

test_no_mutated_mandatory_fact_passes_b_4 if _passing_mutations("B", 4) == []

test_no_mutated_mandatory_fact_passes_b_5 if _passing_mutations("B", 5) == []

test_no_mutated_mandatory_fact_passes_b_6 if _passing_mutations("B", 6) == []

test_no_mutated_mandatory_fact_passes_b_7 if _passing_mutations("B", 7) == []

test_every_mutated_advisory_fact_is_an_advisory_finding_a1 if _silent_advisory("A1") == []

test_every_mutated_advisory_fact_is_an_advisory_finding_a3 if _silent_advisory("A3") == []

test_every_mutated_advisory_fact_is_an_advisory_finding_a4 if _silent_advisory("A4") == []

test_every_mutated_advisory_fact_is_an_advisory_finding_b if _silent_advisory("B") == []

# ── Empty input ──────────────────────────────────────────────────────────────

# Empty input has no architecture type: the widest scope is assessed (26 mandatory and 6 advisory controls, all failed).
test_empty_input_fails_with_widest_scope if {
	r := data.swift_csp.main.compliance_report with input as {}
	r.compliant == false
	r.assessed_scope == "all"
	r.user_type == "unknown"
	r.total_controls == 32
	r.not_applicable_controls == 0
	r.mandatory_controls_in_scope == 26
	r.advisory_controls_in_scope == 6
	r.failed_controls == 32
	r.passed_controls == 0
}

# Every control has at least one fact, so on empty input none passes (all 32 are assessed and fail).
test_empty_input_fails_every_control_that_has_a_fact if {
	r := data.swift_csp.main.compliance_report with input as {}
	passed := [row.id | some row in r.control_results; row.status == "pass"]
	passed == []
}

# No `with input`: the input document is undefined, as when the caller sends no input at all.
test_no_input_document_fails_like_empty_input if {
	r := data.swift_csp.main.compliance_report
	r.compliant == false
	r.assessed_scope == "all"
}

# ── The architecture type selector ───────────────────────────────────────────

test_selector_missing_is_a_finding_and_widest_scope if {
	r := data.swift_csp.main.compliance_report with input as json.remove(fixture_a1, ["user_type"])
	r.compliant == false
	r.assessed_scope == "all"
	"SWIFT CSP architecture type: evidence missing: user_type not collected; all 32 controls assessed at their strictest status" in r.mandatory_violations
	r.not_applicable_controls == 0
}

test_selector_bad_values_are_findings_and_never_compliant if {
	bad_values := [null, 7, true, ["A1"], {"t": "A1"}, "", "A5", "a 1", "A", "all", "type A1"]
	every v in bad_values {
		r := data.swift_csp.main.compliance_report with input as object.union(fixture_a1, {"user_type": v})
		r.compliant == false
		r.assessed_scope == "all"
		r.user_type == "unknown"
		count([m | some m in r.mandatory_violations; startswith(m, "SWIFT CSP architecture type:")]) == 1
	}
}

test_selector_wrong_type_names_the_problem if {
	r := data.swift_csp.main.compliance_report with input as object.union(fixture_a1, {"user_type": 7})
	"SWIFT CSP architecture type: evidence invalid: user_type is not a string (got number); all 32 controls assessed at their strictest status" in r.mandatory_violations
}

test_selector_is_trimmed_and_case_insensitive if {
	every v in [" a1 ", "A1", "a1", "\tA1\n"] {
		r := data.swift_csp.main.compliance_report with input as object.union(fixture_a1, {"user_type": v})
		r.compliant == true
		r.user_type == "A1"
	}
}

# The facts of a type's fixture do not satisfy another type's mandatory controls: A3 facts under A1 miss 6.3.
test_fixture_of_one_type_does_not_pass_a_wider_type if {
	r := data.swift_csp.main.compliance_report with input as object.union(fixture_a3, {"user_type": "A1"})
	r.compliant == false
	some m in r.mandatory_violations
	startswith(m, "SWIFT CSP 6.3(M)")
}

test_a4_facts_do_not_pass_the_widest_scope if {
	r := data.swift_csp.main.compliance_report with input as json.remove(fixture_a4, ["user_type"])
	r.compliant == false
}

# ── Applicability per type, control by control ───────────────────────────────

# 1.5 applies to A4 only: its facts fail A4 and are not read for any other type.
test_1_5_fails_for_a4_when_facts_are_false if {
	bad := object.union(fixture_a4, {"environment": {"customer_zone": {"defined": false}}})
	r := data.swift_csp.main.compliance_report with input as bad
	r.compliant == false
	"SWIFT CSP 1.5(M): Customer connectivity infrastructure not isolated in a secure zone" in r.mandatory_violations
}

test_1_5_is_not_read_for_other_types if {
	every t in ["A1", "A2", "A3", "B"] {
		bad := object.union(fixture(t), {"environment": {"customer_zone": {"defined": false, "network_segmentation": "no"}}})
		r := data.swift_csp.main.compliance_report with input as bad
		r.compliant == true
		count([m | some m in r.violations; contains(m, "CSP 1.5")]) == 0
	}
}

# 1.1, 2.1, 2.10 apply to A1-A3 only.
test_1_1_2_1_2_10_are_not_read_for_a4_and_b if {
	every t in ["A4", "B"] {
		bad := object.union(fixture(t), {"environment": {"secure_zone": {"defined": false}}, "data_security": {"internal_flows": {"encrypted": false}}, "application_hardening": {"applications": {"hardened": false}}})
		r := data.swift_csp.main.compliance_report with input as bad
		r.compliant == true
		count([m | some m in r.violations; contains(m, "CSP 1.1(")]) == 0
		count([m | some m in r.violations; contains(m, "CSP 2.1(")]) == 0
		count([m | some m in r.violations; contains(m, "CSP 2.10(")]) == 0
	}
}

# 2.4 is mandatory for A1 to A4 (since v2026) and does not apply to B.
test_2_4_is_mandatory_for_a_types_and_not_for_b if {
	every t in ["A1", "A2", "A3", "A4"] {
		bad := object.union(fixture(t), {"back_office": {"data_flows": {"encrypted": false}}})
		r := data.swift_csp.main.compliance_report with input as bad
		r.compliant == false
		some m in r.mandatory_violations
		startswith(m, "SWIFT CSP 2.4(M)")
	}
	bad_b := object.union(fixture_b, {"back_office": {"data_flows": {"encrypted": false}}})
	rb := data.swift_csp.main.compliance_report with input as bad_b
	rb.compliant == true
	count([m | some m in rb.violations; contains(m, "CSP 2.4(")]) == 0
}

# Legacy direct back-office flows stay advisory: false is an advisory finding that does not fail 2.4.
test_2_4_legacy_direct_flows_are_advisory_only if {
	r := data.swift_csp.main.compliance_report with input as object.union(_all_facts("A1"), {"back_office": {"legacy_direct_flows": {"protected": false}}})
	r.compliant == true
	"SWIFT CSP 2.4(A): Legacy direct flows between back-office first hops and bridging servers or the secure zone not protected (advisory until a later CSCF version)" in r.advisory_violations
	[row.status | some row in r.control_results; row.id == "2.4"] == ["pass"]
}

test_2_4_legacy_direct_flows_missing_is_an_advisory_finding if {
	r := data.swift_csp.main.compliance_report with input as fixture_a2
	some m in r.advisory_violations
	startswith(m, "SWIFT CSP 2.4(A)")
}

# 2.5A is advisory for A1 to A4 and does not apply to B.
test_2_5a_is_advisory_and_not_applicable_to_b if {
	r := data.swift_csp.main.compliance_report with input as {"user_type": "A2"}
	some m in r.advisory_violations
	startswith(m, "SWIFT CSP 2.5A(A)")
	count([m | some m in r.mandatory_violations; contains(m, "CSP 2.5A")]) == 0
	rb := data.swift_csp.main.compliance_report with input as {"user_type": "B"}
	count([m | some m in rb.violations; contains(m, "CSP 2.5A")]) == 0
}

# 1.2, 1.3, 2.7 are mandatory for A types and advisory for B.
test_1_2_and_2_7_status_by_type if {
	ra := data.swift_csp.main.compliance_report with input as {"user_type": "A1"}
	rb := data.swift_csp.main.compliance_report with input as {"user_type": "B"}
	every id in ["1.2", "2.7"] {
		[row.type | some row in ra.control_results; row.id == id] == ["mandatory"]
		[row.type | some row in rb.control_results; row.id == id] == ["advisory"]
	}
	some m in ra.mandatory_violations
	startswith(m, "SWIFT CSP 1.2(M)")
	some n in rb.advisory_violations
	startswith(n, "SWIFT CSP 1.2(A)")
	count([x | some x in rb.mandatory_violations; contains(x, "CSP 1.2(")]) == 0
}

# 6.2 and 6.3: mandatory for A1 and A2, advisory for A4, 6.2 mandatory and 6.3 not applicable for A3, neither for B.
test_6_2_and_6_3_status_by_type if {
	types_of := {
		"A1": ["mandatory", "mandatory"],
		"A2": ["mandatory", "mandatory"],
		"A3": ["mandatory", "none"],
		"A4": ["advisory", "advisory"],
		"B": ["none", "none"],
	}
	every t, want in types_of {
		r := data.swift_csp.main.compliance_report with input as {"user_type": t}
		[row.type | some id in ["6.2", "6.3"]; some row in r.control_results; row.id == id] == want
	}
}

test_6_3_a3_facts_are_never_read if {
	bad := object.union(fixture_a3, {"database_integrity": {"in_scope": true, "checks_regular": false}})
	r := data.swift_csp.main.compliance_report with input as bad
	r.compliant == true
	count([m | some m in r.violations; contains(m, "CSP 6.3")]) == 0
}

test_6_3_a4_is_advisory if {
	bad := object.union(fixture_a4, {"database_integrity": {"in_scope": true, "checks_regular": false}})
	r := data.swift_csp.main.compliance_report with input as bad
	r.compliant == true
	"SWIFT CSP 6.3(A): Database integrity of transaction records not checked at regular intervals" in r.advisory_violations
}

# ── Explicit applicability flags: false is not applicable, missing or wrong is a finding ────────────────────

_flags := {
	"1.3": ["infrastructure", "virtualised"],
	"2.8": ["outsourcing", "swift_activities"],
	"5.2": ["token_management", "tokens", "in_use"],
	"6.3": ["database_integrity", "in_scope"],
}

test_flag_false_makes_the_control_not_applicable_and_drops_its_detail if {
	every id, path in _flags {
		fx := json.patch(fixture_a1, [{"op": "replace", "path": path, "value": false}])
		r := data.swift_csp.main.compliance_report with input as fx
		r.compliant == true
		[row.status | some row in r.control_results; row.id == id] == ["not_applicable"]
		r.not_applicable_controls == 2
		(r.passed_controls + r.failed_controls) + r.not_applicable_controls == 32
	}
}

test_flag_missing_or_wrong_type_is_an_applicability_finding if {
	every id, path in _flags {
		bad_values := ["false", "true", "no", null, 0, 1, [], {}]
		every v in bad_values {
			fx := json.patch(fixture_a1, [{"op": "replace", "path": path, "value": v}])
			r := data.swift_csp.main.compliance_report with input as fx
			r.compliant == false
			count([m | some m in r.mandatory_violations; startswith(m, sprintf("SWIFT CSP %s(M): applicability of", [id]))]) == 1
		}
		gone := data.swift_csp.main.compliance_report with input as json.patch(fixture_a1, [{"op": "remove", "path": path}])
		gone.compliant == false
		count([m | some m in gone.mandatory_violations; startswith(m, sprintf("SWIFT CSP %s(M): applicability of", [id]))]) == 1
	}
}

test_flag_finding_names_the_evidence_problem if {
	missing := data.swift_csp.main.compliance_report with input as json.patch(fixture_a1, [{"op": "remove", "path": ["infrastructure", "virtualised"]}])
	"SWIFT CSP 1.3(M): applicability of virtualisation platform protection cannot be determined — evidence missing: infrastructure.virtualised not collected" in missing.mandatory_violations
	wrong := data.swift_csp.main.compliance_report with input as json.patch(fixture_a1, [{"op": "replace", "path": ["outsourcing", "swift_activities"], "value": "false"}])
	"SWIFT CSP 2.8(M): applicability of outsourced activity protection cannot be determined — evidence invalid: outsourcing.swift_activities is not a boolean (got string)" in wrong.mandatory_violations
}

# A flag of true with the detail missing is a finding on the detail.
test_flag_true_with_detail_missing_fails_the_control if {
	fx := json.remove(fixture_a1, ["outsourcing/service_provider"])
	r := data.swift_csp.main.compliance_report with input as fx
	r.compliant == false
	"SWIFT CSP 2.8(M): Outsourced Swift service provider not confirmed as meeting the CSCF — evidence missing: outsourcing.service_provider.cscf_compliant not collected" in r.mandatory_violations
}

# 1.3 is advisory for B: the flag finding is advisory there.
test_1_3_flag_finding_is_advisory_for_b if {
	r := data.swift_csp.main.compliance_report with input as fixture_b
	some m in r.advisory_violations
	startswith(m, "SWIFT CSP 1.3(A): applicability of virtualisation")
}

# ── Facts that moved or were replaced in v2026 ───────────────────────────────

# The old thresholds are no longer read: the three-month critical patch, quarterly scan and retention facts.
test_replaced_facts_of_v2024_are_not_evidence if {
	old := {
		"patch_management": {"os": {"critical_patches_within_3_months": true}},
		"vulnerability_scanning": {"swift_zone": {"quarterly": true}},
		"logging": {"retention": {"minimum_3_months_online": true, "minimum_2_5_years_archived": true}},
		"credential_storage": {"encrypted": true},
		"token_management": {"hardware_tokens": {"used_for_swift": true}},
		"authentication": {"passwords": {"change_on_compromise": true}},
		"transmission": {"swift_messages": {"integrity_protected": true}},
	}
	fx := object.union(
		json.patch(fixture_a1, [
			{"op": "remove", "path": ["patch_management", "security_updates"]},
			{"op": "remove", "path": ["vulnerability_scanning", "swift_zone"]},
			{"op": "remove", "path": ["logging", "retention"]},
			{"op": "remove", "path": ["credential_storage"]},
			{"op": "remove", "path": ["authentication", "passwords", "lockout_on_failed_attempts"]},
		]),
		old,
	)
	r := data.swift_csp.main.compliance_report with input as fx
	r.compliant == false
	every id in ["2.2", "2.7", "6.4", "5.4", "4.1"] {
		count([m | some m in r.mandatory_violations; startswith(m, sprintf("SWIFT CSP %s(M)", [id]))]) > 0
	}
}

# Multi-factor authentication is judged under 4.2 (it was filed under 5.1 in the v2024 module).
test_mfa_is_judged_under_4_2 if {
	r := data.swift_csp.main.compliance_report with input as object.union(fixture_a1, {"access_control": {"privileged_access": {"mfa": false}}})
	"SWIFT CSP 4.2(M): Multi-factor authentication not required for privileged access to in-scope systems" in r.mandatory_violations
	count([m | some m in r.mandatory_violations; startswith(m, "SWIFT CSP 5.1(")]) == 0
}

# 2.9 is Transaction Business Controls and mandatory (it was an advisory jump-server check in the v2024 module).
test_2_9_is_mandatory_transaction_controls if {
	r := data.swift_csp.main.compliance_report with input as object.union(fixture_a1, {"environment": {"transaction_business_controls": {"implemented": false}}})
	"SWIFT CSP 2.9(M): Controls to detect, prevent or validate outbound transactions within normal business bounds not implemented" in r.mandatory_violations
	r2 := data.swift_csp.main.compliance_report with input as object.union(_all_facts("A1"), {"network": {"jump_server": {"deployed": false}}})
	r2.compliant == true
	r2.violation_count == 0
}

# ── Findings name the evidence problem ───────────────────────────────────────

test_finding_names_the_evidence_problem if {
	path := ["credential_storage", "repository_protected"]
	base := _all_facts("A1")
	missing := data.swift_csp.main.violations with input as json.patch(base, [{"op": "remove", "path": path}])
	missing == {"SWIFT CSP 5.4(M): Recorded passwords not held in a protected physical or logical repository — evidence missing: credential_storage.repository_protected not collected"}
	wrong := data.swift_csp.main.violations with input as json.patch(base, [{"op": "replace", "path": path, "value": "false"}])
	wrong == {"SWIFT CSP 5.4(M): Recorded passwords not held in a protected physical or logical repository — evidence invalid: credential_storage.repository_protected is not a boolean (got string)"}
	collected_false := data.swift_csp.main.violations with input as json.patch(base, [{"op": "replace", "path": path, "value": false}])
	collected_false == {"SWIFT CSP 5.4(M): Recorded passwords not held in a protected physical or logical repository"}
}

# The audit's case: every yes/no fact as the string "false" cleared 39 mandatory findings down to 2.
test_string_false_everywhere_fails_like_missing_evidence if {
	base := _all_facts("A1")
	as_text := json.patch(base, [{"op": "replace", "path": path, "value": "false"} | some [path, _] in _fact_leaves(base)])
	r := data.swift_csp.main.compliance_report with input as as_text
	missing := data.swift_csp.main.compliance_report with input as {"user_type": "A1"}
	r.compliant == false
	r.failed_controls == missing.failed_controls
	r.mandatory_violation_count >= missing.mandatory_violation_count
}

# failed is counted, not clamped: it is the number of failed controls, never above the 32.
test_failed_controls_is_a_count_of_controls_not_findings if {
	r := data.swift_csp.main.compliance_report with input as {"user_type": "A1"}
	r.violation_count > r.failed_controls
	r.failed_controls == r.mandatory_failed_controls + r.advisory_failed_controls
	r.failed_controls <= r.total_controls
}

# Objectives: 3.x belongs to "secure your environment", 4.x/5.x to "know and limit access", 6.x/7.x to "detect and respond".
test_objective_summary_groups_controls_by_principle if {
	r := data.swift_csp.main.compliance_report with input as {"user_type": "A1"}
	count([m | some m in r.objective_summary.secure_environment; startswith(m, "SWIFT CSP 3.1(M)")]) > 0
	count([m | some m in r.objective_summary.know_limit_access; startswith(m, "SWIFT CSP 4.2(M)")]) > 0
	count([m | some m in r.objective_summary.detect_respond; startswith(m, "SWIFT CSP 6.4(M)")]) > 0
	(count(r.objective_summary.secure_environment) + count(r.objective_summary.know_limit_access)) + count(r.objective_summary.detect_respond) == r.mandatory_violation_count
}

test_report_identifies_the_version_and_document if {
	r := data.swift_csp.main.compliance_report with input as {"user_type": "B"}
	r.version == "CSCF v2026"
	r.document_date == "2025-07-01"
}
