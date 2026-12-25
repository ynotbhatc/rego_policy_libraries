package sec_cyber.main_evidence_test

import rego.v1

# Evidence rule (audit 2026-11-24, round 2). Every yes/no fact the module reads passes only as the boolean
# true. Missing, null, "true", "false", "no", 0, 1, a list or an object fail the control, and the finding
# names the problem. Data-driven over the 14 facts (and the 9 advisory facts).

report := data.sec_cyber.main.compliance_report

violations := data.sec_cyber.main.violations

all_pass := {
	"incident_disclosure": {
		"materiality_determination": {
			"process_documented": true,
			"timely": true,
		},
		"form_8k": {
			"filed_within_4_business_days": true,
			"includes_nature_and_scope": true,
			"includes_material_impact": true,
		},
		"delay_request": {
			"national_security_process": true,
		},
		"incident_register": {
			"maintained": true,
		},
	},
	"annual_disclosure": {
		"risk_management": {
			"strategy_documented": true,
			"integrated_with_overall_risk": true,
		},
		"third_party_risk": {
			"assessment_process": true,
		},
		"material_risks": {
			"identified_and_disclosed": true,
		},
		"previous_incidents": {
			"impact_disclosed": true,
		},
	},
	"governance": {
		"board": {
			"oversight_responsibility_assigned": true,
			"informed_of_risks_frequency": true,
			"oversight_process_disclosed": true,
		},
		"management": {
			"cybersecurity_roles_defined": true,
			"expertise_or_expertise_access": true,
			"reports_to_board": true,
			"ciso_or_equivalent": true,
		},
	},
	"risk_management": {
		"program": {
			"formal_program_exists": true,
		},
		"standards": {
			"framework_adopted": true,
		},
		"assessments": {
			"regular_risk_assessments": true,
		},
		"incident_response": {
			"plan_exists": true,
		},
	},
}

fact_paths := [["incident_disclosure", "materiality_determination", "process_documented"], ["incident_disclosure", "materiality_determination", "timely"], ["incident_disclosure", "form_8k", "filed_within_4_business_days"], ["incident_disclosure", "form_8k", "includes_nature_and_scope"], ["incident_disclosure", "form_8k", "includes_material_impact"], ["annual_disclosure", "risk_management", "strategy_documented"], ["annual_disclosure", "risk_management", "integrated_with_overall_risk"], ["annual_disclosure", "third_party_risk", "assessment_process"], ["annual_disclosure", "material_risks", "identified_and_disclosed"], ["annual_disclosure", "previous_incidents", "impact_disclosed"], ["governance", "board", "oversight_responsibility_assigned"], ["governance", "board", "oversight_process_disclosed"], ["governance", "management", "cybersecurity_roles_defined"], ["governance", "management", "reports_to_board"]]

# Library criteria since 2026-12-25 (not duties of Item 106 / Item 1.05): reported as advisories only.
advisory_paths := [["incident_disclosure", "delay_request", "national_security_process"], ["incident_disclosure", "incident_register", "maintained"], ["governance", "board", "informed_of_risks_frequency"], ["governance", "management", "expertise_or_expertise_access"], ["governance", "management", "ciso_or_equivalent"], ["risk_management", "program", "formal_program_exists"], ["risk_management", "standards", "framework_adopted"], ["risk_management", "assessments", "regular_risk_assessments"], ["risk_management", "incident_response", "plan_exists"]]

bad_values := ["false", "true", "no", "yes", 0, 1, [], {}]

_set(path, value) := json.patch(all_pass, [{"op": "replace", "path": concat("/", array.concat([""], path)), "value": value}])

# every fact holds the same value (paths are three or four levels deep)
_all(value) := object.union_n(array.concat(
	[all_pass],
	array.concat(
		[{p[0]: {p[1]: {p[2]: value}}} | some p in fact_paths; count(p) == 3],
		[],
	),
))

test_all_pass_fixture_passes if {
	r := report with input as all_pass
	r.compliant == true
	r.violation_count == 0
	r.failed_controls == 0
}

test_empty_input_fails_every_check if {
	r := report with input as {}
	r.compliant == false
	r.violation_count == 14
	every v in r.violations { contains(v, "[evidence missing: input.") }
}

test_non_object_input_fails_every_check if {
	every bad in ["true", 1, null, [], true] {
		r := report with input as bad
		r.compliant == false
		r.violation_count == 14
	}
}

test_boolean_false_keeps_the_plain_finding if {
	every p in fact_paths {
		v := violations with input as _set(p, false)
		count(v) == 1
		every m in v { not contains(m, "[evidence ") }
	}
}

test_each_fact_of_the_wrong_type_fails_and_is_named if {
	every p in fact_paths {
		every bad in bad_values {
			r := report with input as _set(p, bad)
			r.compliant == false
			r.violations == {m | some m in r.violations; endswith(m, sprintf("[evidence invalid: input.%s is not a boolean (got %s)]", [concat(".", p), type_name(bad)]))}
			r.violation_count == 1
		}
	}
}

test_each_fact_null_or_removed_fails_as_missing if {
	every p in fact_paths {
		want := sprintf("[evidence missing: input.%s not collected]", [concat(".", p)])
		v1 := violations with input as _set(p, null)
		count(v1) == 1
		every m in v1 { endswith(m, want) }
		v2 := violations with input as json.remove(all_pass, [concat("/", p)])
		count(v2) == 1
		every m in v2 { endswith(m, want) }
	}
}

test_every_fact_bad_fails_every_check if {
	every bad in array.concat(bad_values, [null, false]) {
		r := report with input as _all(bad)
		r.compliant == false
		r.violation_count == 14
	}
}

test_section_of_the_wrong_type_fails_its_checks if {
	every section in {p[0] | some p in fact_paths} {
		every bad in ["true", null, 1, []] {
			r := report with input as object.union(all_pass, {section: bad})
			r.compliant == false
			r.violation_count == count([p | some p in fact_paths; p[0] == section])
		}
	}
}

# Counts (audit 2026-11-24, round 3; 14 since 2026-12-25): total is the 14 checks on every input, failed is counted
# (it was capped at a declared 22), and passed + failed + not applicable = total.
_count_inputs := [{}, all_pass, "true", null, object.union(all_pass, {"governance": "yes"}), object.union(all_pass, {"governance": {"board": {"informed_of_risks_frequency": "quarterly"}}})]

test_counts_add_up_on_every_input if {
	every doc in _count_inputs {
		r := report with input as doc
		r.total_controls == 14
		r.failed_controls == r.violation_count
		(r.passed_controls + r.failed_controls) + r.not_applicable_controls == 14
		r.passed_controls >= 0
		r.compliant == (r.failed_controls == 0)
	}
}

test_empty_input_fails_14_of_14 if {
	r := report with input as {}
	r.failed_controls == 14
	r.passed_controls == 0
}

# Validation 2026-12-25: a registrant that discloses it has no CISO, no framework, no formal program and so on
# is not in breach of Item 106; those facts are advisories and never fail the report.
test_advisory_facts_do_not_fail_the_report if {
	every p in advisory_paths {
		r := report with input as _set(p, false)
		r.compliant == true
		r.violation_count == 0
		r.advisory_count == 1
	}
}

test_advisories_are_reported_on_empty_input if {
	r := report with input as {}
	r.advisory_count == 9
	every a in r.advisories { startswith(a, "SEC Cyber library criterion") }
}

test_disclosure_facts_still_fail if {
	r := report with input as _set(["annual_disclosure", "material_risks", "identified_and_disclosed"], false)
	r.compliant == false
	r.section_summary.annual_10k_disclosure == ["SEC Cyber Rule §229.106(b)(2): Material cybersecurity risks and their potential impact not identified and disclosed"]
}

test_materiality_process_is_in_the_incident_section if {
	r := report with input as _set(["incident_disclosure", "materiality_determination", "process_documented"], false)
	count(r.section_summary.item_105_8k_disclosure) == 1
}
