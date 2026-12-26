package cis_vyos.control_results_test

import rego.v1

# The control_results contract of cis_vyos.compliance_assessment (the document the AAC playbook reads) and of
# cis_vyos.main.compliance_report: one row per control, passes included, read from the violations.

IDS := [
	"1.1.1", "1.1.2", "1.1.3", "1.1.4", "1.1.5", "1.1.6",
	"2.1.1", "2.1.2", "2.1.3", "2.1.4", "2.1.5", "2.1.6",
	"3.1.1", "3.1.2", "3.1.3", "3.1.4", "3.1.5", "3.1.6",
	"4.1.1", "4.1.2",
	"5.1.1", "5.1.2", "5.1.3",
]

FAILING := {"fail", "evidence_missing", "not_attested"}

# interfaces not collected (3.1.2 reads as evidence missing, not fail), the factory hostname (5.1.1 fail), a
# telnet node VyOS never writes (2.1.1 evidence invalid)
mixed := object.union(json.remove(data.cis_vyos_test.good_input, ["interfaces"]), {
	"system": object.union(data.cis_vyos_test.good_input.system, {"host-name": "vyos"}),
	"service": object.union(data.cis_vyos_test.good_input.service, {"telnet": "true"}),
})

_missing_kind(v) if regex.match(`^[0-9.]+ (evidence (missing|invalid)|SSH settings not judged) — `, v)

cited_ids(vs) := {split(v, " ")[0] | some v in vs; regex.match(`^[0-9]+(\.[0-9]+)+ `, v)}

_invariants(rows, vs, total, failed, passed, counts) if {
	[c.id | some c in rows] == IDS
	count({c.id | some c in rows}) == count(rows)
	count([c | some c in rows; c.in_scope]) == total
	count([c | some c in rows; c.status in FAILING]) == failed
	count([c | some c in rows; c.status == "pass"]) == passed
	sum([n | some n in counts]) == count(IDS)

	# the failing rows are exactly the controls the violations cite
	{c.id | some c in rows; c.status in FAILING} == cited_ids(vs)

	# a fail row has a message that is a finding, not a gap in the evidence
	every c in [x | some x in rows; x.status == "fail"] {
		some v in c.findings
		not _missing_kind(v)
	}
}

_main_ok(r) if _invariants(r.control_results, r.violations, r.total_controls, r.failed_controls, r.passed_controls, r.control_result_counts)

_assessment_ok(a) if _invariants(a.control_results, a.violations, a.summary.total_controls, a.summary.failing_controls, a.summary.passing_controls, a.control_result_counts)

test_ids_are_the_policy_enumeration if {
	r := data.cis_vyos.main.compliance_report with input as {}
	count(r.control_results) == r.total_controls
	{c.id | some c in r.control_results} == {split(v, " ")[0] | some v in data.cis_vyos.violations} with input as {}
}

test_rows_carry_the_contract_fields_only if {
	r := data.cis_vyos.main.compliance_report with input as mixed
	every c in r.control_results {
		c.status in {"pass", "fail", "evidence_missing", "not_attested", "not_applicable"}
		c.basis == "evidence"
		c.in_scope == true
		c.profile == ["all"]
		count(c.evidence) > 0
		is_array(c.findings)
		every k in object.keys(c) { k in {"id", "status", "basis", "in_scope", "profile", "evidence", "findings"} }
	}
	object.keys(r.control_result_counts) == {"pass", "fail", "evidence_missing", "not_attested", "not_applicable"}
}

test_empty_input_passes_nothing if {
	r := data.cis_vyos.main.compliance_report with input as {}
	_main_ok(r)
	a := data.cis_vyos.compliance_assessment with input as {}
	_assessment_ok(a)
	every c in array.concat(r.control_results, a.control_results) { c.status == "evidence_missing" }
}

test_irrelevant_input_passes_nothing if {
	r := data.cis_vyos.main.compliance_report with input as {"x": 1}
	_main_ok(r)
	every c in r.control_results { c.status == "evidence_missing" }
}

test_good_input_every_control_passes if {
	r := data.cis_vyos.main.compliance_report with input as data.cis_vyos_test.good_input
	_main_ok(r)
	a := data.cis_vyos.compliance_assessment with input as data.cis_vyos_test.good_input
	_assessment_ok(a)
	every c in array.concat(r.control_results, a.control_results) {
		c.status == "pass"
		c.findings == []
	}
}

test_mixed_input_pass_fail_and_missing if {
	r := data.cis_vyos.main.compliance_report with input as mixed
	_main_ok(r)
	a := data.cis_vyos.compliance_assessment with input as mixed
	_assessment_ok(a)
	a.control_results == r.control_results
	st := {c.id: c.status | some c in r.control_results}
	st["5.1.1"] == "fail"
	st["3.1.2"] == "evidence_missing"
	st["2.1.1"] == "evidence_missing"
	st["1.1.1"] == "pass"
	r.control_result_counts.pass == 20
}

# the system section collected but empty: its controls are findings (the facts are absent from a collected
# section), not missing evidence
test_collected_empty_section_is_a_finding if {
	inp := object.union(json.remove(data.cis_vyos_test.good_input, ["system"]), {"system": {}})
	r := data.cis_vyos.main.compliance_report with input as inp
	_main_ok(r)
	st := {c.id: c.status | some c in r.control_results}
	st["2.1.4"] == "fail"
	st["5.1.2"] == "fail"
}
