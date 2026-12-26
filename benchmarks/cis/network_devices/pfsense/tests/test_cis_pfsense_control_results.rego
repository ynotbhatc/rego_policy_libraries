package cis_pfsense.control_results_test

import rego.v1

# The control_results contract of cis_pfsense.compliance_assessment (the document the AAC playbook reads) and of
# cis_pfsense.main.compliance_report: one row per recommendation, passes included, read from the violations.

IDS := [
	"1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7", "1.8", "1.9",
	"2.1", "2.2", "2.3", "2.4",
	"3.1", "3.2", "3.3", "3.4",
	"4.1.1", "4.1.2", "4.1.3", "4.1.4", "4.1.5", "4.1.6",
	"5.1.1", "5.1.2", "5.1.3", "5.2.1", "5.3.1", "5.4.1", "5.4.2", "5.4.3", "5.5.1",
	"6.1",
]

STATUSES := {"pass", "fail", "evidence_missing", "not_attested", "not_applicable"}

FAILING := {"fail", "evidence_missing", "not_attested"}

# one of each status: snmpd not collected (5.1.1, 5.1.2 evidence missing), an attestation set false (5.1.3 not
# attested), the factory hostname (1.4 fail), an unreadable firewall row next to a rule that does not log (4.1.5
# fail wins over the row's evidence-invalid finding; 4.1.1 is evidence missing)
mixed := object.union(json.remove(data.cis_pfsense_test.good_input, ["snmpd"]), {
	"system": object.union(data.cis_pfsense_test.good_input.system, {"hostname": "pfSense"}),
	"attest": object.union(data.cis_pfsense_test.good_input.attest, {"net_snmp_secured": false}),
	"filter": {"rule": array.concat(data.cis_pfsense_test.good_input.filter.rule, [
		"not a rule",
		{"type": "block", "interface": "wan", "descr": "nolog", "source": {"any": ""}, "destination": {"any": ""}},
	])},
})

_kind(v) := "evidence_missing" if {
	regex.match(`^[0-9.]+: evidence (missing|invalid) — `, v)
} else := "not_attested" if {
	regex.match(`^[0-9.]+: not attested — `, v)
} else := "fail"

# the [id, status] each control's messages imply (fail over evidence_missing over not_attested); the FAIL-CLOSED
# message of the main report cites no id and is not a control
cited(vs) := {[id, s] |
	ids := {m[1] | some v in vs; m := regex.find_all_string_submatch_n(`^([0-9]+(?:\.[0-9]+)*): `, v, 1)[0]}
	some id in ids
	kinds := {_kind(v) | some v in vs; startswith(v, concat("", [id, ": "]))}
	s := _worst(kinds)
}

_worst(ks) := "fail" if {
	"fail" in ks
} else := "evidence_missing" if {
	"evidence_missing" in ks
} else := "not_attested"

failing(rs) := {[r.id, r.status] | some r in rs; r.status in FAILING}

# the invariants shared by every input, on the main report
_main_invariants(r) if {
	[c.id | some c in r.control_results] == IDS
	count({c.id | some c in r.control_results}) == count(r.control_results)
	count([c | some c in r.control_results; c.in_scope]) == r.total_controls
	count([c | some c in r.control_results; c.status in FAILING]) == r.failed_controls
	count([c | some c in r.control_results; c.status == "pass"]) == r.passed_controls
	sum([n | some n in r.control_result_counts]) == count(IDS)
	cited(r.violations) == failing(r.control_results)
}

# ... and on the assessment document the playbook reads
_assessment_invariants(a) if {
	[c.id | some c in a.control_results] == IDS
	count([c | some c in a.control_results; c.in_scope]) == a.summary.total_controls
	count([c | some c in a.control_results; c.status in FAILING]) == a.summary.failing_controls
	count([c | some c in a.control_results; c.status == "pass"]) == a.summary.passing_controls
	sum([n | some n in a.control_result_counts]) == count(IDS)
	cited(a.violations) == failing(a.control_results)
}

test_ids_are_the_benchmark_enumeration if {
	r := data.cis_pfsense.main.compliance_report with input as {}
	{c.id | some c in r.control_results} == {id | some id, _ in data.cis_pfsense.controls}
	count(r.control_results) == 33
}

test_rows_carry_the_contract_fields_only if {
	r := data.cis_pfsense.main.compliance_report with input as mixed
	every c in r.control_results {
		c.status in STATUSES
		c.basis in {"evidence", "attestation"}
		c.in_scope == true
		c.profile in {["Level 1"], ["Level 2"]}
		count(c.evidence) > 0
		is_array(c.findings)
		every k in object.keys(c) { k in {"id", "status", "basis", "in_scope", "profile", "evidence", "findings"} }
	}
	object.keys(r.control_result_counts) == STATUSES
}

test_profile_and_basis_follow_the_benchmark_tables if {
	r := data.cis_pfsense.main.compliance_report with input as {}
	{c.id | some c in r.control_results; c.profile == ["Level 2"]} == {id | some id, x in data.cis_pfsense.controls; x.level == 2}
	{c.id | some c in r.control_results; c.basis == "attestation"} == {id | some id, _ in data.cis_pfsense.attestations}
}

test_empty_input_passes_nothing if {
	r := data.cis_pfsense.main.compliance_report with input as {}
	_main_invariants(r)
	a := data.cis_pfsense.compliance_assessment with input as {}
	_assessment_invariants(a)
	every c in array.concat(r.control_results, a.control_results) { c.status in {"evidence_missing", "not_attested"} }
	r.control_result_counts.evidence_missing == 26
	r.control_result_counts.not_attested == 7
}

test_irrelevant_input_passes_nothing if {
	r := data.cis_pfsense.main.compliance_report with input as {"x": 1}
	_main_invariants(r)
	every c in r.control_results { c.status != "pass" }
}

test_good_input_every_recommendation_passes if {
	r := data.cis_pfsense.main.compliance_report with input as data.cis_pfsense_test.good_input
	_main_invariants(r)
	a := data.cis_pfsense.compliance_assessment with input as data.cis_pfsense_test.good_input
	_assessment_invariants(a)
	every c in array.concat(r.control_results, a.control_results) {
		c.status == "pass"
		c.findings == []
	}
}

test_mixed_input_every_status if {
	r := data.cis_pfsense.main.compliance_report with input as mixed
	_main_invariants(r)
	a := data.cis_pfsense.compliance_assessment with input as mixed
	_assessment_invariants(a)
	a.control_results == r.control_results
	st := {c.id: c.status | some c in r.control_results}
	st["1.4"] == "fail"
	st["4.1.5"] == "fail"
	st["4.1.1"] == "evidence_missing"
	st["5.1.1"] == "evidence_missing"
	st["5.1.3"] == "not_attested"
	st["1.1"] == "pass"
	r.control_result_counts.not_applicable == 0
}

# 1.6 fails with a message that contains "not attested" mid-sentence; the anchored prefix keeps it a fail
test_ipv6_fail_is_not_read_as_not_attested if {
	inp := object.union(data.cis_pfsense_test.good_input, {"system": object.union(data.cis_pfsense_test.good_input.system, {"ipv6allow": ""})})
	r := data.cis_pfsense.main.compliance_report with input as inp
	_main_invariants(r)
	some c in r.control_results
	c.id == "1.6"
	c.status == "fail"
	count(c.findings) == 1
}
