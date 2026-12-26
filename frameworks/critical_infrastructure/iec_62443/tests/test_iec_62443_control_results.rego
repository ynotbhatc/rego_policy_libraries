package iec_62443_control_results_test

import rego.v1

# The control_results contract of iec_62443.main.compliance_report (the document the AAC playbook reads): one row
# per control of total_controls (51 SRs of IEC 62443-3-3 and the four process modules), passes included, read
# from the predicates passing_srs and the part flags already count.

IDS := [
	"SR 1.1", "SR 1.2", "SR 1.3", "SR 1.4", "SR 1.5", "SR 1.6", "SR 1.7", "SR 1.8", "SR 1.9", "SR 1.10",
	"SR 1.11", "SR 1.12", "SR 1.13",
	"SR 2.1", "SR 2.2", "SR 2.3", "SR 2.4", "SR 2.5", "SR 2.6", "SR 2.7", "SR 2.8", "SR 2.9", "SR 2.10",
	"SR 2.11", "SR 2.12",
	"SR 3.1", "SR 3.2", "SR 3.3", "SR 3.4", "SR 3.5", "SR 3.6", "SR 3.7", "SR 3.8", "SR 3.9",
	"SR 4.1", "SR 4.2", "SR 4.3",
	"SR 5.1", "SR 5.2", "SR 5.3", "SR 5.4",
	"SR 6.1", "SR 6.2",
	"SR 7.1", "SR 7.2", "SR 7.3", "SR 7.4", "SR 7.5", "SR 7.6", "SR 7.7", "SR 7.8",
	"IEC 62443-2-1", "IEC 62443-2-3", "IEC 62443-2-4", "IEC 62443-3-2",
]

FAILING := {"fail", "evidence_missing", "not_attested"}

all_pass := data.iec_62443_evidence_rule_test.all_pass

# SR 1.1 fails on a system fact, the backups section is removed (SR 7.3 and the other backup requirements are
# evidence missing), and the Part 2-1 section is removed (evidence missing)
mixed := object.union(json.remove(all_pass, ["backups", "security_management"]), {"ics_systems": [
	object.union(all_pass.ics_systems[0], {"unique_identification": false}),
	all_pass.ics_systems[1],
]})

# the control a finding cites: "IEC 62443 SR x.y ..." (an enhancement belongs to its SR) or "IEC 62443-p-q ..."; FR
# level, parameter and FAIL-CLOSED findings cite no control
cited(vs) := {id |
	some v in vs
	is_string(v)
	ms := regex.find_all_string_submatch_n(`^IEC 62443(?: (SR [0-9]+\.[0-9]+)\b|(-[0-9]-[0-9])\b)`, v, 1)
	count(ms) == 1
	id := _cited_id(ms[0])
}

_cited_id(m) := m[1] if m[1] != ""

_cited_id(m) := concat("", ["IEC 62443", m[2]]) if m[2] != ""

_invariants(r) if {
	[c.id | some c in r.control_results] == IDS
	count({c.id | some c in r.control_results}) == count(IDS)
	count([c | some c in r.control_results; c.in_scope]) == r.total_controls
	count([c | some c in r.control_results; c.status in FAILING]) == r.failed_controls
	count([c | some c in r.control_results; c.status == "pass"]) == r.passed_controls
	sum([n | some n in r.control_result_counts]) == count(IDS)
	{c.id | some c in r.control_results; c.status in FAILING} == cited(r.violations)

	# a pass has no finding, every other row has at least one
	every c in [x | some x in r.control_results; x.status == "pass"] { c.findings == [] }
	every c in [x | some x in r.control_results; x.status != "pass"] { count(c.findings) > 0 }
}

test_ids_are_the_requirements_counted_by_total_controls if {
	r := data.iec_62443.main.compliance_report with input as {}
	r.total_controls == 55
	count(r.control_results) == 55
	{c.id | some c in r.control_results; startswith(c.id, "SR ")} == {sr |
		some fr in ["fr1", "fr2", "fr3", "fr4", "fr5", "fr6", "fr7"]
		some sr, _ in data.iec_62443[fr].sr_findings
	} with input as {}
}

test_rows_carry_the_contract_fields_only if {
	r := data.iec_62443.main.compliance_report with input as mixed
	every c in r.control_results {
		c.status in {"pass", "fail", "evidence_missing", "not_attested", "not_applicable"}
		c.basis == "evidence"
		c.in_scope == true
		c.profile == ["SL 1", "SL 2", "SL 3", "SL 4"]
		c.group in {"FR 1", "FR 2", "FR 3", "FR 4", "FR 5", "FR 6", "FR 7", "Part 2-1", "Part 2-3", "Part 2-4", "Part 3-2"}
		is_array(c.findings)
		every k in object.keys(c) { k in {"id", "group", "status", "basis", "in_scope", "profile", "findings"} }
	}
	object.keys(r.control_result_counts) == {"pass", "fail", "evidence_missing", "not_attested", "not_applicable"}
}

test_empty_input_every_control_is_evidence_missing if {
	r := data.iec_62443.main.compliance_report with input as {}
	_invariants(r)
	every c in r.control_results { c.status == "evidence_missing" }
}

test_no_input_document_passes_nothing if {
	r := data.iec_62443.main.compliance_report
	_invariants(r)
	every c in r.control_results { c.status == "evidence_missing" }
}

test_irrelevant_input_passes_nothing if {
	r := data.iec_62443.main.compliance_report with input as {"x": 1}
	_invariants(r)
	every c in r.control_results { c.status != "pass" }
}

test_all_pass_fixture_every_control_passes if {
	r := data.iec_62443.main.compliance_report with input as all_pass
	_invariants(r)
	r.control_result_counts.pass == 55
}

test_mixed_input_pass_fail_and_missing if {
	r := data.iec_62443.main.compliance_report with input as mixed
	_invariants(r)
	st := {c.id: c.status | some c in r.control_results}
	st["SR 1.1"] == "fail"
	st["SR 7.3"] == "evidence_missing"
	st["IEC 62443-2-1"] == "evidence_missing"
	st["SR 1.2"] == "pass"
	st["IEC 62443-3-2"] == "pass"
}
