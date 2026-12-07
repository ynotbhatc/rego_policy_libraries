package crosswalk.editorial_sap_test

import rego.v1

import data.crosswalk.correlation
import data.crosswalk.editorial
import data.crosswalk.framework_overlay
import data.sap_abap_baseline.registry

_bench := registry.benchmark

# Every assessable or not, each registry check with one status.
# Built per status rather than from a function argument: OPA 1.10.0 (the oldest supported release) rejects a
# comprehension whose value is an untyped function argument with a type "match error".
_all_by[status] := {id: status | some id, _ in registry.checks} if {
	some status in {"compliant", "violation"}
}

_all(status) := _all_by[status]

_rep(results) := {"benchmark": _bench, "results": results}

_report(inp) := r if {
	r := editorial.report with input as inp
}

# PWDPOL-A_a is a password-policy check (IA-5); SECUPD-A checks are SI-2.
_one_of(req) := [id | some id, c in registry.checks; c.requirement == req][0]

test_no_sap_report_is_no_evidence_and_no_controls if {
	r := _report({"reports": []})
	r.evidence_supplied == false
	r.control_status == {}
	r.lane == "editorial"
}

test_empty_input_is_no_evidence if {
	r := _report({})
	r.evidence_supplied == false
	r.control_status == {}
}

test_every_check_compliant_satisfies_every_mapped_control if {
	r := _report({"reports": [_rep(_all("compliant"))]})
	r.summary.controls_evaluated == 23
	r.summary.controls_satisfied == 23
	r.summary.controls_with_gaps == 0
}

test_one_violation_is_a_gap_on_its_controls_only if {
	id := _one_of("SECUPD-A")
	r := _report({"reports": [_rep(object.union(_all("compliant"), {id: "violation"}))]})
	r.control_status["SI-2"] == "gap"
	r.summary.controls_with_gaps == 1
	r.control_status["IA-5"] == "satisfied"
}

test_one_unassessed_check_keeps_the_control_from_satisfied if {
	id := _one_of("PWDPOL-A")
	r := _report({"reports": [_rep(object.union(_all("compliant"), {id: "not_assessable"}))]})
	r.control_status["IA-5"] == "not_reviewed"
}

test_out_of_profile_checks_make_no_row if {
	id := _one_of("SECUPD-A")
	r := _report({"reports": [_rep({id: "out_of_profile"})]})
	r.control_status == {}
	r.summary.out_of_profile_checks == 1
	r.evidence_supplied == true
}

test_unknown_status_is_a_gap if {
	id := _one_of("SECUPD-A")
	every bad in ["", "pass", null, 7, true] {
		r := _report({"reports": [_rep({id: bad})]})
		r.control_status == {"SI-2": "gap"}
	}
}

test_unknown_check_id_is_reported_and_reaches_no_control if {
	r := _report({"reports": [_rep({"NOT-A-CHECK": "compliant"})]})
	r.unknown_checks == {"NOT-A-CHECK"}
	r.control_status == {}
}

test_two_systems_one_failing_is_a_gap if {
	id := _one_of("SECUPD-A")
	r := _report({"reports": [_rep({id: "compliant"}), _rep({id: "violation"})]})
	r.control_status == {"SI-2": "gap"}
	r.systems_reported == 2
}

test_report_of_another_benchmark_is_not_read if {
	id := _one_of("SECUPD-A")
	r := _report({"reports": [{"benchmark": "something else", "results": {id: "violation"}}]})
	r.evidence_supplied == false
	r.control_status == {}
}

test_results_that_are_not_an_object_are_not_read if {
	every bad in [[], "x", null, 3] {
		r := _report({"reports": [{"benchmark": _bench, "results": bad}]})
		r.evidence_supplied == false
	}
}

# The lanes stay apart: a SAP report changes nothing in the publisher lane or the publisher overlay.
test_publisher_lane_does_not_read_the_sap_report if {
	inp := {"reports": [_rep(_all("violation"))]}
	cs := correlation.control_status with input as inp
	cs == {}
	cov := framework_overlay.coverage with input as inp
	every _, c in cov {
		c.controls_satisfied == 0
		count(c.gaps) == 0
	}
}

test_stig_results_in_the_same_input_do_not_enter_the_editorial_lane if {
	inp := {"reports": [{"rule_results": [{"rule": "RHEL-09-255010", "status": "Open"}]}]}
	r := _report(inp)
	r.control_status == {}
	count(correlation.control_status) > 0 with input as inp
}

# The shipped map: every Baseline requirement has a row, every row names a requirement that exists, and every
# control is one of the SP 800-53B High baseline's (a typo in a control id fails here).
test_shipped_map_covers_every_requirement if {
	spec := data.crosswalk.editorial_800_53.maps.sap_abap_baseline
	spec.status == "editorial"
	spec.benchmark == _bench
	reqs := {c.requirement | some _, c in registry.checks}
	object.keys(spec.by_requirement) == reqs
	count(reqs) == 21
	high := object.keys(data.crosswalk.framework_maps.maps.nist_800_53b_high.map)
	every _, ctls in spec.by_requirement {
		count(ctls) > 0
		every c in ctls {
			c in high
		}
	}
	count(editorial.unmapped_requirements) == 0
}

test_editorial_maps_are_not_in_the_publisher_framework_maps if {
	every _, m in data.crosswalk.framework_maps.maps {
		m.status != "editorial"
	}
	not data.crosswalk.stig_800_53.map["PWDPOL-A_a"]
}

test_framework_coverage_reads_the_editorial_lane if {
	r := _report({"reports": [_rep(_all("compliant"))]})
	r.framework_coverage.nist_800_53b_moderate.controls_satisfied > 0
	r0 := _report({"reports": []})
	every _, c in r0.framework_coverage {
		c.controls_satisfied == 0
	}
}

# End to end: the SAP module's own report on empty input is read, and nothing reads satisfied without facts.
test_real_sap_report_on_no_facts_satisfies_nothing if {
	rep := data.sap_abap_baseline.main.compliance_report with input as {}
	r := _report({"reports": [rep]})
	r.evidence_supplied == true
	r.summary.controls_satisfied == 0
}
