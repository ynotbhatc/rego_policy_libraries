# Batch F: uniform control counts (passed_controls, failed_controls, total_controls) in compliance_report.
package report_counts_f_test

import rego.v1

_r171a := data.nist.sp800_171a.main.compliance_report
_r171a_r2 := data.nist.sp800_171a_r2.main.compliance_report
_r172 := data.nist.sp800_172.main.compliance_report
_r39 := data.nist.sp800_39.main.compliance_report
_rpf := data.nist_privacy_framework.main.compliance_report
_rowasp := data.owasp_top10.main.compliance_report

_ids(t) := sort([id | some id, _ in t])

# an attestation map true for every id except the first two
_part(t) := {id: true | some id in array.slice(_ids(t), 2, count(t))}

_all(t) := {id: true | some id, _ in t}

# ---- SP 800-171A Rev 3
test_171a_partial if {
	t := data.nist.sp800_171a.main.determinations
	r := _r171a with input as {"nist_sp_800_171a": {"determinations": _part(t)}}
	r.total_controls == count(t)
	r.failed_controls == 2
	r.passed_controls == count(t) - 2
	r.compliant == false
}

test_171a_all_true if {
	t := data.nist.sp800_171a.main.determinations
	r := _r171a with input as {"nist_sp_800_171a": {"determinations": _all(t)}}
	r.failed_controls == 0
	r.passed_controls == r.total_controls
	r.compliant == true
}

test_171a_empty if {
	r := _r171a with input as {}
	r.passed_controls == 0
	r.failed_controls == r.total_controls
	r.compliant == false
}

# ---- SP 800-171A Rev 2
test_171a_r2_partial if {
	t := data.nist.sp800_171a_r2.main.determinations
	r := _r171a_r2 with input as {"nist_sp_800_171a_r2": {"determinations": _part(t)}}
	r.failed_controls == 2
	r.passed_controls == count(t) - 2
	r.total_controls == count(t)
}

test_171a_r2_all_true if {
	t := data.nist.sp800_171a_r2.main.determinations
	r := _r171a_r2 with input as {"nist_sp_800_171a_r2": {"determinations": _all(t)}}
	r.failed_controls == 0
	r.passed_controls == r.total_controls
	r.compliant == true
}

test_171a_r2_empty if {
	r := _r171a_r2 with input as {}
	r.passed_controls == 0
	r.failed_controls == r.total_controls
	r.compliant == false
}

# ---- SP 800-172: a statement passes only when attested and all its determinations are true
_172_stmts := data.nist.sp800_172.main.statements

_172_full := {"nist_sp_800_172": {
	"requirements": _all(_172_stmts),
	"determinations": {d: true | some d, _ in data.nist.sp800_172.main.determination_text},
}}

test_172_all_true if {
	r := _r172 with input as _172_full
	r.total_controls == 137
	r.failed_controls == 0
	r.passed_controls == 137
	r.compliant == true
}

test_172_one_attestation_removed if {
	id := _ids(_172_stmts)[0]
	inp := {"nist_sp_800_172": {
		"requirements": object.remove(_all(_172_stmts), [id]),
		"determinations": _172_full.nist_sp_800_172.determinations,
	}}
	r := _r172 with input as inp
	r.failed_controls == 1
	r.passed_controls == 136
}

test_172_attested_without_determinations if {
	r := _r172 with input as {"nist_sp_800_172": {"requirements": _all(_172_stmts)}}
	r.passed_controls == 0
	r.failed_controls == r.total_controls
}

test_172_empty if {
	r := _r172 with input as {}
	r.passed_controls == 0
	r.failed_controls == r.total_controls
	r.compliant == false
}

# ---- SP 800-39
test_39_partial if {
	t := data.nist.sp800_39.main.tasks
	r := _r39 with input as {"nist_sp_800_39": {"tasks": _part(t)}}
	r.total_controls == 12
	r.failed_controls == 2
	r.passed_controls == 10
}

test_39_all_true if {
	r := _r39 with input as {"nist_sp_800_39": {"tasks": _all(data.nist.sp800_39.main.tasks)}}
	r.failed_controls == 0
	r.passed_controls == 12
	r.compliant == true
}

test_39_empty if {
	r := _r39 with input as {}
	r.passed_controls == 0
	r.failed_controls == 12
	r.compliant == false
}

test_39_non_true_value_is_not_passed if {
	inp := {"nist_sp_800_39": {"tasks": object.union(_all(data.nist.sp800_39.main.tasks), {"1-1": "true", "1-2": null})}}
	r := _r39 with input as inp
	r.passed_controls == 10
	r.failed_controls == 2
}

# ---- NIST Privacy Framework
test_pf_partial if {
	t := data.nist_privacy_framework.main.subcategories
	r := _rpf with input as {"nist_privacy_framework": {"subcategories": _part(t)}}
	r.total_controls == count(t)
	r.failed_controls == 2
	r.passed_controls == count(t) - 2
}

test_pf_all_true if {
	t := data.nist_privacy_framework.main.subcategories
	r := _rpf with input as {"nist_privacy_framework": {"subcategories": _all(t)}}
	r.failed_controls == 0
	r.passed_controls == r.total_controls
	r.compliant == true
}

test_pf_empty if {
	r := _rpf with input as {}
	r.passed_controls == 0
	r.failed_controls == r.total_controls
	r.compliant == false
}

# ---- OWASP Top 10
test_owasp_partial if {
	t := data.owasp_top10.main.categories
	r := _rowasp with input as {"owasp_top10": {"categories": _part(t)}}
	r.total_controls == 10
	r.failed_controls == 2
	r.passed_controls == 8
}

test_owasp_all_true if {
	r := _rowasp with input as {"owasp_top10": {"categories": _all(data.owasp_top10.main.categories)}}
	r.failed_controls == 0
	r.passed_controls == 10
	r.compliant == true
}

test_owasp_empty if {
	r := _rowasp with input as {}
	r.passed_controls == 0
	r.failed_controls == 10
	r.compliant == false
}
