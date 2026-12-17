package govramp.parameters_test

import data.govramp.main
import data.govramp.main_test.good_high_authorized
import data.govramp.main_test.good_low_ready
import data.govramp.main_test.good_moderate_authorized
import data.govramp.parameters
import rego.v1

# GovRAMP-defined parameter values (audit 2026-12-14, L5): until 2026-12 a control passed on the organisation's own
# parameter value, whatever GovRAMP's Controls Matrix sets. The values are the publisher's, generated into
# govramp_parameters.rego from the three matrices; these tests hold the module to every one of them.

_fixtures := {"low": object.union(good_low_ready, {"verification_status": "authorized", "verification": {"third_party_assessment_completed": true, "sponsoring_body_approved": true, "status_valid_days_remaining": 200}}), "moderate": good_moderate_authorized, "high": good_high_authorized}

_pointer(path) := concat("", ["/", concat("/", path)])

_set(doc, path, value) := json.patch(doc, [{"op": "replace", "path": _pointer(path), "value": value}])

_weaker_value(p) := p.value + 1 if p.bound == "max"

_weaker_value(p) := p.value - 1 if p.bound == "min"

_row(report, id) := [r | some r in report.control_results; r.id == id][0]

test_table_sizes_and_sources if {
	count(parameters.values.low) == 42
	count(parameters.values.moderate) == 60
	count(parameters.values.high) == 60
	parameters.sources.moderate.file == "GovRAMP-Controls-Matrix_Mod_Rev5_V1.06.xlsx"
	parameters.sources.moderate.sha256 == "787c801f7dc593da33ece573cc8e9abf2179d98283f4592fa5bf85586e7eba49"
	every lv in ["low", "moderate", "high"] {
		every p in parameters.values[lv] {
			p.bound in {"max", "min"}
			is_number(p.value)
			p.value > 0
			p.unit in {"days", "hours", "seconds"}
			count(p.text) > 0
		}
	}
}

# The publisher's brackets, spot-checked against the workbook text.
test_published_values if {
	some a in parameters.values.moderate
	a.id == "AC-11"
	a.text == "fifteen (15) minutes"
	a.value == 900
	a.unit == "seconds"
	some b in parameters.values.high
	b.id == "PS-4"
	b.text == "four (4) hours"
	b.value == 4
	some c in parameters.values.low
	c.id == "CA-5"
	c.text == "at least monthly"
	c.value == 31
	some d in parameters.values.moderate
	d.id == "PE-8"
	d.bound == "min"
	d.text == "for a minimum of one (1) year"
	d.value == 365
}

test_all_pass_fixtures_meet_every_parameter if {
	every lv, doc in _fixtures {
		r := main.compliance_report with input as doc
		r.compliant
		r.parameters_loaded
		r.govramp_parameters.applied == count(parameters.values[lv])
	}
}

# Every parameter of every level: the organisation's value at GovRAMP's value passes, one step weaker fails that
# control with a finding that names the fact and the publisher's bracket.
# Four tests per level, each a quarter of the level's parameters (index modulo 4): every parameter costs two whole
# reports, and `opa test` on OPA 1.10.0 runs a report several times slower than `opa eval` does, so one test per
# level took minutes there (main was red on the 1.10.0 leg from #439 to #453). test_slices_cover_every_parameter
# holds the split to the full table.
_slices := 4

_slice(lv, k) := [p | some i, p in parameters.values[lv]; i % _slices == k]

_one_step_weaker_fails(lv, p) if {
	doc := _fixtures[lv]
	at_bound := main.compliance_report with input as _set(doc, p.path, p.value)
	_row(at_bound, p.id).status == "pass"
	weaker := main.compliance_report with input as _set(doc, p.path, _weaker_value(p))
	not weaker.compliant
	row := _row(weaker, p.id)
	row.status == "fail"
	concat(".", p.path) in row.govramp_parameters_applied
	some m in row.findings
	startswith(m, sprintf("GovRAMP %s: the organization-defined value input.%s", [p.id, concat(".", p.path)]))
	contains(m, sprintf("[%s]", [p.text]))
	m in weaker.violations
}

_slice_fails_one_step_weaker(lv, k) if {
	count(_slice(lv, k)) > 0
	every p in _slice(lv, k) {
		_one_step_weaker_fails(lv, p)
	}
}

test_slices_cover_every_parameter if {
	every lv in ["low", "moderate", "high"] {
		sum([count(_slice(lv, k)) | some k in numbers.range(0, _slices - 1)]) == count(parameters.values[lv])
	}
}

test_each_low_parameter_one_step_weaker_fails_its_control_slice_0 if _slice_fails_one_step_weaker("low", 0)

test_each_low_parameter_one_step_weaker_fails_its_control_slice_1 if _slice_fails_one_step_weaker("low", 1)

test_each_low_parameter_one_step_weaker_fails_its_control_slice_2 if _slice_fails_one_step_weaker("low", 2)

test_each_low_parameter_one_step_weaker_fails_its_control_slice_3 if _slice_fails_one_step_weaker("low", 3)

test_each_moderate_parameter_one_step_weaker_fails_its_control_slice_0 if _slice_fails_one_step_weaker("moderate", 0)

test_each_moderate_parameter_one_step_weaker_fails_its_control_slice_1 if _slice_fails_one_step_weaker("moderate", 1)

test_each_moderate_parameter_one_step_weaker_fails_its_control_slice_2 if _slice_fails_one_step_weaker("moderate", 2)

test_each_moderate_parameter_one_step_weaker_fails_its_control_slice_3 if _slice_fails_one_step_weaker("moderate", 3)

test_each_high_parameter_one_step_weaker_fails_its_control_slice_0 if _slice_fails_one_step_weaker("high", 0)

test_each_high_parameter_one_step_weaker_fails_its_control_slice_1 if _slice_fails_one_step_weaker("high", 1)

test_each_high_parameter_one_step_weaker_fails_its_control_slice_2 if _slice_fails_one_step_weaker("high", 2)

test_each_high_parameter_one_step_weaker_fails_its_control_slice_3 if _slice_fails_one_step_weaker("high", 3)

# Before the change this document was compliant: a 30-minute device lock with the organisation's own 30-minute
# parameter passes the 800-53 module's AC-11 check, and GovRAMP sets fifteen minutes.
test_ac11_thirty_minute_lock_fails_at_moderate if {
	doc := json.patch(good_moderate_authorized, [
		{"op": "replace", "path": "/ac_controls/session_lock/odp/inactivity_timeout", "value": 1800},
		{"op": "replace", "path": "/ac_controls/session_lock/inactivity_timeout", "value": 1800},
	])
	r := main.compliance_report with input as doc
	not r.compliant
	"AC-11" in r.failed_control_ids
	fine := main.compliance_report with input as json.patch(good_moderate_authorized, [
		{"op": "replace", "path": "/ac_controls/session_lock/odp/inactivity_timeout", "value": 900},
		{"op": "replace", "path": "/ac_controls/session_lock/inactivity_timeout", "value": 600},
	])
	fine.compliant
}

# A parameter value that is missing, null or not a number is not a pass: the 800-53 module reports the missing
# evidence, and no GovRAMP comparison is made on it.
test_bad_parameter_values_do_not_pass if {
	every bad in ["900", null, true, "fifteen minutes"] {
		r := main.compliance_report with input as _set(good_moderate_authorized, ["ac_controls", "session_lock", "odp", "inactivity_timeout"], bad)
		not r.compliant
		"AC-11" in r.failed_control_ids
	}
	dropped := json.remove(good_moderate_authorized, ["/ps_controls/termination/odp/disable_within_hours"])
	r2 := main.compliance_report with input as dropped
	not r2.compliant
	"PS-4" in r2.failed_control_ids
}

# A control the level does not select carries no GovRAMP parameter finding (AC-11 is not a Ready control at Low).
test_parameters_outside_the_scope_are_not_applied if {
	r := main.compliance_report with input as _set(good_low_ready, ["ac_controls", "session_lock", "odp", "inactivity_timeout"], 1800)
	not "AC-11" in {x.id | some x in r.control_results}
	every v in r.violations {
		not startswith(v, "GovRAMP AC-11: the organization-defined value")
	}
}

# Without the parameter table the result is not a pass.
test_parameter_table_not_loaded_fails_closed if {
	r := main.compliance_report with input as good_moderate_authorized with data.govramp.parameters as {}
	not r.compliant
	r.parameters_loaded == false
	some v in r.violations
	startswith(v, "FAIL-CLOSED: the GovRAMP parameter table")
}
