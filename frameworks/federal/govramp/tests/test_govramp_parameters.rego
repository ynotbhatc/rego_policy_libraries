package govramp.parameters_test

import data.govramp.main
import data.govramp.main_test._report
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
	count(parameters.values.low) == 75
	count(parameters.values.moderate) == 94
	count(parameters.values.high) == 99
	{lv: count(l) | some lv, l in parameters.lists} == {"low": 1, "moderate": 4, "high": 5}
	{lv: count(l) | some lv, l in parameters.statements} == {"low": 8, "moderate": 9, "high": 9}
	parameters.sources.moderate.file == "GovRAMP-Controls-Matrix_Mod_Rev5_V1.06.xlsx"
	parameters.sources.moderate.sha256 == "787c801f7dc593da33ece573cc8e9abf2179d98283f4592fa5bf85586e7eba49"
	every lv in ["low", "moderate", "high"] {
		every p in parameters.values[lv] {
			p.bound in {"max", "min"}
			is_number(p.value)
			p.value > 0
			p.unit in {"days", "hours", "seconds", "ms"}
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
		r.govramp_parameters.applied == (count(parameters.values[lv]) + count(parameters.lists[lv])) + count(parameters.statements[lv])
	}
}

# Every parameter of every level: the organisation's value at GovRAMP's value passes, one step weaker fails that
# control with a finding that names the fact and the publisher's bracket.
# Four tests per level, each a quarter of the level's parameters (index modulo 4), with the 800-53 module stood in for
# (every control passing): every parameter costs two reports, and with the real module that took minutes on OPA 1.10.0
# (main was red on that leg from #439 to #453). test_all_pass_fixtures_meet_every_parameter evaluates the real module.
# test_slices_cover_every_parameter holds the split to the full table.
_slices := 4

_slice(lv, k) := [p | some i, p in parameters.values[lv]; i % _slices == k]

_one_step_weaker_fails(lv, p) if {
	doc := _fixtures[lv]
	at_bound := _report(_set(doc, p.path, p.value))
	_row(at_bound, p.id).status == "pass"
	weaker := _report(_set(doc, p.path, _weaker_value(p)))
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

# --- parameters that are not one number (issue #443) -------------------------------------------------------------------

_fact(doc, fact, value) := object.union(object.remove(doc, ["govramp_parameters"]), {"govramp_parameters": object.union(object.remove(doc.govramp_parameters, [fact]), {fact: value})})

_no_fact(doc, fact) := object.union(object.remove(doc, ["govramp_parameters"]), {"govramp_parameters": object.remove(doc.govramp_parameters, [fact])})

# Each number passes at the publisher's value and fails one above it, at every level that has it.
test_each_statement_number_at_and_past_its_bound if {
	every lv, doc in _fixtures {
		every p in [x | some x in parameters.statements[lv]; x.kind == "max"] {
			_row(_report(_fact(doc, p.fact, p.value)), p.id).status == "pass"
			r := _report(_fact(doc, p.fact, p.value + 1))
			not r.compliant
			row := _row(r, p.id)
			row.status == "fail"
			concat(".", ["govramp_parameters", p.fact]) in row.govramp_parameters_applied
			some m in row.findings
			contains(m, sprintf("input.govramp_parameters.%s = %v is weaker", [p.fact, p.value + 1]))
			m in r.violations
		}
	}
}

test_each_attestation_true_passes_false_fails if {
	every lv, doc in _fixtures {
		every p in [x | some x in parameters.statements[lv]; x.kind == "attestation"] {
			_row(_report(_fact(doc, p.fact, true)), p.id).status == "pass"
			r := _report(_fact(doc, p.fact, false))
			not r.compliant
			_row(r, p.id).status == "fail"
		}
	}
}

# Missing or unreadable is a finding with its own status, never a pass.
test_each_statement_missing_or_mistyped_never_passes if {
	expected := {"max": "evidence_missing", "attestation": "not_attested"}
	doc := good_high_authorized
	every p in parameters.statements.high {
		missing := _report(_no_fact(doc, p.fact))
		not missing.compliant
		_row(missing, p.id).status == expected[p.kind]
		every bad in [null, "true", "7", [], {}] {
			r := _report(_fact(doc, p.fact, bad))
			not r.compliant
			_row(r, p.id).status == expected[p.kind]
		}
	}
	every bad in [0, -1, true] {
		_row(_report(_fact(doc, "full_backup_frequency_days", bad)), "CP-9").status == "evidence_missing"
	}
}

test_the_whole_section_missing_or_mistyped_never_passes if {
	every bad in [null, "all", [], true] {
		r := _report(object.union(object.remove(good_moderate_authorized, ["govramp_parameters"]), {"govramp_parameters": bad}))
		not r.compliant
		{"AU-11", "CA-6", "CA-7", "CP-9", "IR-2", "RA-5", "SC-10"} == {id | some id in r.failed_control_ids}
	}
	none := _report(object.remove(good_moderate_authorized, ["govramp_parameters"]))
	{"AU-11", "CA-6", "CA-7", "CP-9", "IR-2", "RA-5", "SC-10"} == {id | some id in none.failed_control_ids}
}

# A list one item short fails and names the item; a longer one passes.
test_each_list_must_hold_every_item if {
	every lv, doc in _fixtures {
		every p in [x | some x in parameters.lists[lv]; count(x.items) > 1] {
			_row(_report(_set(doc, p.path, array.concat(p.items, ["another"]))), p.id).status == "pass"
			every item in p.items {
				r := _report(_set(doc, p.path, [x | some x in p.items; x != item]))
				not r.compliant
				row := _row(r, p.id)
				row.status == "fail"
				some m in row.findings
				contains(m, sprintf("does not include %s, which", [item]))
			}
		}
	}
}

test_cp_2_3_must_resume_all_functions if {
	path := ["cp_controls", "contingency_plan", "resumption", "odp", "function_scope"]
	_row(_report(_set(good_moderate_authorized, path, "essential")), "CP-2(3)").status == "fail"
	_row(_report(_set(good_moderate_authorized, path, "all")), "CP-2(3)").status == "pass"
}

# The real 800-53 module: a list that is not a list, or the wrong word, is that module's finding.
test_real_bad_list_values_do_not_pass if {
	r := main.compliance_report with input as json.patch(good_moderate_authorized, [
		{"op": "replace", "path": "/ia_controls/user_id_auth/separate_device/odp/access_types", "value": {"local": true}},
		{"op": "replace", "path": "/cp_controls/contingency_plan/resumption/odp/function_scope", "value": null},
	])
	{"IA-2(6)", "CP-2(3)"} == {id | some id in r.failed_control_ids}
}

# What is not compared is shown, and only for controls of the scope.
test_not_applied_is_reported if {
	r := _report(good_moderate_authorized)
	"AC-22" in r.govramp_parameters.not_applied
	not "AU-11" in r.govramp_parameters.not_applied
	ids := {x.id | some x in r.control_results}
	every id in r.govramp_parameters.not_applied {
		id in ids
		not id in r.govramp_parameters.controls
	}
}

# Any one table missing is the same as no table.
test_partial_parameter_table_fails_closed if {
	every name in ["lists", "statements"] {
		partial := object.remove(parameters, [name])
		r := main.compliance_report with input as good_moderate_authorized with data.govramp.parameters as partial
		not r.compliant
		r.parameters_loaded == false
	}
}
