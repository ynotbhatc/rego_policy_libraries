package cra.incident_reporting_conditions_test

# The facts that switch an Art. 14 obligation on or off (issue #301, section scan of 2026-11-28).
# The module used to take their paths from a table and read them in one loop, which hid the paths from
# scripts/input_refs.py: the scan read "any input path", so the bad-input check tried the facts of sibling
# modules against this one. Each path is now written where it is read. Behaviour is unchanged; these tests pin
# the four findings, word for word.

import rego.v1

ir := data.cra.incident_reporting

_not_determined(v) := {m | some m in v; contains(m, "applicability not determined")}

test_conditions_missing_on_empty_section if {
	v := ir.violation with input as {"incident_reporting": {}}
	_not_determined(v) == {
		"CRA Art.14(1): applicability not determined — evidence missing: incident_reporting.actively_exploited_vuln_known not collected",
		"CRA Art.14(3): applicability not determined — evidence missing: incident_reporting.severe_incident_occurred not collected",
		"CRA Art.14(8): applicability not determined — evidence missing: incident_reporting.users_impacted not collected",
	}
}

test_conditions_missing_with_no_input_document if {
	count(_not_determined(ir.violation)) == 3
	ir.compliance_report.compliant == false
}

test_conditions_not_boolean_are_invalid if {
	every bad in ["true", "false", "no", 1] {
		v := ir.violation with input as {"incident_reporting": {"actively_exploited_vuln_known": bad, "severe_incident_occurred": bad, "users_impacted": bad}}
		_not_determined(v) == {
			sprintf("CRA Art.14(1): applicability not determined — evidence invalid: incident_reporting.actively_exploited_vuln_known is not a boolean (got %s)", [type_name(bad)]),
			sprintf("CRA Art.14(3): applicability not determined — evidence invalid: incident_reporting.severe_incident_occurred is not a boolean (got %s)", [type_name(bad)]),
			sprintf("CRA Art.14(8): applicability not determined — evidence invalid: incident_reporting.users_impacted is not a boolean (got %s)", [type_name(bad)]),
		}
	}
}

test_conditions_null_reads_as_missing if {
	v := ir.violation with input as {"incident_reporting": {"actively_exploited_vuln_known": null, "severe_incident_occurred": false, "users_impacted": false}}
	_not_determined(v) == {"CRA Art.14(1): applicability not determined — evidence missing: incident_reporting.actively_exploited_vuln_known not collected"}
}

# corrective_measure_available is asked only once an actively exploited vulnerability is known.
test_corrective_measure_condition_only_when_vuln_known if {
	off := ir.violation with input as {"incident_reporting": {"actively_exploited_vuln_known": false, "severe_incident_occurred": false, "users_impacted": false}}
	count(_not_determined(off)) == 0
	on := ir.violation with input as {"incident_reporting": {"actively_exploited_vuln_known": true, "severe_incident_occurred": false, "users_impacted": false}}
	_not_determined(on) == {"CRA Art.14(2)(c): applicability not determined — evidence missing: incident_reporting.corrective_measure_available not collected"}
	text := ir.violation with input as {"incident_reporting": {"actively_exploited_vuln_known": true, "corrective_measure_available": "false", "severe_incident_occurred": false, "users_impacted": false}}
	_not_determined(text) == {"CRA Art.14(2)(c): applicability not determined — evidence invalid: incident_reporting.corrective_measure_available is not a boolean (got string)"}
	stated := ir.violation with input as {"incident_reporting": {"actively_exploited_vuln_known": true, "corrective_measure_available": false, "severe_incident_occurred": false, "users_impacted": false}}
	count(_not_determined(stated)) == 0
}

# Validation 2026-12-25: a report that was sent after its deadline is a finding; one sent in time is not.
_late_ew(extra) := {"incident_reporting": object.union(
	{
		"actively_exploited_vuln_known": true,
		"hours_since_aware_of_vuln": 200,
		"early_warning_sent": true,
	},
	extra,
)}

test_early_warning_sent_late_is_a_finding if {
	v := data.cra.incident_reporting.violation with input as _late_ew({"early_warning_hours_after_awareness": 30})
	some m in v
	startswith(m, "CRA Art.14(2)(a): early warning not shown to be submitted within 24h")
	contains(m, "submitted 30 after its trigger")
}

test_early_warning_sent_in_time_is_not_a_finding if {
	v := data.cra.incident_reporting.violation with input as _late_ew({"early_warning_hours_after_awareness": 23})
	every m in v {
		not startswith(m, "CRA Art.14(2)(a)")
	}
}

test_early_warning_sent_without_a_time_is_a_finding if {
	v := data.cra.incident_reporting.violation with input as _late_ew({})
	some m in v
	startswith(m, "CRA Art.14(2)(a): early warning not shown")
	contains(m, "evidence missing: incident_reporting.early_warning_hours_after_awareness")
}

test_early_warning_time_not_needed_inside_the_window if {
	inp := {"incident_reporting": {"actively_exploited_vuln_known": true, "hours_since_aware_of_vuln": 10, "early_warning_sent": true}}
	v := data.cra.incident_reporting.violation with input as inp
	every m in v {
		not startswith(m, "CRA Art.14(2)(a)")
	}
}

test_incident_final_report_late_is_a_finding if {
	inp := {"incident_reporting": {
		"severe_incident_occurred": true,
		"incident_notification_sent": true,
		"incident_final_report_sent": true,
		"days_since_incident_notification": 60,
		"incident_final_report_days_after_notification": 45,
	}}
	v := data.cra.incident_reporting.violation with input as inp
	some m in v
	startswith(m, "CRA Art.14(4)(c): final incident report not shown")
}
