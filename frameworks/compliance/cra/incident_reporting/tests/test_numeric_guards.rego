package cra.incident_reporting_numeric_guards_test

import rego.v1

# "1" sorts above every number and null below: a non-number clock is evidence missing, not a timing verdict.
test_non_number_hours_since_aware_is_evidence_missing if {
	every v in ["1", null, "x"] {
		msgs := data.cra.incident_reporting.violation with input as {"incident_reporting": {
			"actively_exploited_vuln_known": true,
			"hours_since_aware_of_vuln": v,
		}}
		some m in msgs
		startswith(m, "CRA Art.14(2)(a): evidence missing")
		not "CRA Art.14(2)(a): no early warning submitted to the CSIRT coordinator and ENISA within 24h of awareness (current: 1h)" in msgs
	}
}

test_numeric_hours_since_aware_still_late if {
	msgs := data.cra.incident_reporting.violation with input as {"incident_reporting": {
		"actively_exploited_vuln_known": true,
		"hours_since_aware_of_vuln": 30,
	}}
	some m in msgs
	startswith(m, "CRA Art.14(2)(a): no early warning submitted to the CSIRT coordinator and ENISA within 24h of awareness (current: 30h)")
}

# Art.14(4)(c): the final incident report is due "within one month after the submission of the incident
# notification". One month is 28 to 31 days; until 2026-12-16 the limit was 30 days, so a report 29 or 30 days
# after a February notification passed. With incident_notification_date the month is counted exactly; without
# it the limit is 28 days.
_incident(days, extra) := {"incident_reporting": object.union(
	{
		"actively_exploited_vuln_known": false, "users_impacted": false, "severe_incident_occurred": true,
		"hours_since_aware_of_incident": 100, "incident_early_warning_sent": true, "incident_notification_sent": true,
		"days_since_incident_notification": days, "incident_final_report_sent": false,
	},
	extra,
)}

_late(v) := {m | some m in v; startswith(m, "CRA Art.14(4)(c): final incident report not submitted within 1 month")}

test_final_report_29_days_after_a_february_notification_is_late if {
	v := data.cra.incident_reporting.violation with input as _incident(29, {"incident_notification_date": "2027-02-10"})
	count(_late(v)) == 1
}

test_final_report_28_days_after_a_february_notification_is_in_time if {
	v := data.cra.incident_reporting.violation with input as _incident(28, {"incident_notification_date": "2027-02-10"})
	count(_late(v)) == 0
}

test_final_report_31_days_after_a_january_notification_is_in_time if {
	v := data.cra.incident_reporting.violation with input as _incident(31, {"incident_notification_date": "2027-01-15"})
	count(_late(v)) == 0
	w := data.cra.incident_reporting.violation with input as _incident(32, {"incident_notification_date": "2027-01-15"})
	count(_late(w)) == 1
}

# 31 January has no same day in February: the month ends on the last day of February, 28 days later.
test_final_report_month_end_is_clipped if {
	v := data.cra.incident_reporting.violation with input as _incident(29, {"incident_notification_date": "2027-01-31"})
	count(_late(v)) == 1
	w := data.cra.incident_reporting.violation with input as _incident(28, {"incident_notification_date": "2027-01-31"})
	count(_late(w)) == 0
}

test_final_report_without_a_date_uses_the_shortest_month if {
	v := data.cra.incident_reporting.violation with input as _incident(29, {})
	count(_late(v)) == 1
	w := data.cra.incident_reporting.violation with input as _incident(28, {})
	count(_late(w)) == 0
}

test_final_report_bad_notification_date_is_reported_and_uses_28_days if {
	every bad in [null, 20270115, "15/01/2027", "2027-13-40", ""] {
		v := data.cra.incident_reporting.violation with input as _incident(29, {"incident_notification_date": bad})
		count(_late(v)) == 1
		"CRA Art.14(4)(c): evidence invalid: incident_reporting.incident_notification_date is not a YYYY-MM-DD date; the one-month limit is taken as 28 days" in v
	}
}

# Owner decision 2026-12-16: the three readiness checks (coordinator identified in advance, documented process,
# annual exercise) have no provision in Article 14 behind them; they were violations and are good practice now.
test_readiness_checks_are_good_practice if {
	r := data.cra.incident_reporting.compliance_report with input as {"incident_reporting": {
		"actively_exploited_vuln_known": false, "users_impacted": false, "severe_incident_occurred": false,
		"csirt_coordinator_identified": false, "process_documented": false, "process_tested_annually": false,
	}}
	r.compliant == true
	r.violation_count == 0
	r.good_practice_count == 3
	r.good_practice_met == false
	r.controls_evaluated == 9
	r.good_practice_evaluated == 3
	every g in r.good_practice {
		startswith(g, "Good practice (not a requirement of the regulation): ")
		not contains(g, "Art.")
	}
}

test_readiness_followed_is_good_practice_met if {
	r := data.cra.incident_reporting.compliance_report with input as {"incident_reporting": {
		"actively_exploited_vuln_known": false, "users_impacted": false, "severe_incident_occurred": false,
		"csirt_coordinator_identified": true, "process_documented": true, "process_tested_annually": true,
	}}
	r.good_practice_met == true
}
