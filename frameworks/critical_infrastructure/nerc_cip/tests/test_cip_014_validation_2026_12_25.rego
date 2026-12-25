package nerc_cip.cip_014_validation_test

import rego.v1

import data.nerc_cip.cip_014 as c

# Validation 2026-12-25: a "no stations" flag with a 2005 assessment passed (#12); advisory checks gated compliance
# and CIP-014-3 R3 (notify the Transmission Operator within seven calendar days of R2) was not checked (#21).

now := time.parse_rfc3339_ns("2026-12-25T00:00:00Z")

assessment := {
	"performed": true,
	"documented": true,
	"methodology_documented": true,
	"methodology": {
		"power_flow_analysis": true,
		"contingency_analysis": true,
		"stability_impact_assessed": true,
		"cascading_potential_assessed": true,
	},
	"last_assessment_date": "2025-06-01T00:00:00Z",
	"third_party_verification": {
		"performed": true,
		"unaffiliated": true,
		"documented": true,
		"reviewer_qualifications_documented": true,
		"timely": true,
		"last_verification_date": "2025-07-01T00:00:00Z",
	},
	"control_center_notification": {"required": true, "transmission_operator_notified": true, "notification_date": "2025-07-05T00:00:00Z"},
}

plan := {
	"documented": true,
	"approved": true,
	"physical_security_enhancements_defined": true,
	"cip_senior_manager_approved": true,
	"physical_threat_assessment_conducted": true,
	"physical_security_enhancements": {"perimeter_controls": true, "access_controls": true, "monitoring_surveillance": true, "deterrence_measures": true},
	"threat_assessment": {"performed": true, "qualified_expert_conducted": true, "documented": true, "attack_vectors_assessed": true},
	"development_date": "2025-08-01T00:00:00Z",
	"implementation_completed": true,
	"implementation_date": "2026-03-01T00:00:00Z",
	"initial_completion_date": "2025-08-01T00:00:00Z",
	"third_party_review": {"performed": true, "unaffiliated": true, "relevant_expertise": true, "documented": true, "date": "2025-09-01T00:00:00Z"},
}

with_stations := {
	"transmission_risk_assessment": assessment,
	"applicable_transmission_stations": [{"station_id": "T1", "station_name": "North", "risk_assessment_reference": "RA-1", "impact_level": "high"}],
	"station_security_plans": {"T1": plan},
}

no_stations := {
	"transmission_risk_assessment": object.union(
		object.remove(assessment, ["control_center_notification"]),
		{"no_applicable_stations_documented": true},
	),
	"applicable_transmission_stations": [],
}

ok(i) if c.compliant with input as i with time.now_ns as now

test_stations_all_pass_is_compliant_without_advisory_facts if {
	ok(with_stations)
	r := c.compliance_report with input as with_stations with time.now_ns as now
	r.failed_controls == 0
	r.reassessment_cycle_months == 30
	count(r.advisory_findings) > 0 # plan review and topology facts absent: advisory only
}

test_no_stations_with_current_verified_assessment_is_compliant if {
	ok(no_stations)
	r := c.compliance_report with input as no_stations with time.now_ns as now
	r.reassessment_cycle_months == 60
	r.failed_controls == 0
}

test_no_stations_flag_alone_is_not_compliant if {
	i := {"applicable_transmission_stations": [], "transmission_risk_assessment": {"no_applicable_stations_documented": true, "last_assessment_date": "2005-01-01T00:00:00Z"}, "transmission_topology_changes": []}
	not ok(i)
	reqs := {v.requirement | some v in c.violations with input as i with time.now_ns as now}
	{"R1", "R1.1", "R2"} - reqs == set()
}

test_no_stations_uses_60_month_cycle if {
	# 40 months old: within 60, outside 30
	i := json.patch(no_stations, [
		{"op": "replace", "path": "/transmission_risk_assessment/last_assessment_date", "value": "2023-08-25T00:00:00Z"},
		{"op": "replace", "path": "/transmission_risk_assessment/third_party_verification/last_verification_date", "value": "2023-09-25T00:00:00Z"},
	])
	ok(i)
	j := json.patch(with_stations, [
		{"op": "replace", "path": "/transmission_risk_assessment/last_assessment_date", "value": "2023-08-25T00:00:00Z"},
		{"op": "replace", "path": "/transmission_risk_assessment/third_party_verification/last_verification_date", "value": "2023-09-25T00:00:00Z"},
	])
	not ok(j)

	# 61 months old fails even with no stations
	k := json.patch(no_stations, [{"op": "replace", "path": "/transmission_risk_assessment/last_assessment_date", "value": "2021-11-20T00:00:00Z"}])
	not ok(k)
}

test_no_stations_needs_unaffiliated_verification if {
	i := json.patch(no_stations, [{"op": "replace", "path": "/transmission_risk_assessment/third_party_verification/unaffiliated", "value": false}])
	not ok(i)
}

test_advisory_checks_do_not_decide_compliance if {
	i := object.union(with_stations, {"transmission_topology_changes": [{"assessment_triggered": false, "security_plan_impact_assessed": false}]})
	not c.assessment_updated_after_changes with input as i with time.now_ns as now
	not c.plan_updated_after_topology_changes with input as i with time.now_ns as now
	not c.rc_notified_of_verification with input as i with time.now_ns as now
	ok(i)
	r := c.compliance_report with input as i with time.now_ns as now
	r.requirements.R5_advisory_updated_after_changes == false
	r.failed_controls == 0
}

test_r3_notice_within_seven_days if {
	late := json.patch(with_stations, [{"op": "replace", "path": "/transmission_risk_assessment/control_center_notification/notification_date", "value": "2025-07-09T00:00:00Z"}])
	not ok(late)
	"R3" in {v.requirement | some v in c.violations with input as late with time.now_ns as now}

	early := json.patch(with_stations, [{"op": "replace", "path": "/transmission_risk_assessment/control_center_notification/notification_date", "value": "2025-06-20T00:00:00Z"}])
	not ok(early)

	not_sent := json.patch(with_stations, [{"op": "replace", "path": "/transmission_risk_assessment/control_center_notification/transmission_operator_notified", "value": false}])
	not ok(not_sent)

	not_required := json.patch(with_stations, [{"op": "replace", "path": "/transmission_risk_assessment/control_center_notification", "value": {"required": false}}])
	ok(not_required)
}

test_r3_required_must_be_stated if {
	every v in [null, "false", "<absent>"] {
		i := json.patch(with_stations, [_patch_required(v)])
		not ok(i)
	}
}

_patch_required(v) := {"op": "remove", "path": "/transmission_risk_assessment/control_center_notification/required"} if v == "<absent>"

else := {"op": "replace", "path": "/transmission_risk_assessment/control_center_notification/required", "value": v}

# The section honours the declared not-applicable facts, as nerc_cip_main does (validation 2026-12-25).
test_declared_not_a_transmission_owner_is_not_applicable if {
	na := {"transmission_risk_assessment": {"registered_transmission_owner": false, "notified_transmission_operator": false}}
	r := c.compliance_report with input as na with time.now_ns as now
	r.compliant == true
	r.applicable == false
	count(r.violations) == 0
	r.not_applicable_controls == r.total_controls
	r.failed_controls == 0
	every doc in [
		{"transmission_risk_assessment": {"registered_transmission_owner": false}},
		{"transmission_risk_assessment": {"registered_transmission_owner": false, "notified_transmission_operator": "false"}},
		{"transmission_risk_assessment": {"registered_transmission_owner": null, "notified_transmission_operator": false}},
	] {
		r2 := c.compliance_report with input as doc with time.now_ns as now
		r2.compliant == false
		r2.applicable == true
		r2.not_applicable_controls == 0
	}
	data.nerc_cip_main.report.standards["CIP-014"].status == "not_applicable" with input as na
}
