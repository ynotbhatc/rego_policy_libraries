package nerc_cip.cip_008_parts_test

import rego.v1

import data.nerc_cip.cip_008 as c

# Audit 2026-11-28 (M5). One input that meets every CIP-008-6 requirement part the module
# evaluates, and, per part, inputs that break only that fact. The parity tests matched a
# sentence on empty input and could not see whether a part passes or fails on a given fact.

now := time.parse_rfc3339_ns("2026-11-29T12:00:00Z")

ns_per_day := 86400000000000

ns_per_hour := 3600000000000

rep(doc) := r if {
	r := c.report with input as doc with time.now_ns as now
}

determination_ns := time.parse_rfc3339_ns("2026-08-01T10:00:00Z")

incident_ns := time.parse_rfc3339_ns("2026-08-01T00:00:00Z")

all_pass := {
	"incident_response_plan": {
		"documented": true,
		"approved": true,
		"last_review_date": "2026-05-01T00:00:00Z",
		"roles_and_responsibilities": {
			"defined": true,
			"primary_lead": {"designated": true},
			"backup_lead": {"designated": true},
			"contact_list_current": true,
		},
		"processes": {
			"incident_classification_criteria": true,
			"identification_procedures": true,
			"containment_procedures": true,
			"eradication_procedures": true,
			"recovery_procedures": true,
			"post_incident_review": true,
		},
		"reporting": {
			"nerc_notification_process": true,
			"e_isac_notification": true,
			"reporting_timeframe_defined": true,
			"reportable_incident_criteria_defined": true,
		},
		"classification": {
			"reportable_criteria_defined": true,
			"compromised_or_disrupted_operations": {"defined": true},
			"attempted_compromise": {"defined": true},
		},
	},
	"incident_response_testing": {
		"last_test_date": "2026-05-01T00:00:00Z",
		"test_documented": true,
		"test_type": "exercise",
		"participants_documented": true,
		"lessons_learned_captured": true,
		"lessons_learned": {"reviewed": true, "plan_updated_if_needed": true},
	},
	"incident_response_team": [{
		"member_id": "m1",
		"plan_communicated": true,
		"training": {"completed": true, "completion_date": "2026-03-01T00:00:00Z"},
	}],
	"incident_identification": {"criteria_documented": true, "decision_process_documented": true},
	"reportable_cyber_incidents": [{
		"incident_id": "I1",
		"incident_date": "2026-08-01T00:00:00Z",
		"plan_review_triggered": true,
		"plan_review_completion_date": "2026-09-15T00:00:00Z",
		"reportable_determination_time": "2026-08-01T10:00:00Z",
		"nerc_notification": {"sent": true, "sent_time": "2026-08-01T10:30:00Z"},
	}],
}

# JSON-patch one leaf; "remove" when value is the marker "<absent>"
set_leaf(doc, path, value) := json.patch(doc, [{"op": "remove", "path": path}]) if value == "<absent>"

else := json.patch(doc, [{"op": "replace", "path": path, "value": value}])

parts(r) := r.requirements

failed_parts(r) := {k | some k, v in parts(r); v != true}

labels(r) := {v.requirement | some v in r.violations}

label := {
	"R1_plan_documented": "R1",
	"R1_2_nerc_reporting_process": "R1.2",
	"R1_2_classification_process": "R1.2",
	"R1_2_reportable_identification": "R1.2",
	"R1_3_roles_defined": "R1.3",
	"R1_4_handling_processes": "R1.4",
	"R1_supporting_team_trained": "R1",
	"R2_1_testing_performed": "R2.1",
	"R2_1_test_documented": "R2.1",
	"R3_1_post_incident_updates": "R3.1",
	"R3_1_plan_communicated": "R3.1",
	"R3_1_lessons_learned": "R3.1",
	"R3_supporting_plan_current": "R3",
	"R4_2_nerc_notification_timely": "R4.2",
}

irp := "/incident_response_plan"

bool_facts := {
	"R1_plan_documented": ["/incident_response_plan/documented", "/incident_response_plan/approved"],
	"R1_2_nerc_reporting_process": [
		"/incident_response_plan/reporting/nerc_notification_process",
		"/incident_response_plan/reporting/e_isac_notification",
		"/incident_response_plan/reporting/reporting_timeframe_defined",
		"/incident_response_plan/reporting/reportable_incident_criteria_defined",
	],
	"R1_2_classification_process": [
		"/incident_response_plan/classification/reportable_criteria_defined",
		"/incident_response_plan/classification/compromised_or_disrupted_operations/defined",
		"/incident_response_plan/classification/attempted_compromise/defined",
	],
	"R1_2_reportable_identification": [
		"/incident_identification/criteria_documented",
		"/incident_identification/decision_process_documented",
	],
	"R1_3_roles_defined": [
		"/incident_response_plan/roles_and_responsibilities/defined",
		"/incident_response_plan/roles_and_responsibilities/primary_lead/designated",
		"/incident_response_plan/roles_and_responsibilities/backup_lead/designated",
		"/incident_response_plan/roles_and_responsibilities/contact_list_current",
	],
	"R1_4_handling_processes": [
		"/incident_response_plan/processes/incident_classification_criteria",
		"/incident_response_plan/processes/identification_procedures",
		"/incident_response_plan/processes/containment_procedures",
		"/incident_response_plan/processes/eradication_procedures",
		"/incident_response_plan/processes/recovery_procedures",
		"/incident_response_plan/processes/post_incident_review",
	],
	"R1_supporting_team_trained": ["/incident_response_team/0/training/completed"],
	"R2_1_test_documented": [
		"/incident_response_testing/test_documented",
		"/incident_response_testing/participants_documented",
		"/incident_response_testing/lessons_learned_captured",
	],
	"R3_1_post_incident_updates": ["/reportable_cyber_incidents/0/plan_review_triggered"],
	"R3_1_plan_communicated": ["/incident_response_team/0/plan_communicated"],
	"R3_1_lessons_learned": [
		"/incident_response_testing/lessons_learned/reviewed",
		"/incident_response_testing/lessons_learned/plan_updated_if_needed",
	],
	"R4_2_nerc_notification_timely": ["/reportable_cyber_incidents/0/nerc_notification/sent"],
}

co_flip := {}

date_facts := {
	"R1_supporting_team_trained": {"/incident_response_team/0/training/completion_date": 455},
	"R2_1_testing_performed": {"/incident_response_testing/last_test_date": 455},
	"R3_supporting_plan_current": {"/incident_response_plan/last_review_date": 455},
}

covered_by_named_tests := set()

bool_bad := [false, "false", "true", 1, null, "<absent>"]

expected_failed(key, path) := {key} | object.get(co_flip, path, set())

# One breaking mutation is right when exactly the expected parts fail, the module is not
# compliant, and the findings carry exactly the labels of the failed parts.
mutation_wrong(key, path, value) if {
	r := rep(set_leaf(all_pass, path, value))
	not mutation_right(r, expected_failed(key, path))
}

mutation_right(r, expected) if {
	failed_parts(r) == expected
	r.compliant == false
	labels(r) == {label[k] | some k in expected}
}

bool_failures contains [key, path, value] if {
	some key, paths in bool_facts
	some path in paths
	some value in bool_bad
	mutation_wrong(key, path, value)
}

stale(days) := (now - (days * ns_per_day)) - 1

date_bad(days) := ["<absent>", null, "false", "not-a-date", true, stale(days), now + ns_per_day, time.format([now + ns_per_day, "UTC", "2006-01-02T15:04:05Z07:00"])]

date_failures contains [key, path, value] if {
	some key, facts in date_facts
	some path, days in facts
	some value in date_bad(days)
	mutation_wrong(key, path, value)
}

date_boundary_failures contains [key, path] if {
	some key, facts in date_facts
	some path, days in facts
	r := rep(set_leaf(all_pass, path, now - (days * ns_per_day)))
	not parts(r)[key] == true
}

test_all_pass_meets_every_part if {
	r := rep(all_pass)
	r.compliant == true
	every _, v in parts(r) {
		v == true
	}
	count(r.violations) == 0
}

test_every_evaluated_part_has_a_mutation if {
	r := rep(all_pass)
	object.keys(parts(r)) == object.keys(label)
	object.keys(parts(r)) == (object.keys(bool_facts) | object.keys(date_facts)) | covered_by_named_tests
}

# Each boolean fact broken alone (false, "false", "true", 1, null, absent) fails its part and
# only its part, the module is not compliant, and the finding names that part.
test_each_boolean_fact_fails_only_its_part if {
	count(bool_failures) == 0
}

# Each date absent, null, not a date, a boolean, older than the window, or in the future
# (epoch or RFC 3339) fails its part and only its part.
test_each_date_fact_fails_only_its_part if {
	count(date_failures) == 0
}

# A date exactly at the edge of the window still passes.
test_each_date_fact_passes_on_the_boundary if {
	count(date_boundary_failures) == 0
}

# R2.1: the test record names how the plan was tested. Absent, empty or not a string is a
# finding; a bare reference passed on null, 1 and true.
test_test_type_missing_or_wrong_type_fails_only_r2_1_documented if {
	every value in ["<absent>", null, false, true, 1, "", {}] {
		mutation_right(rep(set_leaf(all_pass, "/incident_response_testing/test_type", value)), {"R2_1_test_documented"})
	}
}

# TODO(owner): any non-empty string is accepted as the test type. CIP-008-6 R2.1 names three
# ways to test (an actual Reportable Cyber Security Incident, a paper drill or tabletop
# exercise, an operational exercise); the module comment says actual_incident|exercise and
# DATA_SOURCES.md says tabletop|functional|full. Which vocabulary to enforce is the owner's call.
test_any_named_test_type_passes_today if {
	every value in ["exercise", "actual_incident", "tabletop", "operational_exercise"] {
		rep(set_leaf(all_pass, "/incident_response_testing/test_type", value)).compliant == true
	}
}

# R3.1: the plan update must be completed within 90 days of the incident.
test_r3_1_update_on_day_90_passes if {
	doc := set_leaf(all_pass, "/reportable_cyber_incidents/0/plan_review_completion_date", incident_ns + (90 * ns_per_day))
	rep(doc).compliant == true
}

test_r3_1_late_missing_or_future_update_fails_only_r3_1 if {
	every value in [(incident_ns + (90 * ns_per_day)) + 1, now + ns_per_day, "<absent>", null, "false", true] {
		doc := set_leaf(all_pass, "/reportable_cyber_incidents/0/plan_review_completion_date", value)
		mutation_right(rep(doc), {"R3_1_post_incident_updates"})
	}
}

# R4.2: notification within one hour of the determination.
test_r4_2_notification_at_one_hour_passes if {
	doc := set_leaf(all_pass, "/reportable_cyber_incidents/0/nerc_notification/sent_time", determination_ns + ns_per_hour)
	rep(doc).compliant == true
}

test_r4_2_late_missing_or_future_notification_fails_only_r4_2 if {
	every value in [(determination_ns + ns_per_hour) + 1, now + ns_per_day, "<absent>", null, "false", true] {
		doc := set_leaf(all_pass, "/reportable_cyber_incidents/0/nerc_notification/sent_time", value)
		mutation_right(rep(doc), {"R4_2_nerc_notification_timely"})
	}
	every value in ["<absent>", null, "not-a-date"] {
		doc := set_leaf(all_pass, "/reportable_cyber_incidents/0/reportable_determination_time", value)
		mutation_right(rep(doc), {"R4_2_nerc_notification_timely"})
	}
}

# Applicability: false or [] declares no Reportable Cyber Security Incident. Absent, null or
# any other type is "not determined": both incident-driven parts fail and each has a finding
# under its own part.
test_no_incidents_declared_passes if {
	rep(set_leaf(all_pass, "/reportable_cyber_incidents", false)).compliant == true
	rep(set_leaf(all_pass, "/reportable_cyber_incidents", [])).compliant == true
}

test_incidents_not_declared_fail_r3_1_and_r4_2 if {
	every value in ["<absent>", null, "false", true, 1, {}] {
		r := rep(set_leaf(all_pass, "/reportable_cyber_incidents", value))
		mutation_right(r, {"R3_1_post_incident_updates", "R4_2_nerc_notification_timely"})
	}
}

# No incident response team roster, or an empty one, fails the two parts that read it.
test_no_team_fails_team_parts if {
	every value in ["<absent>", null, "false", {}, []] {
		r := rep(set_leaf(all_pass, "/incident_response_team", value))
		mutation_right(r, {"R1_supporting_team_trained", "R3_1_plan_communicated"})
	}
}

# The same input with every date moved to keep its distance from today. The tests above pin the clock; the bad-input
# harness and the schema generator evaluate with the real one, and there `all_pass` stops passing once its dates are too old.
all_pass_dated_from_today := json.patch(all_pass, [{"op": "replace", "path": path, "value": moved} |
	[path, value] := walk(all_pass)
	is_string(value)
	regex.match(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z$`, value)
	moved := time.format([time.parse_rfc3339_ns(value) + (time.now_ns() - now), "UTC", "2006-01-02T15:04:05Z07:00"])
])
