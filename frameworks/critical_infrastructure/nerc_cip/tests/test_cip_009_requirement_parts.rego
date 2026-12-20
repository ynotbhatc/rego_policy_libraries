package nerc_cip.cip_009_parts_test

import rego.v1

import data.nerc_cip.cip_009 as c

# Audit 2026-11-28 (M5). One input that meets every CIP-009-6 requirement part the module
# evaluates, and, per part, inputs that break only that fact. The parity tests matched a
# sentence on empty input and could not see whether a part passes or fails on a given fact.

now := time.parse_rfc3339_ns("2026-11-29T12:00:00Z")

ns_per_day := 86400000000000

rep(doc) := r if {
	r := c.report with input as doc with time.now_ns as now
}

all_pass := {
	"bes_cyber_systems": [
		{"system_id": "S1", "impact_categorization": "high"},
		{"system_id": "S2", "impact_categorization": "low"},
	],
	"recovery_plans": {
		"activation_criteria_documented": true,
		"decision_authority_identified": true,
		"roles_and_responsibilities": {"defined": true, "primary_lead": {"designated": true}, "contact_list_current": true},
		"log_preservation": {"process_documented": true, "forensic_preservation_addressed": true},
		"network_reconnection": {"process_documented": true, "validation_steps_defined": true, "security_verification": true},
		"activation_criteria_tested": true,
		"last_activation_test_date": "2026-05-01T00:00:00Z",
		"S1": {
			"documented": true,
			"procedures_defined": true,
			"contact_information_current": true,
			"recovery_time_objectives_defined": true,
			"last_review_date": "2026-05-01T00:00:00Z",
		},
	},
	"backup_procedures": {"S1": {
		"procedures_documented": true,
		"backup_schedule_defined": true,
		"backup_frequency_appropriate": true,
		"backup_testing_performed": true,
		"offsite_storage_implemented": true,
		"backup_integrity_verification": true,
		"last_test_date": "2026-05-01T00:00:00Z",
		"test_documented": true,
		"restoration_verified": true,
	}},
	"recovery_testing": {"S1": {"last_test_date": "2026-05-01T00:00:00Z", "test_documented": true, "issues_resolved": true}},
	"qualifying_recovery_events": [{
		"event_id": "E1",
		"plan_review_triggered": true,
		"event_date": "2026-06-01T00:00:00Z",
		"plan_review_completion_date": "2026-07-15T00:00:00Z",
	}],
	"recovery_team": [{"member_id": "m1", "plan_communicated": true}],
}

# JSON-patch one leaf; "remove" when value is the marker "<absent>"
set_leaf(doc, path, value) := json.patch(doc, [{"op": "remove", "path": path}]) if value == "<absent>"

else := json.patch(doc, [{"op": "replace", "path": path, "value": value}])

parts(r) := r.requirements

failed_parts(r) := {k | some k, v in parts(r); v != true}

labels(r) := {v.requirement | some v in r.violations}

label := {
	"R1_plans_documented": "R1",
	"R1_1_activation_criteria": "R1.1",
	"R1_2_roles_defined": "R1.2",
	"R1_3_backup_processes": "R1.3",
	"R1_5_log_preservation": "R1.5",
	"R1_supporting_network_reconnection": "R1",
	"R2_1_recovery_tested": "R2.1",
	"R2_2_backup_tested": "R2.2",
	"R2_supporting_activation_criteria_tested": "R2",
	"R3_1_post_event_updates": "R3.1",
	"R3_1_plans_communicated": "R3.1",
	"R3_supporting_plans_current": "R3",
}

bool_facts := {
	"R1_plans_documented": [
		"/recovery_plans/S1/documented",
		"/recovery_plans/S1/procedures_defined",
		"/recovery_plans/S1/contact_information_current",
		"/recovery_plans/S1/recovery_time_objectives_defined",
	],
	"R1_1_activation_criteria": [
		"/recovery_plans/activation_criteria_documented",
		"/recovery_plans/decision_authority_identified",
	],
	"R1_2_roles_defined": [
		"/recovery_plans/roles_and_responsibilities/defined",
		"/recovery_plans/roles_and_responsibilities/primary_lead/designated",
		"/recovery_plans/roles_and_responsibilities/contact_list_current",
	],
	"R1_3_backup_processes": [
		"/backup_procedures/S1/procedures_documented",
		"/backup_procedures/S1/backup_schedule_defined",
		"/backup_procedures/S1/backup_frequency_appropriate",
		"/backup_procedures/S1/backup_testing_performed",
		"/backup_procedures/S1/offsite_storage_implemented",
		"/backup_procedures/S1/backup_integrity_verification",
	],
	"R1_5_log_preservation": [
		"/recovery_plans/log_preservation/process_documented",
		"/recovery_plans/log_preservation/forensic_preservation_addressed",
	],
	"R1_supporting_network_reconnection": [
		"/recovery_plans/network_reconnection/process_documented",
		"/recovery_plans/network_reconnection/validation_steps_defined",
		"/recovery_plans/network_reconnection/security_verification",
	],
	"R2_1_recovery_tested": [
		"/recovery_testing/S1/test_documented",
		"/recovery_testing/S1/issues_resolved",
	],
	"R2_2_backup_tested": [
		"/backup_procedures/S1/test_documented",
		"/backup_procedures/S1/restoration_verified",
	],
	"R2_supporting_activation_criteria_tested": ["/recovery_plans/activation_criteria_tested"],
	"R3_1_post_event_updates": ["/qualifying_recovery_events/0/plan_review_triggered"],
	"R3_1_plans_communicated": ["/recovery_team/0/plan_communicated"],
}

co_flip := {}

date_facts := {
	"R2_1_recovery_tested": {"/recovery_testing/S1/last_test_date": 455},
	"R2_2_backup_tested": {"/backup_procedures/S1/last_test_date": 455},
	"R2_supporting_activation_criteria_tested": {"/recovery_plans/last_activation_test_date": 455},
	"R3_supporting_plans_current": {"/recovery_plans/S1/last_review_date": 455},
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

# R3.1: the plan update must be completed within 90 days of the event.
r3_1_with_completion(value) := rep(set_leaf(all_pass, "/qualifying_recovery_events/0/plan_review_completion_date", value))

event_ns := time.parse_rfc3339_ns("2026-06-01T00:00:00Z")

test_r3_1_update_on_day_90_passes if {
	r3_1_with_completion(event_ns + (90 * ns_per_day)).compliant == true
}

test_r3_1_late_missing_or_future_update_fails_only_r3_1 if {
	every value in [(event_ns + (90 * ns_per_day)) + 1, now + ns_per_day, "<absent>", null, "false", true] {
		mutation_right(r3_1_with_completion(value), {"R3_1_post_event_updates"})
	}
	every value in ["<absent>", null, "not-a-date"] {
		mutation_right(rep(set_leaf(all_pass, "/qualifying_recovery_events/0/event_date", value)), {"R3_1_post_event_updates"})
	}
}

# Applicability: false or [] states no qualifying event; absent or null is "not determined";
# any other type is not a declaration.
test_r3_1_declared_none_passes if {
	rep(set_leaf(all_pass, "/qualifying_recovery_events", false)).compliant == true
	rep(set_leaf(all_pass, "/qualifying_recovery_events", [])).compliant == true
}

test_r3_1_undeclared_events_fail_only_r3_1 if {
	every value in ["<absent>", null, "false", true, 1, {}] {
		mutation_right(rep(set_leaf(all_pass, "/qualifying_recovery_events", value)), {"R3_1_post_event_updates"})
	}
}

# No recovery team roster, or an empty one, is no evidence the plan was communicated.
test_r3_1_no_team_fails_only_plans_communicated if {
	every value in ["<absent>", null, "false", {}, []] {
		mutation_right(rep(set_leaf(all_pass, "/recovery_team", value)), {"R3_1_plans_communicated"})
	}
}

per_system_parts := {
	"R1_plans_documented", "R1_3_backup_processes", "R2_1_recovery_tested", "R2_2_backup_tested",
	"R3_supporting_plans_current",
}

# No BES Cyber System inventory fails every per-system part.
test_no_inventory_fails_every_per_system_part if {
	every value in ["<absent>", null, "false", {}] {
		r := rep(set_leaf(all_pass, "/bes_cyber_systems", value))
		failed_parts(r) == per_system_parts
		r.compliant == false
	}
}

# A medium impact system with no records fails every per-system part; a low one is out of
# scope.
test_medium_system_without_records_fails if {
	doc := json.patch(all_pass, [{"op": "add", "path": "/bes_cyber_systems/-", "value": {"system_id": "S3", "impact_categorization": "medium"}}])
	failed_parts(rep(doc)) == per_system_parts
	low := json.patch(all_pass, [{"op": "add", "path": "/bes_cyber_systems/-", "value": {"system_id": "S4", "impact_categorization": "low"}}])
	rep(low).compliant == true
}

# TODO(owner): a BES Cyber System whose impact_categorization is absent or not
# "high"/"medium"/"low" is treated as out of scope (the same holds in the other CIP modules).
# This test locks the current behaviour.
test_system_with_undeclared_impact_is_out_of_scope_today if {
	doc := json.patch(all_pass, [{"op": "add", "path": "/bes_cyber_systems/-", "value": {"system_id": "S5"}}])
	rep(doc).compliant == true
}

# The same input with every date moved to keep its distance from today. The tests above pin the clock; the bad-input
# harness and the schema generator evaluate with the real one, and there `all_pass` stops passing once its dates are too old.
all_pass_dated_from_today := json.patch(all_pass, [{"op": "replace", "path": path, "value": moved} |
	[path, value] := walk(all_pass)
	is_string(value)
	regex.match(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z$`, value)
	moved := time.format([time.parse_rfc3339_ns(value) + (time.now_ns() - now), "UTC", "2006-01-02T15:04:05Z07:00"])
])
