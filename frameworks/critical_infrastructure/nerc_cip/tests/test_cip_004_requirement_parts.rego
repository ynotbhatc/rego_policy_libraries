package nerc_cip.cip_004_parts_test

import rego.v1

import data.nerc_cip.cip_004 as c

# Audit 2026-11-28 (M5). One input that meets every CIP-004-7 requirement part the module
# evaluates, and, per part, inputs that break only that fact. The parity tests matched a
# sentence on empty input and could not see whether a part passes or fails on a given fact.

now := time.parse_rfc3339_ns("2026-11-29T12:00:00Z")

ns_per_day := 86400000000000

rep(doc) := r if {
	r := c.report with input as doc with time.now_ns as now
}

termination_ns := time.parse_rfc3339_ns("2026-10-01T00:00:00Z")

# R6.3 deadline: end of the next calendar day (UTC) after the termination
bcsi_deadline_ns := time.parse_rfc3339_ns("2026-10-03T00:00:00Z")

active := {
	"person_id": "p1",
	"access_level": "authorized_electronic_access",
	"employment_status": "active",
	"cyber_security_training": {"initial_completed": true, "last_completion_date": "2026-01-10T00:00:00Z", "record_maintained": true},
	"risk_assessment": {"completed": true, "completion_date": "2023-05-01T00:00:00Z", "completed_before_access_granted": true},
	"access_authorization": {"documented": true, "need_to_know_verified": true, "last_review_date": "2026-02-01T00:00:00Z"},
}

terminated := {
	"person_id": "p2",
	"employment_status": "terminated",
	"termination_date": "2026-10-01T00:00:00Z",
	"access_revocation": {"completed": true, "completion_date": "2026-10-01T20:00:00Z"},
	"had_shared_account_access": true,
	"shared_account": {"password_changed": true},
	"cyber_security_training": {"record_maintained": true},
}

verified_entry := {
	"authorized_before_provisioning": true,
	"authorization_record": true,
	"need_verified": true,
	"last_verification_date": "2026-02-01T00:00:00Z",
}

all_pass := {
	"security_awareness": {
		"program_documented": true,
		"quarterly_reinforcement": true,
		"methods_documented": true,
		"last_reinforcement_date": "2026-10-01T00:00:00Z",
	},
	"cyber_security_training": {
		"program_documented": true,
		"content": {
			"bes_cyber_system_overview": true,
			"security_controls_overview": true,
			"physical_security": true,
			"electronic_security": true,
			"incident_response": true,
			"acceptable_use": true,
		},
	},
	"personnel": [active, terminated],
	"bcsi_access": {"program_documented": true, "provisioned": [
		object.union(verified_entry, {"person_id": "p1"}),
		object.union(verified_entry, {
			"person_id": "p2",
			"termination_date": "2026-10-01T00:00:00Z",
			"access_removed_date": "2026-10-01T12:00:00Z",
		}),
	]},
}

# JSON-patch one leaf; "remove" when value is the marker "<absent>"
set_leaf(doc, path, value) := json.patch(doc, [{"op": "remove", "path": path}]) if value == "<absent>"

else := json.patch(doc, [{"op": "replace", "path": path, "value": value}])

parts(r) := r.requirements

failed_parts(r) := {k | some k, v in parts(r); v != true}

labels(r) := {v.requirement | some v in r.violations}

label := {
	"R1_1_security_awareness_program": "R1.1",
	"R1_1_awareness_current": "R1.1",
	"R2_1_training_program": "R2.1",
	"R2_3_training_completed": "R2.3",
	"R2_records_maintained": "R2",
	"R3_5_pra_current": "R3.5",
	"R3_pra_before_access": "R3",
	"R4_1_access_authorized": "R4.1",
	"R4_1_need_to_know_verified": "R4.1",
	"R4_3_access_reviewed": "R4.3",
	"R5_1_revocation_timely": "R5.1",
	"R5_4_shared_accounts_managed": "R5.4",
	"R6_bcsi_program_documented": "R6",
	"R6_1_bcsi_access_authorized": "R6.1",
	"R6_2_bcsi_access_verified": "R6.2",
	"R6_3_bcsi_access_removed_on_termination": "R6.3",
}

bool_facts := {
	"R1_1_security_awareness_program": [
		"/security_awareness/program_documented",
		"/security_awareness/quarterly_reinforcement",
		"/security_awareness/methods_documented",
	],
	"R2_1_training_program": [
		"/cyber_security_training/program_documented",
		"/cyber_security_training/content/bes_cyber_system_overview",
		"/cyber_security_training/content/security_controls_overview",
		"/cyber_security_training/content/physical_security",
		"/cyber_security_training/content/electronic_security",
		"/cyber_security_training/content/incident_response",
		"/cyber_security_training/content/acceptable_use",
	],
	"R2_3_training_completed": ["/personnel/0/cyber_security_training/initial_completed"],
	"R2_records_maintained": [
		"/personnel/0/cyber_security_training/record_maintained",
		"/personnel/1/cyber_security_training/record_maintained",
	],
	"R3_5_pra_current": ["/personnel/0/risk_assessment/completed"],
	"R3_pra_before_access": ["/personnel/0/risk_assessment/completed_before_access_granted"],
	"R4_1_access_authorized": ["/personnel/0/access_authorization/documented"],
	"R4_1_need_to_know_verified": ["/personnel/0/access_authorization/need_to_know_verified"],
	"R5_1_revocation_timely": ["/personnel/1/access_revocation/completed"],
	"R5_4_shared_accounts_managed": ["/personnel/1/shared_account/password_changed"],
	"R6_bcsi_program_documented": ["/bcsi_access/program_documented"],
	"R6_1_bcsi_access_authorized": [
		"/bcsi_access/provisioned/0/authorized_before_provisioning",
		"/bcsi_access/provisioned/1/authorized_before_provisioning",
	],
	"R6_2_bcsi_access_verified": [
		"/bcsi_access/provisioned/0/authorization_record",
		"/bcsi_access/provisioned/0/need_verified",
	],
}

co_flip := {}

date_facts := {
	"R2_3_training_completed": {"/personnel/0/cyber_security_training/last_completion_date": 455},
	"R3_5_pra_current": {"/personnel/0/risk_assessment/completion_date": 2555},
	"R4_3_access_reviewed": {"/personnel/0/access_authorization/last_review_date": 455},
	"R6_2_bcsi_access_verified": {"/bcsi_access/provisioned/0/last_verification_date": 455},
}

# R6.3 is calendar-day based and is tested by name below.
covered_by_named_tests := {"R6_3_bcsi_access_removed_on_termination", "R1_1_awareness_current"}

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

# R5.1: removal within 24 hours of the termination action.
test_r5_1_revocation_at_24_hours_passes if {
	doc := set_leaf(all_pass, "/personnel/1/access_revocation/completion_date", termination_ns + ns_per_day)
	rep(doc).compliant == true
}

test_r5_1_late_missing_or_future_revocation_fails_only_r5_1 if {
	every value in [(termination_ns + ns_per_day) + 1, now + ns_per_day, "<absent>", null, "false", true] {
		doc := set_leaf(all_pass, "/personnel/1/access_revocation/completion_date", value)
		mutation_right(rep(doc), {"R5_1_revocation_timely"})
	}
	every value in ["<absent>", null, "not-a-date"] {
		mutation_right(rep(set_leaf(all_pass, "/personnel/1/termination_date", value)), {"R5_1_revocation_timely"})
	}
}

# R5.4: a terminated person declared without shared-account access needs no password change;
# an undeclared or wrong-typed statement is judged.
test_r5_4_no_shared_account_access_needs_no_change if {
	doc := set_leaf(set_leaf(all_pass, "/personnel/1/had_shared_account_access", false), "/personnel/1/shared_account", "<absent>")
	rep(doc).compliant == true
}

test_r5_4_undeclared_shared_account_access_is_judged if {
	every value in ["false", "true", 1, null, "<absent>"] {
		doc := set_leaf(set_leaf(all_pass, "/personnel/1/had_shared_account_access", value), "/personnel/1/shared_account", "<absent>")
		mutation_right(rep(doc), {"R5_4_shared_accounts_managed"})
	}
}

# Exceptions: only boolean true grants the PRA emergency exception or the R6.1 CIP
# Exceptional Circumstance.
test_exceptions_need_boolean_true if {
	pra := set_leaf(all_pass, "/personnel/0/risk_assessment/completed_before_access_granted", false)
	emergency := json.patch(pra, [{"op": "add", "path": "/personnel/0/emergency_access_exception", "value": true}])
	rep(emergency).compliant == true
	every value in ["true", 1, false] {
		bad := json.patch(pra, [{"op": "add", "path": "/personnel/0/emergency_access_exception", "value": value}])
		mutation_right(rep(bad), {"R3_pra_before_access"})
	}
	auth := set_leaf(all_pass, "/bcsi_access/provisioned/0/authorized_before_provisioning", false)
	cec := json.patch(auth, [{"op": "add", "path": "/bcsi_access/provisioned/0/cip_exceptional_circumstance", "value": true}])
	rep(cec).compliant == true
	every value in ["true", 1, false] {
		bad := json.patch(auth, [{"op": "add", "path": "/bcsi_access/provisioned/0/cip_exceptional_circumstance", "value": value}])
		mutation_right(rep(bad), {"R6_1_bcsi_access_authorized"})
	}
}

# The roster is the evidence every per-person part reads: absent, not a list or empty fails
# each of them.
roster_parts := {
	"R2_3_training_completed", "R2_records_maintained", "R3_5_pra_current", "R3_pra_before_access",
	"R4_1_access_authorized", "R4_1_need_to_know_verified", "R4_3_access_reviewed",
	"R5_1_revocation_timely", "R5_4_shared_accounts_managed",
}

test_no_roster_fails_every_per_person_part if {
	every value in ["<absent>", null, "false", {}, []] {
		r := rep(set_leaf(all_pass, "/personnel", value))
		mutation_right(r, roster_parts)
	}
}

# R6: the provisioned list is required; [] states nobody has provisioned access to BCSI.
test_r6_provisioned_list_missing_fails_r6_parts if {
	every value in ["<absent>", null, "false", {}] {
		r := rep(set_leaf(all_pass, "/bcsi_access/provisioned", value))
		failed_parts(r) == {"R6_1_bcsi_access_authorized", "R6_2_bcsi_access_verified", "R6_3_bcsi_access_removed_on_termination"}
		r.compliant == false
		"R6" in labels(r)
	}
	rep(set_leaf(all_pass, "/bcsi_access/provisioned", [])).compliant == true
}

# R6.3: removal by the end of the next calendar day after the termination action (UTC).
test_r6_3_removal_before_deadline_passes if {
	doc := set_leaf(all_pass, "/bcsi_access/provisioned/1/access_removed_date", bcsi_deadline_ns - 1)
	rep(doc).compliant == true
}

test_r6_3_late_missing_or_future_removal_fails_only_r6_3 if {
	every value in [bcsi_deadline_ns, now + ns_per_day, "<absent>", null, "not-a-date"] {
		doc := set_leaf(all_pass, "/bcsi_access/provisioned/1/access_removed_date", value)
		mutation_right(rep(doc), {"R6_3_bcsi_access_removed_on_termination"})
	}
}

# A termination date that is not a date leaves R6.3 undecidable: a finding, and the entry
# counts as active (so R6.2 judges its verification, which this entry has).
test_r6_3_undecidable_termination_date_fails_only_r6_3 if {
	every value in [null, "not-a-date", true] {
		doc := set_leaf(all_pass, "/bcsi_access/provisioned/1/termination_date", value)
		mutation_right(rep(doc), {"R6_3_bcsi_access_removed_on_termination"})
	}
}

# A planned termination (dated after the evaluation time) is not yet effective.
test_r6_3_planned_termination_is_still_active if {
	doc := json.patch(all_pass, [
		{"op": "replace", "path": "/bcsi_access/provisioned/1/termination_date", "value": now + (5 * ns_per_day)},
		{"op": "remove", "path": "/bcsi_access/provisioned/1/access_removed_date"},
	])
	rep(doc).compliant == true
}

# A person whose access_level is absent or not a string cannot be placed in or out of scope, so the per-person
# requirements (training, PRA, authorization, review) cannot be judged: they fail, never pass over the person.
test_person_with_undeclared_access_level_fails_the_per_person_requirements if {
	doc := json.patch(all_pass, [{"op": "add", "path": "/personnel/-", "value": {"person_id": "p3", "cyber_security_training": {"record_maintained": true}}}])
	rep(doc).compliant == false
}

# A person with neither an access level nor a termination status cannot be judged: the requirements fail.
test_person_with_neither_access_level_nor_status_fails if {
	doc := set_leaf(set_leaf(all_pass, "/personnel/1/employment_status", "<absent>"), "/personnel/1/access_revocation", "<absent>")
	rep(doc).compliant == false
}

# The same input with every date moved to keep its distance from today. The tests above pin the clock; the bad-input
# harness and the schema generator evaluate with the real one, and there `all_pass` stops passing once its dates are too old.
all_pass_dated_from_today := json.patch(all_pass, [{"op": "replace", "path": path, "value": moved} |
	[path, value] := walk(all_pass)
	is_string(value)
	regex.match(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z$`, value)
	moved := time.format([time.parse_rfc3339_ns(value) + (time.now_ns() - now), "UTC", "2006-01-02T15:04:05Z07:00"])
])

# Finding #24 (validation 2026-12-25): R1.1 is "at least once each calendar quarter", not every 92 days. At the fixture
# clock (2026-11-29, Q4) a reinforcement in Q3 or Q4 meets it, also early in Q3 (151 days back, which "92 days"
# failed); one in Q2 or earlier, a future date or no date does not.
test_r1_1_awareness_by_calendar_quarter if {
	every d in ["2026-11-28T00:00:00Z", "2026-10-01T00:00:00Z", "2026-07-01T00:00:00Z"] {
		parts(rep(set_leaf(all_pass, "/security_awareness/last_reinforcement_date", d))).R1_1_awareness_current == true
	}
	every d in ["2026-06-30T23:59:59Z", "2025-12-31T00:00:00Z", "2026-12-15T00:00:00Z", "not-a-date", null, "<absent>"] {
		r := rep(set_leaf(all_pass, "/security_awareness/last_reinforcement_date", d))
		parts(r).R1_1_awareness_current == false
		r.compliant == false
	}
}
