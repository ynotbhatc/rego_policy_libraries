package nerc_cip.cip_007_parts_test

import rego.v1

import data.nerc_cip.cip_007 as c

# Audit 2026-11-28 (M5). One input that meets every CIP-007-6 requirement part the module
# evaluates, and, per part, inputs that break only that fact. The parity tests matched a
# sentence on empty input and could not see whether a part passes or fails on a given fact.

# The evaluation clock is the wall clock, and the one fixture date an age limit applies to
# (R4.4, 15 days) is written relative to it. A fixed clock with fixed dates held in these
# tests, but `make check-bad-input` evaluates the fixture at the real time, and on
# 2026-12-05 the fixed review date aged past 15 days: the fixture stopped passing there and
# the accepted cases built on it went stale.
now := time.now_ns()

ns_per_day := 86400000000000

rep(doc) := r if {
	r := c.report with input as doc
}

availability_ns := time.parse_rfc3339_ns("2026-10-01T00:00:00Z")

all_pass := {
	"bes_cyber_systems": [
		{"system_id": "S1", "impact_categorization": "high"},
		{"system_id": "S2", "impact_categorization": "low"},
	],
	"ports_and_services": {"policy_documented": true, "authorization_required": true, "review_process_defined": true},
	"network_port_management": {"S1": {
		"ports_documented": true,
		"unnecessary_ports_disabled": true,
		"port_review_current": true,
		"authorization_documented": true,
		"physical_ports": {"unused_disabled": true},
	}},
	"patch_management": {
		"tracking_process_documented": true,
		"vulnerability_sources_identified": true,
		"ics_cert_monitoring": true,
		"vendor_notifications_monitored": true,
		"S1": {
			"process_documented": true,
			"vulnerability_assessment_performed": true,
			"patch_installation_tracking": true,
			"emergency_procedures_defined": true,
		},
	},
	"security_patches": [{
		"applicable": true,
		"availability_date": "2026-10-01T00:00:00Z",
		"evaluation": {"completed": true, "completion_date": "2026-10-20T00:00:00Z"},
	}],
	"malicious_code_protection": {"S1": {"method_implemented": true, "signatures_current": true, "scanning_enabled": true}},
	"malicious_code_response": {"procedures_documented": true, "escalation_procedures": true, "eradication_procedures": true},
	"security_monitoring": {"S1": {
		"logging_enabled": true,
		"log_retention_adequate": true,
		"log_retention_days": 90,
		"event_correlation": true,
		"alerting_configured": true,
	}},
	"security_event_alerting": {
		"enabled": true,
		"failed_login_alert": true,
		"account_lockout_alert": true,
		"privilege_escalation_alert": true,
		"alert_review_process_documented": true,
		"last_review_date": time.format([now - (9 * ns_per_day), "UTC", "2006-01-02T15:04:05Z07:00"]),
	},
	"system_access_controls": {"S1": {
		"user_authentication": true,
		"unique_account_per_user": true,
		"account_management": true,
		"password_policy_enforced": true,
		"session_management": true,
		"account_lockout_configured": true,
	}},
	"password_policy": {
		"minimum_length": 8,
		"complexity_required": true,
		"expiration_configured": true,
		"maximum_age_days": 455,
		"account_lockout_configured": true,
		"lockout_threshold": 5,
	},
	"system_configurations": {"S1": {"default_passwords": {"changed": true}}},
	"user_accounts": [{"account_id": "a1", "shared": true, "technical_necessity_documented": true}],
}

# JSON-patch one leaf; "remove" when value is the marker "<absent>"
set_leaf(doc, path, value) := json.patch(doc, [{"op": "remove", "path": path}]) if value == "<absent>"

else := json.patch(doc, [{"op": "replace", "path": path, "value": value}])

parts(r) := r.requirements

failed_parts(r) := {k | some k, v in parts(r); v != true}

labels(r) := {v.requirement | some v in r.violations}

label := {
	"R1_ports_policy": "R1",
	"R1_1_ports_minimized": "R1.1",
	"R1_2_physical_ports": "R1.2",
	"R2_1_patch_tracking": "R2.1",
	"R2_2_patch_evaluation_timely": "R2.2",
	"R2_3_patches_applied": "R2.3",
	"R3_1_malicious_code_prevention": "R3.1",
	"R3_2_malicious_code_response": "R3.2",
	"R4_1_security_event_logging": "R4.1",
	"R4_2_security_alerting": "R4.2",
	"R4_4_log_review_current": "R4.4",
	"R5_1_unique_credentials": "R5.1",
	"R5_3_shared_accounts_minimized": "R5.3",
	"R5_4_default_passwords_changed": "R5.4",
	"R5_5_password_policy": "R5.5",
	"R5_7_login_limiting": "R5.7",
}

bool_facts := {
	"R1_ports_policy": [
		"/ports_and_services/policy_documented",
		"/ports_and_services/authorization_required",
		"/ports_and_services/review_process_defined",
	],
	"R1_1_ports_minimized": [
		"/network_port_management/S1/ports_documented",
		"/network_port_management/S1/unnecessary_ports_disabled",
		"/network_port_management/S1/port_review_current",
		"/network_port_management/S1/authorization_documented",
	],
	"R1_2_physical_ports": ["/network_port_management/S1/physical_ports/unused_disabled"],
	"R2_1_patch_tracking": [
		"/patch_management/tracking_process_documented",
		"/patch_management/vulnerability_sources_identified",
		"/patch_management/ics_cert_monitoring",
		"/patch_management/vendor_notifications_monitored",
	],
	"R2_2_patch_evaluation_timely": ["/security_patches/0/evaluation/completed"],
	"R2_3_patches_applied": [
		"/patch_management/S1/process_documented",
		"/patch_management/S1/vulnerability_assessment_performed",
		"/patch_management/S1/patch_installation_tracking",
		"/patch_management/S1/emergency_procedures_defined",
	],
	"R3_1_malicious_code_prevention": [
		"/malicious_code_protection/S1/method_implemented",
		"/malicious_code_protection/S1/signatures_current",
		"/malicious_code_protection/S1/scanning_enabled",
	],
	"R3_2_malicious_code_response": [
		"/malicious_code_response/procedures_documented",
		"/malicious_code_response/escalation_procedures",
		"/malicious_code_response/eradication_procedures",
	],
	"R4_1_security_event_logging": [
		"/security_monitoring/S1/logging_enabled",
		"/security_monitoring/S1/log_retention_adequate",
		"/security_monitoring/S1/event_correlation",
		"/security_monitoring/S1/alerting_configured",
	],
	"R4_2_security_alerting": [
		"/security_event_alerting/enabled",
		"/security_event_alerting/failed_login_alert",
		"/security_event_alerting/account_lockout_alert",
		"/security_event_alerting/privilege_escalation_alert",
		"/security_event_alerting/alert_review_process_documented",
	],
	"R5_1_unique_credentials": [
		"/system_access_controls/S1/user_authentication",
		"/system_access_controls/S1/unique_account_per_user",
		"/system_access_controls/S1/account_management",
		"/system_access_controls/S1/password_policy_enforced",
		"/system_access_controls/S1/session_management",
	],
	"R5_3_shared_accounts_minimized": ["/user_accounts/0/technical_necessity_documented"],
	"R5_4_default_passwords_changed": ["/system_configurations/S1/default_passwords/changed"],
	"R5_5_password_policy": [
		"/password_policy/complexity_required",
		"/password_policy/expiration_configured",
	],
	"R5_7_login_limiting": ["/system_access_controls/S1/account_lockout_configured"],
}

co_flip := {}

date_facts := {"R4_4_log_review_current": {"/security_event_alerting/last_review_date": 15}}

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

# Numeric thresholds: the boundary passes, one past it fails, and a string number, null, a
# boolean or an absent value is a finding.
numeric_facts := {
	"/password_policy/minimum_length": {"part": "R5_5_password_policy", "ok": [8, 12], "bad": [7, 0, -8]},
	# Part 5.6: a password change at least once every 15 calendar months (455 days). Before 2026-12-16 only the
	# yes/no fact expiration_configured was read, so 456 days, five years (1825) and "never" (0) all passed.
	# The fact is read by the R5_5_password_policy part of the report; its own finding is labelled R5.6 (the part
	# of Table R5 for the change interval), next to the R5.5 finding for the password record.
	"/password_policy/maximum_age_days": {"part": "R5_5_password_policy", "also_labelled": {"R5.6"}, "ok": [455, 90, 1], "bad": [456, 1825, 0, -1]},
	"/security_monitoring/S1/log_retention_days": {"part": "R4_1_security_event_logging", "ok": [90, 365], "bad": [89, 0]},
}

numeric_failures contains [path, value] if {
	some path, f in numeric_facts
	some value in array.concat(f.bad, ["8", "5", "90", null, true, "<absent>"])
	not numeric_mutation_right(rep(set_leaf(all_pass, path, value)), f)
}

# the part fails alone, and the findings carry exactly its label plus the labels the fact's own finding adds
numeric_mutation_right(r, f) if {
	failed_parts(r) == {f.part}
	r.compliant == false
	labels(r) == {label[f.part]} | object.get(f, "also_labelled", set())
}

numeric_boundary_failures contains [path, value] if {
	some path, f in numeric_facts
	some value in f.ok
	not rep(set_leaf(all_pass, path, value)).compliant == true
}

test_each_numeric_threshold_fails_past_its_boundary_and_on_wrong_types if {
	count(numeric_failures) == 0
}

test_each_numeric_threshold_passes_on_its_boundary if {
	count(numeric_boundary_failures) == 0
}

# R2.2: evaluation within 35 days of availability.
test_r2_2_evaluation_on_day_35_passes if {
	doc := set_leaf(all_pass, "/security_patches/0/evaluation/completion_date", availability_ns + (35 * ns_per_day))
	rep(doc).compliant == true
}

test_r2_2_late_missing_or_future_evaluation_fails_only_r2_2 if {
	every value in [(availability_ns + (35 * ns_per_day)) + 1, now + ns_per_day, "<absent>", null, "false", true] {
		doc := set_leaf(all_pass, "/security_patches/0/evaluation/completion_date", value)
		mutation_right(rep(doc), {"R2_2_patch_evaluation_timely"})
	}
	every value in ["<absent>", null, "not-a-date"] {
		mutation_right(rep(set_leaf(all_pass, "/security_patches/0/availability_date", value)), {"R2_2_patch_evaluation_timely"})
	}
}

# The patch list and the account list are declared lists: [] states there are none; absent or
# not a list is a finding for the part that reads it.
test_record_lists_missing_fail_their_part if {
	every value in ["<absent>", null, "false", true, 1, {}] {
		mutation_right(rep(set_leaf(all_pass, "/security_patches", value)), {"R2_2_patch_evaluation_timely"})
		mutation_right(rep(set_leaf(all_pass, "/user_accounts", value)), {"R5_3_shared_accounts_minimized"})
	}
}

test_empty_record_lists_declare_none if {
	rep(set_leaf(all_pass, "/security_patches", [])).compliant == true
	rep(set_leaf(all_pass, "/user_accounts", [])).compliant == true
}

# Applicability flags: only an explicit false takes a patch or an account out of scope; an
# absent or wrong-typed flag is judged.
test_non_applicable_patch_and_unshared_account_are_out_of_scope if {
	patch := set_leaf(set_leaf(all_pass, "/security_patches/0/applicable", false), "/security_patches/0/evaluation/completed", false)
	rep(patch).compliant == true
	account := set_leaf(set_leaf(all_pass, "/user_accounts/0/shared", false), "/user_accounts/0/technical_necessity_documented", false)
	rep(account).compliant == true
}

test_undeclared_applicability_flags_are_judged if {
	every value in ["false", "true", 1, null, "<absent>"] {
		patch := set_leaf(set_leaf(all_pass, "/security_patches/0/applicable", value), "/security_patches/0/evaluation/completed", false)
		mutation_right(rep(patch), {"R2_2_patch_evaluation_timely"})
		account := set_leaf(set_leaf(all_pass, "/user_accounts/0/shared", value), "/user_accounts/0/technical_necessity_documented", false)
		mutation_right(rep(account), {"R5_3_shared_accounts_minimized"})
	}
}

# R4.4 applies when a high impact system is listed (or the inventory is missing); with only
# medium and low systems the 15-day log review is not required.
test_r4_4_not_applicable_without_high_impact_systems if {
	doc := json.patch(all_pass, [
		{"op": "replace", "path": "/bes_cyber_systems/0/impact_categorization", "value": "medium"},
		{"op": "remove", "path": "/security_event_alerting/last_review_date"},
	])
	rep(doc).compliant == true
}

per_system_parts := {
	"R1_1_ports_minimized", "R1_2_physical_ports", "R2_3_patches_applied", "R3_1_malicious_code_prevention",
	"R4_1_security_event_logging", "R5_1_unique_credentials", "R5_4_default_passwords_changed", "R5_7_login_limiting",
}

# No BES Cyber System inventory fails every per-system part.
test_no_inventory_fails_every_per_system_part if {
	every value in ["<absent>", null, "false", {}] {
		r := rep(set_leaf(all_pass, "/bes_cyber_systems", value))
		failed_parts(r) == per_system_parts
		r.compliant == false
	}
}

test_medium_system_without_records_fails if {
	doc := json.patch(all_pass, [{"op": "add", "path": "/bes_cyber_systems/-", "value": {"system_id": "S3", "impact_categorization": "medium"}}])
	failed_parts(rep(doc)) == per_system_parts
}

# A system or vendor nobody rated may be in scope, so it is judged: without evidence for it the report is not compliant.
test_system_with_undeclared_impact_is_judged if {
	doc := json.patch(all_pass, [{"op": "add", "path": "/bes_cyber_systems/-", "value": {"system_id": "S4"}}])
	rep(doc).compliant == false
}

# Part 5.6 has its own finding, which names the value that was sent.
test_r5_6_password_age_over_15_months_has_its_own_finding if {
	i := json.patch(all_pass, [{"op": "replace", "path": "/password_policy/maximum_age_days", "value": 1825}])
	v := c.violations with input as i
	some f in v
	startswith(f.description, "Part 5.6: ")
	contains(f.description, "1825")
	not c.password_change_interval_met with input as i
	not c.compliant with input as i
}

test_r5_6_password_age_within_15_months_has_no_finding if {
	v := c.violations with input as all_pass
	count([f | some f in v; startswith(f.description, "Part 5.6: ")]) == 0
	c.password_change_interval_met with input as all_pass
}

test_r5_6_password_age_missing_or_mistyped_fails if {
	every bad in [null, "455", true, 0, -5] {
		i := json.patch(all_pass, [{"op": "replace", "path": "/password_policy/maximum_age_days", "value": bad}])
		not c.password_change_interval_met with input as i
		not c.password_policy_enforced with input as i
	}
	gone := json.patch(all_pass, [{"op": "remove", "path": "/password_policy/maximum_age_days"}])
	not c.password_policy_enforced with input as gone
	some f in c.violations with input as gone
	startswith(f.description, "Part 5.6: ")
}

# The Part 5.6 finding is labelled with its own part of Table R5 (it carried "R5.5", the part for password length
# and complexity, until 2026-12-16). The finding for the whole password record keeps R5.5.
test_r5_6_finding_is_labelled_r5_6 if {
	i := json.patch(all_pass, [{"op": "replace", "path": "/password_policy/maximum_age_days", "value": 1825}])
	v := c.violations with input as i
	{f.requirement | some f in v; startswith(f.description, "Part 5.6: ")} == {"R5.6"}
	{f.requirement | some f in v; startswith(f.description, "Password policy does not meet")} == {"R5.5"}
}

test_r5_5_length_failure_has_no_r5_6_finding if {
	i := json.patch(all_pass, [{"op": "replace", "path": "/password_policy/minimum_length", "value": 6}])
	v := c.violations with input as i
	{f.requirement | some f in v} == {"R5.5"}
}

# Finding #8 (validation 2026-12-25): Part 5.5 sets no lockout, and Part 5.7 allows alerting instead of a limit with
# no threshold number.
test_password_policy_needs_no_lockout_threshold if {
	every v in [0, 10, 100, null, "<absent>"] {
		r := rep(set_leaf(all_pass, "/password_policy/lockout_threshold", v))
		r.requirements.R5_5_password_policy == true
	}
	r2 := rep(set_leaf(all_pass, "/password_policy/account_lockout_configured", false))
	r2.requirements.R5_5_password_policy == true
}

test_r5_7_accepts_alerting_instead_of_a_limit if {
	alerting := json.patch(all_pass, [
		{"op": "replace", "path": "/system_access_controls/S1/account_lockout_configured", "value": false},
		{"op": "add", "path": "/system_access_controls/S1/unsuccessful_attempt_alerting", "value": true},
	])
	rep(alerting).requirements.R5_7_login_limiting == true
	every v in [false, "true", null] {
		neither := json.patch(alerting, [{"op": "replace", "path": "/system_access_controls/S1/unsuccessful_attempt_alerting", "value": v}])
		r := rep(neither)
		r.requirements.R5_7_login_limiting == false
		r.compliant == false
	}
}
