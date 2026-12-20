package nerc_cip.cip_011_parts_test

import rego.v1

import data.nerc_cip.cip_011 as c

# Audit 2026-11-28 (M5). One input that meets every CIP-011-3 requirement part the module
# evaluates, and, per part, inputs that break only that fact. The parity tests matched a
# sentence on empty input and could not see whether a part passes or fails on a given fact.

now := time.parse_rfc3339_ns("2026-11-29T12:00:00Z")

ns_per_day := 86400000000000

rep(doc) := r if {
	r := c.report with input as doc with time.now_ns as now
}

all_pass := {
	"bes_cyber_system_information": {
		"inventory_maintained": true,
		"classification_performed": true,
		"handling_procedures_defined": true,
		"categories": {
			"oca_addressed": true,
			"network_diagrams": true,
			"device_configurations": true,
			"vulnerability_assessments": true,
			"security_plans": true,
			"incident_response_plans": true,
		},
	},
	"information_protection": {
		"program_documented": true,
		"procedures_documented": true,
		"storage_controls_implemented": true,
		"transmission_controls_implemented": true,
		"access_controls_enforced": true,
	},
	"information_access": [{
		"authorization_documented": true,
		"need_to_know_verified": true,
		"access_review_performed": true,
		"access_termination_timely": true,
	}],
	"bcsi_access_list": [{"person_id": "p1", "need_to_know_documented": true, "last_review_date": "2026-06-01T00:00:00Z"}],
	"bcsi_storage": {
		"encryption_at_rest": true,
		"access_controls_implemented": true,
		"physical_protection_implemented": true,
		"electronic": {"authentication_required": true, "authorization_enforced": true, "logging_enabled": true},
		"physical": {"access_controlled": true, "access_logged": true},
	},
	"bcsi_transmissions": [{"outside_esp": true, "encrypted": true, "recipient_authorized": true, "transmission_logged": true}],
	"information_disposal": {
		"procedures_documented": true,
		"secure_deletion_methods": true,
		"disposal_documentation": true,
		"media_sanitization": true,
	},
	"media_disposals": [{"sanitization_performed": true, "sanitization_method_documented": true, "verification_completed": true}],
	"system_redeployments": [{"bcsi_cleared": true, "clearing_method_documented": true}],
	"bcsi_third_party_sharing": [{
		"nda_or_agreement_in_place": true,
		"agreement_includes_security_requirements": true,
		"recipient_access_need_documented": true,
		"sharing_logged": true,
	}],
}

# JSON-patch one leaf; "remove" when value is the marker "<absent>"
set_leaf(doc, path, value) := json.patch(doc, [{"op": "remove", "path": path}]) if value == "<absent>"

else := json.patch(doc, [{"op": "replace", "path": path, "value": value}])

parts(r) := r.requirements

failed_parts(r) := {k | some k, v in parts(r); v != true}

labels(r) := {v.requirement | some v in r.violations}

label := {
	"R1_1_bcsi_identified": "R1.1",
	"R1_1_categories_addressed": "R1.1",
	"R1_2_protection_program": "R1.2",
	"R1_2_access_controls": "R1.2",
	"R1_2_need_to_know": "R1.2",
	"R1_2_access_reviewed": "R1.2",
	"R1_2_storage_protected": "R1.2",
	"R1_2_electronic_access_controlled": "R1.2",
	"R1_2_physical_access_controlled": "R1.2",
	"R1_2_transmission_protected": "R1.2",
	"R1_2_third_party_agreements": "R1.2",
	"R2_1_redeployment_bcsi_cleared": "R2.1",
	"R2_2_disposal_procedures": "R2.2",
	"R2_2_media_sanitization": "R2.2",
}

bool_facts := {
	"R1_1_bcsi_identified": [
		"/bes_cyber_system_information/inventory_maintained",
		"/bes_cyber_system_information/classification_performed",
		"/bes_cyber_system_information/handling_procedures_defined",
	],
	"R1_1_categories_addressed": [
		"/bes_cyber_system_information/categories/oca_addressed",
		"/bes_cyber_system_information/categories/network_diagrams",
		"/bes_cyber_system_information/categories/device_configurations",
		"/bes_cyber_system_information/categories/vulnerability_assessments",
		"/bes_cyber_system_information/categories/security_plans",
		"/bes_cyber_system_information/categories/incident_response_plans",
	],
	"R1_2_protection_program": [
		"/information_protection/program_documented",
		"/information_protection/procedures_documented",
		"/information_protection/storage_controls_implemented",
		"/information_protection/transmission_controls_implemented",
		"/information_protection/access_controls_enforced",
	],
	"R1_2_access_controls": [
		"/information_access/0/authorization_documented",
		"/information_access/0/need_to_know_verified",
		"/information_access/0/access_review_performed",
		"/information_access/0/access_termination_timely",
	],
	"R1_2_need_to_know": ["/bcsi_access_list/0/need_to_know_documented"],
	"R1_2_storage_protected": [
		"/bcsi_storage/encryption_at_rest",
		"/bcsi_storage/access_controls_implemented",
		"/bcsi_storage/physical_protection_implemented",
	],
	"R1_2_electronic_access_controlled": [
		"/bcsi_storage/electronic/authentication_required",
		"/bcsi_storage/electronic/authorization_enforced",
		"/bcsi_storage/electronic/logging_enabled",
	],
	"R1_2_physical_access_controlled": [
		"/bcsi_storage/physical/access_controlled",
		"/bcsi_storage/physical/access_logged",
	],
	"R1_2_transmission_protected": [
		"/bcsi_transmissions/0/encrypted",
		"/bcsi_transmissions/0/recipient_authorized",
		"/bcsi_transmissions/0/transmission_logged",
	],
	"R1_2_third_party_agreements": [
		"/bcsi_third_party_sharing/0/nda_or_agreement_in_place",
		"/bcsi_third_party_sharing/0/agreement_includes_security_requirements",
		"/bcsi_third_party_sharing/0/recipient_access_need_documented",
		"/bcsi_third_party_sharing/0/sharing_logged",
	],
	"R2_1_redeployment_bcsi_cleared": [
		"/system_redeployments/0/bcsi_cleared",
		"/system_redeployments/0/clearing_method_documented",
	],
	"R2_2_disposal_procedures": [
		"/information_disposal/procedures_documented",
		"/information_disposal/secure_deletion_methods",
		"/information_disposal/disposal_documentation",
		"/information_disposal/media_sanitization",
	],
	"R2_2_media_sanitization": [
		"/media_disposals/0/sanitization_performed",
		"/media_disposals/0/sanitization_method_documented",
		"/media_disposals/0/verification_completed",
	],
}

co_flip := {}

date_facts := {"R1_2_access_reviewed": {"/bcsi_access_list/0/last_review_date": 455}}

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

# Each record list is the evidence its part reads. Absent or not a list is a finding, not a
# vacuous pass.
list_part := {
	"/information_access": "R1_2_access_controls",
	"/bcsi_access_list": "R1_2_need_to_know",
	"/bcsi_transmissions": "R1_2_transmission_protected",
	"/media_disposals": "R2_2_media_sanitization",
	"/system_redeployments": "R2_1_redeployment_bcsi_cleared",
	"/bcsi_third_party_sharing": "R1_2_third_party_agreements",
}

# the access list feeds two parts
list_co_flip := {"/bcsi_access_list": {"R1_2_access_reviewed"}}

list_failures contains [path, value] if {
	some path, key in list_part
	some value in ["<absent>", null, "false", true, 1, {}]
	r := rep(set_leaf(all_pass, path, value))
	expected := {key} | object.get(list_co_flip, path, set())
	not mutation_right(r, expected)
}

test_each_record_list_missing_fails_its_part if {
	count(list_failures) == 0
}

# An empty list states there are no such records, except the BCSI access list, where an
# empty list is no evidence of who has access.
test_empty_record_lists_declare_none if {
	every path in ["/information_access", "/bcsi_transmissions", "/media_disposals", "/system_redeployments", "/bcsi_third_party_sharing"] {
		rep(set_leaf(all_pass, path, [])).compliant == true
	}
	failed_parts(rep(set_leaf(all_pass, "/bcsi_access_list", []))) == {"R1_2_need_to_know", "R1_2_access_reviewed"}
}

# `false` declares no redeployments and no third-party sharing.
test_false_declares_no_redeployments_or_sharing if {
	rep(set_leaf(all_pass, "/system_redeployments", false)).compliant == true
	rep(set_leaf(all_pass, "/bcsi_third_party_sharing", false)).compliant == true
}

# A transmission inside the ESP (outside_esp: false) needs no transmission protection; any
# other outside_esp value is read as outside the ESP.
test_transmission_inside_esp_is_exempt if {
	doc := set_leaf(set_leaf(all_pass, "/bcsi_transmissions/0/outside_esp", false), "/bcsi_transmissions/0/encrypted", false)
	rep(doc).compliant == true
}

test_transmission_with_undeclared_location_is_judged if {
	every value in ["false", "true", 1, null, "<absent>"] {
		doc := set_leaf(set_leaf(all_pass, "/bcsi_transmissions/0/outside_esp", value), "/bcsi_transmissions/0/encrypted", false)
		failed_parts(rep(doc)) == {"R1_2_transmission_protected"}
	}
}

# The older encryption_used spelling is accepted in place of encrypted.
test_transmission_encryption_used_spelling if {
	doc := json.patch(all_pass, [
		{"op": "remove", "path": "/bcsi_transmissions/0/encrypted"},
		{"op": "add", "path": "/bcsi_transmissions/0/encryption_used", "value": true},
	])
	rep(doc).compliant == true
	bad := json.patch(doc, [{"op": "replace", "path": "/bcsi_transmissions/0/encryption_used", "value": "true"}])
	failed_parts(rep(bad)) == {"R1_2_transmission_protected"}
}

# The same input with every date moved to keep its distance from today. The tests above pin the clock; the bad-input
# harness and the schema generator evaluate with the real one, and there `all_pass` stops passing once its dates are too old.
all_pass_dated_from_today := json.patch(all_pass, [{"op": "replace", "path": path, "value": moved} |
	[path, value] := walk(all_pass)
	is_string(value)
	regex.match(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z$`, value)
	moved := time.format([time.parse_rfc3339_ns(value) + (time.now_ns() - now), "UTC", "2006-01-02T15:04:05Z07:00"])
])
