package nerc_cip_main_parts_test

import rego.v1

# Audit 2026-11-28 (M5) for the product entrypoint. One input that meets every check
# nerc_cip_main makes, and, per fact, inputs that break only that fact: exactly that standard
# fails, the entrypoint is not compliant, and every finding is under that standard. Through
# the framework key (nerc_cip.main.compliance_report) too.

now := time.parse_rfc3339_ns("2026-11-29T12:00:00Z")

ns_per_day := 86400000000000

insm_system := {
	"system_id": "S1",
	"esp_name": "ESP-1",
	"impact_categorization": "high",
	"has_external_routable_connectivity": true,
	"network_baseline": {"established": true, "documented": true},
	"anomaly_detection": {"implemented": true, "covers_esp": true},
	"malicious_comm_detection": {"capability_documented": true, "tools": ["ids"]},
	"response_process": {"documented": true, "includes_notification": true, "includes_investigation": true},
}

all_pass := {
	"bes_cyber_systems": [
		{"system_id": "S1", "impact_level": "high"},
		{"system_id": "S2", "impact_level": "low"},
	],
	"categorization_documentation": {"criteria_defined": true, "methodology_documented": true},
	"cybersecurity_organization": {
		"senior_manager": {"designated": true},
		"policies": {"documented": true, "approved": true},
		"low_impact_vendor_remote_access": {
			"allowed": true,
			"determine_method": true,
			"disable_method": true,
			"malicious_communications_detection": true,
		},
	},
	"personnel": [{"person_id": "p1", "training_completed": true, "risk_assessment_completed": true}],
	"electronic_access_points": [{"eap_id": "E1", "deny_by_default": true, "authenticated": true}],
	"remote_access": {
		"policy_documented": true,
		"authentication": {"multi_factor": true, "implemented": true},
		"uses_intermediary_device": true,
		"intermediary_device": {"in_esp": false, "access_controlled": true, "monitored": true},
	},
	"remote_access_sessions": [{"session_id": "RA1", "encryption_enabled": true}],
	"physical_security_perimeters": {"PSP-1": {"boundary_defined": true}},
	"visitor_control_program": {"documented": true, "escort_procedures": true},
	"patch_management": {"S1": {"patches_applied_or_mitigated": true}},
	"malicious_code_protection": {"S1": {"deployed": true}},
	"system_access_controls": {"S1": {"authentication_required": true}},
	"incident_response_plan": {"documented": true, "approved": true},
	"incident_reporting": {"procedures_documented": true},
	"recovery_plans": {"S1": {"documented": true, "conditions_defined": true}},
	"backup_procedures": {"S1": {"documented": true}},
	"baseline_configurations": {"S1": {"documented": true}},
	"vulnerability_assessments": {"S1": {"performed": true}},
	"bes_cyber_system_information": {"inventory_maintained": true},
	"information_protection": {"procedures_documented": true, "access_controls_enforced": true},
	"information_disposal": {"procedures_documented": true},
	"control_center_communications": {
		"inventory_maintained": true,
		"recovery_methods_documented": true,
		"links": [{"link_id": "L1", "encrypted": true, "authenticated": true, "availability_protected": true}],
	},
	"supply_chain_management": {"plan_documented": true, "plan_approved": true, "software_integrity_verification": true},
	"transmission_security_assessments": {"completed": true, "third_party_verified": true},
	"insm": {
		"systems": [insm_system],
		"categorization_review_date": "2026-06-01T00:00:00Z",
		"documentation_review": {"documented": true, "reviewer": "r1", "last_review_date": "2026-06-01T00:00:00Z"},
	},
}

# The entrypoint's verdict per standard, its overall verdict, and the standards its findings
# name (each finding starts "CIP-0NN:"), read from one evaluation of the framework key,
# which carries nerc_cip_main's report and all_violations.
ev(doc) := {
	"parts": {k: v.compliant | some k, v in r.standards},
	"compliant": r.overall_compliant,
	"labels": {substring(v, 0, 7) | some v in r.violations; is_string(v)},
	"key_compliant": r.compliant,
} if {
	r := data.nerc_cip.main.compliance_report with input as doc with time.now_ns as now
}

failed_parts(e) := {k | some k, v in e.parts; v != true}

# JSON-patch one leaf; "remove" when value is the marker "<absent>"
set_leaf(doc, path, value) := json.patch(doc, [{"op": "remove", "path": path}]) if value == "<absent>"

else := json.patch(doc, [{"op": "replace", "path": path, "value": value}])

# A breaking mutation is right when exactly the expected standards fail, the entrypoint and
# the framework key are not compliant, and the findings name exactly those standards.
mutation_right(e, expected) if {
	failed_parts(e) == expected
	e.compliant == false
	e.key_compliant == false
	e.labels == expected
}

bool_facts := {
	"CIP-002": [
		"/categorization_documentation/criteria_defined",
		"/categorization_documentation/methodology_documented",
	],
	"CIP-003": [
		"/cybersecurity_organization/senior_manager/designated",
		"/cybersecurity_organization/policies/documented",
		"/cybersecurity_organization/policies/approved",
		"/cybersecurity_organization/low_impact_vendor_remote_access/determine_method",
		"/cybersecurity_organization/low_impact_vendor_remote_access/disable_method",
		"/cybersecurity_organization/low_impact_vendor_remote_access/malicious_communications_detection",
	],
	"CIP-004": ["/personnel/0/training_completed", "/personnel/0/risk_assessment_completed"],
	"CIP-005": [
		"/electronic_access_points/0/deny_by_default",
		"/electronic_access_points/0/authenticated",
		"/remote_access/policy_documented",
		"/remote_access/authentication/multi_factor",
		"/remote_access/authentication/implemented",
		"/remote_access/uses_intermediary_device",
		"/remote_access/intermediary_device/access_controlled",
		"/remote_access/intermediary_device/monitored",
		"/remote_access_sessions/0/encryption_enabled",
	],
	"CIP-006": [
		"/visitor_control_program/documented",
		"/visitor_control_program/escort_procedures",
		"/physical_security_perimeters/PSP-1/boundary_defined",
	],
	"CIP-007": [
		"/patch_management/S1/patches_applied_or_mitigated",
		"/malicious_code_protection/S1/deployed",
		"/system_access_controls/S1/authentication_required",
	],
	"CIP-008": [
		"/incident_response_plan/documented",
		"/incident_response_plan/approved",
		"/incident_reporting/procedures_documented",
	],
	"CIP-009": [
		"/recovery_plans/S1/documented",
		"/recovery_plans/S1/conditions_defined",
		"/backup_procedures/S1/documented",
	],
	"CIP-010": ["/baseline_configurations/S1/documented", "/vulnerability_assessments/S1/performed"],
	"CIP-011": [
		"/bes_cyber_system_information/inventory_maintained",
		"/information_protection/procedures_documented",
		"/information_protection/access_controls_enforced",
		"/information_disposal/procedures_documented",
	],
	"CIP-012": [
		"/control_center_communications/inventory_maintained",
		"/control_center_communications/recovery_methods_documented",
		"/control_center_communications/links/0/encrypted",
		"/control_center_communications/links/0/authenticated",
		"/control_center_communications/links/0/availability_protected",
	],
	"CIP-013": [
		"/supply_chain_management/plan_documented",
		"/supply_chain_management/plan_approved",
		"/supply_chain_management/software_integrity_verification",
	],
	"CIP-014": [
		"/transmission_security_assessments/completed",
		"/transmission_security_assessments/third_party_verified",
	],
	"CIP-015": [
		"/insm/systems/0/network_baseline/established",
		"/insm/systems/0/network_baseline/documented",
		"/insm/systems/0/anomaly_detection/implemented",
		"/insm/systems/0/anomaly_detection/covers_esp",
		"/insm/systems/0/malicious_comm_detection/capability_documented",
		"/insm/systems/0/response_process/documented",
		"/insm/systems/0/response_process/includes_notification",
		"/insm/systems/0/response_process/includes_investigation",
		"/insm/documentation_review/documented",
	],
}

bool_bad := [false, "false", "true", 1, null, "<absent>"]

bool_failures contains [std, path, value] if {
	some std, paths in bool_facts
	some path in paths
	some value in bool_bad
	not mutation_right(ev(set_leaf(all_pass, path, value)), {std})
}

# Record lists and per-system maps: absent, the wrong type, empty, or holding a record that
# is not an object is a finding for the standard that reads it, never a silent pass.
collection_facts := {
	"/bes_cyber_systems": {"std": {"CIP-002", "CIP-003"}, "kind": "list"},
	"/personnel": {"std": {"CIP-004"}, "kind": "list"},
	"/electronic_access_points": {"std": {"CIP-005"}, "kind": "list"},
	"/physical_security_perimeters": {"std": {"CIP-006"}, "kind": "object"},
	"/patch_management": {"std": {"CIP-007"}, "kind": "object"},
	"/malicious_code_protection": {"std": {"CIP-007"}, "kind": "object"},
	"/system_access_controls": {"std": {"CIP-007"}, "kind": "object"},
	"/recovery_plans": {"std": {"CIP-009"}, "kind": "object"},
	"/backup_procedures": {"std": {"CIP-009"}, "kind": "object"},
	"/baseline_configurations": {"std": {"CIP-010"}, "kind": "object"},
	"/vulnerability_assessments": {"std": {"CIP-010"}, "kind": "object"},
	"/control_center_communications/links": {"std": {"CIP-012"}, "kind": "list"},
	"/insm/systems": {"std": {"CIP-015"}, "kind": "list"},
}

collection_bad(kind) := ["<absent>", null, "false", "x", 1, true, {}, []] if kind == "list"

else := ["<absent>", null, "false", 1, true, {}, [], ["S1"]]

# Missing or unusable inventory takes CIP-003 too: with no inventory, low impact systems
# cannot be ruled out, and the Section 6 facts in all_pass still hold, so CIP-003 stays
# compliant. Only the inventory's own standard fails.
expected_for(path, f) := {"CIP-002"} if path == "/bes_cyber_systems"

else := f.std

collection_failures contains [path, value] if {
	some path, f in collection_facts
	some value in collection_bad(f.kind)
	not mutation_right(ev(set_leaf(all_pass, path, value)), expected_for(path, f))
}

# A record that is not an object (a string, a number, null) fails its standard and keeps a
# finding (an id read from a string used to drop the finding).
record_failures contains [path, value] if {
	some path, std in {
		# a row that is no object names no system and is not readably low, so the per-system records of CIP-007,
		# CIP-009 and CIP-010 cannot be found for it
		"/bes_cyber_systems/0": {"CIP-002", "CIP-007", "CIP-009", "CIP-010"},
		"/personnel/0": {"CIP-004"},
		"/electronic_access_points/0": {"CIP-005"},
		"/remote_access_sessions/0": {"CIP-005"},
		"/control_center_communications/links/0": {"CIP-012"},
	}
	some value in ["x", 1, null, true]
	not mutation_right(ev(set_leaf(all_pass, path, value)), std)
}

test_all_pass_meets_every_standard if {
	e := ev(all_pass)
	failed_parts(e) == set()
	e.compliant == true
	e.key_compliant == true
	e.labels == set()
	r := data.nerc_cip.main.compliance_report with input as all_pass with time.now_ns as now
	r.violation_count == 0
	r.passed_controls == r.total_controls
}

test_every_standard_has_a_mutation if {
	object.keys(ev(all_pass).parts) == object.keys(bool_facts)
}

test_each_boolean_fact_fails_only_its_standard if {
	count(bool_failures) == 0
}

test_each_collection_missing_or_wrong_type_fails_its_standard if {
	count(collection_failures) == 0
}

test_each_record_that_is_not_an_object_fails_its_standard if {
	count(record_failures) == 0
}

# CIP-002: an unknown or missing impact level is a finding.
test_cip_002_invalid_impact_level_fails if {
	every value in ["critical", "", null, 1, "<absent>"] {
		mutation_right(ev(set_leaf(all_pass, "/bes_cyber_systems/0/impact_level", value)), {"CIP-002"})
	}
}

# CIP-003-9 Section 6: allowed must be declared as a boolean; false needs no methods.
test_cip_003_vendor_remote_access_declaration if {
	none := set_leaf(all_pass, "/cybersecurity_organization/low_impact_vendor_remote_access", {"allowed": false})
	ev(none).compliant == true
	every value in ["false", "true", 1, null, "<absent>"] {
		mutation_right(ev(set_leaf(all_pass, "/cybersecurity_organization/low_impact_vendor_remote_access/allowed", value)), {"CIP-003"})
	}
}

# CIP-005 R2.2: [] states there are no Interactive Remote Access sessions; anything else that
# is not a list is a finding.
# CIP-005 R2.1: the Intermediate System must be outside the ESP (NERC Glossary), so in_esp
# passes only as boolean false. true, a string, a number, null and absent each fail CIP-005.
test_cip_005_intermediate_system_inside_esp_fails if {
	every value in [true, "false", "true", 0, 1, null, "<absent>"] {
		mutation_right(ev(set_leaf(all_pass, "/remote_access/intermediary_device/in_esp", value)), {"CIP-005"})
	}
}

test_cip_005_no_sessions_declared_passes if {
	ev(set_leaf(all_pass, "/remote_access_sessions", [])).compliant == true
}

test_cip_005_sessions_missing_or_wrong_type_fails if {
	every value in ["<absent>", null, "false", 1, {}] {
		mutation_right(ev(set_leaf(all_pass, "/remote_access_sessions", value)), {"CIP-005"})
	}
}

# CIP-005 R2: with no remote_access block at all, every R2.1 and R2.3 fact is a finding.
test_cip_005_no_remote_access_facts_fails if {
	every value in ["<absent>", null, "false", {}] {
		mutation_right(ev(set_leaf(all_pass, "/remote_access", value)), {"CIP-005"})
	}
}

# CIP-015 reads typed facts through nerc_cip_cip015: ids, ESP name and reviewer must be
# non-empty strings and the tools a non-empty list.
test_cip_015_typed_facts if {
	every path in ["/insm/systems/0/system_id", "/insm/systems/0/esp_name", "/insm/documentation_review/reviewer"] {
		every value in ["", 1, true, null, "<absent>"] {
			mutation_right(ev(set_leaf(all_pass, path, value)), {"CIP-015"})
		}
	}
	every value in ["ids", {}, [], null, "<absent>"] {
		mutation_right(ev(set_leaf(all_pass, "/insm/systems/0/malicious_comm_detection/tools", value)), {"CIP-015"})
	}
}

test_cip_015_dates if {
	every path in ["/insm/categorization_review_date", "/insm/documentation_review/last_review_date"] {
		every value in ["<absent>", null, "false", "not-a-date", true, now + ns_per_day] {
			mutation_right(ev(set_leaf(all_pass, path, value)), {"CIP-015"})
		}
	}
	mutation_right(ev(set_leaf(all_pass, "/insm/categorization_review_date", (now - (365 * ns_per_day)) - 1)), {"CIP-015"})
	ev(set_leaf(all_pass, "/insm/categorization_review_date", now - (365 * ns_per_day))).compliant == true
	mutation_right(ev(set_leaf(all_pass, "/insm/documentation_review/last_review_date", (now - (455 * ns_per_day)) - 1)), {"CIP-015"})
	ev(set_leaf(all_pass, "/insm/documentation_review/last_review_date", now - (455 * ns_per_day))).compliant == true
}

# A document that is not an object, or empty, never passes and the report stays defined.
test_non_object_input_never_passes if {
	every doc in [{}, [], "false", 1, null, true] {
		r := data.nerc_cip.main.compliance_report with input as doc with time.now_ns as now
		r.compliant == false
		r.violation_count > 0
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
