package nerc.cip.simplified_parts_test

import rego.v1

# Audit 2026-11-28 (M5). One input that meets the five standards nerc.cip.simplified evaluates
# and, per fact, inputs that break only that fact: exactly that standard fails and its finding
# appears.

all_pass := {
	"bes_cyber_systems": [{"system_id": "S1", "system_name": "EMS", "impact_categorization": "high"}],
	"categorization_documentation": {"criteria_defined": true, "methodology_documented": true, "rationale_provided": true},
	"cybersecurity_organization": {
		"senior_manager": {"designated": true, "authority_documented": true, "responsibilities_defined": true},
		"policies": {"documented": true, "approved": true},
	},
	"personnel": [{
		"person_id": "p1",
		"access_level": "authorized_electronic_access",
		"risk_assessment": {"completed": true},
		"cybersecurity_training": {"completed": true},
	}],
	"electronic_security_perimeters": {"S1": {"documented": true}},
	"physical_security_perimeters": {"S1": {"boundary_defined": true}},
	"electronic_access_points": [{"access_control": {"enabled": true}, "monitoring": {"enabled": true}}],
	"physical_access_controls": [{"authentication_required": true, "monitoring_enabled": true}],
}

part_true(doc, "CIP-002") if data.nerc.cip.simplified.bes_cyber_system_categorization_compliant with input as doc

part_true(doc, "CIP-003") if data.nerc.cip.simplified.cyber_security_organization_compliant with input as doc

part_true(doc, "CIP-004") if data.nerc.cip.simplified.personnel_risk_assessment_compliant with input as doc

part_true(doc, "CIP-005") if data.nerc.cip.simplified.electronic_security_perimeter_compliant with input as doc

part_true(doc, "CIP-006") if data.nerc.cip.simplified.physical_security_compliant with input as doc

compliant(doc) if data.nerc.cip.simplified.nerc_cip_compliant with input as doc

labels(doc) := {v.standard | some v in data.nerc.cip.simplified.nerc_cip_violations with input as doc}

failed(doc) := {std | some std in {"CIP-002", "CIP-003", "CIP-004", "CIP-005", "CIP-006"}; not part_true(doc, std)}

right(doc, expected) if {
	failed(doc) == expected
	not compliant(doc)
	labels(doc) == expected
}

set_leaf(doc, path, value) := json.patch(doc, [{"op": "remove", "path": path}]) if value == "<absent>"

else := json.patch(doc, [{"op": "replace", "path": path, "value": value}])

bool_facts := {
	"CIP-002": [
		"/categorization_documentation/criteria_defined",
		"/categorization_documentation/methodology_documented",
		"/categorization_documentation/rationale_provided",
	],
	"CIP-003": [
		"/cybersecurity_organization/senior_manager/designated",
		"/cybersecurity_organization/senior_manager/authority_documented",
		"/cybersecurity_organization/senior_manager/responsibilities_defined",
		"/cybersecurity_organization/policies/documented",
		"/cybersecurity_organization/policies/approved",
	],
	"CIP-004": ["/personnel/0/risk_assessment/completed", "/personnel/0/cybersecurity_training/completed"],
	"CIP-005": [
		"/electronic_security_perimeters/S1/documented",
		"/electronic_access_points/0/access_control/enabled",
		"/electronic_access_points/0/monitoring/enabled",
	],
	"CIP-006": [
		"/physical_security_perimeters/S1/boundary_defined",
		"/physical_access_controls/0/authentication_required",
		"/physical_access_controls/0/monitoring_enabled",
	],
}

bool_failures contains [std, path, value] if {
	some std, paths in bool_facts
	some path in paths
	some value in [false, "false", "true", 1, null, "<absent>"]
	not right(set_leaf(all_pass, path, value), {std})
}

list_facts := {
	"/personnel": {"CIP-004"},
	"/electronic_access_points": {"CIP-005"},
	"/physical_access_controls": {"CIP-006"},
}

list_failures contains [path, value] if {
	some path, expected in list_facts
	some value in ["<absent>", null, "false", 1, true, {}, []]
	not right(set_leaf(all_pass, path, value), expected)
}

test_all_pass_meets_every_standard if {
	failed(all_pass) == set()
	compliant(all_pass)
	labels(all_pass) == set()
}

test_each_boolean_fact_fails_only_its_standard if {
	count(bool_failures) == 0
}

test_each_record_list_missing_or_wrong_type_fails_its_standard if {
	count(list_failures) == 0
}

# The inventory: not a list, or empty, fails CIP-002; and it can no longer rule out high or
# medium systems, so the perimeter, access-point and personnel evidence stays required.
test_inventory_missing_or_wrong_type_fails_cip_002 if {
	every value in ["<absent>", null, "false", 1, {}, []] {
		doc := set_leaf(all_pass, "/bes_cyber_systems", value)
		"CIP-002" in failed(doc)
		not compliant(doc)
	}
	no_eap := json.patch(all_pass, [
		{"op": "replace", "path": "/bes_cyber_systems", "value": "false"},
		{"op": "remove", "path": "/electronic_access_points"},
	])
	"CIP-005" in failed(no_eap)
}

test_system_ids_and_impact_are_typed if {
	# the perimeters are looked up by system_id, so a bad id also fails CIP-005 and CIP-006
	every value in ["", 1, true, null, "<absent>"] {
		right(set_leaf(all_pass, "/bes_cyber_systems/0/system_name", value), {"CIP-002"})
		right(set_leaf(all_pass, "/bes_cyber_systems/0/system_id", value), {"CIP-002", "CIP-005", "CIP-006"})
	}
	every value in ["critical", "", null, "<absent>"] {
		"CIP-002" in failed(set_leaf(all_pass, "/bes_cyber_systems/0/impact_categorization", value))
	}
}

# With only low impact systems, perimeter and access-point evidence may be left out, but a
# value that is present and not a list is not absence.
test_low_impact_only_needs_no_access_point_lists if {
	low := json.patch(all_pass, [
		{"op": "replace", "path": "/bes_cyber_systems/0/impact_categorization", "value": "low"},
		{"op": "remove", "path": "/electronic_access_points"},
		{"op": "remove", "path": "/physical_access_controls"},
		{"op": "remove", "path": "/personnel"},
	])
	compliant(low)
	every value in [false, "false", 1] {
		not compliant(json.patch(low, [{"op": "add", "path": "/electronic_access_points", "value": value}]))
		not compliant(json.patch(low, [{"op": "add", "path": "/physical_access_controls", "value": value}]))
		not compliant(json.patch(low, [{"op": "add", "path": "/personnel", "value": value}]))
	}
}
