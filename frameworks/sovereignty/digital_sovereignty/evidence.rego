# METADATA
# title: "Digital sovereignty — shared row-evidence helpers"
# custom:
#   class: compliance
#   framework: digital_sovereignty
#   source: aac
#   domains: [sovereignty, data-residency]
#   coverage:
#     checks: 0
#     cited: 0
#     density: unrecognised
#     basis: role
#     tested: false
#     entrypoint: none
#     guard: n/a
#     as_of: v2.8.0
package digital_sovereignty.evidence

import rego.v1

# What the sovereignty domains share about evidence: which rows and lists they cannot be judged without. A row whose
# selector (a classification, a deployment type, an access level, a flag) is missing, null or of the wrong type stays
# in scope, is read as the strictest class, and is a finding on every control that reads the selector.
#
# The domains read RULES of this package and call none of its functions: the product uploads policies one file at a
# time, and OPA refuses a module that calls a function of a package that is not loaded yet (make check-per-file-load).
# When this package is absent a domain is never compliant.

default _input := {}

_input := input if is_object(input)

# The jurisdictions the entity approved, as names: null, a boolean, a number or "" in the list is no jurisdiction
# (with [null] approved a row whose country was null counted as inside). Every domain reads this rule.
approved_jurisdictions := [x |
	is_array(object.get(_input, "approved_jurisdictions", null))
	some x in _input.approved_jurisdictions
	is_string(x)
	not lower(trim_space(x)) in {"", "true", "false", "yes", "null"} # "no" stays: NO is Norway
]

classes := {"public", "internal", "sensitive", "restricted", "sovereign"}

# A class outside these sets (missing, null, not text, unrecognised) is regulated, and strict.
unregulated_classes := {"public", "internal"}

not_strict_classes := {"public", "internal", "sensitive"}

# [[section, field, recognised values, controls that read it]]
_row_fields := {
	"ai_sovereignty": [
		["ai_services", "data_classification_processed", classes, ["AI-001", "AI-002", "AI-003", "AI-011"]],
		["ai_services", "deployment_type", {"saas", "self_hosted", "on_prem", "sovereign_cloud"}, ["AI-001"]],
		["ai_services", "data_sent_for_inference", {true, false}, ["AI-001"]],
		["ai_services", "data_used_for_training", {true, false}, ["AI-002"]],
		["ml_models", "origin", {"internal", "open_source", "commercial", "foreign_govt"}, ["AI-005"]],
	],
	"cryptographic_sovereignty": [
		["encrypted_resources", "data_classification", classes, ["CS-001", "CS-002", "CS-003", "CS-004"]],
		["encrypted_resources_in_transit", "involves_regulated_data", {true, false}, ["CS-010"]],
	],
	"data_residency": [
		["cloud_resources", "data_classification", classes, ["DR-002"]],
		["cloud_resources", "infrastructure_type", {"on_prem", "private_cloud", "sovereign_cloud", "public_cloud"}, ["DR-002"]],
		["data_flows", "data_classification", classes, ["DR-008", "DR-009"]],
	],
	"infrastructure_sovereignty": [
		["infrastructure_components", "data_classification", classes, ["IS-001", "IS-002", "IS-007", "IS-017"]],
		["hardware_components", "component_type", {"server", "network_device", "storage_controller", "hsm"}, ["IS-005", "IS-014"]],
	],
	"network_sovereignty": [
		["network_segments", "handles_regulated_data", {true, false}, ["NS-011"]],
	],
	"operational_sovereignty": [
		["personnel", "access_level", {"admin", "privileged", "standard", "read_only"}, ["OS-001", "OS-002", "OS-003"]],
		["personnel", "foreign_government_connection", {true, false}, ["OS-003"]],
		["vendor_access", "data_classification_accessed", classes, ["OS-004", "OS-005", "OS-012", "OS-013"]],
	],
	"software_sovereignty": [
		["software_components", "component_type", {"os", "middleware", "application", "library", "firmware"}, ["SS-004", "SS-017"]],
		["software_components", "forced_update_mechanism", {true, false}, ["SS-013"]],
		["software_components", "telemetry_to_vendor", {true, false}, ["SS-006"]],
		["software_components", "license_type", {"open_source", "proprietary", "dual"}, ["SS-018"]],
		["update_mechanisms", "update_type", {"automatic", "manual", "vendor_pushed", "airgapped"}, ["SS-005", "SS-012"]],
	],
}

# [[section, controls]]: the rows must be objects
_row_objects := {
	"data_residency": [["backup_configurations", ["DR-003", "DR-012"]], ["dr_configurations", ["DR-004"]]],
	"infrastructure_sovereignty": [["cloud_providers", ["IS-003", "IS-004"]]],
	"software_sovereignty": [["update_mechanisms", ["SS-005", "SS-012"]]],
}

# [[path, controls]]: the list must be sent, empty when there is none
_lists := {
	"infrastructure_sovereignty": [["cloud_providers", ["IS-003", "IS-004"]], ["hardware_components", ["IS-005", "IS-006", "IS-014"]], ["infrastructure_components", ["IS-001", "IS-002", "IS-007", "IS-017"]], ["vendor_lock_in_assessment.proprietary_api_dependencies", ["IS-018"]]],
	"network_sovereignty": [["network_segments", ["NS-011"]]],
	"operational_sovereignty": [["personnel", ["OS-001", "OS-002", "OS-003"]], ["vendor_access", ["OS-004", "OS-005", "OS-011", "OS-012", "OS-013"]], ["support_contracts", ["OS-006", "OS-014", "OS-015"]]],
	"software_sovereignty": [["software_components", ["SS-004", "SS-006", "SS-013", "SS-017", "SS-018"]], ["update_mechanisms", ["SS-005", "SS-012"]], ["code_repositories", ["SS-010", "SS-016"]]],
	"geopolitical_sovereignty": [["geopolitical_risk.geopolitical_event_triggers", ["GT-002"]], ["geopolitical_risk.country_exit_procedures", ["GT-003"]]],
}

by_domain[domain] := (rows | objects) | lists if {
	some domain in (object.keys(_row_fields) | object.keys(_lists))
	rows := _unreadable_rows(domain, object.get(_row_fields, domain, []))
	objects := _malformed_rows(domain, object.get(_row_objects, domain, []))
	lists := _undeclared_lists(domain, object.get(_lists, domain, []))
}

# Why a row's field is not usable evidence, or undefined when it is.
_problem(row, field, allowed) := "evidence invalid — row is not an object" if {
	not is_object(row)
} else := sprintf("evidence missing — %s not recorded", [field]) if {
	object.get(row, field, null) == null
} else := sprintf("evidence invalid — %s is %s, expected one of %s", [field, json.marshal(object.get(row, field, null)), concat(", ", sort([json.marshal(a) | some a in allowed]))]) if {
	not object.get(row, field, null) in allowed
}

_finding(domain, control, problem_text, remediation) := {
	"domain": domain,
	"control": control,
	"severity": "high",
	"description": concat(": ", [control, problem_text]),
	"remediation": remediation,
}

# Row fields that are missing, null, of the wrong type or not a recognised value. specs: [[section, field, allowed, controls]].
_unreadable_rows(domain, specs) := {f |
	some [section, field, allowed, controls] in specs
	rows := object.get(_input, section, null)
	is_array(rows)
	some i, row in rows
	text := _problem(row, field, allowed)
	some control in controls
	f := _finding(
		domain, control, sprintf("%s in %s[%d]", [text, section, i]),
		sprintf("Record %s on every %s row so the row can be assessed; an unrecorded or unrecognised value is read as the strictest case", [field, section]),
	)
}

# Rows that are not objects. specs: [[section, controls]].
_malformed_rows(domain, specs) := {f |
	some [section, controls] in specs
	rows := object.get(_input, section, null)
	is_array(rows)
	some i, row in rows
	not is_object(row)
	some control in controls
	f := _finding(domain, control, sprintf("evidence invalid — %s[%d] is not an object", [section, i]), sprintf("Send every %s row as an object", [section]))
}

# List sections that were not sent as a list: "none" is an empty list. specs: [[path, controls]], path "a.b" for input.a.b.
_undeclared_lists(domain, specs) := {f |
	some [path, controls] in specs
	not is_array(object.get(_input, split(path, "."), null))
	some control in controls
	f := _finding(domain, control, sprintf("evidence missing — %s not declared", [path]), sprintf("Provide %s (an empty list when there is none) so the controls that read it can be assessed", [path]))
}
