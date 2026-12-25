# METADATA
# title: "NERC CIP (Critical Infrastructure Protection) Standards — Self-Contained Evaluator"
# custom:
#   class: ot
#   framework: nerc_cip
#   source: nerc
#   domains: [ot, energy, bulk-electric]
#   coverage:
#     checks: 83
#     cited: 16
#     density: orchestrator
#     basis: role
#     tested: true
#     entrypoint: report
#     guard: self
#     as_of: v2.8.0
package nerc_cip_main

import rego.v1

# NERC CIP (Critical Infrastructure Protection) Standards — Self-Contained Evaluator
# Covers CIP-002 through CIP-015 (all active standards)
#
# Regulatory Authority: North American Electric Reliability Corporation (NERC)
# Enforced by: FERC (US), applicable provincial regulators (Canada)
# Penalties: Up to $1,000,000 per violation per day
#
# This policy evaluates all CIP standards inline from input data.
# CIP-015 is also evaluated by nerc_cip_cip015 for detailed INSM reporting.

import data.nerc_cip_cip015

# Evidence shapes (audit 2026-11-28 M5). A record list must be a non-empty list and a
# per-system map a non-empty object: count() of a string is its length, and iterating a
# string, a number or the wrong collection type checks nothing, so a wrong-typed value
# passed as "evidence present, no findings". An id for a finding is read only from an
# object (object.get on a string is an error, which dropped the finding).
_nonempty_list(x) if {
	is_array(x)
	count(x) > 0
}

_nonempty_object(x) if {
	is_object(x)
	count(x) > 0
}

_in(path) := object.get(input, path, null)

_id(record, key) := _id_or(record, key, "unknown")

_id_or(record, key, fallback) := object.get(record, key, fallback) if is_object(record)

else := fallback

# =============================================================================
# Entities without high or medium impact BES Cyber Systems
# =============================================================================

# CIP-004-7, CIP-005-7, CIP-006-6, CIP-007-6, CIP-008-6, CIP-009-6, CIP-010-4, CIP-011-3 and CIP-013-2, section
# 4.2.3.5, exempt "Responsible Entities that identify that they have no BES Cyber Systems categorized as high impact or
# medium impact" (https://www.nerc.com/globalassets/standards/reliability-standards/cip/cip-0NN-N.pdf, section 4.2.3.5
# of each). With every system of the inventory readable and rated low, and no system rated high or medium anywhere
# else in the input, these nine standards are not applicable: no finding, and counted apart from the standards that
# pass. CIP-002, CIP-003 (Attachment 1 for low impact), CIP-012, CIP-014 and CIP-015 are judged as before.
default _every_system_rated_low := false

_every_system_rated_low if {
	_nonempty_list(_in(["bes_cyber_systems"]))
	every s in input.bes_cyber_systems {
		_rating(s) == "low"
	}
	not _rated_higher_elsewhere
}

# A record outside the inventory that rates a system high or medium (insm.systems, electronic_access_control_systems
# ...) contradicts an inventory that rates every system low: the exemption is not granted, and CIP-002 names the
# system when the inventory does not hold it as high or medium.
_rated_higher_elsewhere if count(_higher_elsewhere) > 0

_higher_elsewhere contains [concat(".", [sprintf("%v", [x]) | some x in path]), _named(node)] if {
	walk(input, [path, node])
	count(path) > 0
	path[0] != "bes_cyber_systems"
	is_object(node)
	_rating(node) in {"high", "medium"}
}

_named(node) := id if {
	some k in ["system_id", "associated_bes_system_id", "bes_cyber_system_id"]
	id := _system_id_of(node[k])
} else := "<no system id>"

_system_id_of(v) := trim_space(v) if {
	is_string(v)
	trim_space(v) != ""
}

standards_not_applicable := ["CIP-004", "CIP-005", "CIP-006", "CIP-007", "CIP-008", "CIP-009", "CIP-010", "CIP-011", "CIP-013"] if {
	_every_system_rated_low
} else := []

security_perimeter_violations contains msg if {
	some msg in _security_perimeter_violations
	not _every_system_rated_low
}

physical_security_violations contains msg if {
	some msg in _physical_security_violations
	not _every_system_rated_low
}

system_security_violations contains msg if {
	some msg in _system_security_violations
	not _every_system_rated_low
}

recovery_plan_violations contains msg if {
	some msg in _recovery_plan_violations
	not _every_system_rated_low
}

config_management_violations contains msg if {
	some msg in _config_management_violations
	not _every_system_rated_low
}

personnel_violations contains msg if {
	some msg in _personnel_violations
	not _every_system_rated_low
}

incident_response_violations contains msg if {
	some msg in _incident_response_violations
	not _every_system_rated_low
}

information_protection_violations contains msg if {
	some msg in _information_protection_violations
	not _every_system_rated_low
}

supply_chain_violations contains msg if {
	some msg in _supply_chain_violations
	not _every_system_rated_low
}

# =============================================================================
# CIP-002: BES Cyber System Categorization
# =============================================================================

# The impact rating of a row, under the key impact_categorization or impact_level: the CIP modules read the first and
# nerc_cip.main the second, so an inventory written for one was read as unrated by the other. Two different ratings
# in one row (letter case and blanks apart), or one that is null, are no rating (null): the row is judged as in scope and reported by CIP-002.
_rating(row) := r if {
	stated := {_rating_word(row[k]) | some k in ["impact_categorization", "impact_level"]}
	count(stated) == 1
	some r in stated
} else := null

_rating_word(v) := lower(trim_space(v)) if {
	is_string(v)
} else := null

_valid_impact(s) if {
	is_object(s)
	_rating(s) in {"high", "medium", "low"}
}

all_bes_cyber_systems_categorized if {
	_nonempty_list(_in(["bes_cyber_systems"]))
	every s in input.bes_cyber_systems {
		_valid_impact(s)
	}
}

# Findings for every CIP-002 gate, so compliant=false never has an empty list.
cip_002_violations contains "CIP-002: evidence missing — bes_cyber_systems not collected (not a non-empty list)" if {
	not _nonempty_list(_in(["bes_cyber_systems"]))
}

cip_002_violations contains msg if {
	_nonempty_list(_in(["bes_cyber_systems"]))
	some s in input.bes_cyber_systems
	not _valid_impact(s)
	msg := sprintf("CIP-002: BES Cyber System %v has no valid impact categorization (high/medium/low)", [_id(s, "system_id")])
}

# Every row names its system: the per-system records of CIP-007, CIP-009 and CIP-010 are keyed by system_id, so a row
# without one cannot be tied to its records.
cip_002_violations contains msg if {
	_nonempty_list(_in(["bes_cyber_systems"]))
	some i, s in input.bes_cyber_systems
	not _system_id_of(object.get(s, "system_id", null))
	msg := sprintf("CIP-002: BES Cyber System at bes_cyber_systems[%d] has no system_id, so its records cannot be found", [i])
}

cip_002_violations contains msg if {
	some [where, id] in _higher_elsewhere
	id != "<no system id>" # a record that names no system is reported by its own standard (CIP-015 for insm.systems)
	not id in _inventory_high_medium_ids
	msg := sprintf("CIP-002: system %v is rated high or medium in %v but not in bes_cyber_systems", [id, where])
}

_inventory_high_medium_ids contains id if {
	some s in _in_scope_rows
	id := _system_id_of(object.get(s, "system_id", null))
}

cip_002_violations contains "CIP-002: Categorization criteria not defined" if {
	not input.categorization_documentation.criteria_defined == true
}

cip_002_violations contains "CIP-002: Categorization methodology not documented" if {
	not input.categorization_documentation.methodology_documented == true
}

default cip_002_compliant := false

cip_002_compliant if {
	all_bes_cyber_systems_categorized
	every s in input.bes_cyber_systems {
		_system_id_of(object.get(s, "system_id", null))
	}
	every pair in _higher_elsewhere {
		pair[1] in (_inventory_high_medium_ids | {"<no system id>"})
	}
	input.categorization_documentation.criteria_defined == true
	input.categorization_documentation.methodology_documented == true
}

# =============================================================================
# CIP-003: Security Management Controls
# =============================================================================

organization_violations contains msg if {
	not input.cybersecurity_organization.senior_manager.designated == true
	msg := "CIP-003: No designated CIP Senior Manager"
}

organization_violations contains msg if {
	not input.cybersecurity_organization.policies.documented == true
	msg := "CIP-003: Cybersecurity policies not documented"
}

organization_violations contains msg if {
	not input.cybersecurity_organization.policies.approved == true
	msg := "CIP-003: Cybersecurity policies not approved"
}

# CIP-003-9 (US enforceable 2026-04-01), Attachment 1 Section 6: vendor electronic
# remote access to assets containing low impact BES Cyber Systems. Applies when
# the inventory holds a low impact system or one without a readable rating, and also when there is no inventory
# (absence of an inventory is not absence of low impact systems). Not allowing
# vendor remote access must be stated with `allowed: false`.
low_impact_systems_possible if not _nonempty_list(_in(["bes_cyber_systems"]))

low_impact_systems_possible if {
	_nonempty_list(_in(["bes_cyber_systems"]))
	some s in input.bes_cyber_systems
	not _rating(s) in {"high", "medium"}
}

organization_violations contains msg if {
	low_impact_systems_possible
	not is_boolean(object.get(input, ["cybersecurity_organization", "low_impact_vendor_remote_access", "allowed"], null))
	msg := "CIP-003: evidence missing — cybersecurity_organization.low_impact_vendor_remote_access.allowed not declared (CIP-003-9 Attachment 1 Section 6)"
}

organization_violations contains msg if {
	low_impact_systems_possible
	input.cybersecurity_organization.low_impact_vendor_remote_access.allowed == true
	some method, section in {"determine_method": "6.1", "disable_method": "6.2", "malicious_communications_detection": "6.3"}
	not input.cybersecurity_organization.low_impact_vendor_remote_access[method] == true
	msg := sprintf("CIP-003: Vendor electronic remote access to low impact BES Cyber Systems is allowed but %s is not in place (CIP-003-9 Attachment 1 Section %s)", [method, section])
}

default cip_003_compliant := false

cip_003_compliant if {
	count(organization_violations) == 0
	input.cybersecurity_organization.senior_manager.designated == true
	input.cybersecurity_organization.policies.documented == true
}

# =============================================================================
# CIP-004: Personnel and Training
# =============================================================================

_personnel_violations contains msg if {
	_nonempty_list(_in(["personnel"]))
	some person in input.personnel
	not person.training_completed == true
	msg := sprintf("CIP-004: Person %v has not completed CIP training", [_id(person, "person_id")])
}

_personnel_violations contains msg if {
	_nonempty_list(_in(["personnel"]))
	some person in input.personnel
	not person.risk_assessment_completed == true
	msg := sprintf("CIP-004: Person %v has no completed risk assessment", [_id(person, "person_id")])
}

_personnel_violations contains "CIP-004: evidence missing — personnel records not collected (not a non-empty list)" if {
	not _nonempty_list(_in(["personnel"]))
}

default cip_004_compliant := false

cip_004_compliant if _every_system_rated_low

cip_004_compliant if {
	count(personnel_violations) == 0
	_nonempty_list(_in(["personnel"]))
}

# =============================================================================
# CIP-005: Electronic Security Perimeters
# =============================================================================

_security_perimeter_violations contains msg if {
	_nonempty_list(_in(["electronic_access_points"]))
	some eap in input.electronic_access_points
	not eap.deny_by_default == true
	msg := sprintf("CIP-005: EAP %v does not enforce deny-by-default", [_id(eap, "eap_id")])
}

_security_perimeter_violations contains msg if {
	_nonempty_list(_in(["electronic_access_points"]))
	some eap in input.electronic_access_points
	not eap.authenticated == true
	msg := sprintf("CIP-005: EAP %v does not require authentication", [_id(eap, "eap_id")])
}

_security_perimeter_violations contains "CIP-005: evidence missing — electronic_access_points not collected (not a non-empty list)" if {
	not _nonempty_list(_in(["electronic_access_points"]))
}

# CIP-005-7 R2: Interactive Remote Access (audit 2026-11-28 M5: the entrypoint read only
# the EAPs, so a document with no remote-access facts passed CIP-005). Same facts and the
# same rule as cip_005_electronic_security.rego: each fact below passes only as boolean true;
# false, missing or another type is a finding.
#   R2.1 Intermediate System: remote_access.uses_intermediary_device and
#        remote_access.intermediary_device.{access_controlled, monitored} as true, and
#        remote_access.intermediary_device.in_esp as boolean false (rule further down): the
#        NERC Glossary definition of Intermediate System (RM13-5-000, effective 2016-07-01)
#        says it must not be located inside the Electronic Security Perimeter.
#   R2.2 encryption: remote_access_sessions, a list ([] = no sessions), each session
#        encryption_enabled
#   R2.3 multi-factor authentication: remote_access.policy_documented and
#        remote_access.authentication.{multi_factor, implemented}
_remote_access_facts := {
	"R2.1": [
		["uses_intermediary_device"],
		["intermediary_device", "access_controlled"],
		["intermediary_device", "monitored"],
	],
	"R2.3": [
		["policy_documented"],
		["authentication", "multi_factor"],
		["authentication", "implemented"],
	],
}

_bool_problem(v) := "is false" if v == false

else := "not collected (evidence missing)" if v == null

else := sprintf("is not a boolean (evidence invalid, got %s)", [type_name(v)])

_in_esp_problem(v) := "is true (the Intermediate System must not be located inside the Electronic Security Perimeter)" if v == true

else := "not collected (evidence missing)" if v == null

else := sprintf("is not a boolean (evidence invalid, got %s)", [type_name(v)])

_security_perimeter_violations contains msg if {
	v := object.get(input, ["remote_access", "intermediary_device", "in_esp"], null)
	not v == false
	msg := sprintf("CIP-005: R2.1 remote_access.intermediary_device.in_esp %s", [_in_esp_problem(v)])
}

_security_perimeter_violations contains msg if {
	some part, paths in _remote_access_facts
	some path in paths
	v := object.get(input, array.concat(["remote_access"], path), null)
	not v == true
	msg := sprintf("CIP-005: R%s remote_access.%s %s", [trim_prefix(part, "R"), concat(".", path), _bool_problem(v)])
}

_security_perimeter_violations contains "CIP-005: R2.2 evidence missing — remote_access_sessions not collected (a list; [] when there are no sessions)" if {
	not is_array(_in(["remote_access_sessions"]))
}

_security_perimeter_violations contains msg if {
	is_array(_in(["remote_access_sessions"]))
	some i, session in input.remote_access_sessions
	not session.encryption_enabled == true
	msg := sprintf("CIP-005: R2.2 Interactive Remote Access session %v is not encrypted", [_id_or(session, "session_id", i)])
}

default cip_005_compliant := false

cip_005_compliant if _every_system_rated_low

cip_005_compliant if {
	count(security_perimeter_violations) == 0
	_nonempty_list(_in(["electronic_access_points"]))
	is_array(_in(["remote_access_sessions"]))
}

# =============================================================================
# CIP-006: Physical Security
# =============================================================================

_physical_security_violations contains msg if {
	not input.visitor_control_program.documented == true
	msg := "CIP-006: Visitor control program is not documented"
}

_physical_security_violations contains msg if {
	not input.visitor_control_program.escort_procedures == true
	msg := "CIP-006: Visitor escort procedures not defined"
}

# Each Physical Security Perimeter states that its boundary is defined, the fact
# cip_006_physical_security.rego and nerc.cip.simplified read (audit 2026-11-28 M5: the
# entrypoint read only that the map was non-empty, so {"PSP-1": false} passed).
_physical_security_violations contains msg if {
	_nonempty_object(_in(["physical_security_perimeters"]))
	some psp_id, psp in input.physical_security_perimeters
	not psp.boundary_defined == true
	msg := sprintf("CIP-006: Physical Security Perimeter %v boundary not defined (boundary_defined is not true)", [psp_id])
}

_physical_security_violations contains "CIP-006: evidence missing — physical_security_perimeters not collected (not a non-empty object)" if {
	not _nonempty_object(_in(["physical_security_perimeters"]))
}

default cip_006_compliant := false

cip_006_compliant if _every_system_rated_low

cip_006_compliant if {
	count(physical_security_violations) == 0
	_nonempty_object(_in(["physical_security_perimeters"]))
	input.visitor_control_program.documented == true
}

# =============================================================================
# CIP-007: Systems Security Management
# =============================================================================

_system_security_violations contains msg if {
	_nonempty_object(_in(["patch_management"]))
	some sys_id, pm in input.patch_management
	not pm.patches_applied_or_mitigated == true
	msg := sprintf("CIP-007: %v has unapplied/unmitigated patches", [sys_id])
}

_system_security_violations contains msg if {
	_nonempty_object(_in(["malicious_code_protection"]))
	some sys_id, mcp in input.malicious_code_protection
	not mcp.deployed == true
	msg := sprintf("CIP-007: %v missing malicious code protection", [sys_id])
}

_system_security_violations contains msg if {
	_nonempty_object(_in(["system_access_controls"]))
	some sys_id, sac in input.system_access_controls
	not sac.authentication_required == true
	msg := sprintf("CIP-007: %v does not require authentication", [sys_id])
}

# system_access_controls is evidence too: when it was absent the R5 authentication check
# was skipped and CIP-007 passed (audit 2026-11-28 M5).
_cip_007_maps := ["patch_management", "malicious_code_protection", "system_access_controls"]

_system_security_violations contains msg if {
	some k in _cip_007_maps
	not _nonempty_object(_in([k]))
	msg := sprintf("CIP-007: evidence missing — %s not collected (not a non-empty object keyed by system id)", [k])
}

system_security_management_compliant if {
	count(system_security_violations) == 0
	every k in _cip_007_maps {
		_nonempty_object(_in([k]))
	}
}

default cip_007_compliant := false

cip_007_compliant if _every_system_rated_low

cip_007_compliant if {
	system_security_management_compliant
}

# =============================================================================
# Per-system records of the high and medium impact systems
# =============================================================================

# A system that is not readably low may be high or medium impact (CIP-002 reports the rating). Each such system needs
# a record in every per-system map its standards read; a map that lists other systems only says nothing about it.
_in_scope_rows contains s if {
	_nonempty_list(_in(["bes_cyber_systems"]))
	some s in input.bes_cyber_systems
	not _rating(s) == "low"
}

_record_gaps(standard, maps) := {msg |
	some s in _in_scope_rows
	some k in maps
	not is_object(object.get(input, [k, _named_row(s)], null))
	msg := sprintf("%s: evidence missing — high or medium impact system %v has no record in %s", [standard, _named_row(s), k])
}

_named_row(s) := id if {
	id := _system_id_of(object.get(s, "system_id", null))
} else := "<no system_id>"

_system_security_violations contains msg if some msg in _record_gaps("CIP-007", _cip_007_maps)

_recovery_plan_violations contains msg if some msg in _record_gaps("CIP-009", ["recovery_plans", "backup_procedures"])

_config_management_violations contains msg if some msg in _record_gaps("CIP-010", ["baseline_configurations", "vulnerability_assessments"])

# =============================================================================
# CIP-008: Incident Reporting and Response Planning
# =============================================================================

_incident_response_violations contains msg if {
	not input.incident_response_plan.documented == true
	msg := "CIP-008: Incident response plan is not documented"
}

_incident_response_violations contains msg if {
	not input.incident_response_plan.approved == true
	msg := "CIP-008: Incident response plan is not approved"
}

_incident_response_violations contains msg if {
	not input.incident_reporting.procedures_documented == true
	msg := "CIP-008: Incident reporting procedures not documented"
}

default cip_008_compliant := false

cip_008_compliant if _every_system_rated_low

cip_008_compliant if {
	count(incident_response_violations) == 0
	input.incident_response_plan.documented == true
}

# =============================================================================
# CIP-009: Recovery Plans for BES Cyber Systems
# =============================================================================

_recovery_plan_violations contains msg if {
	_nonempty_object(_in(["recovery_plans"]))
	some sys_id, rp in input.recovery_plans
	not rp.documented == true
	msg := sprintf("CIP-009: %v recovery plan is not documented", [sys_id])
}

_recovery_plan_violations contains msg if {
	_nonempty_object(_in(["recovery_plans"]))
	some sys_id, rp in input.recovery_plans
	not rp.conditions_defined == true
	msg := sprintf("CIP-009: %v recovery plan missing conditions", [sys_id])
}

_recovery_plan_violations contains msg if {
	_nonempty_object(_in(["backup_procedures"]))
	some sys_id, bp in input.backup_procedures
	not bp.documented == true
	msg := sprintf("CIP-009: %v backup procedures not documented", [sys_id])
}

_recovery_plan_violations contains msg if {
	some k in ["recovery_plans", "backup_procedures"]
	not _nonempty_object(_in([k]))
	msg := sprintf("CIP-009: evidence missing — %s not collected (not a non-empty object keyed by system id)", [k])
}

recovery_plans_compliant if {
	count(recovery_plan_violations) == 0
	_nonempty_object(_in(["recovery_plans"]))
	_nonempty_object(_in(["backup_procedures"]))
}

default cip_009_compliant := false

cip_009_compliant if _every_system_rated_low

cip_009_compliant if {
	recovery_plans_compliant
}

# =============================================================================
# CIP-010: Configuration Change Management and Vulnerability Assessments
# =============================================================================

_config_management_violations contains msg if {
	_nonempty_object(_in(["baseline_configurations"]))
	some sys_id, bc in input.baseline_configurations
	not bc.documented == true
	msg := sprintf("CIP-010: %v baseline configuration not documented", [sys_id])
}

_config_management_violations contains msg if {
	_nonempty_object(_in(["vulnerability_assessments"]))
	some sys_id, va in input.vulnerability_assessments
	not va.performed == true
	msg := sprintf("CIP-010: %v vulnerability assessment not performed", [sys_id])
}

_config_management_violations contains msg if {
	some k in ["baseline_configurations", "vulnerability_assessments"]
	not _nonempty_object(_in([k]))
	msg := sprintf("CIP-010: evidence missing — %s not collected (not a non-empty object keyed by system id)", [k])
}

configuration_change_management_compliant if {
	count(config_management_violations) == 0
	_nonempty_object(_in(["baseline_configurations"]))
	_nonempty_object(_in(["vulnerability_assessments"]))
}

default cip_010_compliant := false

cip_010_compliant if _every_system_rated_low

cip_010_compliant if {
	configuration_change_management_compliant
}

# =============================================================================
# CIP-011: Information Protection
# =============================================================================

_information_protection_violations contains msg if {
	not input.bes_cyber_system_information.inventory_maintained == true
	msg := "CIP-011: BES Cyber System information inventory not maintained"
}

_information_protection_violations contains msg if {
	not input.information_protection.procedures_documented == true
	msg := "CIP-011: Information protection procedures not documented"
}

_information_protection_violations contains msg if {
	not input.information_protection.access_controls_enforced == true
	msg := "CIP-011: Information access controls not enforced"
}

_information_protection_violations contains msg if {
	not input.information_disposal.procedures_documented == true
	msg := "CIP-011: Information disposal procedures not documented"
}

default cip_011_compliant := false

cip_011_compliant if _every_system_rated_low

cip_011_compliant if {
	count(information_protection_violations) == 0
	input.information_protection.procedures_documented == true
}

# =============================================================================
# CIP-012: Communications Between Control Centers
# =============================================================================

comms_protection_violations contains msg if {
	not input.control_center_communications.inventory_maintained == true
	msg := "CIP-012: Control center communications inventory not maintained"
}

comms_protection_violations contains msg if {
	_nonempty_list(_in(["control_center_communications", "links"]))
	some link in input.control_center_communications.links
	not link.encrypted == true
	msg := sprintf("CIP-012: Link %v is not encrypted", [_id(link, "link_id")])
}

comms_protection_violations contains msg if {
	_nonempty_list(_in(["control_center_communications", "links"]))
	some link in input.control_center_communications.links
	not link.authenticated == true
	msg := sprintf("CIP-012: Link %v is not authenticated", [_id(link, "link_id")])
}

# CIP-012-2 (US enforceable 2026-07-01) adds loss of availability: R1 Part 1.2
# (methods against the loss of the ability to communicate) and Part 1.3 (methods
# to initiate the recovery of communication links).
comms_protection_violations contains msg if {
	_nonempty_list(_in(["control_center_communications", "links"]))
	some link in input.control_center_communications.links
	not link.availability_protected == true
	msg := sprintf("CIP-012: Link %v has no method against the loss of the ability to communicate (CIP-012-2 R1 Part 1.2)", [_id(link, "link_id")])
}

comms_protection_violations contains msg if {
	not input.control_center_communications.recovery_methods_documented == true
	msg := "CIP-012: Methods to initiate the recovery of communication links not documented (CIP-012-2 R1 Part 1.3)"
}

comms_protection_violations contains "CIP-012: evidence missing — control_center_communications.links not collected (not a non-empty list)" if {
	not _nonempty_list(_in(["control_center_communications", "links"]))
}

communication_protection_implemented if {
	count(comms_protection_violations) == 0
	input.control_center_communications.inventory_maintained == true
	_nonempty_list(_in(["control_center_communications", "links"]))
}

default cip_012_compliant := false

cip_012_compliant if {
	communication_protection_implemented
}

# =============================================================================
# CIP-013: Supply Chain Risk Management
# =============================================================================

_supply_chain_violations contains msg if {
	not input.supply_chain_management.plan_documented == true
	msg := "CIP-013: Supply chain risk management plan not documented"
}

_supply_chain_violations contains msg if {
	not input.supply_chain_management.plan_approved == true
	msg := "CIP-013: Supply chain risk management plan not approved"
}

_supply_chain_violations contains msg if {
	not input.supply_chain_management.software_integrity_verification == true
	msg := "CIP-013: Software integrity verification not implemented"
}

default cip_013_compliant := false

cip_013_compliant if _every_system_rated_low

cip_013_compliant if {
	count(supply_chain_violations) == 0
	input.supply_chain_management.plan_documented == true
}

# =============================================================================
# CIP-014: Physical Security of Transmission Stations and Substations
# =============================================================================

# CIP-014 requires transmission security assessments by an unaffiliated third party
# If no assessment data is provided, default to non-compliant

default cip_014_compliant := false

cip_014_violations contains "CIP-014: Transmission station security assessment not completed (or not collected)" if {
	not input.transmission_security_assessments.completed == true
}

cip_014_violations contains "CIP-014: Transmission security assessment not verified by an unaffiliated third party (or not collected)" if {
	not input.transmission_security_assessments.third_party_verified == true
}

cip_014_compliant if {
	input.transmission_security_assessments.completed == true
	input.transmission_security_assessments.third_party_verified == true
}

# =============================================================================
# CIP-015: Internal Network Security Monitoring
# =============================================================================

default cip_015_compliant := false

cip_015_violations contains "CIP-015: Internal Network Security Monitoring requirements not met — see nerc_cip_cip015 findings" if {
	not nerc_cip_cip015.cip_015_compliant
}

cip_015_compliant if {
	nerc_cip_cip015.cip_015_compliant
}

# =============================================================================
# OVERALL COMPLIANCE
# =============================================================================

default nerc_cip_compliant := false

nerc_cip_compliant if {
	cip_002_compliant
	cip_003_compliant
	cip_004_compliant
	cip_005_compliant
	cip_006_compliant
	cip_007_compliant
	cip_008_compliant
	cip_009_compliant
	cip_010_compliant
	cip_011_compliant
	cip_012_compliant
	cip_013_compliant
	cip_014_compliant
	cip_015_compliant
}

# =============================================================================
# COMPLIANCE SCORING
# =============================================================================

# the standards that pass on their own evidence; the ones that do not apply are counted apart
standards_passing := _standards_met - count(standards_not_applicable)

_standards_met := count([1 |
	some s in [
		cip_002_compliant,
		cip_003_compliant,
		cip_004_compliant,
		cip_005_compliant,
		cip_006_compliant,
		cip_007_compliant,
		cip_008_compliant,
		cip_009_compliant,
		cip_010_compliant,
		cip_011_compliant,
		cip_012_compliant,
		cip_013_compliant,
		cip_014_compliant,
		cip_015_compliant,
	]
	s == true
])

nerc_cip_compliance_score := (standards_passing * 100) / (14 - count(standards_not_applicable))

# =============================================================================
# VIOLATION AGGREGATION
# =============================================================================

all_violations := array.concat(
	array.concat(
		array.concat(
			array.concat(
				array.concat(
					array.concat(
						[v | v := organization_violations[_]],
						[v | v := personnel_violations[_]],
					),
					array.concat(
						[v | v := security_perimeter_violations[_]],
						[v | v := physical_security_violations[_]],
					),
				),
				array.concat(
					[v | v := system_security_violations[_]],
					[v | v := incident_response_violations[_]],
				),
			),
			array.concat(
				[v | v := recovery_plan_violations[_]],
				[v | v := config_management_violations[_]],
			),
		),
		array.concat(
			[v | v := information_protection_violations[_]],
			array.concat(
				[v | v := comms_protection_violations[_]],
				[v | v := supply_chain_violations[_]],
			),
		),
	),
	array.concat(
		[v | v := cip_002_violations[_]],
		array.concat(
			[v | v := cip_014_violations[_]],
			[v | v := cip_015_violations[_]],
		),
	),
)

nerc_cip_violations := all_violations

# =============================================================================
# COMPLIANCE LEVEL
# =============================================================================

nerc_cip_compliance_level := "COMPLIANT" if {
	is_number(nerc_cip_compliance_score)
	nerc_cip_compliance_score >= 95
	cip_002_compliant
	cip_003_compliant
}

nerc_cip_compliance_level := "SUBSTANTIALLY_COMPLIANT" if {
	is_number(nerc_cip_compliance_score)
	nerc_cip_compliance_score >= 85
	nerc_cip_compliance_score < 95
}

nerc_cip_compliance_level := "PARTIALLY_COMPLIANT" if {
	is_number(nerc_cip_compliance_score)
	nerc_cip_compliance_score >= 70
	nerc_cip_compliance_score < 85
}

nerc_cip_compliance_level := "NON_COMPLIANT" if {
	is_number(nerc_cip_compliance_score)
	nerc_cip_compliance_score < 70
}

# =============================================================================
# FULL COMPLIANCE REPORT
# =============================================================================

report := {
	"standard": "NERC CIP — Critical Infrastructure Protection",
	"standards_covered": "CIP-002 through CIP-015",
	"overall_compliant": nerc_cip_compliant,
	"compliance_score": nerc_cip_compliance_score,
	"compliance_level": nerc_cip_compliance_level,
	"standards_passing": standards_passing,
	"standards_total": 14,
	"standards_not_applicable": standards_not_applicable,
	"standards": {
		"CIP-002": {"title": "BES Cyber System Categorization", "compliant": cip_002_compliant},
		"CIP-003": {"title": "Security Management Controls", "compliant": cip_003_compliant},
		"CIP-004": {"title": "Personnel and Training", "compliant": cip_004_compliant},
		"CIP-005": {"title": "Electronic Security Perimeters", "compliant": cip_005_compliant},
		"CIP-006": {"title": "Physical Security of BES Cyber Systems", "compliant": cip_006_compliant},
		"CIP-007": {"title": "Systems Security Management", "compliant": cip_007_compliant},
		"CIP-008": {"title": "Incident Reporting and Response Planning", "compliant": cip_008_compliant},
		"CIP-009": {"title": "Recovery Plans for BES Cyber Systems", "compliant": cip_009_compliant},
		"CIP-010": {"title": "Configuration Change Management", "compliant": cip_010_compliant},
		"CIP-011": {"title": "Information Protection", "compliant": cip_011_compliant},
		"CIP-012": {"title": "Communications Between Control Centers", "compliant": cip_012_compliant},
		"CIP-013": {"title": "Supply Chain Risk Management", "compliant": cip_013_compliant},
		"CIP-014": {"title": "Physical Security of Transmission Stations", "compliant": cip_014_compliant},
		"CIP-015": {"title": "Internal Network Security Monitoring", "compliant": cip_015_compliant},
	},
	"violation_summary": {"total": count(all_violations)},
	"metadata": {
		"policy_name": "NERC CIP Critical Infrastructure Protection Standards",
		"version": "3.0",
		"regulatory_authority": "North American Electric Reliability Corporation (NERC)",
		"enforced_by": "FERC (US) / Provincial Regulators (Canada)",
		"penalties": "Up to $1,000,000 per violation per day",
	},
}
