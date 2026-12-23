# METADATA
# title: "CMMC 2.0 — Configuration Management Domain (CM)"
# custom:
#   class: compliance
#   framework: cmmc
#   source: dod
#   domains: [us-federal, defense]
#   coverage:
#     checks: 25
#     cited: 9
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.5.0
package cmmc.configuration_management

import rego.v1

# =============================================================================
# CMMC 2.0 — Configuration Management Domain (CM)
# Practices CM.L2-3.4.1 through CM.L2-3.4.9
#
# Input shape:
#   input.systems[]             - managed systems
#   input.configuration         - configuration management program
#   input.software              - software inventory and management
#   input.cmmc_level            - target maturity level
# =============================================================================

# Inventory iterated by 3.4.1, 3.4.2, 3.4.6 and 3.4.7: a non-empty array, or
# each of those practices gets an "evidence missing" finding.
# An entry that is not an object (null, text) becomes one without facts, so each of the four practices finds its fact
# missing for it: "system.name" of a null is undefined and dropped the finding with it.
_systems := [_row(i, r) | some i, r in input.systems] if {
	is_array(input.systems)
	count(input.systems) > 0
}

_row(i, r) := object.union({"name": "<unnamed>"}, r) if {
	is_object(r)
} else := {"name": sprintf("<entry %v: not an object, got %s>", [i, type_name(r)])}

_name(x) := object.get(x, "name", "<unnamed>") if is_object(x)

else := "<not an object>"

_per_system_practices := {"3.4.1", "3.4.2", "3.4.6", "3.4.7"}

# CM.L2-3.4.1 — Establish baseline configurations
violation_cm_1 contains msg if {
	is_number(input.cmmc_level)
	input.cmmc_level >= 2
	some system in _systems
	not system.baseline_configuration_documented == true
	finding := sprintf(
		"CMMC CM.L2-3.4.1: System '%v' has no documented baseline configuration. Baselines must be established for all CUI systems.",
		[_name(system)],
	)
	msg := concat("", [finding, _ev_item(system, "baseline_configuration_documented")])
}

# CM.L2-3.4.2 — Establish and enforce security configuration settings
violation_cm_2 contains msg if {
	is_number(input.cmmc_level)
	input.cmmc_level >= 2
	some system in _systems
	not system.security_configuration_enforced == true
	finding := sprintf(
		"CMMC CM.L2-3.4.2: System '%v' does not enforce security configuration settings. STIGs or CIS Benchmarks must be applied.",
		[_name(system)],
	)
	msg := concat("", [finding, _ev_item(system, "security_configuration_enforced")])
}

# CM.L2-3.4.3 — Track, review, approve/disapprove changes to systems
violation_cm_3 contains msg if {
	is_number(input.cmmc_level)
	input.cmmc_level >= 2
	not input.configuration.change_control_process == true
	finding := "CMMC CM.L2-3.4.3: No change control process. All changes to CUI systems must go through an approval process."
	msg := concat("", [finding, _ev_input("configuration.change_control_process")])
}

violation_cm_3 contains msg if {
	is_number(input.cmmc_level)
	input.cmmc_level >= 2
	not input.configuration.changes_reviewed_before_implementation == true
	finding := "CMMC CM.L2-3.4.3: Changes are not reviewed before implementation. Security impact analysis is required for all changes."
	msg := concat("", [finding, _ev_input("configuration.changes_reviewed_before_implementation")])
}

# CM.L2-3.4.4 — Analyze impact of changes prior to implementation
violation_cm_4 contains msg if {
	is_number(input.cmmc_level)
	input.cmmc_level >= 2
	not input.configuration.security_impact_analysis == true
	finding := "CMMC CM.L2-3.4.4: No security impact analysis process. Changes must be analyzed for security impact before implementation."
	msg := concat("", [finding, _ev_input("configuration.security_impact_analysis")])
}

# CM.L2-3.4.5 — Define, document, approve, and enforce access restrictions for change
violation_cm_5 contains msg if {
	is_number(input.cmmc_level)
	input.cmmc_level >= 2
	not input.configuration.change_access_restricted == true
	finding := "CMMC CM.L2-3.4.5: Change access is not restricted. Only authorized personnel should be able to make changes to CUI systems."
	msg := concat("", [finding, _ev_input("configuration.change_access_restricted")])
}

# CM.L2-3.4.6 — Employ principle of least functionality
violation_cm_6 contains msg if {
	is_number(input.cmmc_level)
	input.cmmc_level >= 2
	some system in _systems
	is_array(system.unnecessary_services)
	count(system.unnecessary_services) > 0
	msg := sprintf(
		"CMMC CM.L2-3.4.6: System '%v' has unnecessary services running: %v. Disable all non-essential services.",
		[_name(system), system.unnecessary_services],
	)
}

violation_cm_6 contains msg if {
	is_number(input.cmmc_level)
	input.cmmc_level >= 2
	some system in _systems
	not is_array(object.get(system, "unnecessary_services", null))
	msg := sprintf("CMMC CM.L2-3.4.6: evidence missing - system '%v' has no 'unnecessary_services' list; least functionality cannot be shown", [_name(system)])
}

# CM.L2-3.4.7 — Restrict, disable, or prevent the use of nonessential programs
violation_cm_7 contains msg if {
	is_number(input.cmmc_level)
	input.cmmc_level >= 2
	not input.software.application_whitelist_enabled == true
	finding := "CMMC CM.L2-3.4.7: Application whitelisting is not enabled. Only authorized software should be permitted to execute."
	msg := concat("", [finding, _ev_input("software.application_whitelist_enabled")])
}

violation_cm_7 contains msg if {
	is_number(input.cmmc_level)
	input.cmmc_level >= 2
	some system in _systems
	is_array(system.unauthorized_software)
	count(system.unauthorized_software) > 0
	msg := sprintf(
		"CMMC CM.L2-3.4.7: Unauthorized software detected on '%v': %v. Remove or authorize these programs.",
		[_name(system), system.unauthorized_software],
	)
}

violation_cm_7 contains msg if {
	is_number(input.cmmc_level)
	input.cmmc_level >= 2
	some system in _systems
	not is_array(object.get(system, "unauthorized_software", null))
	msg := sprintf("CMMC CM.L2-3.4.7: evidence missing - system '%v' has no 'unauthorized_software' list; nonessential programs cannot be shown restricted", [_name(system)])
}

# CM.L2-3.4.8 — Apply deny-by-exception policy for software usage
violation_cm_8 contains msg if {
	is_number(input.cmmc_level)
	input.cmmc_level >= 2
	not input.software.deny_by_default == true
	finding := "CMMC CM.L2-3.4.8: Software policy is allow-by-default. Implement deny-by-exception (whitelist approach) for software execution."
	msg := concat("", [finding, _ev_input("software.deny_by_default")])
}

# CM.L2-3.4.9 — Control and monitor user-installed software
violation_cm_9 contains msg if {
	is_number(input.cmmc_level)
	input.cmmc_level >= 2
	not input.software.user_install_controlled == true
	finding := "CMMC CM.L2-3.4.9: User-installed software is not controlled. Users must be prevented from installing unauthorized software."
	msg := concat("", [finding, _ev_input("software.user_install_controlled")])
}

_by_practice := {
	"3.4.1": violation_cm_1, "3.4.2": violation_cm_2, "3.4.3": violation_cm_3,
	"3.4.4": violation_cm_4, "3.4.5": violation_cm_5, "3.4.6": violation_cm_6,
	"3.4.7": violation_cm_7, "3.4.8": violation_cm_8, "3.4.9": violation_cm_9,
}

violations contains msg if {
	some vs in _by_practice
	some msg in vs
}

# Input contract: every CM practice is gated on cmmc_level >= 2. This finding
# names no practice (data.cmmc reports the missing level itself).
violations contains "CMMC CM input contract: FAIL-CLOSED - input.cmmc_level was not supplied or is not a number (evidence missing); the configuration-management practices were not evaluated and the domain is reported non-compliant" if {
	not is_number(object.get(_facts, "cmmc_level", null))
}

# The per-system practices iterate input.systems; with no systems they never
# run, so an absent/empty inventory is a finding for each of them.
violations contains msg if {
	is_number(input.cmmc_level)
	input.cmmc_level >= 2
	not _systems
	some id in _per_system_practices
	msg := sprintf("CMMC CM.L2-%v: evidence missing - input.systems not supplied, not an array or empty; per-system configuration checks cannot be evaluated", [id])
}

# fail-closed: non-empty violations (including the no-facts notice) make this false, never undefined
default compliant := false

compliant if count(violations) == 0

_ids := ["3.4.1", "3.4.2", "3.4.3", "3.4.4", "3.4.5", "3.4.6", "3.4.7", "3.4.8", "3.4.9"]

# A practice is decided only at Level 2 or above and fails on any finding naming it.
practices := [{"id": id, "level": 2, "compliant": _practice_ok(id)} | some id in _ids]

_practice_ok(id) if {
	is_number(input.cmmc_level)
	input.cmmc_level >= 2
	count(_by_practice[id]) == 0
	not _inventory_missing(id)
}

else := false

_inventory_missing(id) if {
	id in _per_system_practices
	not _systems
}

compliance_report := {
	"domain": "Configuration Management (CM)",
	"cmmc_level": object.get(_facts, "cmmc_level", 0),
	"compliant": compliant,
	"violation_count": count(violations),
	"violations": violations,
	"practices": practices,
	"total_practices": count(practices),
	"passing": count([p | some p in practices; p.compliant == true]),
}

# ---------------------------------------------------------------------------
# Evidence rule: only the boolean true passes a yes/no fact. A fact that is
# absent, null or not a boolean fails its check, and the finding names the
# evidence problem.
# ---------------------------------------------------------------------------

default _facts := {}

_facts := input

_evidence_note(value, name) := "" if {
	is_boolean(value)
} else := sprintf(" (evidence missing: %s not collected)", [name]) if {
	value == null
} else := sprintf(" (evidence invalid: %s is not a boolean, got %s)", [name, type_name(value)])

_ev_input(path) := _evidence_note(object.get(_facts, split(path, "."), null), concat(".", ["input", path]))

_ev_item(item, path) := _evidence_note(object.get(item, split(path, "."), null), path) if {
	is_object(item)
} else := sprintf(" (evidence invalid: item is not an object, got %s; %s not collected)", [type_name(item), path])
