# METADATA
# title: "IEC 62443-2-3 — Patch Management in the IACS Environment"
# custom:
#   class: ot
#   framework: iec_62443
#   source: iec
#   domains: [ot, industrial]
#   coverage:
#     checks: 19
#     cited: 3
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.7.0
package iec_62443.part2_3

import rego.v1

# =============================================================================
# IEC 62443-2-3 — Patch Management in the IACS Environment
#
# Purpose: Define requirements for managing security patches and updates for
# IACS components. OT patch management differs significantly from IT — patches
# must be tested in isolated environments before production deployment, and
# rollback capability is essential to prevent operational disruption.
#
# Key Requirement Areas:
#   - Patch identification and evaluation
#   - Patch testing and qualification
#   - Patch deployment and scheduling
#   - Compensating controls for unpatched systems
#   - Vendor coordination
#
# Input shape:
#   input.patch_management
#     .process_documented                      - bool
#     .max_patch_delay_days                    - int
#     .tested_before_deployment                - bool
#     .rollback_capability                     - bool
#     .patch_testing_environment               - bool
#     .vendor_notification_subscriptions       - bool
#     .compensating_controls_for_unpatched     - bool
#     .patch_inventory_tracked                 - bool
#     .emergency_patch_procedure               - bool
#     .change_management_integrated            - bool
#     .patch_deployment_schedule_documented    - bool
#   input.ics_systems[]
#     .name                                    - string
#     .os_version_current                      - bool
#     .firmware_version_current                - bool
#     .patch_status_documented                 - bool
# =============================================================================

default compliant := false

# Every entry of an evidence list, as an object that holds the label the findings print. An entry that is not an
# object (null, text, a nested list) becomes an object without facts: each requirement that reads the list then finds
# its fact missing, and the finding names the entry, instead of the entry being skipped. The other entries and the
# requirements that do not read the list are judged as usual.
_rows(list, label) := [_row(i, r, label) | some i, r in list]

_row(i, r, label) := r if {
	is_object(r)
	object.get(r, label, null) != null
} else := object.union({label: "<unnamed>"}, r) if {
	is_object(r)
} else := {label: sprintf("<entry %v: not an object, got %s>", [i, type_name(r)])}

_ics_systems_rows := _rows(input.ics_systems, "name")

# ── Organization-defined limits ──────────────────────────────────────────────
# The numbers below are limits the organization sets. Until 2026-12-16 the findings stated them as requirements
# of IEC 62443 ("must be 30 minutes or less", "Minimum 90-day retention is required"); this library does not
# quote them from the standard. Each is read from input.iec_62443_parameters.<name> when that is a number above
# 0, and otherwise is the default written at the check, which is the number the check always used. A parameter
# that is present and is not a number above 0 is reported and the default applies.
_org_value_names := {"critical_patch_delay_days_max"}

_org_value(name, fallback) := v if {
	v := input.iec_62443_parameters[name]
	is_number(v)
	v > 0
} else := fallback

_org_note(name, fallback) := sprintf(" Limit: %v (iec_62443_parameters.%s, the organization's value; %v is this library's default and is not a number quoted from IEC 62443).", [_org_value(name, fallback), name, fallback])

_org_positive_number(v) if {
	is_number(v)
	v > 0
}

violations contains msg if {
	some name, v in input.iec_62443_parameters
	name in _org_value_names
	not _org_positive_number(v)
	msg := sprintf("IEC 62443 parameters: iec_62443_parameters.%s is %s, not a number above 0; this library's default applies", [name, json.marshal(v)])
}

# ---------------------------------------------------------------------------
# Patch Identification and Evaluation
# ---------------------------------------------------------------------------

violations contains msg if {
	not input.patch_management.process_documented == true
	finding := "IEC 62443-2-3: No patch management process documented for IACS. A formal process for identifying, evaluating, testing, and applying security patches is required."
	msg := concat("", [finding, _ev_input("patch_management.process_documented")])
}

violations contains msg if {
	not input.patch_management.vendor_notification_subscriptions == true
	finding := "IEC 62443-2-3: No vendor security notification subscriptions. Subscribe to ICS-CERT, vendor security advisories, and sector-specific vulnerability feeds to receive timely patch notifications."
	msg := concat("", [finding, _ev_input("patch_management.vendor_notification_subscriptions")])
}

violations contains msg if {
	not input.patch_management.patch_inventory_tracked == true
	finding := "IEC 62443-2-3: Patch status is not tracked for IACS components. Maintain a current patch inventory for all IACS hardware and software components."
	msg := concat("", [finding, _ev_input("patch_management.patch_inventory_tracked")])
}

violations contains msg if {
	some system in _ics_systems_rows
	not system.patch_status_documented == true
	finding := sprintf(
		"IEC 62443-2-3: Patch status for ICS system '%v' is not documented. Every IACS component must have a documented patch status, including exceptions and compensating controls for unpatched vulnerabilities.",
		[object.get(system, "name", "<unnamed>")],
	)
	msg := concat("", [finding, _ev_item(system, "patch_status_documented")])
}

# ---------------------------------------------------------------------------
# Patch Testing and Qualification
# ---------------------------------------------------------------------------

violations contains msg if {
	not input.patch_management.tested_before_deployment == true
	finding := "IEC 62443-2-3: IACS patches are not tested before production deployment. Patches must be evaluated in an isolated test environment that mirrors the production IACS before deployment — untested patches can cause operational failures."
	msg := concat("", [finding, _ev_input("patch_management.tested_before_deployment")])
}

violations contains msg if {
	not input.patch_management.patch_testing_environment == true
	finding := "IEC 62443-2-3: No dedicated patch testing environment for IACS. A test environment replicating the production IACS is required for safe patch qualification."
	msg := concat("", [finding, _ev_input("patch_management.patch_testing_environment")])
}

# ---------------------------------------------------------------------------
# Patch Deployment and Scheduling
# ---------------------------------------------------------------------------

violations contains msg if {
	is_number(input.patch_management.max_patch_delay_days)
	input.patch_management.max_patch_delay_days > _org_value("critical_patch_delay_days_max", 90)
	finding := sprintf(
		"IEC 62443-2-3: Critical IACS patches are delayed up to %v days. This is above the limit for deploying critical security patches.",
		[input.patch_management.max_patch_delay_days],
	)
	msg := concat("", [finding, _org_note("critical_patch_delay_days_max", 90)])
}

# A negative value is not a measurement, and it passed the limit until 2026-12-16.
violations contains msg if {
	is_number(input.patch_management.max_patch_delay_days)
	input.patch_management.max_patch_delay_days < 0
	msg := sprintf("IEC 62443-2-3: evidence invalid - input.patch_management.max_patch_delay_days is %v; it must not be negative", [input.patch_management.max_patch_delay_days])
}

violations contains "IEC 62443-2-3: evidence missing - input.patch_management.max_patch_delay_days is not a number" if {
	not is_number(object.get(input, ["patch_management", "max_patch_delay_days"], null))
}

violations contains msg if {
	not input.patch_management.patch_deployment_schedule_documented == true
	finding := "IEC 62443-2-3: No documented patch deployment schedule. A maintenance window schedule for IACS patches must be established that balances security and operational continuity."
	msg := concat("", [finding, _ev_input("patch_management.patch_deployment_schedule_documented")])
}

violations contains msg if {
	not input.patch_management.change_management_integrated == true
	finding := "IEC 62443-2-3: Patch management is not integrated with change management. All IACS patches must go through the formal change management process to maintain configuration control."
	msg := concat("", [finding, _ev_input("patch_management.change_management_integrated")])
}

violations contains msg if {
	not input.patch_management.emergency_patch_procedure == true
	finding := "IEC 62443-2-3: No emergency patch procedure defined. A documented emergency patch procedure for critical/zero-day vulnerabilities is required for timely response."
	msg := concat("", [finding, _ev_input("patch_management.emergency_patch_procedure")])
}

# ---------------------------------------------------------------------------
# Rollback and Recovery
# ---------------------------------------------------------------------------

violations contains msg if {
	not input.patch_management.rollback_capability == true
	finding := "IEC 62443-2-3: No rollback capability for IACS patches. The ability to revert to a pre-patch state is required in case a patch causes operational issues."
	msg := concat("", [finding, _ev_input("patch_management.rollback_capability")])
}

# ---------------------------------------------------------------------------
# Compensating Controls
# ---------------------------------------------------------------------------

violations contains msg if {
	not input.patch_management.compensating_controls_for_unpatched == true
	finding := "IEC 62443-2-3: No compensating controls defined for unpatched IACS vulnerabilities. When patching is not immediately feasible, compensating controls (network isolation, additional monitoring, vendor mitigations) must be documented and implemented."
	msg := concat("", [finding, _ev_input("patch_management.compensating_controls_for_unpatched")])
}

# System-level checks
violations contains msg if {
	some system in _ics_systems_rows
	not system.os_version_current == true
	finding := sprintf(
		"IEC 62443-2-3: ICS system '%v' is running an outdated OS version. Unsupported or unpatched operating systems represent unacceptable risk in an IACS environment.",
		[object.get(system, "name", "<unnamed>")],
	)
	msg := concat("", [finding, _ev_item(system, "os_version_current")])
}

violations contains msg if {
	some system in _ics_systems_rows
	not system.firmware_version_current == true
	finding := sprintf(
		"IEC 62443-2-3: ICS system '%v' firmware is not current. Outdated firmware may contain unmitigated vulnerabilities — apply vendor-recommended firmware updates following the patch testing process.",
		[object.get(system, "name", "<unnamed>")],
	)
	msg := concat("", [finding, _ev_item(system, "firmware_version_current")])
}

# ---------------------------------------------------------------------------
# Compliance Aggregation
# ---------------------------------------------------------------------------

compliant if count(violations) == 0

# ── Organization parameters in the report (review 2026-12-16) ────────────────────────────────
# A parameter block that is present must be an object: a string or an array used to be ignored without a word.
# Every parameter this module applies is listed in the report (organization_parameters) with the value applied,
# this library's default and where the value came from. Each value looser than the default (a larger "max"
# limit, a smaller "min" limit) gets a notice, also listed in parameter_notices. A notice is information: it
# does not change which values pass.
_op_path := "iec_62443_parameters"

_op_spec := {"critical_patch_delay_days_max": {"default": 90, "limit": "max"}}

_op_block_not_object := type_name(block) if {
	block := object.get(input, ["iec_62443_parameters"], {})
	not is_object(block)
}

_op_raw(name) := object.get(input, ["iec_62443_parameters", name], null)

default _op_applied(_) := null

_op_applied(name) := _org_value(name, _op_spec[name].default)

_op_source(name) := "organization" if {
	_op_raw(name) != null
	_op_applied(name) == _op_raw(name)
} else := "not usable" if {
	_op_raw(name) != null
	_op_applied(name) == null
} else := "library default" if {
	_op_applied(name) != null
} else := "not supplied"

_op_looser(name) if {
	_op_source(name) == "organization"
	is_number(_op_spec[name].default)
	_op_spec[name].limit == "max"
	_op_applied(name) > _op_spec[name].default
}

_op_looser(name) if {
	_op_source(name) == "organization"
	is_number(_op_spec[name].default)
	_op_spec[name].limit == "min"
	_op_applied(name) < _op_spec[name].default
}

_op_notice(name) := sprintf("%s.%s is %v, looser than this library's default of %v; the organization set it", [_op_path, name, _op_applied(name), _op_spec[name].default])

_op_notice_part(name) := {"looser_than_default": true, "notice": _op_notice(name)} if {
	_op_looser(name)
} else := {"looser_than_default": false}

organization_parameters := [object.union(
	{
		"name": name,
		"path": sprintf("%s.%s", [_op_path, name]),
		"value": _op_applied(name),
		"library_default": _op_spec[name].default,
		"source": _op_source(name),
		"limit": _op_spec[name].limit,
	},
	_op_notice_part(name),
) |
	some name in sort(object.keys(_op_spec))
]

parameter_notices := [_op_notice(name) |
	some name in sort(object.keys(_op_spec))
	_op_looser(name)
]

violations contains msg if {
	t := _op_block_not_object
	msg := sprintf("IEC 62443 parameters: iec_62443_parameters is not an object (got %s); this library's defaults apply", [t])
}

compliance_report := {
	"organization_parameters": organization_parameters,
	"parameter_notices": parameter_notices,
	"part": "IEC 62443-2-3",
	"title": "Patch Management in the IACS Environment",
	"standard": "IEC 62443-2-3",
	"compliant": compliant,
	"violations": violations,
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
