# METADATA
# title: "IEC 62443-3-3 FR 7 — Resource Availability (RA)"
# custom:
#   class: ot
#   framework: iec_62443
#   source: iec
#   domains: [ot, industrial]
#   coverage:
#     checks: 37
#     cited: 12
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package iec_62443.fr7

import rego.v1

# The input document, or {} when there is none: with no input document at all `input` is undefined, and an
# object.get(input, ...) inside the report would leave the whole report undefined instead of not compliant.
default _input := {}

_input := input if is_object(input)

# =============================================================================
# IEC 62443-3-3:2013 FR 7 — Resource Availability (RA)
#
# Edition: IEC 62443-3-3:2013 (edition 1.0, System security requirements and
# security levels). SR and RE numbers below are that edition's.
#
# Purpose: Ensure the availability of the IACS under all circumstances,
# including the resilience of the IACS against denial-of-service attacks
# and support for required capacity and performance.
#
# Security Requirements (SRs):
#   SR 7.1 — Denial of service protection
#   SR 7.2 — Resource management
#   SR 7.3 — Control system backup
#   SR 7.4 — Control system recovery and reconstitution
#   SR 7.5 — Emergency power
#   SR 7.6 — Network and security configuration settings
#   SR 7.7 — Least functionality
#   SR 7.8 — Control system component inventory
#
# Input shape:
#   input.target_sl                              - int (1–4)
#   input.ics_systems[]
#     .name                                      - string
#     .high_availability_configured              - bool
#     .criticality                               - string ("high"/"medium"/"low")
#     .unnecessary_services_disabled             - bool
#     .os_version_current                        - bool
#     .inventory_documented                      - bool
#     .backup_configured                         - bool
#     .resource_monitoring_enabled               - bool
#     .rate_limiting_enabled                     - bool
#     .emergency_power_backup                    - bool
#     .recovery_time_objective_hours             - int
#   input.monitoring
#     .dos_protection                            - bool
#   input.patch_management
#     .process_documented                        - bool
#     .tested_before_deployment                  - bool
#     .rollback_capability                       - bool
#   input.backups
#     .backup_frequency_days                     - int
#     .offsite_storage                           - bool
#     .restoration_tested                        - bool
#     .encryption_at_rest                        - bool
#     .backup_rto_hours                          - int
# =============================================================================

default compliant := false

# The Security Level target is 1, 2, 3 or 4. Any other number (0, -1, 1.5) switched the level dependent requirements
# off without a finding.
_target_sl_problem := "not provided" if {
	not is_number(object.get(_input, "target_sl", null))
} else := sprintf("is %v, not 1, 2, 3 or 4", [_input.target_sl]) if {
	not _input.target_sl in {1, 2, 3, 4}
}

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

# Only a stated "medium" ("moderate") or "low", in any letter case, takes a row out of the high-criticality requirements:
# null or another word is judged as high. (The same rule in FR 5, FR 7 and part 3-2.)
_high_criticality(row) if {
	"criticality" in object.keys(row)
	not _lower_criticality(row.criticality)
}

_lower_criticality(v) if {
	is_string(v)
	lower(trim_space(v)) in {"medium", "moderate", "low"}
}

# A system that does not state it is judged as high as well: it is part of the documented input.
_high_criticality(row) if not "criticality" in object.keys(row)

# ── Organization-defined limits ──────────────────────────────────────────────
# The numbers below are limits the organization sets. Until 2026-12-16 the findings stated them as requirements
# of IEC 62443 ("must be 30 minutes or less", "Minimum 90-day retention is required"); this library does not
# quote them from the standard. Each is read from input.iec_62443_parameters.<name> when that is a number above
# 0, and otherwise is the default written at the check, which is the number the check always used. A parameter
# that is present and is not a number above 0 is reported and the default applies.
_org_value_names := {"backup_frequency_days_max", "critical_rto_hours_max"}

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

# A missing value fails closed: an unreported backup frequency / RTO does not meet the limit.
# The value must be a number: null and strings do not compare as numbers.
backup_frequency_within(n) if {
	is_number(input.backups.backup_frequency_days)

	# 0 or less is no backup interval
	input.backups.backup_frequency_days > 0
	input.backups.backup_frequency_days <= n
}

rto_within(system, n) if {
	is_number(system.recovery_time_objective_hours)
	system.recovery_time_objective_hours >= 0
	system.recovery_time_objective_hours <= n
}

# ---------------------------------------------------------------------------
# SR 7.1 — Denial of service protection
# Protect the IACS against DoS attacks.
# ---------------------------------------------------------------------------

violations contains msg if {
	not input.monitoring.dos_protection == true
	finding := "IEC 62443 SR 7.1 (RA): No DoS protection for IACS network. Industrial control systems must be protected against denial-of-service attacks that could disrupt critical operations."
	msg := concat("", [finding, _ev_input("monitoring.dos_protection")])
}

violations contains msg if {
	some system in _ics_systems_rows
	not system.rate_limiting_enabled == true
	finding := sprintf(
		"IEC 62443 SR 7.1 (RA): ICS system '%v' has no rate limiting. Rate limiting on communication interfaces prevents resource exhaustion from DoS attacks.",
		[system.name],
	)
	msg := concat("", [finding, _ev_item(system, "rate_limiting_enabled")])
}

# SR 7.1 RE 1 (SL 2+): DoS protection with traffic management
violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 2
	not input.network.dos_traffic_management == true
	finding := sprintf(
		"IEC 62443 SR 7.1 RE 1 SL%v (RA): No active DoS traffic management implemented. Intrusion prevention, traffic shaping, or equivalent controls are required at Security Level 2+.",
		[input.target_sl],
	)
	msg := concat("", [finding, _ev_input("network.dos_traffic_management")])
}

# SR 7.1 RE 2 (SL 3+): Redundant network paths
violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 3
	not input.network.redundant_paths == true
	finding := sprintf(
		"IEC 62443 SR 7.1 RE 2 SL%v (RA): No redundant network paths for critical IACS communications. Network redundancy is required at Security Level 3+ to maintain availability under partial failure.",
		[input.target_sl],
	)
	msg := concat("", [finding, _ev_input("network.redundant_paths")])
}

# ---------------------------------------------------------------------------
# SR 7.2 — Resource management
# Manage IACS resources to prevent resource exhaustion.
# ---------------------------------------------------------------------------

violations contains msg if {
	some system in _ics_systems_rows
	not system.resource_monitoring_enabled == true
	finding := sprintf(
		"IEC 62443 SR 7.2 (RA): ICS system '%v' does not monitor resource usage. CPU, memory, disk, and network resource utilization must be monitored with alerts for degraded capacity.",
		[system.name],
	)
	msg := concat("", [finding, _ev_item(system, "resource_monitoring_enabled")])
}

violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 2
	some system in _ics_systems_rows
	not system.resource_limits_configured == true
	finding := sprintf(
		"IEC 62443 SR 7.2 RE 1 SL%v (RA): ICS system '%v' has no resource limits configured. Resource quotas must be enforced to prevent a single process or user from exhausting system resources.",
		[input.target_sl, system.name],
	)
	msg := concat("", [finding, _ev_item(system, "resource_limits_configured")])
}

# ---------------------------------------------------------------------------
# SR 7.3 — Control system backup
# Maintain backups of the IACS configuration and data.
# ---------------------------------------------------------------------------

violations contains msg if {
	some system in _ics_systems_rows
	not system.backup_configured == true
	finding := sprintf(
		"IEC 62443 SR 7.3 (RA): ICS system '%v' has no backup configured. Regular backups of IACS configuration, logic, and data are required for recovery.",
		[system.name],
	)
	msg := concat("", [finding, _ev_item(system, "backup_configured")])
}

violations contains msg if {
	not backup_frequency_within(_org_value("backup_frequency_days_max", 7))
	finding := sprintf(
		"IEC 62443 SR 7.3 (RA): IACS backups are performed every %v days. This is above the backup interval limit; daily backups are recommended for critical systems.",
		[object.get(object.get(_input, "backups", {}), "backup_frequency_days", "not set")],
	)
	msg := concat("", [finding, _org_note("backup_frequency_days_max", 7)])
}

violations contains msg if {
	not input.backups.offsite_storage == true
	finding := "IEC 62443 SR 7.3 (RA): IACS backups are not stored offsite. Offsite or geographically separated backup storage is required to survive a site-level disaster."
	msg := concat("", [finding, _ev_input("backups.offsite_storage")])
}

violations contains msg if {
	not input.backups.restoration_tested == true
	finding := "IEC 62443 SR 7.3 (RA): IACS backup restoration has not been tested. Backups must be periodically tested for recoverability — an untested backup is not a reliable backup."
	msg := concat("", [finding, _ev_input("backups.restoration_tested")])
}

violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 2
	not input.backups.encryption_at_rest == true
	finding := sprintf(
		"IEC 62443 SR 7.3 RE 1 SL%v (RA): IACS backups are not encrypted at rest. Backup media containing IACS configuration and data must be encrypted at Security Level 2+.",
		[input.target_sl],
	)
	msg := concat("", [finding, _ev_input("backups.encryption_at_rest")])
}

# ---------------------------------------------------------------------------
# SR 7.4 — Control system recovery and reconstitution
# Recover the IACS to a known secure state after an incident.
# ---------------------------------------------------------------------------

violations contains msg if {
	some system in _ics_systems_rows
	not system.recovery_procedure_documented == true
	finding := sprintf(
		"IEC 62443 SR 7.4 (RA): ICS system '%v' has no documented recovery procedure. A step-by-step recovery procedure enabling restoration to a known secure state is required.",
		[system.name],
	)
	msg := concat("", [finding, _ev_item(system, "recovery_procedure_documented")])
}

violations contains msg if {
	some system in _ics_systems_rows
	_high_criticality(system)
	not rto_within(system, _org_value("critical_rto_hours_max", 24))
	finding := sprintf(
		"IEC 62443 SR 7.4 (RA): High-criticality ICS system '%v' has an RTO of %v hours. This is above the recovery time limit for critical IACS systems.",
		[system.name, object.get(system, "recovery_time_objective_hours", "not set")],
	)
	msg := concat("", [finding, _org_note("critical_rto_hours_max", 24)])
}

violations contains msg if {
	not input.patch_management.rollback_capability == true
	finding := "IEC 62443 SR 7.4 (RA): No rollback capability for IACS updates/patches. The ability to revert to a previous known-good state is required for all IACS changes."
	msg := concat("", [finding, _ev_input("patch_management.rollback_capability")])
}

# SR 7.4 RE 1 (SL 2+): Tested recovery plan
violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 2
	not input.security_management.recovery_plan_tested == true
	finding := sprintf(
		"IEC 62443 SR 7.4 RE 1 SL%v (RA): IACS recovery plan has not been tested. At Security Level 2+, recovery procedures must be exercised at least annually.",
		[input.target_sl],
	)
	msg := concat("", [finding, _ev_input("security_management.recovery_plan_tested")])
}

# ---------------------------------------------------------------------------
# SR 7.5 — Emergency power
# Maintain IACS availability during power disruptions.
# ---------------------------------------------------------------------------

violations contains msg if {
	some system in _ics_systems_rows
	_high_criticality(system)
	not system.emergency_power_backup == true
	finding := sprintf(
		"IEC 62443 SR 7.5 (RA): High-criticality ICS system '%v' has no emergency power backup (UPS/generator). Uninterrupted power is required for critical industrial control systems.",
		[system.name],
	)
	msg := concat("", [finding, _ev_item(system, "emergency_power_backup")])
}

violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 2
	some system in _ics_systems_rows
	not system.emergency_power_backup == true
	finding := sprintf(
		"IEC 62443 SR 7.5 SL%v (RA): ICS system '%v' has no emergency power backup. Emergency power capability is required at Security Level 2+ for all IACS components.",
		[input.target_sl, system.name],
	)
	msg := concat("", [finding, _ev_item(system, "emergency_power_backup")])
}

violations contains msg if {
	some system in _ics_systems_rows
	system.emergency_power_backup == true
	not system.emergency_power_tested == true
	finding := sprintf(
		"IEC 62443 SR 7.5 (RA): ICS system '%v' emergency power backup has not been tested. UPS/generator systems must be tested at least semi-annually to verify runtime and automatic switchover.",
		[system.name],
	)
	msg := concat("", [finding, _ev_item(system, "emergency_power_tested")])
}

# ---------------------------------------------------------------------------
# SR 7.6 — Network and security configuration settings
# Maintain security configurations to ensure continued protection.
# ---------------------------------------------------------------------------

violations contains msg if {
	some system in _ics_systems_rows
	not system.configuration_baseline_documented == true
	finding := sprintf(
		"IEC 62443 SR 7.6 (RA): ICS system '%v' has no documented configuration baseline. A hardened baseline configuration must be documented and enforced.",
		[system.name],
	)
	msg := concat("", [finding, _ev_item(system, "configuration_baseline_documented")])
}

violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 2
	not input.security_management.configuration_change_management == true
	finding := sprintf(
		"IEC 62443 SR 7.6 RE 1 SL%v (RA): No configuration change management process. All changes to IACS network and security configurations must go through a formal change control process.",
		[input.target_sl],
	)
	msg := concat("", [finding, _ev_input("security_management.configuration_change_management")])
}

# ---------------------------------------------------------------------------
# SR 7.7 — Least functionality
# Configure IACS to provide only essential functionality.
# ---------------------------------------------------------------------------

violations contains msg if {
	some system in _ics_systems_rows
	not system.unnecessary_services_disabled == true
	finding := sprintf(
		"IEC 62443 SR 7.7 (RA): ICS system '%v' has unnecessary services enabled. Disable all services, protocols, and ports not required for IACS operation to reduce the attack surface.",
		[system.name],
	)
	msg := concat("", [finding, _ev_item(system, "unnecessary_services_disabled")])
}

violations contains msg if {
	some system in _ics_systems_rows
	not system.os_hardened == true
	finding := sprintf(
		"IEC 62443 SR 7.7 (RA): ICS system '%v' OS has not been hardened. Remove unnecessary OS components, disable unused features, and apply a hardening standard (CIS benchmark or equivalent).",
		[system.name],
	)
	msg := concat("", [finding, _ev_item(system, "os_hardened")])
}

# SR 7.7 RE 1 (SL 2+): Periodic review of enabled functionality
violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 2
	not input.security_management.functionality_review_schedule == true
	finding := sprintf(
		"IEC 62443 SR 7.7 RE 1 SL%v (RA): No periodic review of IACS enabled functionality. Enabled services, protocols, and functions must be reviewed at least annually at Security Level 2+.",
		[input.target_sl],
	)
	msg := concat("", [finding, _ev_input("security_management.functionality_review_schedule")])
}

# ---------------------------------------------------------------------------
# SR 7.8 — Control system component inventory
# Maintain a current inventory of all IACS components.
# ---------------------------------------------------------------------------

violations contains msg if {
	some system in _ics_systems_rows
	not system.inventory_documented == true
	finding := sprintf(
		"IEC 62443 SR 7.8 (RA): ICS system '%v' is not documented in the IACS component inventory. Every IACS component must be inventoried with hardware, software, firmware versions, and network information.",
		[system.name],
	)
	msg := concat("", [finding, _ev_item(system, "inventory_documented")])
}

violations contains msg if {
	not input.network.network_inventory_documented == true
	finding := "IEC 62443 SR 7.8 (RA): Network inventory is not documented. A complete, up-to-date asset inventory of all IACS network components is required."
	msg := concat("", [finding, _ev_input("network.network_inventory_documented")])
}

violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 2
	not input.security_management.inventory_auto_discovery == true
	finding := sprintf(
		"IEC 62443 SR 7.8 RE 1 SL%v (RA): No automated asset discovery for IACS. Automated inventory discovery or network scanning tools are required at Security Level 2+ to detect unauthorized devices.",
		[input.target_sl],
	)
	msg := concat("", [finding, _ev_input("security_management.inventory_auto_discovery")])
}

violations contains msg if {
	some system in _ics_systems_rows
	system.inventory_documented == true
	not system.os_version_current == true
	finding := sprintf(
		"IEC 62443 SR 7.8 (RA): ICS system '%v' is running an outdated OS version. Inventory data must be current and unsupported OS versions must be remediated or documented as accepted risk.",
		[system.name],
	)
	msg := concat("", [finding, _ev_item(system, "os_version_current")])
}

# ---------------------------------------------------------------------------
# Compliance Aggregation
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Evidence missing: a requirement with no evidence cannot be reported as passing
# (semantic review 2026-11-13)
# ---------------------------------------------------------------------------

violations contains "IEC 62443 SR 7.2 (RA): evidence missing — input.ics_systems not collected, so this requirement cannot be verified" if {
	not _ics_systems_collected
}

violations contains "IEC 62443 SR 7.5 (RA): evidence missing — input.ics_systems not collected, so this requirement cannot be verified" if {
	not _ics_systems_collected
}

violations contains "IEC 62443 SR 7.6 (RA): evidence missing — input.ics_systems not collected, so this requirement cannot be verified" if {
	not _ics_systems_collected
}

violations contains "IEC 62443 SR 7.7 (RA): evidence missing — input.ics_systems not collected, so this requirement cannot be verified" if {
	not _ics_systems_collected
}

# SL-dependent requirements are gated on target_sl. Without a number they
# silently never run, so its absence is itself a violation.
violations contains sprintf("IEC 62443 FR 7 (RA): evidence missing - input.target_sl %s; Security Level dependent requirements cannot be evaluated", [_target_sl_problem])

violations contains sprintf("IEC 62443 SR 7.5 (RA): evidence missing - input.target_sl %s; Security Level dependent requirements cannot be evaluated", [_target_sl_problem])

compliant if count(violations) == 0

# Findings per system security requirement: the messages that carry the requirement's id (an enhancement such as
# "SR x.y RE 1" is a finding of its SR). A requirement passes when it has none. passing_srs and the per-requirement
# results of iec_62443_main (control_results) both read this one map, so they cannot disagree.
_sr_text := {
	"SR 7.1": "SR 7.1",
	"SR 7.2": "SR 7.2",
	"SR 7.3": "SR 7.3",
	"SR 7.4": "SR 7.4",
	"SR 7.5": "SR 7.5",
	"SR 7.6": "SR 7.6",
	"SR 7.7": "SR 7.7",
	"SR 7.8": "SR 7.8",
}

sr_findings := {sr: {v | some v in violations; contains(v, text)} | some sr, text in _sr_text}

fr7_passing_srs := count([sr | some sr, f in sr_findings; count(f) == 0])

# ── Organization parameters in the report (review 2026-12-16) ────────────────────────────────
# A parameter block that is present must be an object: a string or an array used to be ignored without a word.
# Every parameter this module applies is listed in the report (organization_parameters) with the value applied,
# this library's default and where the value came from. Each value looser than the default (a larger "max"
# limit, a smaller "min" limit) gets a notice, also listed in parameter_notices. A notice is information: it
# does not change which values pass.
_op_path := "iec_62443_parameters"

_op_spec := {
	"backup_frequency_days_max": {"default": 7, "limit": "max"},
	"critical_rto_hours_max": {"default": 24, "limit": "max"},
}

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
	"foundational_requirement": "FR 7",
	"title": "Resource Availability (RA)",
	"standard": "IEC 62443-3-3",
	"target_sl": object.get(_input, ["target_sl"], 0),
	"total_srs": 8,
	"passing_srs": fr7_passing_srs,
	"compliant": compliant,
	"violations": violations,
}

# An inventory is evidence only as a non-empty array: null, a string or an empty list is "not collected".
_ics_systems_collected if {
	is_array(input.ics_systems)
	count(input.ics_systems) > 0
}

# ---------------------------------------------------------------------------
# Evidence rule: only the boolean true passes a yes/no fact. A fact that is
# absent, null or not a boolean fails its check, and the finding names the
# evidence problem.
# ---------------------------------------------------------------------------

default _facts := {}

_facts := _input

_evidence_note(value, name) := "" if {
	is_boolean(value)
} else := sprintf(" (evidence missing: %s not collected)", [name]) if {
	value == null
} else := sprintf(" (evidence invalid: %s is not a boolean, got %s)", [name, type_name(value)])

_ev_input(path) := _evidence_note(object.get(_facts, split(path, "."), null), concat(".", ["input", path]))

_ev_item(item, path) := _evidence_note(object.get(item, split(path, "."), null), path) if {
	is_object(item)
} else := sprintf(" (evidence invalid: item is not an object, got %s; %s not collected)", [type_name(item), path])
