# METADATA
# title: "IEC 62443-3-3 FR 6 — Timely Response to Events (TRE)"
# custom:
#   class: ot
#   framework: iec_62443
#   source: iec
#   domains: [ot, industrial]
#   coverage:
#     checks: 19
#     cited: 7
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.7.0
package iec_62443.fr6

import rego.v1

# The input document, or {} when there is none: with no input document at all `input` is undefined, and an
# object.get(input, ...) inside the report would leave the whole report undefined instead of not compliant.
default _input := {}

_input := input if is_object(input)

# =============================================================================
# IEC 62443-3-3:2013 FR 6 — Timely Response to Events (TRE)
#
# Edition: IEC 62443-3-3:2013 (edition 1.0, System security requirements and
# security levels). SR and RE numbers below are that edition's.
#
# Purpose: Respond to security violations and incidents in a timely manner.
# This includes detecting incidents, generating notifications, and providing
# the capability to report violations to appropriate personnel.
#
# Security Requirements (SRs):
#   SR 6.1 — Audit log accessibility
#   SR 6.2 — Continuous monitoring
#
# Input shape:
#   input.target_sl                              - int (1–4)
#   input.ics_systems[]
#     .name                                      - string
#     .audit_logging_enabled                     - bool
#   input.monitoring
#     .security_event_monitoring                 - bool
#     .incident_response_plan_for_ics            - bool
#     .ics_log_retention_days                    - int
#     .continuous_monitoring                     - bool
#     .log_access_controlled                     - bool
#     .automated_alerts_configured               - bool
#     .mean_time_to_detect_hours                 - number
#     .mean_time_to_respond_hours                - number
#     .threat_intelligence_integrated            - bool
#     .ics_specific_soc_capability               - bool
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

# ── Organization-defined limits ──────────────────────────────────────────────
# The numbers below are limits the organization sets. Until 2026-12-16 the findings stated them as requirements
# of IEC 62443 ("must be 30 minutes or less", "Minimum 90-day retention is required"); this library does not
# quote them from the standard. Each is read from input.iec_62443_parameters.<name> when that is a number above
# 0, and otherwise is the default written at the check, which is the number the check always used. A parameter
# that is present and is not a number above 0 is reported and the default applies.
_org_value_names := {"audit_log_retention_days_min", "mean_time_to_detect_hours_max", "mean_time_to_respond_hours_max"}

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

# A missing measurement fails closed: an unreported retention/MTTD/MTTR does not meet the limit.
# The measurement must be a number: null and strings do not compare as numbers.
monitoring_at_most_or_least(key, "min", n) if {
	is_number(input.monitoring[key])
	input.monitoring[key] >= n
}

monitoring_at_most_or_least(key, "max", n) if {
	is_number(input.monitoring[key])
	input.monitoring[key] >= 0
	input.monitoring[key] <= n
}

# ---------------------------------------------------------------------------
# SR 6.1 — Audit log accessibility
# Ensure audit logs are accessible to authorized personnel in a timely manner.
# ---------------------------------------------------------------------------

violations contains msg if {
	not input.monitoring.log_access_controlled == true
	finding := "IEC 62443 SR 6.1 (TRE): IACS audit log access is not controlled. Logs must be accessible to authorized security and operations personnel while protected against unauthorized access."
	msg := concat("", [finding, _ev_input("monitoring.log_access_controlled")])
}

violations contains msg if {
	not monitoring_at_most_or_least("ics_log_retention_days", "min", _org_value("audit_log_retention_days_min", 90))
	finding := sprintf(
		"IEC 62443 SR 6.1 (TRE): IACS audit logs are retained for only %v days. This is below the minimum retention needed to support incident investigations.",
		[object.get(object.get(_input, "monitoring", {}), "ics_log_retention_days", "not set")],
	)
	msg := concat("", [finding, _org_note("audit_log_retention_days_min", 90)])
}

violations contains msg if {
	some system in _ics_systems_rows
	not system.audit_logging_enabled == true
	finding := sprintf(
		"IEC 62443 SR 6.1 (TRE): ICS system '%v' does not have audit logging enabled. Security event logs are required to enable timely detection and response.",
		[system.name],
	)
	msg := concat("", [finding, _ev_item(system, "audit_logging_enabled")])
}

violations contains msg if {
	not input.monitoring.incident_response_plan_for_ics == true
	finding := "IEC 62443 SR 6.1 (TRE): No ICS-specific incident response plan. OT/ICS incidents require specialized response procedures distinct from IT IR plans — a documented plan is required."
	msg := concat("", [finding, _ev_input("monitoring.incident_response_plan_for_ics")])
}

# SR 6.1 RE 1 (SL 2+): Centralized audit log access
violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 2
	not input.monitoring.centralized_log_collection == true
	finding := sprintf(
		"IEC 62443 SR 6.1 RE 1 SL%v (TRE): Audit logs are not centrally collected. Centralized log management with correlation capability is required at Security Level 2+ for timely incident detection.",
		[input.target_sl],
	)
	msg := concat("", [finding, _ev_input("monitoring.centralized_log_collection")])
}

violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 2
	not input.monitoring.automated_alerts_configured == true
	finding := sprintf(
		"IEC 62443 SR 6.1 RE 1 SL%v (TRE): No automated security alerting configured. Automated detection and alerting on security events is required at Security Level 2+.",
		[input.target_sl],
	)
	msg := concat("", [finding, _ev_input("monitoring.automated_alerts_configured")])
}

# ---------------------------------------------------------------------------
# SR 6.2 — Continuous monitoring
# Monitor the IACS on a continuous basis for security events.
# ---------------------------------------------------------------------------

violations contains msg if {
	not input.monitoring.security_event_monitoring == true
	finding := "IEC 62443 SR 6.2 (TRE): No security event monitoring for IACS. Real-time or near-real-time monitoring of the IACS is required to enable timely response to incidents."
	msg := concat("", [finding, _ev_input("monitoring.security_event_monitoring")])
}

violations contains msg if {
	not input.monitoring.continuous_monitoring == true
	finding := "IEC 62443 SR 6.2 (TRE): IACS security monitoring is not continuous (24/7). Continuous monitoring is required — gaps in monitoring create windows of undetected intrusion."
	msg := concat("", [finding, _ev_input("monitoring.continuous_monitoring")])
}

# SR 6.2 RE 1 (SL 2+): Automated monitoring with alert response
violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 2
	not monitoring_at_most_or_least("mean_time_to_detect_hours", "max", _org_value("mean_time_to_detect_hours_max", 24))
	finding := sprintf(
		"IEC 62443 SR 6.2 RE 1 SL%v (TRE): Mean time to detect IACS security incidents is %v hours. This is above the detection target at Security Level 2+; real-time detection recommended.",
		[input.target_sl, object.get(object.get(_input, "monitoring", {}), "mean_time_to_detect_hours", "not set")],
	)
	msg := concat("", [finding, _org_note("mean_time_to_detect_hours_max", 24)])
}

violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 2
	not monitoring_at_most_or_least("mean_time_to_respond_hours", "max", _org_value("mean_time_to_respond_hours_max", 4))
	finding := sprintf(
		"IEC 62443 SR 6.2 RE 1 SL%v (TRE): Mean time to respond to IACS security incidents is %v hours. This is above the response target at Security Level 2+.",
		[input.target_sl, object.get(object.get(_input, "monitoring", {}), "mean_time_to_respond_hours", "not set")],
	)
	msg := concat("", [finding, _org_note("mean_time_to_respond_hours_max", 4)])
}

# SR 6.2 RE 2 (SL 3+): ICS-specific SOC capability
violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 3
	not input.monitoring.ics_specific_soc_capability == true
	finding := sprintf(
		"IEC 62443 SR 6.2 RE 2 SL%v (TRE): No ICS-specific Security Operations Center (SOC) capability. At Security Level 3+, OT-aware monitoring personnel or an OT-SOC is required.",
		[input.target_sl],
	)
	msg := concat("", [finding, _ev_input("monitoring.ics_specific_soc_capability")])
}

# SR 6.2 RE 3 (SL 3+): Threat intelligence integration
violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 3
	not input.monitoring.threat_intelligence_integrated == true
	finding := sprintf(
		"IEC 62443 SR 6.2 RE 3 SL%v (TRE): Threat intelligence is not integrated into IACS monitoring. ICS-CERT/CISA advisories and sector-specific threat feeds must be operationalized at Security Level 3+.",
		[input.target_sl],
	)
	msg := concat("", [finding, _ev_input("monitoring.threat_intelligence_integrated")])
}

violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 4
	not input.monitoring.anomaly_detection_enabled == true
	finding := sprintf(
		"IEC 62443 SR 6.2 RE 4 SL%v (TRE): No anomaly-based detection for IACS. Behavioral anomaly detection is required at Security Level 4 to detect sophisticated, previously unseen attacks.",
		[input.target_sl],
	)
	msg := concat("", [finding, _ev_input("monitoring.anomaly_detection_enabled")])
}

# ---------------------------------------------------------------------------
# Compliance Aggregation
# ---------------------------------------------------------------------------

# SL-dependent requirements are gated on target_sl. Without a number they
# silently never run, so its absence is itself a violation.
violations contains sprintf("IEC 62443 FR 6 (TRE): evidence missing - input.target_sl %s; Security Level dependent requirements cannot be evaluated", [_target_sl_problem])

compliant if count(violations) == 0

# Findings per system security requirement: the messages that carry the requirement's id (an enhancement such as
# "SR x.y RE 1" is a finding of its SR). A requirement passes when it has none. passing_srs and the per-requirement
# results of iec_62443_main (control_results) both read this one map, so they cannot disagree.
_sr_text := {
	"SR 6.1": "SR 6.1",
	"SR 6.2": "SR 6.2",
}

sr_findings := {sr: {v | some v in violations; contains(v, text)} | some sr, text in _sr_text}

fr6_passing_srs := count([sr | some sr, f in sr_findings; count(f) == 0])

# ── Organization parameters in the report (review 2026-12-16) ────────────────────────────────
# A parameter block that is present must be an object: a string or an array used to be ignored without a word.
# Every parameter this module applies is listed in the report (organization_parameters) with the value applied,
# this library's default and where the value came from. Each value looser than the default (a larger "max"
# limit, a smaller "min" limit) gets a notice, also listed in parameter_notices. A notice is information: it
# does not change which values pass.
_op_path := "iec_62443_parameters"

_op_spec := {
	"audit_log_retention_days_min": {"default": 90, "limit": "min"},
	"mean_time_to_detect_hours_max": {"default": 24, "limit": "max"},
	"mean_time_to_respond_hours_max": {"default": 4, "limit": "max"},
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
	"foundational_requirement": "FR 6",
	"title": "Timely Response to Events (TRE)",
	"standard": "IEC 62443-3-3",
	"target_sl": object.get(_input, ["target_sl"], 0),
	"total_srs": 2,
	"passing_srs": fr6_passing_srs,
	"compliant": compliant,
	"violations": violations,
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
