# METADATA
# title: "IEC 62443-3-2 — Security Risk Assessment for System Design"
# custom:
#   class: ot
#   framework: iec_62443
#   source: iec
#   domains: [ot, industrial]
#   coverage:
#     checks: 26
#     cited: 10
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.7.0
package iec_62443.part3_2

import rego.v1

# The input document, or {} when there is none: with no input document at all `input` is undefined, and an
# object.get(input, ...) inside the report would leave the whole report undefined instead of not compliant.
default _input := {}

_input := input if is_object(input)

# =============================================================================
# IEC 62443-3-2 — Security Risk Assessment for System Design
#
# Purpose: Define a methodology for conducting security risk assessments for
# IACS systems. This standard bridges the gap between the high-level CSMS
# requirements (Part 2-1) and the system-level security requirements (Part 3-3)
# by providing a structured approach to identifying zones, conduits, target
# security levels, and residual risk.
#
# Steps of the standard (the seven ZCR steps; numbering from the published tables of contents of
# ANSI/ISA-62443-3-2-2020 and IEC 62443-3-2:2020, requirement text not read):
#   ZCR 1  Identify the system under consideration       checked: asset inventory, perimeter and access points
#   ZCR 2  Initial cyber security risk assessment        checked: assessment conducted
#   ZCR 3  Partition into zones and conduits             checked: zones and conduits defined, zones present
#   ZCR 4  Risk comparison (initial vs tolerable risk)   checked: comparison done
#   ZCR 5  Detailed cyber security risk assessment       checked: threats, vulnerabilities, consequence, risk
#                                                        register, zone risk assessment, SL-T per zone,
#                                                        residual risk
#   ZCR 6  Document requirements, assumptions, constraints   checked: high-level security requirements only
#   ZCR 7  Asset owner approval                          checked: approval attested
# All seven steps carry at least one check; ZCR 6 is partial (the requirements specification only, not the
# SUC description, drawings, assumptions, threat environment, policies, tolerable risk or regulatory
# requirements) and ZCR 1 is partial (no per-asset detail). Sub-steps (ZCR 3.2 to 3.6 separation of business,
# safety, temporary, wireless and external-network assets; ZCR 5.x) are not checked individually. Before
# 2026-11-30 the labels ran ZCR 1 to 5 against a different scheme (initial risk assessment as ZCR 1, partitioning as
# ZCR 2, SL-T as ZCR 3, requirements as ZCR 4) and ZCR 4 and ZCR 7 had no check.
#
# Input shape:
#   input.risk_assessment
#     .conducted                              - bool
#     .suc_perimeter_and_access_points_identified - bool
#     .initial_risk_compared_to_tolerable     - bool
#     .asset_owner_approved                   - bool
#     .cyber_risk_identified                  - bool
#     .threat_modeling_performed              - bool
#     .vulnerability_assessment_performed     - bool
#     .residual_risk_accepted                 - bool
#     .review_frequency_months                - int
#     .asset_inventory_complete               - bool
#     .consequence_analysis_performed         - bool
#     .zones_and_conduits_defined             - bool
#     .target_sl_assigned_per_zone            - bool
#     .high_level_security_requirements       - bool
#     .third_party_review                     - bool
#   input.zones[]
#     .name                                   - string
#     .security_level_defined                 - bool
#     .security_level                         - int
#     .risk_assessment_documented             - bool
#   input.target_sl                           - int (1–4)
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

_zones_rows := _rows(input.zones, "name")

# ── Organization-defined limits ──────────────────────────────────────────────
# The numbers below are limits the organization sets. Until 2026-12-16 the findings stated them as requirements
# of IEC 62443 ("must be 30 minutes or less", "Minimum 90-day retention is required"); this library does not
# quote them from the standard. Each is read from input.iec_62443_parameters.<name> when that is a number above
# 0, and otherwise is the default written at the check, which is the number the check always used. A parameter
# that is present and is not a number above 0 is reported and the default applies.
_org_value_names := {"risk_assessment_review_months_max"}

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
# Identify the System under Consideration (ZCR 1) and Initial Risk Assessment (ZCR 2)
# ---------------------------------------------------------------------------

violations contains msg if {
	not input.risk_assessment.conducted == true
	finding := "IEC 62443-3-2 ZCR 2: No cybersecurity risk assessment has been conducted. A formal risk assessment is the foundation for all IEC 62443 security decisions and must precede system design or security level assignment."
	msg := concat("", [finding, _ev_input("risk_assessment.conducted")])
}

violations contains msg if {
	not input.risk_assessment.asset_inventory_complete == true
	finding := "IEC 62443-3-2 ZCR 1: Asset inventory is incomplete. A complete inventory of all IACS assets (hardware, software, firmware, communication paths) is a prerequisite for risk assessment."
	msg := concat("", [finding, _ev_input("risk_assessment.asset_inventory_complete")])
}

violations contains msg if {
	not input.risk_assessment.suc_perimeter_and_access_points_identified == true
	finding := "IEC 62443-3-2 ZCR 1: The system under consideration has no identified perimeter and access points. Every route into and out of the IACS (network, remote, removable media, physical) must be known before it can be partitioned or assessed."
	msg := concat("", [finding, _ev_input("risk_assessment.suc_perimeter_and_access_points_identified")])
}

violations contains msg if {
	not input.risk_assessment.threat_modeling_performed == true
	finding := "IEC 62443-3-2 ZCR 5: No threat modeling performed. Threat modeling (identifying threat actors, threat vectors, and attack scenarios) is required to understand the IACS threat landscape."
	msg := concat("", [finding, _ev_input("risk_assessment.threat_modeling_performed")])
}

violations contains msg if {
	not input.risk_assessment.consequence_analysis_performed == true
	finding := "IEC 62443-3-2 ZCR 5: No consequence analysis performed. The impact of potential cyber incidents on safety, operations, environment, financial, and reputation must be analyzed."
	msg := concat("", [finding, _ev_input("risk_assessment.consequence_analysis_performed")])
}

violations contains msg if {
	not input.risk_assessment.vulnerability_assessment_performed == true
	finding := "IEC 62443-3-2 ZCR 5: No vulnerability assessment performed. Identify vulnerabilities in IACS components through analysis of known CVEs, configuration weaknesses, and architectural gaps."
	msg := concat("", [finding, _ev_input("risk_assessment.vulnerability_assessment_performed")])
}

violations contains msg if {
	not input.risk_assessment.cyber_risk_identified == true
	finding := "IEC 62443-3-2 ZCR 5: IACS cybersecurity risks have not been formally identified and documented. Risk register with likelihood, consequence, and risk rating is required."
	msg := concat("", [finding, _ev_input("risk_assessment.cyber_risk_identified")])
}

# ---------------------------------------------------------------------------
# Risk Comparison (ZCR 4)
# ---------------------------------------------------------------------------

violations contains msg if {
	not input.risk_assessment.initial_risk_compared_to_tolerable == true
	finding := "IEC 62443-3-2 ZCR 4: The initial risk has not been compared with the organization's tolerable risk. That comparison decides whether the system proceeds to a detailed assessment or the risk is already acceptable."
	msg := concat("", [finding, _ev_input("risk_assessment.initial_risk_compared_to_tolerable")])
}

# ---------------------------------------------------------------------------
# Partition the System into Zones and Conduits (ZCR 3)
# ---------------------------------------------------------------------------

violations contains msg if {
	not input.risk_assessment.zones_and_conduits_defined == true
	finding := "IEC 62443-3-2 ZCR 3: Zones and conduits have not been formally defined. Partitioning the IACS into security zones and defining conduits between zones is a core IEC 62443 architectural requirement."
	msg := concat("", [finding, _ev_input("risk_assessment.zones_and_conduits_defined")])
}

violations contains msg if {
	not _zones_collected
	msg := "IEC 62443-3-2 ZCR 3: No security zones defined. The IACS must be divided into security zones based on criticality, function, and required security level."
}

violations contains msg if {
	some zone in _zones_rows
	not zone.risk_assessment_documented == true
	finding := sprintf(
		"IEC 62443-3-2 ZCR 5: Zone '%v' has no documented risk assessment. Each zone must have a zone-specific risk assessment driving its target security level assignment.",
		[object.get(zone, "name", "<unnamed>")],
	)
	msg := concat("", [finding, _ev_item(zone, "risk_assessment_documented")])
}

# ---------------------------------------------------------------------------
# Detailed Risk Assessment, Zone Risk and Target Security Level (ZCR 5)
# ---------------------------------------------------------------------------

violations contains msg if {
	not input.risk_assessment.target_sl_assigned_per_zone == true
	finding := "IEC 62443-3-2 ZCR 5: Target security levels (SL-T) have not been assigned per zone. Each zone must have a SL-T derived from the risk assessment results (SL 1–4)."
	msg := concat("", [finding, _ev_input("risk_assessment.target_sl_assigned_per_zone")])
}

violations contains msg if {
	some zone in _zones_rows
	not zone.security_level_defined == true
	finding := sprintf(
		"IEC 62443-3-2 ZCR 5: Zone '%v' does not have a defined security level. All zones must have an explicit SL-T (1–4) based on the zone risk assessment.",
		[object.get(zone, "name", "<unnamed>")],
	)
	msg := concat("", [finding, _ev_item(zone, "security_level_defined")])
}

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

# Validate that high-criticality zones have appropriate SL. A zone's criticality is optional (it is not in the input
# shape above): a zone that does not state it is judged on its SL-T only.
violations contains msg if {
	some zone in _zones_rows
	_high_criticality(zone)
	is_number(zone.security_level)
	zone.security_level < 2
	msg := sprintf(
		"IEC 62443-3-2 ZCR 5: High-criticality zone '%v' has Security Level %v. High-criticality IACS zones should have SL-T of at least 2 (SL 3 or 4 recommended for BES and safety-critical systems).",
		[object.get(zone, "name", "<unnamed>"), zone.security_level],
	)
}

# Every zone: the SL-T itself is evidence, and it must be the number 1, 2, 3 or 4 (a string such as "3" is a collection
# error, and 0 is no target level).
_shown_level(v) := sprintf("%v", [v]) if {
	is_number(v)
} else := type_name(v)

violations contains msg if {
	some zone in _zones_rows
	not object.get(zone, "security_level", null) in {1, 2, 3, 4}
	msg := sprintf(
		"IEC 62443-3-2 ZCR 5: evidence missing - zone '%v' has no numeric security_level from 1 to 4 (got %s), so its SL-T cannot be verified.",
		[object.get(zone, "name", "<unnamed>"), _shown_level(object.get(zone, "security_level", null))],
	)
}

# ---------------------------------------------------------------------------
# Document Cyber Security Requirements (ZCR 6)
# ---------------------------------------------------------------------------

violations contains msg if {
	not input.risk_assessment.high_level_security_requirements == true
	finding := "IEC 62443-3-2 ZCR 6: High-level security requirements (HLSRs) have not been derived from the risk assessment. HLSRs form the basis for selecting and implementing specific security controls (mapped to IEC 62443-3-3 SRs)."
	msg := concat("", [finding, _ev_input("risk_assessment.high_level_security_requirements")])
}

# ---------------------------------------------------------------------------
# Residual Risk Evaluation (ZCR 5)
# ---------------------------------------------------------------------------

violations contains msg if {
	not input.risk_assessment.residual_risk_accepted == true
	finding := "IEC 62443-3-2 ZCR 5: Residual risk after security control implementation has not been formally evaluated and accepted. Senior management must accept documented residual risk."
	msg := concat("", [finding, _ev_input("risk_assessment.residual_risk_accepted")])
}

# ---------------------------------------------------------------------------
# Asset Owner Approval (ZCR 7)
# ---------------------------------------------------------------------------

violations contains msg if {
	not input.risk_assessment.asset_owner_approved == true
	finding := "IEC 62443-3-2 ZCR 7: The asset owner has not approved the assessment results, the zone and conduit design and the security requirements. Without that approval the assessment is a draft."
	msg := concat("", [finding, _ev_input("risk_assessment.asset_owner_approved")])
}

# ---------------------------------------------------------------------------
# Periodic Review
# ---------------------------------------------------------------------------

violations contains msg if {
	input.risk_assessment.conducted == true
	is_number(input.risk_assessment.review_frequency_months)
	input.risk_assessment.review_frequency_months > _org_value("risk_assessment_review_months_max", 24)
	finding := sprintf(
		"IEC 62443-3-2: Risk assessment review cycle is %v months. This is longer than the review interval limit; review also after significant changes (new systems, topology changes, incident).",
		[input.risk_assessment.review_frequency_months],
	)
	msg := concat("", [finding, _org_note("risk_assessment_review_months_max", 24)])
}

# 0 or less is no interval at all, and it passed the limit until 2026-12-16.
violations contains msg if {
	input.risk_assessment.conducted == true
	is_number(input.risk_assessment.review_frequency_months)
	input.risk_assessment.review_frequency_months <= 0
	msg := sprintf("IEC 62443-3-2: evidence invalid - input.risk_assessment.review_frequency_months is %v; it must be above 0", [input.risk_assessment.review_frequency_months])
}

violations contains "IEC 62443-3-2: evidence missing - input.risk_assessment.review_frequency_months is not a number" if {
	input.risk_assessment.conducted == true
	not is_number(object.get(_input, ["risk_assessment", "review_frequency_months"], null))
}

# ---------------------------------------------------------------------------
# Third-Party Review (recommended for SL 3+)
# ---------------------------------------------------------------------------

violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 3
	not input.risk_assessment.third_party_review == true
	finding := sprintf(
		"IEC 62443-3-2 (SL%v): Risk assessment has not been reviewed by an independent third party. At Security Level 3+, an independent review by a qualified ICS security assessor is strongly recommended.",
		[input.target_sl],
	)
	msg := concat("", [finding, _ev_input("risk_assessment.third_party_review")])
}

# ---------------------------------------------------------------------------
# Compliance Aggregation
# ---------------------------------------------------------------------------

# SL-dependent requirements are gated on target_sl. Without a number they
# silently never run, so its absence is itself a violation.
violations contains sprintf("IEC 62443-3-2: evidence missing - input.target_sl %s; Security Level dependent requirements cannot be evaluated", [_target_sl_problem])

compliant if count(violations) == 0

# ── Organization parameters in the report (review 2026-12-16) ────────────────────────────────
# A parameter block that is present must be an object: a string or an array used to be ignored without a word.
# Every parameter this module applies is listed in the report (organization_parameters) with the value applied,
# this library's default and where the value came from. Each value looser than the default (a larger "max"
# limit, a smaller "min" limit) gets a notice, also listed in parameter_notices. A notice is information: it
# does not change which values pass.
_op_path := "iec_62443_parameters"

_op_spec := {"risk_assessment_review_months_max": {"default": 24, "limit": "max"}}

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
	"part": "IEC 62443-3-2",
	"title": "Security Risk Assessment for System Design",
	"standard": "IEC 62443-3-2",
	"target_sl": object.get(_input, "target_sl", 0),
	"compliant": compliant,
	"violations": violations,
}

# The zone inventory is evidence only as a non-empty array (null or a string is "not collected").
_zones_collected if {
	is_array(input.zones)
	count(input.zones) > 0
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
