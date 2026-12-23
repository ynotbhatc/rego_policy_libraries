# METADATA
# title: "TSA Security Directive Pipeline-2021-01G — \"Enhancing Pipeline Cybersecurity\""
# custom:
#   class: ot
#   framework: tsa_pipeline
#   source: tsa
#   domains: [ot, pipeline]
#   coverage:
#     checks: 19
#     cited: 11
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package tsa_pipeline.sd01_reporting

import rego.v1

# =============================================================================
# TSA Security Directive Pipeline-2021-01G — "Enhancing Pipeline Cybersecurity"
# Section II.C — Reporting Cybersecurity Incidents
#
# Directive:  SD Pipeline-2021-01G
# Effective:  January 16, 2026 through January 15, 2027
#
# Requirements evaluated: II.C.2 through II.C.5 (16 subparagraphs)
#
# NOTE: Section II.C of the published directive has no subparagraph "1" — the
# section begins at II.C.2. Citations below reflect the directive as published.
#
# THE CLOCK: II.C.3 requires reporting "as soon as practicable, but no later
# than 72 hours after the Owner/Operator identifies a cybersecurity incident."
# II.C.5.f requires supplemental information within 24 hours of it becoming
# available when the initial report was incomplete. Secondary summaries citing
# a 12-hour deadline are wrong; 72 hours is the directive text.
#
# --- INPUT CONTRACT ----------------------------------------------------------
# input.incident_reporting: {
#   "procedure_documented":         boolean,
#   "reports_to_cisa_central":      boolean,  # CISA Incident Reporting System
#                                             # (cisa.gov/report) or 844-729-2472
#   "covered_incident_categories":  [string], # see required_categories below
#   "required_report_fields":       [string], # see required_report_fields below
#   "supplemental_within_24h_procedure": boolean,
#   "incidents": [ {
#       "id":                 string,
#       "identified_at":      string,   # RFC3339
#       "hours_to_report":    number,   # identification -> CISA report
#       "reported_to_cisa":   boolean,
#       "sd_reporting_stated": boolean, # report explicitly states it is filed to
#                                       # satisfy this SD's requirements (II.C.5.a)
#       "initial_report_incomplete":       boolean,
#       "supplemental_hours_after_available": number
#   } ]
# }
#
# NO FACT SOURCE EXISTS YET — see sd01_cybersecurity_coordinator.rego.
#
# OPA endpoint: POST <opa_ot_url>/v1/data/tsa_pipeline/sd01_reporting
# =============================================================================

# `input` is UNDEFINED (not {}) when OPA receives an empty request body. Routing
# every lookup through this defaulted alias makes an absent fact evaluate to the
# fail-closed default instead of silently skipping the violation rule entirely.
default facts := {}

facts := input

default compliant := false

compliant if {
	count(violations) == 0
}

# ── Reference sets (II.C.2.a–e and II.C.5.a–f) ───────────────────────────────

required_categories := {
	"unauthorized_access": "II.C.2.a: Unauthorized access of an Information or Operational Technology system",
	"malicious_software": "II.C.2.b: Discovery of malicious software on an Information or Operational Technology system",
	"denial_of_service": "II.C.2.c: Activity resulting in a denial of service to any Information or Operational Technology system",
	"physical_attack": "II.C.2.d: A physical attack against the Owner/Operator's network infrastructure",
	"operational_disruption_potential": "II.C.2.e: Any other cybersecurity incident that results in, or has the potential to result in, operational disruption",
}

required_report_fields := {
	"reporter_contact": "II.C.5.a: Name of the reporting individual and contact information",
	"affected_assets": "II.C.5.b: The affected pipeline(s) and/or facilities, including identifying information and location",
	"threat_description": "II.C.5.c: Description of the threat, incident, or activity (earliest known date of compromise, date of detection, who was notified, observed indicators, known threat information)",
	"impact_assessment": "II.C.5.d: Description of the incident's impact or potential impact on Information or Operational Technology systems and operations",
	"planned_response": "II.C.5.e: Description of all responses planned or under consideration",
	"additional_information": "II.C.5.f: Any additional relevant information",
}

declared_categories := {c | some c in object.get(facts, ["incident_reporting", "covered_incident_categories"], [])}

declared_report_fields := {f | some f in object.get(facts, ["incident_reporting", "required_report_fields"], [])}

# The entries of an evidence list. An entry that is not an object (null, a text) becomes one without facts, so each
# requirement on the entries finds its fact missing and names the entry, instead of the entry being skipped.
_entries(path) := [_entry(i, e) | some i, e in object.get(facts, path, [])]

_entry(i, e) := e if {
	is_object(e)
} else := {"id": label, "name": label, "description": label} if {
	label := sprintf("<entry %v: not an object, got %s>", [i, type_name(e)])
}

incidents := _entries(["incident_reporting", "incidents"])

incident_id(i) := id if {
	id := object.get(i, "id", "unidentified")
}

# The lists themselves: absent, null, a text or an object is evidence that was not collected, [] says there are none.
_required_lists := [
	[["incident_reporting", "incidents"], "II.C.3"],
]

violations contains msg if {
	some [path, paragraph] in _required_lists
	value := object.get(facts, path, null)
	not is_array(value)
	msg := sprintf("TSA SD Pipeline-2021-01G %s: evidence missing - input.%s is not a list (got %s); send [] when there are none", [paragraph, concat(".", path), type_name(value)])
}

# ── II.C.2 — Reportable incident categories ──────────────────────────────────

violations contains msg if {
	not object.get(facts, ["incident_reporting", "procedure_documented"], null) == true
	finding := "TSA SD Pipeline-2021-01G II.C: No documented procedure for reporting cybersecurity incidents to CISA for systems the Owner/Operator has responsibility to operate and/or maintain"
	msg := concat("", [finding, _ev_input("incident_reporting.procedure_documented")])
}

violations contains msg if {
	some category, description in required_categories
	not category in declared_categories
	msg := sprintf("TSA SD Pipeline-2021-01G %s — this incident category is not covered by the Owner/Operator's CISA reporting procedure", [description])
}

# ── II.C.3 — 72-hour reporting deadline ──────────────────────────────────────

violations contains msg if {
	some i in incidents
	not object.get(i, "reported_to_cisa", null) == true
	finding := sprintf("TSA SD Pipeline-2021-01G II.C.3: Cybersecurity incident '%s' was never reported to CISA — reporting is mandatory for all incidents described in Section II.C.2", [incident_id(i)])
	msg := concat("", [finding, _ev_item(i, "reported_to_cisa")])
}

violations contains msg if {
	some i in incidents
	object.get(i, "reported_to_cisa", false) == true
	hours := object.get(i, "hours_to_report", null)
	is_number(hours)
	hours > 72
	msg := sprintf("TSA SD Pipeline-2021-01G II.C.3: Cybersecurity incident '%s' was reported to CISA %v hours after identification — reports must be made as soon as practicable but no later than 72 hours", [incident_id(i), hours])
}

# ── II.C.4 — Reporting channel ───────────────────────────────────────────────

violations contains msg if {
	not object.get(facts, ["incident_reporting", "reports_to_cisa_central"], null) == true
	finding := "TSA SD Pipeline-2021-01G II.C.4: Reports are not made to CISA Central using CISA's Incident Reporting System (https://www.cisa.gov/report) or by calling (844) 729-2472"
	msg := concat("", [finding, _ev_input("incident_reporting.reports_to_cisa_central")])
}

# ── II.C.5 — Required report content ─────────────────────────────────────────

violations contains msg if {
	some field, description in required_report_fields
	not field in declared_report_fields
	msg := sprintf("TSA SD Pipeline-2021-01G %s — this element is not included in the Owner/Operator's CISA report content", [description])
}

violations contains msg if {
	some i in incidents
	object.get(i, "reported_to_cisa", false) == true
	not object.get(i, "sd_reporting_stated", null) == true
	finding := sprintf("TSA SD Pipeline-2021-01G II.C.5.a: Report for incident '%s' does not explicitly specify that the information is being reported to satisfy the reporting requirements in this Security Directive", [incident_id(i)])
	msg := concat("", [finding, _ev_item(i, "sd_reporting_stated")])
}

# ── II.C.5.f — 24-hour supplemental reporting ────────────────────────────────

violations contains msg if {
	not object.get(facts, ["incident_reporting", "supplemental_within_24h_procedure"], null) == true
	finding := "TSA SD Pipeline-2021-01G II.C.5.f: No procedure to submit an initial report within the required timeframe and provide supplemental information within 24 hours of it becoming available"
	msg := concat("", [finding, _ev_input("incident_reporting.supplemental_within_24h_procedure")])
}

violations contains msg if {
	some i in incidents
	object.get(i, "initial_report_incomplete", false) == true
	hours := object.get(i, "supplemental_hours_after_available", null)
	is_number(hours)
	hours > 24
	msg := sprintf("TSA SD Pipeline-2021-01G II.C.5.f: Supplemental information for incident '%s' was provided %v hours after becoming available — it must be provided within 24 hours", [incident_id(i), hours])
}

# ── Compliance report ────────────────────────────────────────────────────────

compliance_report := {
	"directive": "TSA SD Pipeline-2021-01G",
	"section": "II.C",
	"name": "Reporting Cybersecurity Incidents",
	"reporting_deadline_hours": 72,
	"supplemental_deadline_hours": 24,
	"requirements_evaluated": 16,
	"incidents_assessed": count(incidents),
	"compliant": compliant,
	"violations": violations,
	"violation_count": count(violations),
}

# ---------------------------------------------------------------------------
# Stated facts. A fact that decides whether a requirement applies must be the
# boolean true or false, and a measured value must be a number: an absent fact,
# null or a string is an evidence problem and a finding, never a silent pass.
# Rows: [path under input, directive paragraph].
# ---------------------------------------------------------------------------

# II.C.3: a reported incident with no hour count cannot be shown reported within 72 hours.
violations contains msg if {
	some i in incidents
	object.get(i, "reported_to_cisa", null) == true
	value := object.get(i, "hours_to_report", null)
	not _measured(value)
	msg := sprintf("TSA SD Pipeline-2021-01G II.C.3: evidence missing - incident '%s' is reported to CISA but has no measured hours_to_report (got %s), so reporting within 72 hours of identification cannot be shown", [incident_id(i), _got(value)])
}

violations contains msg if {
	some i in incidents
	not is_boolean(object.get(i, "initial_report_incomplete", null))
	msg := sprintf("TSA SD Pipeline-2021-01G II.C.5.f: incident '%s' does not state initial_report_incomplete as true or false, so the requirement cannot be decided%s", [incident_id(i), _ev_item(i, "initial_report_incomplete")])
}

violations contains msg if {
	some i in incidents
	object.get(i, "initial_report_incomplete", null) == true
	value := object.get(i, "supplemental_hours_after_available", null)
	not _measured(value)
	msg := sprintf("TSA SD Pipeline-2021-01G II.C.5.f: evidence missing - incident '%s' had an incomplete initial report but has no measured supplemental_hours_after_available (got %s), so the 24-hour supplement cannot be shown", [incident_id(i), _got(value)])
}

# ---------------------------------------------------------------------------
# Evidence rule: only the boolean true passes a yes/no fact. A fact that is
# absent, null or not a boolean fails its check, and the finding names the
# evidence problem.
# ---------------------------------------------------------------------------

# A measurement: a number, and not a negative one.
_measured(value) if {
	is_number(value)
	value >= 0
}

_got(value) := sprintf("%v", [value]) if {
	is_number(value)
} else := type_name(value)

_evidence_note(value, name) := "" if {
	is_boolean(value)
} else := sprintf(" (evidence missing: %s not collected)", [name]) if {
	value == null
} else := sprintf(" (evidence invalid: %s is not a boolean, got %s)", [name, type_name(value)])

_ev_input(path) := _evidence_note(object.get(facts, split(path, "."), null), concat(".", ["input", path]))

_ev_item(item, path) := _evidence_note(object.get(item, split(path, "."), null), path) if {
	is_object(item)
} else := sprintf(" (evidence invalid: item is not an object, got %s; %s not collected)", [type_name(item), path])
