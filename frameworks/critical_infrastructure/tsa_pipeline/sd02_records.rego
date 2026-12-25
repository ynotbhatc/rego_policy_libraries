# METADATA
# title: "TSA Security Directive Pipeline-2021-02G"
# custom:
#   class: ot
#   framework: tsa_pipeline
#   source: tsa
#   domains: [ot, pipeline]
#   coverage:
#     checks: 17
#     cited: 10
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.5.0
package tsa_pipeline.sd02_records

import rego.v1

# =============================================================================
# TSA Security Directive Pipeline-2021-02G
# Section IV — Records
# Section V  — Procedures for Security Directives
#
# Directive:  SD Pipeline-2021-02G
# Effective:  May 3, 2026 through May 2, 2027
#
# Requirements evaluated: IV.A, IV.B.1–2, IV.C.1, IV.C.2.a–f, V.A.1–2
#                         (11 subparagraphs)
#
# Section IV governs what TSA can demand and how it must be protected. All
# information required to be reported or submitted under this Security Directive
# is Sensitive Security Information subject to 49 CFR part 1520.
#
# Note IV.C.2.e.ii: packet captures are bounded — "not to exceed a period of
# twenty-four hours, as identified and directed by TSA."
#
# --- INPUT CONTRACT ----------------------------------------------------------
# input.records: {
#   "previous_materials_relied_upon": boolean,   # IV.A
#   "index_maintained":               boolean,
#   "index_ordered_by_requirement":   boolean,
#   "incorporated_by_reference":      boolean,
#   "ssi_protection": {                          # IV.B
#       "plans_and_reports":     boolean,
#       "assessment_results":    boolean
#   },
#   "available_to_tsa_on_request":    boolean,   # IV.C.1
#   "retrievable_document_types":     [string],  # IV.C.2 — see required_types
#   "activity_snapshot": {                       # IV.C.2.e
#       "log_files":              boolean,
#       "packet_capture_capable": boolean,
#       "packet_capture_max_hours": number,      # longest capture the entity can produce; at least 24
#       "east_west_traffic":      boolean,
#       "north_south_traffic":    boolean
#   },
#   "directive_procedures": {                    # V.A
#       "receipt_confirmed":      boolean,
#       "disseminated_to_senior_management": boolean,
#       "disseminated_to_implementers":     boolean
#   }
# }
#
# NO FACT SOURCE EXISTS YET — see sd01_cybersecurity_coordinator.rego.
#
# OPA endpoint: POST <opa_ot_url>/v1/data/tsa_pipeline/sd02_records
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

required_document_types := {
	"asset_inventory": "IV.C.2.a: Hardware/software asset inventory, including supervisory control and data acquisition systems",
	"firewall_rules": "IV.C.2.b: Firewall rules",
	"network_diagrams": "IV.C.2.c: Network diagrams, switch and router configurations, architecture diagrams, publicly routable internet protocol addresses, and Virtual Local Area Networks",
	"policy_documents": "IV.C.2.d: Policy, procedural, and other documents that informed the development and documented implementation of the Cybersecurity Implementation Plan, Cybersecurity Incident Response Plan, Cybersecurity Assessment Plan, and assessment or audit results",
	"activity_snapshot": "IV.C.2.e: Data providing a 'snapshot' of activity on and between Information and Operational Technology systems",
}

declared_document_types := {t | some t in object.get(facts, ["records", "retrievable_document_types"], [])}

# ── IV.A — Use of previous plans, assessments, tests, and evaluations ────────

violations contains msg if {
	object.get(facts, ["records", "previous_materials_relied_upon"], false) == true
	not object.get(facts, ["records", "index_maintained"], null) == true
	finding := "TSA SD Pipeline-2021-02G IV.A: Previously developed plans, assessments, tests, or evaluations are relied upon to meet this Security Directive's requirements, but no index of the records and their location is maintained"
	msg := concat("", [finding, _ev_input("records.index_maintained")])
}

violations contains msg if {
	object.get(facts, ["records", "previous_materials_relied_upon"], false) == true
	not object.get(facts, ["records", "index_ordered_by_requirement"], null) == true
	finding := "TSA SD Pipeline-2021-02G IV.A: The index of previously developed materials is not organized in the same sequence as the requirements in this Security Directive"
	msg := concat("", [finding, _ev_input("records.index_ordered_by_requirement")])
}

violations contains msg if {
	object.get(facts, ["records", "previous_materials_relied_upon"], false) == true
	not object.get(facts, ["records", "incorporated_by_reference"], null) == true
	finding := "TSA SD Pipeline-2021-02G IV.A: Previously developed materials are not explicitly incorporated by reference into the Cybersecurity Implementation Plan"
	msg := concat("", [finding, _ev_input("records.incorporated_by_reference")])
}

# ── IV.B — Protection of Sensitive Security Information ──────────────────────

violations contains msg if {
	not object.get(facts, ["records", "ssi_protection", "plans_and_reports"], null) == true
	finding := "TSA SD Pipeline-2021-02G IV.B.1: Plans and reports required by this Security Directive are not stored and transmitted consistent with the Sensitive Security Information requirements in 49 CFR part 1520"
	msg := concat("", [finding, _ev_input("records.ssi_protection.plans_and_reports")])
}

violations contains msg if {
	not object.get(facts, ["records", "ssi_protection", "assessment_results"], null) == true
	finding := "TSA SD Pipeline-2021-02G IV.B.2: Audit, testing, or assessment results are not stored and transmitted consistent with the Sensitive Security Information requirements in 49 CFR part 1520"
	msg := concat("", [finding, _ev_input("records.ssi_protection.assessment_results")])
}

# ── IV.C — Documentation to establish compliance ─────────────────────────────

violations contains msg if {
	not object.get(facts, ["records", "available_to_tsa_on_request"], null) == true
	finding := "TSA SD Pipeline-2021-02G IV.C.1: Records necessary to establish compliance are not made available to TSA upon request for inspection and/or copying"
	msg := concat("", [finding, _ev_input("records.available_to_tsa_on_request")])
}

violations contains msg if {
	some doc_type, description in required_document_types
	not doc_type in declared_document_types
	msg := sprintf("TSA SD Pipeline-2021-02G %s — this record type cannot be produced for TSA inspection", [description])
}

# ── IV.C.2.e — Activity snapshot data ────────────────────────────────────────

violations contains msg if {
	not object.get(facts, ["records", "activity_snapshot", "log_files"], null) == true
	finding := "TSA SD Pipeline-2021-02G IV.C.2.e.i: Log files providing a snapshot of activity on and between Information and Operational Technology systems cannot be produced"
	msg := concat("", [finding, _ev_input("records.activity_snapshot.log_files")])
}

violations contains msg if {
	not object.get(facts, ["records", "activity_snapshot", "packet_capture_capable"], null) == true
	finding := "TSA SD Pipeline-2021-02G IV.C.2.e.ii: No capability to produce a capture of network traffic (packet capture) as identified and directed by TSA"
	msg := concat("", [finding, _ev_input("records.activity_snapshot.packet_capture_capable")])
}

# "A capture of network traffic (i.e., packet capture (PCAPs)), not to exceed a period of twenty-four hours, as identified
# and directed by TSA": twenty-four hours caps what TSA may direct, it does not cap what the entity may keep. The entity
# must be able to produce a capture of the period TSA directs, up to 24 hours, so a capacity below 24 hours is the
# finding (until 2026-12-25 a capacity above 24 hours was, validation 2026-12-25).
violations contains msg if {
	hours := object.get(facts, ["records", "activity_snapshot", "packet_capture_max_hours"], 0)
	is_number(hours)
	hours >= 0
	hours < 24
	msg := sprintf("TSA SD Pipeline-2021-02G IV.C.2.e.ii: Packet capture can cover only %v hours — a capture of up to twenty-four hours, as directed by TSA, cannot be produced", [hours])
}

violations contains msg if {
	not object.get(facts, ["records", "activity_snapshot", "east_west_traffic"], null) == true
	finding := "TSA SD Pipeline-2021-02G IV.C.2.e.iii: 'East-West Traffic' of Operational Technology systems, sites, and environments within the scope of this Security Directive cannot be produced"
	msg := concat("", [finding, _ev_input("records.activity_snapshot.east_west_traffic")])
}

violations contains msg if {
	not object.get(facts, ["records", "activity_snapshot", "north_south_traffic"], null) == true
	finding := "TSA SD Pipeline-2021-02G IV.C.2.e.iv: 'North-South Traffic' between Information and Operational Technology systems, and the perimeter boundaries between them, cannot be produced"
	msg := concat("", [finding, _ev_input("records.activity_snapshot.north_south_traffic")])
}

# ── V.A — General procedures ─────────────────────────────────────────────────

violations contains msg if {
	not object.get(facts, ["records", "directive_procedures", "receipt_confirmed"], null) == true
	finding := "TSA SD Pipeline-2021-02G V.A.1: Written confirmation of receipt of this Security Directive was not immediately provided to TSA (SurfOps-SD@tsa.dhs.gov)"
	msg := concat("", [finding, _ev_input("records.directive_procedures.receipt_confirmed")])
}

violations contains msg if {
	not object.get(facts, ["records", "directive_procedures", "disseminated_to_senior_management"], null) == true
	finding := "TSA SD Pipeline-2021-02G V.A.2: The information and measures in this Security Directive were not immediately disseminated to corporate senior management and security management representatives"
	msg := concat("", [finding, _ev_input("records.directive_procedures.disseminated_to_senior_management")])
}

violations contains msg if {
	not object.get(facts, ["records", "directive_procedures", "disseminated_to_implementers"], null) == true
	finding := "TSA SD Pipeline-2021-02G V.A.2: The applicable security measures were not provided to the direct employees and authorized representatives responsible for implementing them"
	msg := concat("", [finding, _ev_input("records.directive_procedures.disseminated_to_implementers")])
}

# ── Compliance report ────────────────────────────────────────────────────────

compliance_report := {
	"directive": "TSA SD Pipeline-2021-02G",
	"section": "IV / V",
	"name": "Records, SSI Protection, and Directive Procedures",
	"packet_capture_max_hours": 24,
	"requirements_evaluated": 11,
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

_stated_booleans := [
	[["records", "previous_materials_relied_upon"], "IV.A"],
]

violations contains msg if {
	some [path, paragraph] in _stated_booleans
	not is_boolean(object.get(facts, path, null))
	msg := sprintf("TSA SD Pipeline-2021-02G %s: input.%s is not stated as true or false, so the requirement cannot be decided%s", [paragraph, concat(".", path), _ev_input(concat(".", path))])
}

_required_numbers := [
	[["records", "activity_snapshot", "packet_capture_max_hours"], "IV.C.2.e.ii"],
]

violations contains msg if {
	some [path, paragraph] in _required_numbers
	value := object.get(facts, path, null)
	not _measured(value)
	msg := sprintf("TSA SD Pipeline-2021-02G %s: evidence missing - input.%s is not a number of 0 or more (got %s), so the limit cannot be checked", [paragraph, concat(".", path), _got(value)])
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
