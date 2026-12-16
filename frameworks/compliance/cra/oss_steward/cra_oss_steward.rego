# METADATA
# title: "EU Cyber Resilience Act (CRA) — Article 24 (Regulation (EU) 2024/2847, final OJ text of 20 Nov 2024)"
# custom:
#   class: compliance
#   framework: cra
#   source: eu
#   domains: [eu, product-security]
#   coverage:
#     checks: 14
#     cited: 7
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.7.0
package cra.oss_steward

import rego.v1

# EU Cyber Resilience Act (CRA) — Article 24 (Regulation (EU) 2024/2847,
# final OJ text of 20 Nov 2024)
# Obligations of open-source software stewards.
#
# Art. 3(14): a steward is "a legal person, other than a manufacturer,
# that has the purpose or objective of systematically providing support
# on a sustained basis for the development of specific products with
# digital elements, qualifying as free and open-source software and
# intended for commercial activities, and that ensures the viability of
# those products". The same entity can be a manufacturer for one edition
# of a project and a steward for its community edition — the
# "other than a manufacturer" test is per product, not per entity.
#
# Art. 24(1) — put in place and document, in a verifiable manner, a
#              cybersecurity policy (vulnerability handling, secure
#              development, voluntary Art. 15 reporting, info sharing)
# Art. 24(2) — cooperate with market surveillance authorities; provide
#              the policy on reasoned request in a language the
#              authority can easily understand
# Art. 24(3) — Art. 14(1) (actively exploited vulnerability reporting)
#              applies ONLY to the extent the steward is involved in
#              the development; Art. 14(3)/(8) (severe incidents) apply
#              ONLY where the incident affects network and information
#              systems PROVIDED BY the steward for development.
#              The manufacturer hour-grid of Art. 14(2)/(4) is NOT
#              incorporated — stewards report "without undue delay".
# Art. 52(3) — ensure appropriate corrective action can be taken.
# Art. 64(10)(b) — administrative fines do NOT apply to steward
#              infringements (surfaced in the report, not a check).
#
# Input contract — input.oss_steward.* (all bool unless noted)
#   Threshold (Art. 3(14)):
#     is_legal_person, not_manufacturer_of_product,
#     provides_systematic_sustained_support, ensures_product_viability,
#     oss_product_intended_for_commercial_activities
#   Scope-of-duty facts (Art. 24(3) conditionality):
#     involved_in_development           — steward participates in the
#                                         product's development
#     provides_development_infrastructure — steward provides network/
#                                         information systems for it
#   Policy / cooperation / reporting facts: see the rules below.

default compliant := false

# true when the good-practice check was decided and raised no finding; it is reported beside `compliant` and
# never feeds it. The check applies to a steward, so it is decided only when the Art. 3(14) classification is
# (all five threshold facts stated, or one of them stated false). Until 2026-12-16 it was true on an empty
# document, where nothing had been assessed.
default good_practice_met := false

good_practice_met if {
	_classification_determined
	count(good_practice) == 0
}

_classification_determined if count(undeclared_elements) == 0

_classification_determined if declared_false

# Threshold — Art. 3(14). A steward classification applies only if ALL
# definition elements hold; entities below the threshold have no
# Article 24 obligations (most open-source projects have no steward).
# Conditional-applicability article. Decisions 2026-10-19: an undeclared threshold element is
# "applicability not determined" (violation), not "not a steward". The classification is determined
# when ALL five elements are declared, or when any one is declared false (that alone rules out a
# steward, so the others need not be known).
threshold_elements := [
	"is_legal_person",
	"not_manufacturer_of_product",
	"provides_systematic_sustained_support",
	"ensures_product_viability",
	"oss_product_intended_for_commercial_activities",
]

undeclared_elements := {e |
	some e in threshold_elements
	not is_boolean(_fact(_root, ["oss_steward", e]))
}

declared_false if {
	some e in threshold_elements
	object.get(object.get(_root, "oss_steward", {}), e, null) == false
}

violation contains msg if {
	count(undeclared_elements) > 0
	not declared_false
	msg := sprintf("CRA Art.3(14): applicability not determined — threshold facts not declared: %s", [concat(", ", sort(undeclared_elements))])
}

applies_to_entity if {
	input.oss_steward.is_legal_person == true
	input.oss_steward.not_manufacturer_of_product == true
	input.oss_steward.provides_systematic_sustained_support == true
	input.oss_steward.ensures_product_viability == true
	input.oss_steward.oss_product_intended_for_commercial_activities == true
}

# ── Art. 24(1) — cybersecurity policy ───────────────────────────────────────

violation contains msg if {
	applies_to_entity
	note := _unmet(_root, ["oss_steward", "cybersecurity_policy", "documented_verifiably"])
	text := "CRA Art.24(1): OSS steward has not put in place and documented, in a verifiable manner, a cybersecurity policy (publication is the typical fulfilment; the obligation is verifiable documentation)"
	msg := concat("", [text, note])
}

violation contains msg if {
	applies_to_entity
	note := _unmet(_root, ["oss_steward", "cybersecurity_policy", "covers_vulnerability_handling"])
	text := "CRA Art.24(1): OSS steward's cybersecurity policy does not cover effective handling of vulnerabilities"
	msg := concat("", [text, note])
}

violation contains msg if {
	applies_to_entity
	note := _unmet(_root, ["oss_steward", "cybersecurity_policy", "covers_secure_development_practices"])
	text := "CRA Art.24(1): OSS steward's cybersecurity policy does not foster secure development of the supported products"
	msg := concat("", [text, note])
}

violation contains msg if {
	applies_to_entity
	note := _unmet(_root, ["oss_steward", "cybersecurity_policy", "fosters_voluntary_reporting_and_sharing"])
	text := "CRA Art.24(1): OSS steward's cybersecurity policy does not foster voluntary vulnerability reporting (Art.15) and the sharing of information on discovered vulnerabilities with the open-source community"
	msg := concat("", [text, note])
}

# Policy components — a CVD policy and a documented reporting channel
# are how the Art. 24(1) vulnerability-handling element is fulfilled.
violation contains msg if {
	applies_to_entity
	note := _unmet(_root, ["oss_steward", "cvd_policy", "in_place"])
	text := "CRA Art.24(1): OSS steward's policy lacks a coordinated vulnerability disclosure (CVD) component"
	msg := concat("", [text, note])
}

violation contains msg if {
	applies_to_entity
	note := _unmet(_root, ["oss_steward", "vulnerability_reporting_channel", "exists"])
	text := "CRA Art.24(1): OSS steward has no documented channel for receiving vulnerability reports from manufacturers and the community"
	msg := concat("", [text, note])
}

# ── Art. 24(2) — cooperation with market surveillance authorities ───────────

violation contains msg if {
	applies_to_entity
	note := _unmet(_root, ["oss_steward", "cooperation", "with_market_surveillance"])
	text := "CRA Art.24(2): OSS steward has not committed to cooperate with market surveillance authorities, at their request, to mitigate cybersecurity risks"
	msg := concat("", [text, note])
}

violation contains msg if {
	applies_to_entity
	note := _unmet(_root, ["oss_steward", "cooperation", "policy_providable_on_reasoned_request"])
	text := "CRA Art.24(2): OSS steward cannot provide its cybersecurity policy on a reasoned request, in a language easily understood by the requesting authority"
	msg := concat("", [text, note])
}

# ── Art. 24(3) — reporting, CONDITIONAL on the steward's role ───────────────
# Art. 14(1) applies only to the extent the steward is involved in the
# development; Art. 14(3)/(8) only where the severe incident affects
# network and information systems the steward provides for development.
# A steward providing non-technical support only has no reporting duty.

violation contains msg if {
	applies_to_entity
	input.oss_steward.involved_in_development == true
	input.oss_steward.actively_exploited_vuln_known == true
	note := _unmet(_root, ["oss_steward", "vulnerability_notified"])
	text := "CRA Art.24(3)/Art.14(1): OSS steward involved in development is aware of an actively exploited vulnerability but has not notified it, without undue delay, simultaneously to the CSIRT designated as coordinator and to ENISA via the single reporting platform (Art.16)"
	msg := concat("", [text, note])
}

violation contains msg if {
	applies_to_entity
	input.oss_steward.provides_development_infrastructure == true
	input.oss_steward.severe_incident_affecting_provided_infrastructure == true
	note := _unmet(_root, ["oss_steward", "incident_notified"])
	text := "CRA Art.24(3)/Art.14(3): a severe incident affects network and information systems the OSS steward provides for development, and it has not been notified, without undue delay, to the CSIRT designated as coordinator and to ENISA"
	msg := concat("", [text, note])
}

violation contains msg if {
	applies_to_entity
	input.oss_steward.provides_development_infrastructure == true
	input.oss_steward.severe_incident_affecting_provided_infrastructure == true
	note := _unmet(_root, ["oss_steward", "affected_users_informed"])
	text := "CRA Art.24(3)/Art.14(8): users of the steward-provided systems affected by the severe incident have not been informed (where appropriate, including mitigations)"
	msg := concat("", [text, note])
}

# Reporting readiness — knowing the destination before the clock starts.
# Art. 14(1)/(7): the notification goes to the CSIRT designated as
# coordinator of the relevant Member State; identify it in advance
# (ORC WG practice: name it in SECURITY.md).
good_practice contains msg if {
	applies_to_entity
	note := _unmet(_root, ["oss_steward", "csirt_coordinator_identified"])
	text := "Good practice (not a requirement of the regulation): OSS steward has not identified the CSIRT designated as coordinator that would receive its notifications"
	msg := concat("", [text, note])
}

# ── Art. 52(3) — corrective action ──────────────────────────────────────────

violation contains msg if {
	applies_to_entity
	note := _unmet(_root, ["oss_steward", "can_ensure_corrective_action"])
	text := "CRA Art.52(3): OSS steward has no established means to ensure that appropriate corrective action is taken for the products it supports"
	msg := concat("", [text, note])
}

# ── Facts that switch an obligation on or off ───────────────────────────
# Each must be stated as true or false wherever its own condition holds. A missing, null or
# non-boolean value is an evidence problem and is reported; it is never read as "does not apply".
_conditions contains ["CRA Art.24(3)/Art.14(1)", ["oss_steward", "involved_in_development"]] if applies_to_entity

_conditions contains ["CRA Art.24(3)/Art.14(3)", ["oss_steward", "provides_development_infrastructure"]] if applies_to_entity

_conditions contains ["CRA Art.24(3)/Art.14(1)", ["oss_steward", "actively_exploited_vuln_known"]] if {
	applies_to_entity
	input.oss_steward.involved_in_development == true
}

_conditions contains ["CRA Art.24(3)/Art.14(3)", ["oss_steward", "severe_incident_affecting_provided_infrastructure"]] if {
	applies_to_entity
	input.oss_steward.provides_development_infrastructure == true
}

violation contains msg if {
	some [cite, path] in _conditions
	msg := sprintf("%s: applicability not determined — %s", [cite, _problem(_root, path)])
}

compliant if {
	count(violation) == 0
}

# Good practice (owner decision 2026-12-16). A check with no provision behind it in Regulation (EU) 2024/2847
# is kept and reported in `good_practice`. It carries no article or annex citation and takes no part in
# `compliant`, `violation` or `controls_evaluated`; `good_practice_evaluated` counts those checks.
compliance_report := {
	"family": "Article 24",
	"name": "Open-source software steward obligations",
	"controls_evaluated": 12,
	"fines_note": "Art.64(10)(b): administrative fines do not apply to infringements by open-source software stewards",
	"violations": violation,
	"violation_count": count(violation),
	"good_practice_evaluated": 1,
	"good_practice": good_practice,
	"good_practice_count": count(good_practice),
	"good_practice_met": good_practice_met,
	"compliant": compliant,
}

# ── Evidence helpers ─────────────────────────────────────────────────────────
# Evidence rule: only the boolean true passes a yes/no fact. _unmet is defined when the fact is not the
# boolean true; its value is appended to the finding and names the evidence problem (missing, null, or a
# value that is not a boolean, such as the strings "true" and "false"). A collected false adds nothing.
# _problem names the same evidence problem for a fact that switches an obligation on or off: such a fact
# must be stated as true or false and is never inferred from a missing field.
# The input document itself may be absent or not an object: every fact then reads as not collected.
default _root := {}

_root := input if is_object(input)

_fact(root, path) := value if {
	is_object(root)
	value := object.get(root, path, null)
} else := null

_problem(root, path) := sprintf("evidence missing: %s not collected", [concat(".", path)]) if _fact(root, path) == null

_problem(root, path) := sprintf("evidence invalid: %s is not a boolean (got %s)", [concat(".", path), type_name(_fact(root, path))]) if {
	_fact(root, path) != null
	not is_boolean(_fact(root, path))
}

_unmet(root, path) := "" if _fact(root, path) == false

_unmet(root, path) := concat("", [" — ", _problem(root, path)]) if not is_boolean(_fact(root, path))
