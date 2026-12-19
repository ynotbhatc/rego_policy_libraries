# METADATA
# title: "EU Cyber Resilience Act (CRA) — Article 13"
# custom:
#   class: compliance
#   framework: cra
#   source: eu
#   domains: [eu, product-security]
#   coverage:
#     checks: 16
#     cited: 10
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.7.0
package cra.manufacturer_obligations

import rego.v1

# EU Cyber Resilience Act (CRA) — Article 13
# General obligations on manufacturers of products with digital elements.

default compliant := false

# true when no good-practice finding is raised; it is reported beside `compliant` and never feeds it
default good_practice_met := false

good_practice_met if count(good_practice) == 0

# Article 13(1) — Compliance with essential requirements
violation contains msg if {
	note := _unmet(_root, ["manufacturer", "essential_requirements", "met"])
	text := "CRA Art.13(1): Manufacturer has not ensured compliance with the essential requirements in Annex I"
	msg := concat("", [text, note])
}

# Article 13(2) — Risk assessment performed
violation contains msg if {
	note := _unmet(_root, ["manufacturer", "risk_assessment", "performed"])
	text := "CRA Art.13(2): Manufacturer has not performed a cybersecurity risk assessment for the product"
	msg := concat("", [text, note])
}

# Article 13(4) — Risk assessment included in technical documentation
violation contains msg if {
	note := _unmet(_root, ["manufacturer", "risk_assessment", "in_technical_documentation"])
	text := "CRA Art.13(4): Risk assessment not included in the technical documentation"
	msg := concat("", [text, note])
}

# Article 13(8) — Vulnerability handling throughout product lifecycle
violation contains msg if {
	note := _unmet(_root, ["manufacturer", "vulnerability_handling", "lifetime_coverage"])
	text := "CRA Art.13(8): Vulnerability handling process does not cover the entire declared support period"
	msg := concat("", [text, note])
}

# Article 13(5) — Apply due diligence to integrated third-party components
violation contains msg if {
	note := _unmet(_root, ["manufacturer", "third_party_components", "due_diligence_performed"])
	text := "CRA Art.13(5): Due diligence not performed for integrated third-party components (open-source or commercial)"
	msg := concat("", [text, note])
}

violation contains msg if {
	note := _unmet(_root, ["manufacturer", "third_party_components", "vulnerabilities_monitored"])
	text := "CRA Art.13(6): Vulnerabilities in third-party components not actively monitored"
	msg := concat("", [text, note])
}

# Good practice — a documented process for the Article 14 notifications. Article 14 obliges the manufacturer to
# notify (the timeline rules are in cra.incident_reporting); it does not ask for a documented process.
good_practice contains msg if {
	note := _unmet(_root, ["manufacturer", "reporting", "process_to_enisa_documented"])
	text := "Good practice (not a requirement of the regulation): Process for reporting actively exploited vulnerabilities and severe incidents to the CSIRT designated as coordinator and ENISA not documented"
	msg := concat("", [text, note])
}

# Article 13(8) — Declared support period (also enforced in vulnerability_handling)
violation contains msg if {
	note := _unmet(_root, ["manufacturer", "support_period", "declared"])
	text := "CRA Art.13(8): Manufacturer has not declared a support period for the product"
	msg := concat("", [text, note])
}

# Art.13(8), third subparagraph: "the support period shall be at least five years. Where the product with digital
# elements is expected to be in use for less than five years, the support period shall correspond to the expected
# use time." (Regulation (EU) 2024/2847, http://data.europa.eu/eli/reg/2024/2847/oj). The module enforced the
# five-year floor with no exception until 2026-12-16. A shorter expected use time applies only when
# manufacturer.support_period.expected_use_years is declared as a number below 5 and above 0 (the same rule as
# cra.vulnerability_handling).
_shorter_expected_use if {
	is_number(input.manufacturer.support_period.expected_use_years)
	input.manufacturer.support_period.expected_use_years > 0
	input.manufacturer.support_period.expected_use_years < 5
}

violation contains msg if {
	is_number(input.manufacturer.support_period.years)
	input.manufacturer.support_period.years < 5
	not _shorter_expected_use
	msg := sprintf("CRA Art.13(8): Declared support period (%v years) is below the 5-year minimum and no shorter expected-use time applies", [input.manufacturer.support_period.years])
}

violation contains msg if {
	_shorter_expected_use
	years := object.get(_root, ["manufacturer", "support_period", "years"], null)
	is_number(years)
	is_number(_expected_use_years)
	years < _expected_use_years
	msg := sprintf("CRA Art.13(8): Declared support period (%v years) is shorter than the product's expected use time (%v years)", [years, _expected_use_years])
}

# expected_use_years is optional, but when supplied it must be a number above 0: a string, a null, 0 or a negative
# number cannot shorten the 5-year floor, and is reported.
_expected_use_supplied if "expected_use_years" in object.keys(object.get(_root, ["manufacturer", "support_period"], {}))

# The optional fact, null when it was not supplied: the checks read it through a default so that a missing value
# is a value and never an undefined reference that drops a rule.
_expected_use_years := object.get(_root, ["manufacturer", "support_period", "expected_use_years"], null)

violation contains msg if {
	_expected_use_supplied
	value := _fact(_root, ["manufacturer", "support_period", "expected_use_years"])
	not is_number(value)
	msg := sprintf("CRA Art.13(8): evidence invalid: manufacturer.support_period.expected_use_years is not a number (got %s)", [type_name(value)])
}

violation contains msg if {
	is_number(_expected_use_years)
	_expected_use_years <= 0
	msg := sprintf("CRA Art.13(8): evidence invalid: manufacturer.support_period.expected_use_years must be above 0 (got %v)", [_expected_use_years])
}

violation contains "CRA Art.13(8): evidence missing — support_period.years is not a number; the declared support period cannot be verified" if {
	input.manufacturer.support_period.declared == true
	not is_number(object.get(_root, ["manufacturer", "support_period", "years"], null))
}

# Article 13(18) — User-facing instructions and information
violation contains msg if {
	note := _unmet(_root, ["manufacturer", "user_information", "instructions_provided"])
	text := "CRA Art.13(18): User instructions / information set not provided with the product"
	msg := concat("", [text, note])
}

violation contains msg if {
	note := _unmet(_root, ["manufacturer", "user_information", "security_relevant_info_included"])
	text := "CRA Art.13(18) / Annex II: User information missing security-relevant content (intended use, secure config guidance, support period, contact for vulnerability reporting)"
	msg := concat("", [text, note])
}

# Article 13(22) — Cooperation with market surveillance
violation contains msg if {
	note := _unmet(_root, ["manufacturer", "market_surveillance", "cooperation_committed"])
	text := "CRA Art.13(22): Manufacturer not committed to cooperate with market surveillance authorities upon request"
	msg := concat("", [text, note])
}

# Article 13(19), second subparagraph — End-of-support notification. Where technically feasible, the product
# displays a notification that it has reached the end of its support period. The regulation sets no advance
# notice period (no "12 months before"); Art.13(14) is conformity of series production, not end of support.
violation contains msg if {
	note := _unmet(_root, ["manufacturer", "eol", "end_of_support_notification_planned"])
	text := "CRA Art.13(19): No provision to notify users that the product has reached the end of its support period (required where technically feasible)"
	msg := concat("", [text, note])
}

# Good practice — internal cybersecurity governance for product teams. Article 13 names no such role
# (the nearest duty is the single point of contact for users, Art.13(17)).
good_practice contains msg if {
	note := _unmet(_root, ["manufacturer", "governance", "product_security_role_assigned"])
	text := "Good practice (not a requirement of the regulation): No designated product security role (PSIRT lead or equivalent) within the manufacturer"
	msg := concat("", [text, note])
}

compliant if count(violation) == 0

# Good practice (owner decision 2026-12-16). A check with no provision behind it in Regulation (EU) 2024/2847
# is kept and reported in `good_practice`. It carries no article or annex citation and takes no part in
# `compliant`, `violation` or `controls_evaluated`; `good_practice_evaluated` counts those checks.
# controls_evaluated: the 11 yes/no checks above and the length of the support period (Art.13(8)), one check
# with two branches that cannot both fire (the five-year floor, or the expected use time when that is shorter).
# cra.vulnerability_handling counts it the same way.
# One finding stands for each gate fact that was not stated, but a gate can switch on more than one check. The
# checks beyond the first cannot be judged either: [gate fact, checks beyond the first it switches on].
_gated_beyond_first := [[["manufacturer", "support_period", "declared"], 1]]

controls_unassessed := sum(array.concat([0], [n |
	some [path, n] in _gated_beyond_first
	not is_boolean(_fact(_root, path))
]))

compliance_report := {
	"family": "Article 13",
	"name": "Manufacturer obligations",
	"controls_evaluated": 12,
	"controls_unassessed": controls_unassessed,
	"violations": violation,
	"violation_count": count(violation),
	"good_practice_evaluated": 2,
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
