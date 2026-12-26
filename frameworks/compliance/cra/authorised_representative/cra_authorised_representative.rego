# METADATA
# title: "EU Cyber Resilience Act (CRA) — Article 18"
# custom:
#   class: compliance
#   framework: cra
#   source: eu
#   domains: [eu, product-security]
#   coverage:
#     checks: 10
#     cited: 7
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.7.0
package cra.authorised_representative

import rego.v1

# EU Cyber Resilience Act (CRA) — Article 18
# Authorised representative obligations.
#
# A manufacturer may, by a written mandate, appoint an authorised
# representative (Art.18(1)); the regulation does not oblige a manufacturer
# outside the Union to appoint one, so that check is good practice (reported in `good_practice`).
# Art.18(2) keeps Art.13(1) to (11), Art.13(12) first subparagraph and
# Art.13(14) out of the mandate. Art.18(3) lists the least the mandate must
# allow, points (a) to (c). Article 18 has three paragraphs: there is no
# Art.18(3)(d) and no Art.18(5).

default compliant := false

# true when the good-practice checks were decided and none raised a finding; it is reported beside `compliant`
# and never feeds it. The checks are decided only when `manufacturer_outside_eu` is stated as true or false (the
# fact that says whether Article 18 concerns this manufacturer) and every fact that switches a good-practice
# check on is stated. Until 2026-12-16 it was true on an empty document, where nothing had been assessed.
default good_practice_met := false

good_practice_met if {
	is_boolean(_fact(_root, ["authorised_representative", "manufacturer_outside_eu"]))
	count(good_practice) == 0
	count(good_practice_applicability) == 0
}

# Applicability (conditional-applicability article): Art.18 applies only to manufacturers outside
# the Union. Decisions 2026-10-19: `manufacturer_outside_eu` must be declared. An explicit `false`
# is "not applicable" (pass); an undeclared flag is "applicability not determined" (violation).
violation contains "CRA Art.18: applicability not determined — manufacturer_outside_eu not declared" if {
	not is_boolean(_fact(_root, ["authorised_representative", "manufacturer_outside_eu"]))
}

# Art.18(1) — Mandate must be in writing (required, or a representative has actually been appointed)
mandate_applies if input.authorised_representative.required == true

mandate_applies if input.authorised_representative.appointed == true

violation contains msg if {
	mandate_applies
	note := _unmet(_root, ["authorised_representative", "written_mandate_in_place"])
	text := "CRA Art.18(1): Written mandate from the manufacturer to the authorised representative not in place"
	msg := concat("", [text, note])
}

# Good practice — a non-EU manufacturer appoints an EU representative. Art.18(1) says "may".
good_practice contains msg if {
	input.authorised_representative.manufacturer_outside_eu == true
	note := _unmet(_root, ["authorised_representative", "appointed"])
	text := "Good practice (not a requirement of the regulation): Non-EU manufacturer has not appointed an authorised representative established in the Union (the regulation allows an appointment and does not oblige it)"
	msg := concat("", [text, note])
}

# Art.18(3) — Mandate must enable the rep to perform the tasks in 18(3)
violation contains msg if {
	input.authorised_representative.appointed == true
	note := _unmet(_root, ["authorised_representative", "mandate_enables_required_tasks"])
	text := "CRA Art.18(3): Authorised representative's mandate does not enable performance of all tasks required by Art.18(3)"
	msg := concat("", [text, note])
}

# Art.18(3)(a) — Keep Declaration of Conformity + technical documentation
violation contains msg if {
	input.authorised_representative.appointed == true
	note := _unmet(_root, ["authorised_representative", "tasks", "keeps_declaration_of_conformity"])
	text := "CRA Art.18(3)(a): Authorised representative does not retain the Declaration of Conformity"
	msg := concat("", [text, note])
}

violation contains msg if {
	input.authorised_representative.appointed == true
	note := _unmet(_root, ["authorised_representative", "tasks", "keeps_technical_documentation"])
	text := "CRA Art.18(3)(a): Authorised representative does not retain a copy of the technical documentation"
	msg := concat("", [text, note])
}

violation contains msg if {
	input.authorised_representative.appointed == true
	years := _fact(_root, ["authorised_representative", "tasks", "retention_years"])
	support := _fact(_root, ["authorised_representative", "tasks", "support_period_years"])
	not _retention_ok(years, support)
	notes := concat("", [_years_note(["authorised_representative", "tasks", "retention_years"]), _years_note(["authorised_representative", "tasks", "support_period_years"])])
	msg := sprintf("CRA Art.18(3)(a): Authorised representative does not keep the documentation for at least 10 years after the product is placed on the market or for the support period, whichever is longer (retention %v, support period %v years)%s", [years, support, notes])
}

# Retention: "for at least 10 years after the product with digital elements has been placed on the market or for
# the support period, whichever is longer" (Art.13(13); the same in Art.18(3)(a) and Art.19(6)). Both periods are
# numbers of years; a fixed 10-year flag passed a product with a longer support period (validation 2026-12-25).
_retention_ok(years, support) if {
	is_number(years)
	is_number(support)
	support >= 0
	years >= max([10, support])
}

_years_note(path) := "" if {
	is_number(_fact(_root, path))
} else := sprintf(" — evidence missing: %s not collected", [concat(".", path)]) if {
	_fact(_root, path) == null
} else := sprintf(" — evidence invalid: %s is not a number (got %s)", [concat(".", path), type_name(_fact(_root, path))])

# Art.18(3)(b) — Provide info/documentation to authorities on reasoned request
violation contains msg if {
	input.authorised_representative.appointed == true
	note := _unmet(_root, ["authorised_representative", "tasks", "provide_info_on_request"])
	text := "CRA Art.18(3)(b): Authorised representative does not commit to providing information on reasoned request from authorities"
	msg := concat("", [text, note])
}

# Art.18(3)(c) — Cooperate with authorities on actions to eliminate cyber risks
violation contains msg if {
	input.authorised_representative.appointed == true
	note := _unmet(_root, ["authorised_representative", "tasks", "cooperate_on_cyber_risk_action"])
	text := "CRA Art.18(3)(c): Authorised representative does not commit to cooperating with authorities on eliminating cybersecurity risks"
	msg := concat("", [text, note])
}

# Good practice — act on a manufacturer breach. Art.18(3) ends at point (c); the regulation has no duty on
# the representative to inform authorities of a breach or to end the mandate.
good_practice contains msg if {
	input.authorised_representative.appointed == true
	input.authorised_representative.manufacturer_breaching_cra == true
	note := _unmet(_root, ["authorised_representative", "tasks", "notified_competent_authority"])
	text := "Good practice (not a requirement of the regulation): Authorised representative is aware that the manufacturer is in breach of the regulation and has not informed the competent authorities"
	msg := concat("", [text, note])
}

good_practice contains msg if {
	input.authorised_representative.appointed == true
	input.authorised_representative.manufacturer_breaching_cra == true
	note := _unmet(_root, ["authorised_representative", "tasks", "mandate_termination_considered"])
	text := "Good practice (not a requirement of the regulation): Authorised representative aware of manufacturer's persistent breach but has not considered mandate termination"
	msg := concat("", [text, note])
}

# Art.18(2) — Art.13(1) to (11), Art.13(12) first subparagraph (drawing up the technical documentation) and
# Art.13(14) shall not form part of the mandate. Compliance with the essential requirements is Art.13(1).
# Carrying out the conformity assessment is Art.13(12), second subparagraph, which Art.18(2) does not list:
# keeping it with the manufacturer is good practice.
violation contains msg if {
	input.authorised_representative.appointed == true
	input.authorised_representative.tasks.essential_requirements_delegated == true
	msg := "CRA Art.18(2): Manufacturer's obligation to ensure essential requirements compliance has been delegated to the authorised representative — this delegation is not permitted"
}

good_practice contains msg if {
	input.authorised_representative.appointed == true
	input.authorised_representative.tasks.conformity_assessment_delegated == true
	msg := "Good practice (not a requirement of the regulation): The manufacturer's conformity assessment has been delegated to the authorised representative (the regulation does not forbid it; keeping it with the manufacturer is the practice)"
}

# Good practice — contact details of the rep in the user information. Article 18 has no paragraph 5, and
# Annex II(1) asks for the manufacturer's details only (Annex V(2) names the representative in the declaration).
good_practice contains msg if {
	input.authorised_representative.appointed == true
	note := _unmet(_root, ["authorised_representative", "contact_in_user_info"])
	text := "Good practice (not a requirement of the regulation): Authorised representative contact details not included in product user information / accompanying documentation"
	msg := concat("", [text, note])
}

# ── Facts that switch an obligation on or off ───────────────────────────
# Each must be stated as true or false wherever its own condition holds. A missing, null or
# non-boolean value is an evidence problem and is reported; it is never read as "does not apply".
_good_practice_conditions contains ["Good practice (not a requirement of the regulation)", ["authorised_representative", "manufacturer_breaching_cra"]] if input.authorised_representative.appointed == true

# Whether a representative was appointed switches Art.18(1) to (3) on for a manufacturer outside the Union. Appointing
# one is optional (good practice, above), but the fact must be stated: unread, it would skip every mandate check.
_conditions contains ["CRA Art.18(1)", ["authorised_representative", "appointed"]] if input.authorised_representative.manufacturer_outside_eu == true

_conditions contains ["CRA Art.18(2)", ["authorised_representative", "tasks", "essential_requirements_delegated"]] if input.authorised_representative.appointed == true

# the facts that switch a good-practice check on; an unreadable value is reported in `good_practice_applicability`
_good_practice_conditions contains ["Good practice (not a requirement of the regulation)", ["authorised_representative", "tasks", "conformity_assessment_delegated"]] if input.authorised_representative.appointed == true

violation contains msg if {
	some [cite, path] in _conditions
	msg := sprintf("%s: applicability not determined — %s", [cite, _problem(_root, path)])
}

# Such a note is not a check: it says that a good-practice check could not be decided. Until 2026-12-16 it was
# reported inside `good_practice`, so `good_practice_count` could exceed `good_practice_evaluated`.
good_practice_applicability contains msg if {
	some [cite, path] in _good_practice_conditions
	msg := sprintf("%s: applicability not determined — %s", [cite, _problem(_root, path)])
}

compliant if count(violation) == 0

# Good practice (owner decision 2026-12-16). A check with no provision behind it in Regulation (EU) 2024/2847
# is kept and reported in `good_practice`. It carries no article or annex citation and takes no part in
# `compliant`, `violation` or `controls_evaluated`; `good_practice_evaluated` counts those checks.
# `advisory`, `advisories`, `advisory_count` and `advisories_evaluated` are the names used from 2026-12-07 for the
# first two such checks; they are kept as aliases of the good-practice output so existing consumers keep working.
advisory := good_practice

compliance_report := {
	"family": "Article 18",
	"name": "Authorised representative obligations",
	"controls_evaluated": 8,
	"violations": violation,
	"violation_count": count(violation),
	"good_practice_evaluated": 5,
	"good_practice": good_practice,
	"good_practice_count": count(good_practice),
	"good_practice_applicability": good_practice_applicability,
	"good_practice_met": good_practice_met,
	"advisories_evaluated": 5,
	"advisories": good_practice,
	"advisory_count": count(good_practice),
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
