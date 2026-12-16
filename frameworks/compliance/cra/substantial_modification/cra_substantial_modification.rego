# METADATA
# title: "EU Cyber Resilience Act (CRA) — Article 22 (definition: Art. 3(30))"
# custom:
#   class: compliance
#   framework: cra
#   source: eu
#   domains: [eu, product-security]
#   coverage:
#     checks: 10
#     cited: 8
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.7.0
package cra.substantial_modification

import rego.v1

# EU Cyber Resilience Act (CRA) — Article 22 (definition: Art. 3(30))
# Substantial modifications.
#
# A "substantial modification" (Art. 3(30)) is a change to the product after
# it is placed on the market that affects its compliance with the essential
# cybersecurity requirements of Annex I Part I, or that changes the intended
# purpose for which it was assessed. Whoever carries one out is considered
# a manufacturer (Art. 21 for importers and distributors, Art. 22 for any
# other person) and is subject to Articles 13 and 14, conformity assessment
# included, for the affected part or for the whole product (Art. 22(2)).
# Art. 3(40) is the definition of 'vulnerability', not of this term.
#
# Key implications: cybersecurity-relevant feature changes, new connectivity
# capability, change of supported platforms, additions to the SBOM, or
# functional changes that affect threat exposure are all triggers.

default compliant := false

# true when no good-practice finding is raised and the fact that switches a good-practice check on is stated;
# it is reported beside `compliant` and never feeds it
default good_practice_met := false

good_practice_met if {
	count(good_practice) == 0
	count(good_practice_applicability) == 0
}

# Art.3(30) / Art.22 readiness — identify the changes that are "substantial". The regulation defines the term
# and attaches the obligations; it does not prescribe the process, so these two are good practice.
good_practice contains msg if {
	note := _unmet(_root, ["substantial_modification", "assessment_process", "documented"])
	text := "Good practice (not a requirement of the regulation): No documented process to assess whether a planned change constitutes a substantial modification"
	msg := concat("", [text, note])
}

good_practice contains msg if {
	note := _unmet(_root, ["substantial_modification", "assessment_process", "criteria_published"])
	text := "Good practice (not a requirement of the regulation): Substantial-modification assessment criteria not published / documented"
	msg := concat("", [text, note])
}

# Art.22(2) — Re-assess conformity after substantial modification
violation contains msg if {
	input.substantial_modification.modification_classified_substantial == true
	note := _unmet(_root, ["substantial_modification", "conformity_reassessment", "performed"])
	text := "CRA Art.22(2): A modification was classified as substantial but conformity assessment has not been re-performed"
	msg := concat("", [text, note])
}

violation contains msg if {
	input.substantial_modification.modification_classified_substantial == true
	note := _unmet(_root, ["substantial_modification", "conformity_reassessment", "scope_appropriate"])
	text := "CRA Art.22(2): Re-performed conformity assessment scope does not cover the modified aspects of the product"
	msg := concat("", [text, note])
}

# Art.22(1) — Modifier assumes manufacturer's obligations
violation contains msg if {
	input.substantial_modification.modification_classified_substantial == true
	input.substantial_modification.modifier_is_not_original_manufacturer == true
	note := _unmet(_root, ["substantial_modification", "modifier_assumed_manufacturer_obligations"])
	text := "CRA Art.22(1): Modifier of a substantially-modified product has not assumed manufacturer obligations under Article 13"
	msg := concat("", [text, note])
}

# Connectivity changes — new attack surface
violation contains msg if {
	input.substantial_modification.changes.added_network_connectivity == true
	note := _unmet(_root, ["substantial_modification", "changes", "risk_assessment_updated"])
	text := "CRA Art.22 (Annex I Part I (1) interaction): New network connectivity added without an updated cybersecurity risk assessment"
	msg := concat("", [text, note])
}

# Cryptographic primitive changes
violation contains msg if {
	input.substantial_modification.changes.cryptographic_primitive_changed == true
	note := _unmet(_root, ["substantial_modification", "changes", "cryptographic_review_performed"])
	text := "CRA Art.22 (Annex I Part I (2)(e)/(f) interaction): Cryptographic primitive changed without security review of the new mechanism"
	msg := concat("", [text, note])
}

# SBOM changes
violation contains msg if {
	input.substantial_modification.changes.sbom_changed == true
	note := _unmet(_root, ["substantial_modification", "changes", "sbom_published_after_change"])
	text := "CRA Art.22 (Annex I Part II (1) interaction): SBOM not refreshed after dependency changes"
	msg := concat("", [text, note])
}

# Update technical documentation
violation contains msg if {
	input.substantial_modification.modification_classified_substantial == true
	note := _unmet(_root, ["substantial_modification", "documentation_updated"])
	text := "CRA Art.22(2) / Art.31(2): Substantial modification performed but technical documentation not updated"
	msg := concat("", [text, note])
}

# Declaration of Conformity must be reissued
violation contains msg if {
	input.substantial_modification.modification_classified_substantial == true
	note := _unmet(_root, ["substantial_modification", "declaration_of_conformity_reissued"])
	text := "CRA Art.22(2) / Art.28(2): Substantial modification performed but Declaration of Conformity not reissued"
	msg := concat("", [text, note])
}

# Good practice — tell existing users of a security-relevant substantial modification. No provision asks for it
# (Annex II(8)(b) is the standing instruction on how changes can affect the security of data).
good_practice contains msg if {
	input.substantial_modification.changes.security_relevant == true
	note := _unmet(_root, ["substantial_modification", "changes", "users_notified"])
	text := "Good practice (not a requirement of the regulation): Security-relevant substantial modification not communicated to existing users"
	msg := concat("", [text, note])
}

# Updates to support period commitment
violation contains msg if {
	input.substantial_modification.modification_classified_substantial == true
	note := _unmet(_root, ["substantial_modification", "support_period_recommitted"])
	text := "CRA Art.22 / Art.13(8): Substantial modification did not re-affirm the declared support period for the modified product"
	msg := concat("", [text, note])
}

# Good practice — review cadence. No article of the regulation sets a review interval.
good_practice contains msg if {
	note := _unmet(_root, ["substantial_modification", "assessment_process", "reviewed_annually"])
	text := "Good practice (not a requirement of the regulation): Substantial-modification assessment criteria not reviewed at least annually"
	msg := concat("", [text, note])
}

# ── Facts that switch an obligation on or off ───────────────────────────
# Each must be stated as true or false wherever its own condition holds. A missing, null or
# non-boolean value is an evidence problem and is reported; it is never read as "does not apply".
_conditions contains ["CRA Art.22(2)", ["substantial_modification", "modification_classified_substantial"]]

_conditions contains ["CRA Art.22(1)", ["substantial_modification", "modifier_is_not_original_manufacturer"]] if input.substantial_modification.modification_classified_substantial == true

_conditions contains ["CRA Art.22 (Annex I Part I (1) interaction)", ["substantial_modification", "changes", "added_network_connectivity"]]

_conditions contains ["CRA Art.22 (Annex I Part I (2)(e)/(f) interaction)", ["substantial_modification", "changes", "cryptographic_primitive_changed"]]

_conditions contains ["CRA Art.22 (Annex I Part II (1) interaction)", ["substantial_modification", "changes", "sbom_changed"]]

# changes.security_relevant switches a good-practice check only; an unreadable value is reported in
# `good_practice_applicability`. Such a note is not a check: until 2026-12-16 it was reported inside
# `good_practice`, so `good_practice_count` could be 5 against `good_practice_evaluated` 4.
good_practice_applicability contains msg if {
	msg := sprintf("Good practice (not a requirement of the regulation): applicability not determined — %s", [_problem(_root, ["substantial_modification", "changes", "security_relevant"])])
}

violation contains msg if {
	some [cite, path] in _conditions
	msg := sprintf("%s: applicability not determined — %s", [cite, _problem(_root, path)])
}

compliant if count(violation) == 0

# Good practice (owner decision 2026-12-16). A check with no provision behind it in Regulation (EU) 2024/2847
# is kept and reported in `good_practice`. It carries no article or annex citation and takes no part in
# `compliant`, `violation` or `controls_evaluated`; `good_practice_evaluated` counts those checks.
compliance_report := {
	"family": "Article 22 (definition: Art. 3(30))",
	"name": "Substantial modifications",
	"controls_evaluated": 9,
	"violations": violation,
	"violation_count": count(violation),
	"good_practice_evaluated": 4,
	"good_practice": good_practice,
	"good_practice_count": count(good_practice),
	"good_practice_applicability": good_practice_applicability,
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
