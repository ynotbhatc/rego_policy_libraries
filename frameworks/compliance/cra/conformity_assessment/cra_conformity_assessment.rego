# METADATA
# title: "EU Cyber Resilience Act (CRA) — Article 32 + Annex VIII"
# custom:
#   class: compliance
#   framework: cra
#   source: eu
#   domains: [eu, product-security]
#   coverage:
#     checks: 15
#     cited: 12
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package cra.conformity_assessment

import rego.v1

# EU Cyber Resilience Act (CRA) — Article 32 + Annex VIII
# Conformity assessment procedures, CE marking and the EU declaration of conformity.
# Source: Regulation (EU) 2024/2847, OJ L, 2024/2847, 20.11.2024 (CELEX 32024R2847).
#
# Procedures the regulation names (Art.32(1), Annex VIII Parts I to IV):
#   module_a                                     internal control (Part I)
#   module_b_c                                   EU-type examination, then conformity to type (Parts II and III)
#   module_h                                     full quality assurance (Part IV)
#   european_cybersecurity_certification_scheme  Art.27(9), where available and applicable
# The regulation has no module D.
#
# Product class and the procedures open to it:
#   default            any of the four (Art.32(1))
#   important_class_1  any of the four when harmonised standards, common specifications or a certification
#                      scheme are applied in full; otherwise module B+C or H (Art.32(2)). Whether they were
#                      applied in full is not a collected fact, so this module does not decide it.
#   important_class_2  module B+C, module H, or a certification scheme (Art.32(3))
#   critical           a certification scheme under Art.8(1), or, where the conditions of Art.8(1) are not
#                      met, the procedures of Art.32(3) (Art.32(4)). This module asks for the scheme
#                      (Art.32(4)(a)) when conformity_assessment.art8_1_certification_mandatory is true;
#                      when it is false, the procedures of Art.32(3) (Art.32(4)(b)).

default compliant := false

_product_classes := {"default", "important_class_1", "important_class_2", "critical"}

_procedures := {"module_a", "module_b_c", "module_h", "european_cybersecurity_certification_scheme"}

# Article 32(1) — a conformity assessment procedure is used
violation contains msg if {
	note := _unmet(_root, ["conformity_assessment", "procedure_selected"])
	text := "CRA Art.32(1): Conformity assessment procedure not selected"
	msg := concat("", [text, note])
}

# Article 32(3) — the procedure must be one open to the product class
violation contains msg if {
	_fact(_root, ["conformity_assessment", "product_class"]) == "important_class_2"
	_fact(_root, ["conformity_assessment", "procedure_used"]) == "module_a"
	msg := "CRA Art.32(3): Important Class II products require Module B+C, Module H, or a European cybersecurity certification scheme — Module A is insufficient"
}

# Article 32(4) — critical products: (a) a European cybersecurity certification scheme pursuant to Article 8(1),
# or (b) where the conditions in Article 8(1) are not fulfilled, any procedure of Article 32(3) (module B+C,
# module H or a certification scheme). Whether an Article 8(1) delegated act makes certification mandatory for
# the product is stated as a boolean (conformity_assessment.art8_1_certification_mandatory); a missing value is a
# finding, never read as "not mandatory" (validation 2026-12-25: a critical product assessed by B+C or H failed).
violation contains msg if {
	_fact(_root, ["conformity_assessment", "product_class"]) == "critical"
	msg := sprintf("CRA Art.32(4): applicability not determined — %s", [_problem(_root, ["conformity_assessment", "art8_1_certification_mandatory"])])
}

violation contains msg if {
	_fact(_root, ["conformity_assessment", "product_class"]) == "critical"
	_fact(_root, ["conformity_assessment", "art8_1_certification_mandatory"]) == true
	note := _unmet(_root, ["conformity_assessment", "european_cyber_cert_scheme_used"])
	text := "CRA Art.32(4)(a) / Art.8(1): Critical products require certification under the European cybersecurity certification scheme the Article 8(1) act makes mandatory"
	msg := concat("", [text, note])
}

violation contains msg if {
	_fact(_root, ["conformity_assessment", "product_class"]) == "critical"
	_fact(_root, ["conformity_assessment", "art8_1_certification_mandatory"]) == false
	not _fact(_root, ["conformity_assessment", "procedure_used"]) in {"module_b_c", "module_h", "european_cybersecurity_certification_scheme"}
	msg := sprintf("CRA Art.32(4)(b): with no Article 8(1) certification in force, a critical product needs module B+C, module H or a European cybersecurity certification scheme (procedure_used: %v)", [_fact(_root, ["conformity_assessment", "procedure_used"])])
}

# Annex VIII Parts II and IV — a notified body examines the type (module B) or assesses the quality system (module H)
violation contains msg if {
	_fact(_root, ["conformity_assessment", "procedure_used"]) in {"module_b_c", "module_h"}
	note := _unmet(_root, ["conformity_assessment", "notified_body", "engaged"])
	text := "CRA Annex VIII Parts II and IV: Third-party conformity assessment selected but no notified body engaged"
	msg := concat("", [text, note])
}

# Annex V point 7 — the declaration names the notified body and its number
violation contains msg if {
	_fact(_root, ["conformity_assessment", "notified_body", "engaged"]) == true
	note := _unmet(_root, ["conformity_assessment", "notified_body", "id_number"])
	text := "CRA Annex V(7): Notified body ID number not recorded"
	msg := concat("", [text, note])
}

# Article 30 — CE marking
violation contains msg if {
	_fact(_root, ["conformity_assessment", "product_placed_on_market"]) == true
	note := _unmet(_root, ["conformity_assessment", "ce_marking", "affixed"])
	text := "CRA Art.30(3): CE marking not affixed to product before placement on EU market"
	msg := concat("", [text, note])
}

violation contains msg if {
	_fact(_root, ["conformity_assessment", "ce_marking", "affixed"]) == true
	note := _unmet(_root, ["conformity_assessment", "ce_marking", "visible_legible_indelible"])
	text := "CRA Art.30(1): CE marking is not visible, legible, and indelible on the product"
	msg := concat("", [text, note])
}

# Article 30(4) names module H only: the number follows the CE marking where a notified body is involved in
# the full quality assurance procedure.
violation contains msg if {
	_fact(_root, ["conformity_assessment", "procedure_used"]) == "module_h"
	note := _unmet(_root, ["conformity_assessment", "ce_marking", "notified_body_number_included"])
	text := "CRA Art.30(4): Notified body identification number does not follow the CE marking (required with Module H)"
	msg := concat("", [text, note])
}

# Article 28 — EU declaration of conformity
violation contains msg if {
	note := _unmet(_root, ["conformity_assessment", "declaration_of_conformity", "prepared"])
	text := "CRA Art.28(1): EU Declaration of Conformity not prepared"
	msg := concat("", [text, note])
}

violation contains msg if {
	_fact(_root, ["conformity_assessment", "declaration_of_conformity", "prepared"]) == true
	note := _unmet(_root, ["conformity_assessment", "declaration_of_conformity", "includes_required_elements"])
	text := "CRA Art.28(2) / Annex V: Declaration of Conformity missing required elements (product ID, manufacturer details, harmonised standards used, conformity statement)"
	msg := concat("", [text, note])
}

# Substantial modification — Art.3(30) defines it; Art.21 and Art.22 put the manufacturer's obligations,
# conformity assessment among them (Art.13(12)), on whoever carries one out.
violation contains msg if {
	note := _unmet(_root, ["conformity_assessment", "reassessment_on_substantial_modification"])
	text := "CRA Art.3(30) / Art.22: Process not in place to re-assess conformity after substantial product modification"
	msg := concat("", [text, note])
}

# ── Facts that switch an obligation on or off ───────────────────────────
# Each must be stated as true or false wherever its own condition holds. A missing, null or
# non-boolean value is an evidence problem and is reported; it is never read as "does not apply".
_conditions contains ["CRA Art.30(3)", ["conformity_assessment", "product_placed_on_market"]]

violation contains msg if {
	some [cite, path] in _conditions
	msg := sprintf("%s: applicability not determined — %s", [cite, _problem(_root, path)])
}

# A text fact that selects which obligations apply must be one of the values the regulation gives it.
# Anything else (absent, null, not a string, a string outside the set) leaves the obligation undecided
# and is reported; it is never read as "the lighter case".
_text_conditions contains ["CRA Art.7 / Art.8 / Annex III / Annex IV", ["conformity_assessment", "product_class"], _product_classes]

_text_conditions contains ["CRA Art.32(1)", ["conformity_assessment", "procedure_used"], _procedures]

violation contains msg if {
	some [cite, path, allowed] in _text_conditions
	msg := sprintf("%s: applicability not determined — %s", [cite, _text_problem(_root, path, allowed)])
}

_text_problem(root, path, _) := sprintf("evidence missing: %s not collected", [concat(".", path)]) if _fact(root, path) == null

_text_problem(root, path, _) := sprintf("evidence invalid: %s is not a string (got %s)", [concat(".", path), type_name(_fact(root, path))]) if {
	_fact(root, path) != null
	not is_string(_fact(root, path))
}

_text_problem(root, path, allowed) := sprintf("evidence invalid: %s is %s, not one of %s", [concat(".", path), json.marshal(_fact(root, path)), concat(", ", sort(allowed))]) if {
	is_string(_fact(root, path))
	not _fact(root, path) in allowed
}

compliant if count(violation) == 0

compliance_report := {
	"family": "Article 32 + Annex VIII",
	"name": "Conformity assessment + CE marking",
	"controls_evaluated": 11,
	"violations": violation,
	"violation_count": count(violation),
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
