# METADATA
# title: "EU Cyber Resilience Act (CRA) — Article 31 + Annex VII"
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
#     as_of: v2.5.0
package cra.technical_documentation

import rego.v1

# EU Cyber Resilience Act (CRA) — Article 31 + Annex VII
# Technical documentation requirements. Manufacturers must prepare and
# maintain technical documentation for every product before placing it
# on the market, and keep it available for at least 10 years or the support period, whichever is longer (Art.13(13)).

default compliant := false

# Annex VII (1) — General product description
violation contains msg if {
	note := _unmet(_root, ["technical_documentation", "product_description", "documented"])
	text := "CRA Annex VII(1): General product description not documented"
	msg := concat("", [text, note])
}

violation contains msg if {
	note := _unmet(_root, ["technical_documentation", "product_description", "intended_purpose"])
	text := "CRA Annex VII(1)(a): Intended purpose / use cases not documented"
	msg := concat("", [text, note])
}

violation contains msg if {
	note := _unmet(_root, ["technical_documentation", "product_description", "support_period_declared"])
	text := "CRA Annex VII(4): Declared support period not documented"
	msg := concat("", [text, note])
}

# Annex VII (3) — Risk assessment
violation contains msg if {
	note := _unmet(_root, ["technical_documentation", "risk_assessment", "documented"])
	text := "CRA Annex VII(3): Cybersecurity risk assessment not documented"
	msg := concat("", [text, note])
}

violation contains msg if {
	note := _unmet(_root, ["technical_documentation", "risk_assessment", "threats_identified"])
	text := "CRA Annex VII(3): Identified threats and threat actors not documented"
	msg := concat("", [text, note])
}

violation contains msg if {
	note := _unmet(_root, ["technical_documentation", "risk_assessment", "mitigations_documented"])
	text := "CRA Annex VII(3): Mitigations applied for each identified threat not documented"
	msg := concat("", [text, note])
}

# Annex VII (2)(a) — Design and architecture
violation contains msg if {
	note := _unmet(_root, ["technical_documentation", "design", "architecture_diagram"])
	text := "CRA Annex VII(2)(a): Architecture/design diagram of the product not provided"
	msg := concat("", [text, note])
}

violation contains msg if {
	note := _unmet(_root, ["technical_documentation", "design", "cybersecurity_controls_mapped"])
	text := "CRA Annex VII(3): Mapping of cybersecurity controls to essential requirements not provided"
	msg := concat("", [text, note])
}

# Annex VII (2)(b) — Vulnerability handling process
violation contains msg if {
	note := _unmet(_root, ["technical_documentation", "vuln_process", "documented"])
	text := "CRA Annex VII(2)(b): Vulnerability handling process documentation not included"
	msg := concat("", [text, note])
}

# Annex VII (2)(b), (8) — Software bill of materials
violation contains msg if {
	note := _unmet(_root, ["technical_documentation", "sbom", "included"])
	text := "CRA Annex VII(2)(b): SBOM not included in technical documentation"
	msg := concat("", [text, note])
}

# Annex VII (6) — Test results
violation contains msg if {
	note := _unmet(_root, ["technical_documentation", "testing", "results_documented"])
	text := "CRA Annex VII(6): Cybersecurity testing/audit results not documented"
	msg := concat("", [text, note])
}

violation contains msg if {
	note := _unmet(_root, ["technical_documentation", "testing", "third_party_assessment"])
	input.technical_documentation.product.classification in {"important_class_2", "critical"}
	text := "CRA Art.32(3) / Art.32(4): Third-party conformity assessment not documented (required for Important Class II / Critical products)"
	msg := concat("", [text, note])
}

# Annex VII (7) — Declaration of conformity
violation contains msg if {
	note := _unmet(_root, ["technical_documentation", "declaration_of_conformity", "signed"])
	text := "CRA Annex V(8): EU Declaration of Conformity not signed"
	msg := concat("", [text, note])
}

# Article 13(13) — Retention
violation contains msg if {
	years := _fact(_root, ["technical_documentation", "retention", "years"])
	support := _fact(_root, ["technical_documentation", "retention", "support_period_years"])
	not _retention_ok(years, support)
	notes := concat("", [_years_note(["technical_documentation", "retention", "years"]), _years_note(["technical_documentation", "retention", "support_period_years"])])
	msg := sprintf("CRA Art.13(13): Technical documentation not kept for at least 10 years after the product is placed on the market or for the support period, whichever is longer (retention %v, support period %v years)%s", [years, support, notes])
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

# Article 13(13) — Availability to authorities
violation contains msg if {
	note := _unmet(_root, ["technical_documentation", "retention", "available_on_request"])
	text := "CRA Art.13(13): Technical documentation not available to market surveillance authorities on request"
	msg := concat("", [text, note])
}

# The product class decides whether the third-party documentation applies. It must be one of the classes the
# regulation gives (Art.7, Art.8, Annex III, Annex IV); anything else leaves the obligation undecided and is
# reported, never read as "the lighter case".
_product_classes := {"default", "important_class_1", "important_class_2", "critical"}

_text_conditions contains ["CRA Art.7 / Art.8 / Annex III / Annex IV", ["technical_documentation", "product", "classification"], _product_classes]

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
	"family": "Article 31 / Annex VII",
	"name": "Technical documentation",
	"controls_evaluated": 15,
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
