# METADATA
# title: "EU Cyber Resilience Act (CRA) — Annex I Part I"
# custom:
#   class: compliance
#   framework: cra
#   source: eu
#   domains: [eu, product-security]
#   coverage:
#     checks: 20
#     cited: 14
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.5.0
package cra.essential_requirements

import rego.v1

# EU Cyber Resilience Act (CRA) — Annex I Part I
# Essential cybersecurity requirements for products with digital elements (PDE).
#
# These requirements apply to every product with digital elements placed on
# the EU market. Manufacturers must ensure compliance "by design" before
# CE marking is permitted (Articles 29-30).

default compliant := false

# Annex I Part I (1) — Security by design
violation contains msg if {
	note := _unmet(_root, ["essential_requirements", "security_by_design", "threat_modeled"])
	text := "CRA Annex I Part I (1): Product not designed/developed with appropriate level of cybersecurity based on risk assessment"
	msg := concat("", [text, note])
}

violation contains msg if {
	note := _unmet(_root, ["essential_requirements", "security_by_design", "documented_assessment"])
	text := "CRA Art.13(3): Cybersecurity risk assessment not documented"
	msg := concat("", [text, note])
}

# Annex I Part I (2)(b) — Secure default configuration
violation contains msg if {
	note := _unmet(_root, ["essential_requirements", "default_config", "secure_out_of_box"])
	text := "CRA Annex I Part I (2)(b): Product not delivered with a secure-by-default configuration"
	msg := concat("", [text, note])
}

violation contains msg if {
	note := _unmet(_root, ["essential_requirements", "default_config", "allows_reset_to_secure_defaults"])
	text := "CRA Annex I Part I (2)(b): Product does not allow reset to the original secure default configuration"
	msg := concat("", [text, note])
}

# Annex I Part I (2)(c) and Part II (2) — Security updates
violation contains msg if {
	note := _unmet(_root, ["essential_requirements", "vulnerability_protection", "security_updates_distinct"])
	text := "CRA Annex I Part II (2): Security updates not delivered separately from feature updates"
	msg := concat("", [text, note])
}

violation contains msg if {
	note := _unmet(_root, ["essential_requirements", "vulnerability_protection", "automatic_updates_default"])
	text := "CRA Annex I Part I (2)(c): Automatic security update mechanism not available or not enabled by default"
	msg := concat("", [text, note])
}

# Annex I Part I (2)(d) — Protection from unauthorized access
violation contains msg if {
	note := _unmet(_root, ["essential_requirements", "access_protection", "authentication_state_of_the_art"])
	text := "CRA Annex I Part I (2)(d): Authentication mechanisms not state-of-the-art (e.g., MFA, hardware-backed keys for sensitive functions)"
	msg := concat("", [text, note])
}

violation contains msg if {
	note := _unmet(_root, ["essential_requirements", "access_protection", "identity_access_management"])
	text := "CRA Annex I Part I (2)(d): Identity and access management controls not implemented"
	msg := concat("", [text, note])
}

# Annex I Part I (2)(e) — Confidentiality protection
violation contains msg if {
	note := _unmet(_root, ["essential_requirements", "confidentiality", "data_at_rest_encrypted"])
	text := "CRA Annex I Part I (2)(e): Stored/personal data not protected by encryption or comparable mechanisms"
	msg := concat("", [text, note])
}

violation contains msg if {
	note := _unmet(_root, ["essential_requirements", "confidentiality", "data_in_transit_encrypted"])
	text := "CRA Annex I Part I (2)(e): Transmitted data not protected via state-of-the-art encryption"
	msg := concat("", [text, note])
}

# Annex I Part I (2)(f) — Integrity protection
violation contains msg if {
	note := _unmet(_root, ["essential_requirements", "integrity", "code_signing_enforced"])
	text := "CRA Annex I Part I (2)(f): Product does not protect integrity of stored/transmitted code and configuration (no code signing)"
	msg := concat("", [text, note])
}

violation contains msg if {
	note := _unmet(_root, ["essential_requirements", "integrity", "tamper_detection"])
	text := "CRA Annex I Part I (2)(f): Tamper detection (reporting on corruptions) not implemented"
	msg := concat("", [text, note])
}

# Annex I Part I (2)(g) — Data minimization
violation contains msg if {
	note := _unmet(_root, ["essential_requirements", "data_minimization", "only_necessary_data_processed"])
	text := "CRA Annex I Part I (2)(g): Product processes data beyond what is necessary for its intended use"
	msg := concat("", [text, note])
}

# Annex I Part I (2)(h) — Availability protection
violation contains msg if {
	note := _unmet(_root, ["essential_requirements", "availability", "dos_protection"])
	text := "CRA Annex I Part I (2)(h): Product not protected against denial-of-service attacks affecting essential functions"
	msg := concat("", [text, note])
}

violation contains msg if {
	note := _unmet(_root, ["essential_requirements", "availability", "essential_functions_preserved"])
	text := "CRA Annex I Part I (2)(h): Essential functions not preserved during/after a security incident"
	msg := concat("", [text, note])
}

# Annex I Part I (2)(j) — Limit attack surfaces
violation contains msg if {
	note := _unmet(_root, ["essential_requirements", "attack_surface", "external_interfaces_minimized"])
	text := "CRA Annex I Part I (2)(j): External interfaces and attack surfaces not minimized"
	msg := concat("", [text, note])
}

# Annex I Part I (2)(k) — Mitigate exploitation impact
violation contains msg if {
	note := _unmet(_root, ["essential_requirements", "exploitation_mitigation", "techniques_implemented"])
	text := "CRA Annex I Part I (2)(k): Exploitation mitigation techniques (sandboxing, ASLR, control-flow integrity) not implemented"
	msg := concat("", [text, note])
}

# Annex I Part I (2)(l) — Security-relevant data logging
violation contains msg if {
	note := _unmet(_root, ["essential_requirements", "logging", "security_events_recorded"])
	text := "CRA Annex I Part I (2)(l): Security-relevant events not recorded/monitored"
	msg := concat("", [text, note])
}

violation contains msg if {
	note := _unmet(_root, ["essential_requirements", "logging", "user_can_opt_out"])
	text := "CRA Annex I Part I (2)(l): User cannot opt out of non-essential logging (privacy violation)"
	msg := concat("", [text, note])
}

# Annex I Part I (2)(m) — Secure data deletion
violation contains msg if {
	note := _unmet(_root, ["essential_requirements", "data_deletion", "secure_erase_available"])
	text := "CRA Annex I Part I (2)(m): Secure data deletion mechanism (factory reset / cryptographic erase) not provided"
	msg := concat("", [text, note])
}

compliant if count(violation) == 0

# controls_evaluated is the number of checks above, one for each fact read. It said 21 until 2026-12-16, while
# the module has held 20 checks since it was added.
compliance_report := {
	"family": "Annex I Part I",
	"name": "Essential cybersecurity requirements",
	"controls_evaluated": 20,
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
