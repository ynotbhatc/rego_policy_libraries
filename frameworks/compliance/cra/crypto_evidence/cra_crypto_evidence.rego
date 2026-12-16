# METADATA
# title: "CRA — Cryptography evidence integration"
# custom:
#   class: compliance
#   framework: cra
#   source: eu
#   domains: [eu, product-security]
#   coverage:
#     checks: 14
#     cited: 9
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.5.0
package cra.crypto_evidence

import data.iso27001.cryptography as iso_crypto
import rego.v1

# CRA — Cryptography evidence integration.
#
# Re-uses findings from the ISO 27001 cryptography module
# (data.iso27001.cryptography). Two checks test words of Annex I Part I (2)(e) itself ("encrypting relevant
# data at rest or in transit by state of the art mechanisms"): deprecated transport protocols and weak ciphers.
# The other eleven (a cryptographic policy, the ISO key life cycle, disk and database encryption as named
# mechanisms, anti-rollback, hardware-backed keys, FIPS validation) name mechanisms the regulation does not;
# they are good practice and are reported in `good_practice` (owner decision 2026-12-16). Organisations
# already maintaining ISO 27001 A.10 compliance produce the input shape
# this module consumes — no second attestation is required.
#
# Input shape: input.cryptography.* + input.key_management.* exactly as
# data.iso27001.cryptography expects.

default compliant := false

# true when no good-practice finding is raised; it is reported beside `compliant` and never feeds it
default good_practice_met := false

good_practice_met if count(good_practice) == 0

# Helper — true if the named ISO 27001 boolean rule does NOT hold.
iso_failed(rule_name) if {
	rule_name == "cryptographic_policy"
	not iso_crypto.cryptographic_policy
}

iso_failed(rule_name) if {
	rule_name == "key_management"
	not iso_crypto.key_management
}

iso_failed(rule_name) if {
	rule_name == "key_generation_secure"
	not iso_crypto.key_generation_secure
}

iso_failed(rule_name) if {
	rule_name == "key_distribution_secure"
	not iso_crypto.key_distribution_secure
}

iso_failed(rule_name) if {
	rule_name == "key_usage_controlled"
	not iso_crypto.key_usage_controlled
}

iso_failed(rule_name) if {
	rule_name == "key_destruction_secure"
	not iso_crypto.key_destruction_secure
}

# ── Confidentiality (encryption) ────────────────────────

# Good practice — a documented cryptographic policy and the ISO 27001 key life cycle.
good_practice contains msg if {
	iso_failed("cryptographic_policy")
	msg := "Good practice (not a requirement of the regulation): No documented cryptographic policy naming approved algorithms and key management (ISO/IEC 27001 A.10.1.1 finding)"
}

good_practice contains msg if {
	iso_failed("key_generation_secure")
	msg := "Good practice (not a requirement of the regulation): Key generation is not demonstrably secure: random source, entropy, approved algorithms (ISO/IEC 27001 A.10.1.2 finding)"
}

good_practice contains msg if {
	iso_failed("key_distribution_secure")
	msg := "Good practice (not a requirement of the regulation): Key distribution is not secure: keys in transit may be intercepted (ISO/IEC 27001 A.10.1.2 finding)"
}

# Annex I Part I (2)(e) — data in transit. State-of-the-art encryption means TLS 1.2+
# with current cipher suites, no deprecated protocols.
# Evidence: the two lists are the regulation's checks of this module, so a list that is missing, null, not a list
# or empty is reported. Until 2026-12-16 the module had other findings on such input; with those moved to
# `good_practice` an absent list would otherwise have read as "nothing deprecated in use".
_listed(path) if {
	value := _fact(_root, path)
	is_array(value)
	count(value) > 0
	every item in value {
		is_string(item)
	}
}

violation contains "CRA Annex I Part I (2)(e): evidence missing — cryptography.protocols_in_use is not a non-empty list of protocol names; transmission confidentiality cannot be verified" if {
	not _listed(["cryptography", "protocols_in_use"])
}

violation contains "CRA Annex I Part I (2)(e): evidence missing — cryptography.ciphers_in_use is not a non-empty list of cipher names; transmission confidentiality cannot be verified" if {
	not _listed(["cryptography", "ciphers_in_use"])
}

violation contains msg if {
	some proto in input.cryptography.protocols_in_use
	proto in {"SSLv2", "SSLv3", "TLS1.0", "TLS1.1"}
	msg := sprintf("CRA Annex I Part I (2)(e): Deprecated transport protocol '%s' in use — not state-of-the-art for transmission confidentiality", [proto])
}

violation contains msg if {
	some cipher in input.cryptography.ciphers_in_use
	cipher in {"DES", "3DES", "RC4", "MD5", "SHA1", "RC2", "EXPORT"}
	msg := sprintf("CRA Annex I Part I (2)(e): Weak cipher '%s' in use — not state-of-the-art for transmission confidentiality", [cipher])
}

# Good practice — data at rest by a named mechanism. The regulation's own check on stored data is in
# cra.essential_requirements (Annex I Part I (2)(e)).
good_practice contains msg if {
	note := _unmet(_root, ["cryptography", "at_rest", "disk_encryption_enabled"])
	text := "Good practice (not a requirement of the regulation): Disk-level encryption not enabled for stored data"
	msg := concat("", [text, note])
}

good_practice contains msg if {
	note := _unmet(_root, ["cryptography", "at_rest", "database_encryption_enabled"])
	text := "Good practice (not a requirement of the regulation): Database encryption not enabled for stored personal or sensitive data"
	msg := concat("", [text, note])
}

# ── Good practice — integrity (signing keys, anti-rollback) ─────────────────

good_practice contains msg if {
	iso_failed("key_usage_controlled")
	msg := "Good practice (not a requirement of the regulation): Key usage not controlled: signing keys may be used by unauthorised processes (ISO/IEC 27001 A.10.1.2 finding)"
}

good_practice contains msg if {
	iso_failed("key_destruction_secure")
	msg := "Good practice (not a requirement of the regulation): Expired key destruction not secure: superseded signing keys may still produce valid-looking signatures (ISO/IEC 27001 A.10.1.2 finding)"
}

# Anti-rollback — old signed firmware should not be installable.
good_practice contains msg if {
	note := _unmet(_root, ["cryptography", "signing", "anti_rollback_enforced"])
	text := "Good practice (not a requirement of the regulation): Anti-rollback enforcement not in place: older signed firmware can be re-installed"
	msg := concat("", [text, note])
}

# Hardware-backed key storage
good_practice contains msg if {
	input.cryptography.signing.in_use == true
	note := _unmet(_root, ["cryptography", "signing", "hardware_backed_key_storage"])
	text := "Good practice (not a requirement of the regulation): Signing keys not held in hardware-backed storage: the chain of trust depends on a key the host OS can read"
	msg := concat("", [text, note])
}

# ── Good practice — FIPS validation ──

# FIPS validation (FIPS 140-2 Level 2+) is the closest commonly-recognised
# objective standard. Annex I Part I (2)(d) asks for "appropriate control mechanisms" without naming a
# standard (the words "state of the art" are in point (2)(e)); absence of FIPS validation is rarely defensible.
good_practice contains msg if {
	note := _unmet(_root, ["cryptography", "fips_validated"])
	text := "Good practice (not a requirement of the regulation): Cryptographic modules used for authentication are not FIPS 140-2/3 validated"
	msg := concat("", [text, note])
}

# ── Good practice — key management as a whole ─────────────────────

good_practice contains msg if {
	iso_failed("key_management")
	msg := "Good practice (not a requirement of the regulation): Key management is incomplete (ISO/IEC 27001 A.10.1.2 finding)"
}

# ── Compliance + report ─────────────────────────────────────────────────

# ── Facts that switch an obligation on or off ───────────────────────────
# Each must be stated as true or false wherever its own condition holds. A missing, null or
# non-boolean value is an evidence problem and is reported; it is never read as "does not apply".
# signing.in_use switches the hardware-backed key storage check, which is good practice.
_conditions contains ["Good practice (not a requirement of the regulation)", ["cryptography", "signing", "in_use"]]

good_practice contains msg if {
	some [cite, path] in _conditions
	msg := sprintf("%s: applicability not determined — %s", [cite, _problem(_root, path)])
}

compliant if count(violation) == 0

iso_27001_crypto_compliant := iso_crypto.cryptographic_controls

# Good practice (owner decision 2026-12-16). A check with no provision behind it in Regulation (EU) 2024/2847
# is kept and reported in `good_practice`. It carries no article or annex citation and takes no part in
# `compliant`, `violation` or `controls_evaluated`; `good_practice_evaluated` counts those checks.
compliance_report := {
	"family": "Cryptography evidence integration",
	"name": "CRA × ISO 27001 A.10 findings bridge",
	"controls_evaluated": 2,
	"violations": violation,
	"violation_count": count(violation),
	"good_practice_evaluated": 11,
	"good_practice": good_practice,
	"good_practice_count": count(good_practice),
	"good_practice_met": good_practice_met,
	"compliant": compliant,
	"upstream": {
		"module": "data.iso27001.cryptography",
		"iso_a10_compliant": iso_27001_crypto_compliant,
	},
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
