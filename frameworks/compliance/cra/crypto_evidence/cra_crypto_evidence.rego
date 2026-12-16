# METADATA
# title: "CRA — Cryptography evidence integration"
# custom:
#   class: compliance
#   framework: cra
#   source: eu
#   domains: [eu, product-security]
#   coverage:
#     checks: 6
#     cited: 1
#     density: section
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.7.0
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

# true when no good-practice finding is raised and every fact that switches a good-practice check on is stated;
# it is reported beside `compliant` and never feeds it
default good_practice_met := false

good_practice_met if {
	count(good_practice) == 0
	count(good_practice_applicability) == 0
}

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

# Names are compared after normalising, because collectors, servers and libraries spell them differently
# ("TLSv1.0", "TLS 1.0", "tls1_0", "Tls10"). Until 2026-12-16 the two checks compared the exact strings "SSLv2",
# "SSLv3", "TLS1.0", "TLS1.1" and "DES", "3DES", "RC4", "MD5", "SHA1", "RC2", "EXPORT", so "TLSv1.0", "SSL 3.0",
# "rc4" and "DES-CBC3-SHA" all passed.
#
# A protocol name is lower-cased and loses "v", spaces, "_", "-" and ".": "TLSv1.2", "TLS 1.2", "tls1_2" and
# "TLS1.2" are all "tls12". Every name is then one of three things:
#   deprecated    SSL 2.0 (RFC 6176), SSL 3.0 (RFC 7568), TLS 1.0, TLS 1.1 and DTLS 1.0 (RFC 8996): a finding
#   recognised    TLS 1.2, TLS 1.3, DTLS 1.2, DTLS 1.3: passes
#   anything else evidence invalid: the name does not say which protocol version is in use, and it does not pass
_deprecated_protocols := {"ssl", "ssl2", "ssl20", "ssl3", "ssl30", "tls1", "tls10", "tls11", "dtls1", "dtls10"}

_recognised_protocols := {"tls12", "tls13", "dtls12", "dtls13"}

_protocol_key(name) := regex.replace(lower(name), `[v\s_.-]`, "")

# The strings of a list fact; nothing when the fact is not a list (the evidence rule above reports that).
_names(path) := [item |
	value := _fact(_root, path)
	is_array(value)
	some item in value
	is_string(item)
]

violation contains msg if {
	some proto in _names(["cryptography", "protocols_in_use"])
	_protocol_key(proto) in _deprecated_protocols
	msg := sprintf("CRA Annex I Part I (2)(e): Deprecated transport protocol '%s' in use — not state-of-the-art for transmission confidentiality", [proto])
}

violation contains msg if {
	some proto in _names(["cryptography", "protocols_in_use"])
	key := _protocol_key(proto)
	not key in _deprecated_protocols
	not key in _recognised_protocols
	msg := sprintf("CRA Annex I Part I (2)(e): evidence invalid: cryptography.protocols_in_use holds '%s', which is not a recognised protocol name (recognised: TLS 1.2, TLS 1.3, DTLS 1.2, DTLS 1.3; SSL, TLS 1.0, TLS 1.1 and DTLS 1.0 are reported as deprecated); transmission confidentiality cannot be verified", [proto])
}

# A cipher name is lower-cased and cut into tokens at every character that is not a letter or a digit, so a
# weak algorithm is found inside a suite name in either spelling ("DES-CBC3-SHA", "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
# "3des-cbc") and is not found inside another word ("AES256-GCM-SHA384" holds no weak token). Every name is then
# one of three things:
#   weak          holds a weak token: single DES and triple DES, RC4, RC2, IDEA, MD5, SHA-1 (written "SHA" in
#                 suite names), export-grade, NULL encryption, anonymous key exchange: a finding
#   recognised    an authenticated-encryption (AEAD) suite or algorithm built only from the tokens below, in the
#                 IANA spelling (TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384), the OpenSSL spelling
#                 (ECDHE-RSA-AES256-GCM-SHA384, AES256-GCM-SHA384) or as a bare algorithm (AES-256-GCM,
#                 CHACHA20-POLY1305): passes
#   anything else evidence invalid: the name is not known to be state of the art (a CBC suite, a misspelling, a
#                 label such as "strong"), and it does not pass
_cipher_tokens(name) := [t | some t in regex.split(`[^a-z0-9]+`, lower(name)); t != ""]

_weak_cipher_tokens := {
	"des", "des40", "3des", "des3", "cbc3", "ede", "ede3", "tripledes", "tdea",
	"rc4", "arcfour", "rc2", "idea", "md5", "sha", "sha1",
	"exp", "export", "export40", "export1024", "exp1024",
	"null", "enull", "anull", "anon", "adh", "aecdh",
}

_weak_token(token) if token in _weak_cipher_tokens

# a key size written onto the name: "rc4128", "arcfour256", "rc240"
_weak_token(token) if regex.match(`^(rc4|arcfour|rc2)[0-9]+$`, token)

_weak_cipher(name) if {
	some token in _cipher_tokens(name)
	_weak_token(token)
}

# Every token of a recognised name is one of these: key exchange and authentication, the AEAD ciphers, their key
# sizes, and the SHA-2 hash of the suite's key derivation.
_aead_vocabulary := {
	"tls", "tls13", "with", "ake", "ecdhe", "dhe", "ecdsa", "rsa", "psk",
	"aes", "aes128", "aes256", "aria", "aria128", "aria256", "camellia", "camellia128", "camellia256",
	"128", "256", "gcm", "ccm", "ccm8", "8", "chacha20", "poly1305", "sha256", "sha384",
}

_aead_mode(tokens) if {
	some mode in {"gcm", "ccm", "ccm8"}
	mode in tokens
	some block in {"aes", "aes128", "aes256", "aria", "aria128", "aria256", "camellia", "camellia128", "camellia256"}
	block in tokens
}

_aead_mode(tokens) if {
	"chacha20" in tokens
	"poly1305" in tokens
}

_recognised_cipher(name) if {
	tokens := _cipher_tokens(name)
	count(tokens) > 0
	every token in tokens {
		token in _aead_vocabulary
	}
	_aead_mode(tokens)
}

violation contains msg if {
	some cipher in _names(["cryptography", "ciphers_in_use"])
	_weak_cipher(cipher)
	msg := sprintf("CRA Annex I Part I (2)(e): Weak cipher '%s' in use — not state-of-the-art for transmission confidentiality", [cipher])
}

violation contains msg if {
	some cipher in _names(["cryptography", "ciphers_in_use"])
	not _weak_cipher(cipher)
	not _recognised_cipher(cipher)
	msg := sprintf("CRA Annex I Part I (2)(e): evidence invalid: cryptography.ciphers_in_use holds '%s', which is not a recognised cipher name (recognised: AES-GCM, AES-CCM and ChaCha20-Poly1305 suites in the IANA or OpenSSL spelling; weak ciphers are reported as such); transmission confidentiality cannot be verified", [cipher])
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

# Such a note is not a check: it says that a good-practice check could not be decided. Until 2026-12-16 it was
# reported inside `good_practice`, so `good_practice_count` could be 12 against `good_practice_evaluated` 11.
good_practice_applicability contains msg if {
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
	"good_practice_applicability": good_practice_applicability,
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
