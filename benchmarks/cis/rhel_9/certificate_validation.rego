# METADATA
# title: "System Certificate and PKI Validation"
# custom:
#   class: security
#   framework: cis_rhel_9
#   source: cis
#   domains: [linux, rhel]
#   coverage:
#     checks: 24
#     cited: 4
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package cis_rhel9.certificate_validation

import rego.v1

# System Certificate and PKI Validation
# Standards: NIST SP 800-53 SC-17 (Public Key Infrastructure Certificates)
#            NIST SP 800-53 IA-5  (Authenticator Management)
#            NIST SP 800-53 SC-13 (Cryptographic Protection)
#            CIS RHEL 9: system-wide crypto policy. The crypto policy findings carry the label "CIS 1.8.1",
#            which is not the v3.0.0 number: v3.0.0 has the crypto policy in section 1.6 and the GNOME Display
#            Manager in 1.8. The label was not renumbered and was not verified against v2.0.0.
# Use case: EDA drift detection on /etc/pki, /etc/ssl, /etc/certs changes
#           and scheduled certificate expiry monitoring.
#
# Expected input.certificates keys:
#   system_certs       array  — [{subject, days_until_expiry, key_type, key_bits, signature_algorithm}]
#   trust_store_certs  array  — [{subject, issuer, self_signed: bool, explicitly_trusted: bool}]
#   unexpected_cas     array  — [{subject, issuer}] CAs added outside package management
#   ca_bundle_intact   bool   — true if /etc/pki/ca-trust matches rpm -V output
#   crypto_policy      string — update-crypto-policies --show

default compliant := false

# The input document, or an empty object when OPA is queried with no input document at all: object.get(input, ...)
# is undefined then, and the report with it.
default input_doc := {}

input_doc := input

# the certificate rows when they are a list (a missing or wrongly typed list is reported below)
default cert_rows := []

cert_rows := input.certificates.system_certs if is_array(input.certificates.system_certs)

expiry_warning_days := 30

expiry_critical_days := 7

# ── Helpers ───────────────────────────────────────────────────────────────────

# a number sent as its own field: a JSON number, or the plain decimal text of a whole one, because an Ansible template
# gives "365" where 365 was meant. Nothing else is read: not null, a boolean, an empty or padded text, or digits with a
# leading zero. File modes are not numbers and have their own rule.
number_of(v) := v if is_number(v)

number_of(v) := to_number(v) if {
	is_string(v)
	regex.match(`^-?(0|[1-9][0-9]*)$`, v)
}

weak_signature(alg) if {
	weak := {"md5", "sha1", "md2", "md4"}
	some w in weak
	contains(lower(alg), w)
}

# openssl prints an RSA-PSS key as rsassaPss: an RSA key, held to the RSA minimum
weak_key(cert) if {
	cert.key_type in {"RSA", "rsassaPss"}
	number_of(cert.key_bits) < 2048
}

weak_key(cert) if {
	cert.key_type == "EC"
	number_of(cert.key_bits) < 256
}

weak_key(cert) if {
	cert.key_type == "DSA"
}

# ── Certificate Expiry ────────────────────────────────────────────────────────

# NIST IA-5: Expired certificates
violations contains msg if {
	some cert in input.certificates.system_certs
	number_of(cert.days_until_expiry) < 0
	msg := sprintf(
		"NIST IA-5: Certificate '%v' EXPIRED %v days ago — replace immediately",
		[cert.subject, number_of(cert.days_until_expiry) * -1],
	)
}

violations contains msg if {
	some cert in input.certificates.system_certs
	not number_of(object.get(cert, "days_until_expiry", 0))
	msg := sprintf("NIST IA-5: evidence missing — certificate '%v' days_until_expiry is not a number", [cert.subject])
}

# Critical: expiring within 7 days
violations contains msg if {
	some cert in input.certificates.system_certs
	number_of(cert.days_until_expiry) >= 0
	number_of(cert.days_until_expiry) <= expiry_critical_days
	msg := sprintf(
		"NIST IA-5: Certificate '%v' expires in %v days (CRITICAL — renew now)",
		[cert.subject, cert.days_until_expiry],
	)
}

# Warning: expiring within 30 days
violations contains msg if {
	some cert in input.certificates.system_certs
	number_of(cert.days_until_expiry) > expiry_critical_days
	number_of(cert.days_until_expiry) <= expiry_warning_days
	msg := sprintf(
		"NIST IA-5: Certificate '%v' expires in %v days (WARNING — schedule renewal)",
		[cert.subject, cert.days_until_expiry],
	)
}

# Evidence missing: a cert record without an expiry cannot be judged
violations contains msg if {
	some cert in input.certificates.system_certs
	not number_of(object.get(cert, "days_until_expiry", null))
	msg := sprintf(
		"NIST IA-5: evidence missing — Certificate '%v' has no days_until_expiry",
		[object.get(cert, "subject", "unknown")],
	)
}

# Evidence missing: RSA/EC key strength cannot be judged without key_bits
violations contains msg if {
	some cert in input.certificates.system_certs
	cert.key_type in {"RSA", "rsassaPss", "EC"}
	not number_of(object.get(cert, "key_bits", null))
	msg := sprintf(
		"NIST SC-13: evidence missing — Certificate '%v' has no key_bits",
		[object.get(cert, "subject", "unknown")],
	)
}

# ── Weak Keys ─────────────────────────────────────────────────────────────────

# The key algorithm decides which strength rule applies. The collector names RSA, EC and DSA and passes any other
# algorithm on as openssl prints it; one that is not a known public-key algorithm cannot be judged, so it is a
# finding rather than a certificate that no strength rule reads.
known_cert_key_types := {"RSA", "rsassaPss", "EC", "DSA", "ED25519", "ED448"}

violations contains msg if {
	some cert in input.certificates.system_certs
	is_string(cert.key_type)
	trim_space(cert.key_type) != ""
	not cert.key_type in known_cert_key_types
	msg := sprintf(
		"NIST SC-13: evidence invalid — certificate '%v' key_type %s is not a known key algorithm (RSA, rsassaPss, EC, DSA, ED25519, ED448): its strength cannot be judged",
		[object.get(cert, "subject", "unknown"), json.marshal(cert.key_type)],
	)
}

violations contains msg if {
	some cert in input.certificates.system_certs
	weak_key(cert)
	msg := sprintf(
		"NIST SC-13: Certificate '%v' uses weak %v key (%v bits) — minimum: RSA 2048, EC P-256",
		[cert.subject, cert.key_type, object.get(cert, "key_bits", "unknown")],
	)
}

violations contains msg if {
	some cert in input.certificates.system_certs
	cert.key_type in {"RSA", "rsassaPss", "EC"}
	not number_of(object.get(cert, "key_bits", 0))
	msg := sprintf("NIST SC-13: evidence missing — certificate '%v' key_bits is not a number", [cert.subject])
}

# ── Weak Signature Algorithms ─────────────────────────────────────────────────

violations contains msg if {
	some cert in input.certificates.system_certs
	weak_signature(cert.signature_algorithm)
	msg := sprintf(
		"NIST SC-13: Certificate '%v' uses deprecated signature algorithm '%v' — use SHA-256 or stronger",
		[cert.subject, cert.signature_algorithm],
	)
}

# ── Trust Store Integrity ─────────────────────────────────────────────────────

# Unapproved self-signed certificate in trust store
violations contains msg if {
	some cert in input.certificates.trust_store_certs
	cert.self_signed
	not cert.explicitly_trusted == true
	msg := sprintf(
		"NIST SC-17: Self-signed certificate '%v' in trust store has not been explicitly approved",
		[cert.subject],
	)
}

# the two flags of a trust store row are booleans when they are sent ("true" approves nothing)
violations contains msg if {
	some i, cert in input.certificates.trust_store_certs
	some key in ["self_signed", "explicitly_trusted"]
	v := cert[key]
	not is_boolean(v)
	msg := sprintf("NIST SC-17: evidence missing — certificates.trust_store_certs[%d].%s is not a boolean (got %s)", [i, key, type_name(v)])
}

# the certificate inventory is required: an empty list is an answer ("no certificates"), a missing one is not.
# The two trust store lists are optional, but lists when they are sent.
violations contains msg if {
	v := object.get(input_doc, ["certificates", "system_certs"], null)
	is_null(v)
	msg := "NIST IA-5: evidence missing — certificates.system_certs not collected"
}

violations contains msg if {
	some key, ctl in {"system_certs": "IA-5", "trust_store_certs": "SC-17", "unexpected_cas": "SC-17"}
	v := input.certificates[key]
	not is_null(v)
	not is_array(v)
	msg := sprintf("NIST %s: evidence missing — certificates.%s is not a list (got %s)", [ctl, key, type_name(v)])
}

# Rows and fields the checks read. An entry that is not an object, or lacks a field, drops out of every rule above, so
# it is reported here. An empty subject is a value (a certificate may name its host in the SAN only).
violations contains msg if {
	some key, ctl in {"system_certs": "IA-5", "trust_store_certs": "SC-17"}
	some i, row in input.certificates[key]
	not is_object(row)
	msg := sprintf("NIST %s: evidence missing — certificates.%s[%d] is not an object (got %s)", [ctl, key, i, type_name(row)])
}

violations contains msg if {
	some i, cert in cert_rows
	is_object(cert)
	some key in ["key_type", "signature_algorithm"]
	msg := sprintf("NIST SC-13: evidence missing — certificates.system_certs[%d].%s %s", [i, key, text_problem(cert, key)])
}

violations contains msg if {
	some key in ["system_certs", "trust_store_certs"]
	some i, cert in input.certificates[key]
	is_object(cert)
	problem := text_problem(cert, "subject")
	problem != "is empty"
	msg := sprintf("NIST IA-5: evidence missing — certificates.%s[%d].subject %s", [key, i, problem])
}

# what is wrong with a text field of a collected row; undefined when it is a text that is not blank
text_problem(row, key) := "not collected" if object.get(row, key, null) == null

text_problem(row, key) := sprintf("is not a string (got %s)", [type_name(v)]) if {
	v := object.get(row, key, null)
	v != null
	not is_string(v)
}

text_problem(row, key) := "is empty" if trim_space(object.get(row, key, null)) == ""

# CA added to trust store outside of package management (possible MitM staging)
violations contains msg if {
	some ca in input.certificates.unexpected_cas
	msg := sprintf(
		"NIST SC-17: Unexpected CA '%v' (issuer: %v) added to trust store — verify this is not a MitM intercept certificate",
		[ca_name(ca, "subject"), ca_name(ca, "issuer")],
	)
}

# an entry of this list is a finding whatever is known of its names
ca_name(ca, key) := object.get(ca, key, "not collected") if is_object(ca)

ca_name(ca, "subject") := ca if not is_object(ca)

ca_name(ca, "issuer") := "not collected" if not is_object(ca)

# CA bundle modified outside package management
violations contains msg if {
	input.certificates.ca_bundle_intact == false
	msg := "NIST SC-17: System CA bundle (/etc/pki/ca-trust) has been modified outside of package management — audit for unauthorized CAs"
}

# Absent or non-boolean is missing evidence, not a modified bundle.
ca_bundle_state_collected if is_boolean(input.certificates.ca_bundle_intact)

violations contains msg if {
	not ca_bundle_state_collected
	msg := "NIST SC-17: evidence missing — certificates.ca_bundle_intact not collected"
}

# ── Crypto Policy ─────────────────────────────────────────────────────────────

# CIS 1.8.1: LEGACY policy allows MD5, RC4, DES, SHA-1 — all cryptographically broken
violations contains msg if {
	legacy_policy(input.certificates.crypto_policy)
	msg := "CIS 1.8.1: System crypto policy is LEGACY — permits MD5, RC4, and DES. Upgrade to DEFAULT or FUTURE."
}

# `update-crypto-policies --show` prints the policy name, with any subpolicies after a colon (LEGACY:AD-SUPPORT)
legacy_policy(p) if upper(trim_space(split(p, ":")[0])) == "LEGACY"

# the policy name is required text: without it 1.8.1 cannot be judged
violations contains msg if {
	is_null(object.get(input_doc, ["certificates", "crypto_policy"], null))
	msg := "CIS 1.8.1: evidence missing — certificates.crypto_policy not collected"
}

violations contains msg if {
	v := input.certificates.crypto_policy
	not is_null(v)
	not is_string(v)
	msg := sprintf("CIS 1.8.1: evidence missing — certificates.crypto_policy is not a string (got %s)", [type_name(v)])
}

violations contains msg if {
	trim_space(input.certificates.crypto_policy) == ""
	msg := "CIS 1.8.1: evidence missing — certificates.crypto_policy is empty"
}

# ── Compliance ────────────────────────────────────────────────────────────────

compliant if {
	count(violations) == 0
}

compliance_report := {
	"section": "certificate_validation",
	"standards": ["NIST SP 800-53 SC-17", "NIST SP 800-53 IA-5", "NIST SP 800-53 SC-13", "CIS 1.8"],
	"violations": violations,
	"compliant": compliant,
	"total_certs": count(cert_rows),
	"expired": count([c |
		some c in cert_rows
		number_of(c.days_until_expiry) < 0
	]),
	"expiring_critical": count([c |
		some c in cert_rows
		number_of(c.days_until_expiry) >= 0
		number_of(c.days_until_expiry) <= expiry_critical_days
	]),
	"expiring_warning": count([c |
		some c in cert_rows
		number_of(c.days_until_expiry) > expiry_critical_days
		number_of(c.days_until_expiry) <= expiry_warning_days
	]),
}
