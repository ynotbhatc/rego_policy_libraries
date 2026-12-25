# METADATA
# title: "NIST IR 7628 Rev 1 - Smart Grid Cybersecurity"
# custom:
#   class: ot
#   framework: ami
#   source: nist
#   domains: [ot, energy, smart-grid]
#   coverage:
#     checks: 9
#     cited: 6
#     density: section
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.4.2
package ami.nist_ir7628.system_comms

import rego.v1

# NIST IR 7628 Rev 1 - Smart Grid Cybersecurity
# Control Family: SG.SC - System and Communications Protection
# Scope: AMI RF mesh network, backhaul communications, head-end interfaces

# Allowed TLS versions — TLS 1.2 minimum
allowed_tls_versions := {"TLS_1.2", "TLS_1.3"}

# Prohibited cipher suites (weak or broken)
prohibited_ciphers := {
	"DES", "3DES", "RC4", "RC2", "NULL",
	"MD5", "SHA1", "EXPORT", "ANON",
	"SSL_3.0", "TLS_1.0", "TLS_1.1",
}

# Minimum key sizes by algorithm
minimum_key_sizes := {
	"RSA": 2048,
	"ECDSA": 256,
	"AES": 128,
	"HMAC_SHA": 256,
}

# SG.SC-1: System and Communications Protection Policy
comms_policy_documented if {
	input.system_comms.policy.documented == true
	input.system_comms.policy.approved == true
}

# SG.SC-7: Boundary Protection (network segmentation)
# AMI networks must be segmented from corporate IT and public internet
network_segmentation_enforced if {
	input.system_comms.network.ot_it_segmented == true
	input.system_comms.network.ami_isolated_from_internet == true
	input.system_comms.network.firewall_between_zones == true
}

# SG.SC-9: Communication Confidentiality (SG.SC-8 Communication Integrity is served by the same TLS settings)
# All AMI data in transit must use approved TLS versions
tls_version_compliant if {
	input.system_comms.encryption.tls_version in allowed_tls_versions
}

# A suite is prohibited when its name is one of the words above, or when one of the parts of its name is a weak
# algorithm. The names arrive as IANA suite names (TLS_RSA_WITH_3DES_EDE_CBC_SHA) or OpenSSL names
# (DES-CBC3-SHA, EXP-RC4-MD5, ADH-AES128-SHA): until 2026-12-25 only the bare words matched, so a head-end that
# offered TLS_RSA_EXPORT_WITH_RC4_40_MD5 was reported clean (validation 2026-12-25). The trailing SHA of a suite
# name (HMAC-SHA-1 in a TLS 1.2 suite) is not matched: SP 800-52 Rev. 2 still lists such suites.
weak_cipher_parts := {
	"DES", "3DES", "DES40", "RC4", "RC2", "NULL", "MD5", "SHA1", "ANON", "ADH", "AECDH", "EXP", "EXPORT",
	"EXPORT40", "EXPORT1024",
}

# "SHA-1" and "SHA_1" are read as SHA1 before the name is split.
_cipher_parts(name) := {p | some p in regex.split(`[_\-\s/]+`, regex.replace(upper(trim_space(name)), `SHA[-_ ]1\b`, "SHA1")); p != ""}

prohibited_cipher(name) if {
	is_string(name)
	upper(trim_space(name)) in prohibited_ciphers
}

prohibited_cipher(name) if {
	is_string(name)
	some p in _cipher_parts(name)
	p in weak_cipher_parts
}

# Judged on a list only; anything else is the evidence-missing finding below, once.
no_prohibited_ciphers_enabled if not is_array(object.get(input, ["system_comms", "encryption", "enabled_ciphers"], null))

no_prohibited_ciphers_enabled if {
	is_array(input.system_comms.encryption.enabled_ciphers)

	# an entry that is not a name is the evidence finding below (has_enabled_ciphers_evidence), not a weak suite
	every cipher in input.system_comms.encryption.enabled_ciphers {
		not prohibited_cipher(cipher)
	}
}

has_enabled_ciphers_evidence if {
	is_array(input.system_comms.encryption.enabled_ciphers)

	# an entry that is not the name of a cipher suite could be a prohibited one
	every cipher in input.system_comms.encryption.enabled_ciphers {
		is_string(cipher)
		not lower(trim_space(cipher)) in {"", "true", "false", "yes", "no", "null"}
	}
}

# SG.SC-9: RF mesh network encryption
rf_mesh_encrypted if {
	input.system_comms.rf_mesh.encrypted == true
	input.system_comms.rf_mesh.encryption_algorithm in {"AES-128-CCM", "AES-256-CCM", "AES-128-GCM", "AES-256-GCM"}
}

# SG.SC-11: Cryptographic Key Establishment and Management
# Keys must be managed with HSM or equivalent
key_management_secure if {
	input.system_comms.key_management.hsm_used == true
	input.system_comms.key_management.key_escrow_policy_defined == true
	is_number(input.system_comms.key_management.master_key_rotation_days)
	input.system_comms.key_management.master_key_rotation_days > 0 # 0 or less: no rotation
	input.system_comms.key_management.master_key_rotation_days <= 365
}

# SG.SC-15: Public Key Infrastructure Certificates
# AMI must use a trusted PKI hierarchy
pki_hierarchy_valid if {
	input.system_comms.pki.root_ca_offline == true
	input.system_comms.pki.intermediate_ca_online == true
	input.system_comms.pki.crl_or_ocsp_enabled == true
}

# SG.SC-26: Confidentiality of Information at Rest
# Sensitive AMI data stored in MDMS must be encrypted
data_at_rest_encrypted if {
	input.system_comms.storage.mdms_encrypted == true
	input.system_comms.storage.encryption_algorithm in {"AES-256", "AES-128"}
	input.system_comms.storage.key_management_integrated == true
}

# Violations

violations contains msg if {
	not comms_policy_documented
	msg := "SG.SC-1: System and communications protection policy not documented or approved"
}

violations contains msg if {
	not network_segmentation_enforced
	msg := "SG.SC-7: AMI network not properly segmented from IT networks and internet"
}

violations contains msg if {
	not tls_version_compliant
	msg := sprintf("SG.SC-9: TLS version '%v' is not approved — use TLS 1.2 or TLS 1.3", [object.get(input, ["system_comms", "encryption", "tls_version"], "not collected")])
}

violations contains msg if {
	not no_prohibited_ciphers_enabled
	bad := {cipher | some cipher in input.system_comms.encryption.enabled_ciphers; is_string(cipher); prohibited_cipher(cipher)}
	msg := sprintf("SG.SC-9: Prohibited cipher suites are enabled: %v", [bad])
}

violations contains msg if {
	not has_enabled_ciphers_evidence
	msg := "SG.SC-9: evidence missing — system_comms.encryption.enabled_ciphers not collected"
}

violations contains msg if {
	not rf_mesh_encrypted
	msg := "SG.SC-9: RF mesh network does not use AES-based encryption (CCM or GCM mode required)"
}

violations contains msg if {
	not key_management_secure
	msg := "SG.SC-11: Cryptographic key management does not use HSM or lacks rotation policy"
}

violations contains msg if {
	not pki_hierarchy_valid
	msg := "SG.SC-15: PKI hierarchy invalid — offline root CA, online intermediate CA, and CRL/OCSP required"
}

violations contains msg if {
	not data_at_rest_encrypted
	msg := "SG.SC-26: MDMS data at rest is not encrypted with AES-128 or AES-256"
}

default compliant := false

compliant if {
	count(violations) == 0
}

compliance_report := {
	"control_family": "SG.SC",
	"framework": "NIST IR 7628 Rev 1",
	"controls_assessed": ["SG.SC-1", "SG.SC-7", "SG.SC-9", "SG.SC-11", "SG.SC-15", "SG.SC-26"],
	"total_violations": count(violations),
	"compliant": compliant,
	"violations": violations,
}
