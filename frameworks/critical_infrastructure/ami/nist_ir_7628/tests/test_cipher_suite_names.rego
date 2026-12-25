package ami.nist_ir7628.cipher_names_test

import rego.v1

import data.ami.nist_ir7628.system_comms as sc

# Validation 2026-12-25: weak suites arrive as IANA or OpenSSL names, not as the bare words of the prohibited set.

_fx := data.ami_nist_ir7628.all_pass_test.all_pass_ami

_with(ciphers) := json.patch(_fx, [{"op": "replace", "path": "/system_comms/encryption/enabled_ciphers", "value": ciphers}])

test_weak_suite_names_are_prohibited if {
	every c in [
		"TLS_RSA_WITH_3DES_EDE_CBC_SHA", "TLS_ECDHE_RSA_WITH_RC4_128_SHA", "TLS_RSA_EXPORT_WITH_RC4_40_MD5",
		"TLS_DH_anon_WITH_AES_128_CBC_SHA", "TLS_RSA_WITH_NULL_SHA256", "DES-CBC3-SHA", "EXP-RC4-MD5", "ADH-AES128-SHA",
		"rc4-md5", "3DES", "SSL_3.0",
	] {
		i := _with(["TLS_AES_256_GCM_SHA384", c])
		not sc.no_prohibited_ciphers_enabled with input as i
		some v in sc.violations with input as i
		contains(v, "Prohibited cipher suites")
		contains(v, c)
	}
}

test_strong_suite_names_pass if {
	i := _with(["TLS_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", "ECDHE-RSA-AES256-GCM-SHA384"])
	sc.no_prohibited_ciphers_enabled with input as i
	vs := sc.violations with input as i
	every v in vs {
		not contains(v, "Prohibited cipher suites")
	}
}
