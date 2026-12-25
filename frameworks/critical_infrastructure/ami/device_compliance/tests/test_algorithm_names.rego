package ami.device.algorithm_names_test

import rego.v1

import data.ami.device.compliance as c

# Validation 2026-12-25: "SHA-1", "RSA-SHA1", "3DES-CBC" and "RC4-128" are weak algorithms, not unknown names.

_dev(algs) := json.patch(data.ami.device.compliance_test.good_device, [{"op": "replace", "path": "/communications/encryption_algorithms", "value": algs}])

test_weak_algorithm_names_fail if {
	every a in ["SHA-1", "RSA-SHA1", "3DES-CBC", "RC4-128", "des", "md5", "SHA_1"] {
		not c.strong_encryption_only(_dev(["AES-256", a]))
	}
}

test_strong_algorithm_names_pass if {
	c.strong_encryption_only(_dev(["AES-256", "AES-128-CCM", "SHA-256", "ECDSA-P256-SHA384"]))
}
