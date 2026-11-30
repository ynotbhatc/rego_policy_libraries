package cis_rhel9.storage_encryption_bool_facts_test

import rego.v1

import data.cis_rhel9.storage_encryption as se

# Audit 2026-11-29 sweep: `not fips_enabled`, `not mount.encrypted` and `not swap_encrypted` read the
# string "false" (and, for fips_enabled, the /proc value 0) as a pass and suppressed the finding.
# Contract: fips_enabled passes on boolean true or the number 1; swap_encrypted and encrypted pass
# only on boolean true. Everything else is a finding of the control.

good := {"storage_encryption": {
	"fips_enabled": true, "fips_mode_required": true, "crypto_policy": "FIPS",
	"luks_volumes": [], "unencrypted_data_partitions": [], "crypttab_entries": [], "crypttab_missing_devices": [],
	"fstab_unencrypted_data_mounts": [], "swap_present": true, "swap_encrypted": true,
	"data_encryption_required": true,
	"fstab_entries": [{"device": "/dev/mapper/luks-var", "mountpoint": "/var", "encrypted": true}],
}}

bad_values := [false, "false", "true", 0, null]

set_fact(path, value) := json.patch(good, [{"op": "replace", "path": path, "value": value}])

drop_fact(path) := json.remove(good, [path])

has_prefix(vs, prefix) if {
	some v in vs
	startswith(v, prefix)
}

test_good_is_compliant if {
	se.compliant with input as good
}

test_fips_enabled_number_one_is_compliant if {
	se.compliant with input as set_fact("/storage_encryption/fips_enabled", 1)
	r := se.compliance_report with input as set_fact("/storage_encryption/fips_enabled", 1)
	r.fips_enabled == true
}

test_fips_enabled_bad_values_fail_672010 if {
	every v in ["false", "true", false, 0, null, "1", 2] {
		vs := se.violations with input as set_fact("/storage_encryption/fips_enabled", v)
		has_prefix(vs, "STIG RHEL-09-672010")
		not se.compliant with input as set_fact("/storage_encryption/fips_enabled", v)
	}
	vs := se.violations with input as drop_fact("/storage_encryption/fips_enabled")
	"STIG RHEL-09-672010: evidence missing — storage_encryption.fips_enabled not collected" in vs
}

test_fips_enabled_false_and_zero_keep_plain_finding if {
	every v in [false, 0] {
		vs := se.violations with input as set_fact("/storage_encryption/fips_enabled", v)
		"STIG RHEL-09-672010: FIPS 140-2/140-3 mode is not enabled (/proc/sys/crypto/fips_enabled != 1)" in vs
	}
}

test_fips_enabled_string_is_invalid_evidence if {
	vs := se.violations with input as set_fact("/storage_encryption/fips_enabled", "false")
	some v in vs
	startswith(v, "STIG RHEL-09-672010: evidence invalid — storage_encryption.fips_enabled")
	r := se.compliance_report with input as set_fact("/storage_encryption/fips_enabled", "true")
	r.fips_enabled == false
}

test_swap_encrypted_only_true_passes if {
	every v in bad_values {
		vs := se.violations with input as set_fact("/storage_encryption/swap_encrypted", v)
		has_prefix(vs, "STIG RHEL-09-231040: Swap is not encrypted")
	}
	every v in [1] {
		not se.compliant with input as set_fact("/storage_encryption/swap_encrypted", v)
	}
	vs := se.violations with input as drop_fact("/storage_encryption/swap_encrypted")
	"STIG RHEL-09-231040: Swap is not encrypted — sensitive in-memory data may persist at rest [evidence missing: swap_encrypted not collected]" in vs
	vs2 := se.violations with input as set_fact("/storage_encryption/swap_encrypted", "false")
	"STIG RHEL-09-231040: Swap is not encrypted — sensitive in-memory data may persist at rest [evidence invalid: swap_encrypted is not a boolean (got string)]" in vs2
}

test_mount_encrypted_only_true_passes if {
	every v in array.concat(bad_values, [1]) {
		vs := se.violations with input as set_fact("/storage_encryption/fstab_entries/0/encrypted", v)
		has_prefix(vs, "NIST SC-28: Sensitive mountpoint /var is on an unencrypted partition")
	}
	vs := se.violations with input as drop_fact("/storage_encryption/fstab_entries/0/encrypted")
	"NIST SC-28: Sensitive mountpoint /var is on an unencrypted partition [evidence missing: encrypted not collected]" in vs
	vs2 := se.violations with input as set_fact("/storage_encryption/fstab_entries/0/encrypted", false)
	"NIST SC-28: Sensitive mountpoint /var is on an unencrypted partition" in vs2
}
