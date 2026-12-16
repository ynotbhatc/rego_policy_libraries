package cis_rhel9.storage_encryption_test

import rego.v1

# Validation fixes 2026-10-17: an empty storage_encryption object is not evidence; FIPS policy message is not dropped.

good := {"storage_encryption": {
	"fips_enabled": true, "fips_mode_required": true, "crypto_policy": "FIPS",
	"luks_volumes": [], "unencrypted_data_partitions": [], "crypttab_entries": [], "crypttab_missing_devices": [],
	"fstab_unencrypted_data_mounts": [], "swap_present": false,
}}

test_storage_good_input_compliant if {
	data.cis_rhel9.storage_encryption.compliant with input as good
}

test_storage_empty_object_not_compliant if {
	not data.cis_rhel9.storage_encryption.compliant with input as {"storage_encryption": {}}
}

test_storage_each_missing_fact_is_violation if {
	every key in ["fips_enabled", "crypto_policy", "luks_volumes", "unencrypted_data_partitions", "crypttab_entries", "crypttab_missing_devices", "fstab_unencrypted_data_mounts", "swap_present"] {
		not data.cis_rhel9.storage_encryption.compliant with input as json.remove(good, [concat("", ["/storage_encryption/", key])])
	}
}

test_storage_fips_required_without_crypto_policy_reports_policy_violation if {
	i := json.remove(good, ["/storage_encryption/crypto_policy"])
	some v in data.cis_rhel9.storage_encryption.violations with input as i
	startswith(v, "STIG RHEL-09-215105: Crypto policy")
}

test_storage_data_encryption_required_needs_fstab_entries if {
	i := json.patch(good, [{"op": "add", "path": "/storage_encryption/data_encryption_required", "value": true}])
	not data.cis_rhel9.storage_encryption.compliant with input as i
}

# Labels (2026-12-16): every DISA id a finding carries is a rule of the RHEL 9 STIG (V2R10) on the same
# subject. The ids used before named other rules (231010 to 231040, 672020) or no rule (672010).
test_storage_encryption_findings_carry_only_confirmed_stig_ids if {
	vs := data.cis_rhel9.storage_encryption.violations with input as {"storage_encryption": {
		"fips_mode_required": true, "fips_enabled": false, "crypto_policy": "DEFAULT",
		"unencrypted_data_partitions": ["/dev/sdb1"], "luks_volumes": [],
		"crypttab_entries": [], "crypttab_missing_devices": [{"name": "data", "device": "/dev/sdz"}],
		"fstab_entries": [], "fstab_unencrypted_data_mounts": [{"device": "/dev/sdb1", "mountpoint": "/data"}],
		"swap_present": true, "swap_encrypted": false,
	}}
	ids := {m[0] | some v in vs; some m in regex.find_all_string_submatch_n(`RHEL-09-[0-9x]+`, v, -1)}
	ids == {"RHEL-09-231190", "RHEL-09-671010", "RHEL-09-215105"}
	"STIG RHEL-09-231190: Data partition /dev/sdb1 is not LUKS-encrypted" in vs
	some v in vs
	startswith(v, "NIST SC-28: Swap is not encrypted")
}

test_storage_encryption_missing_facts_carry_no_stale_id if {
	vs := data.cis_rhel9.storage_encryption.violations with input as {}
	every v in vs {
		not regex.match(`RHEL-09-(2310[1-4]0|6720[12]0)`, v)
	}
}
