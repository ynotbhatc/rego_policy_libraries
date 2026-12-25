package cis_rhel9_unreadable_rows_test

# (top-level package name on purpose: the smoke tests evaluate everything under data.cis_rhel9)
#
# Rows and fields the three hand-written RHEL 9 modules cannot read. They used to drop out of `some row in list`
# without a finding. Each case is the only thing wrong with an all-pass input.

import rego.v1

ak_good := data.cis_rhel9_keys_certs_bad_input_test.authorized_keys_rsa

cv_good := data.cis_rhel9.certificate_validation_test.base

se_good := json.patch(data.cis_rhel9.storage_encryption_bool_facts_test.good, [
	{"op": "replace", "path": "/storage_encryption/luks_volumes", "value": [{"device": "/dev/sda3", "version": "2", "cipher": "aes-xts-plain64", "active_key_slots": ["0"]}]},
	{"op": "replace", "path": "/storage_encryption/crypttab_entries", "value": [{"name": "luks-var", "device": "/dev/sda3", "options": ["luks"]}]},
])

put(doc, path, value) := json.patch(doc, [{"op": "replace", "path": path, "value": value}])

has(vs, text) if {
	some v in vs
	contains(v, text)
}

test_the_inputs_pass if {
	data.cis_rhel9.authorized_keys.compliant with input as ak_good
	data.cis_rhel9.certificate_validation.compliant with input as cv_good
	data.cis_rhel9.storage_encryption.compliant with input as se_good
}

unreadable_rows := [null, "unreadable", 1, {}]

test_rows_that_are_not_objects if {
	every row in unreadable_rows {
		every path in ["/authorized_keys/files/0", "/authorized_keys/files/0/keys/0", "/authorized_keys/ssh_dirs/0"] {
			has(data.cis_rhel9.authorized_keys.violations, "evidence missing — authorized_keys.") with input as put(ak_good, path, row)
		}
		has(data.cis_rhel9.certificate_validation.violations, "evidence missing — certificates.system_certs[0]") with input as put(cv_good, "/certificates/system_certs/0", row)
		every path, name in {"luks_volumes/0": "luks_volumes[0]", "crypttab_entries/0": "crypttab_entries[0]", "fstab_entries/0": "fstab_entries[0]"} {
			has(data.cis_rhel9.storage_encryption.violations, concat("", ["evidence missing — storage_encryption.", name])) with input as put(se_good, concat("", ["/storage_encryption/", path]), row)
		}
	}
}

test_authorized_key_fields if {
	every field in ["path", "user", "owner", "expected_owner"] {
		every value in [null, 1, " "] {
			vs := data.cis_rhel9.authorized_keys.violations with input as put(ak_good, sprintf("/authorized_keys/files/0/%s", [field]), value)
			has(vs, sprintf("evidence missing — authorized_keys.files[0].%s", [field]))
		}
	}
	every value in [null, "ssh-rsa AAAA", {"0": {"type": "ssh-dss"}}] {
		vs := data.cis_rhel9.authorized_keys.violations with input as put(ak_good, "/authorized_keys/files/0/keys", value)
		has(vs, "authorized_keys.files[0].keys is not a list")
	}

	# the file holds no key
	data.cis_rhel9.authorized_keys.compliant with input as put(ak_good, "/authorized_keys/files/0/keys", [])
}

test_key_fields if {
	key := "/authorized_keys/files/0/keys/0"
	has(data.cis_rhel9.authorized_keys.violations, "keys[0].type not collected") with input as json.remove(ak_good, [concat("", [key, "/type"])])
	has(data.cis_rhel9.authorized_keys.violations, "RSA key bits in") with input as json.remove(ak_good, [concat("", [key, "/bits"])])
	has(data.cis_rhel9.authorized_keys.violations, "has no comment") with input as json.remove(ak_good, [concat("", [key, "/comment"])])
	has(data.cis_rhel9.authorized_keys.violations, "has no comment") with input as json.remove(ak_good, [concat("", [key, "/comment"]), concat("", [key, "/fingerprint"])])
	has(data.cis_rhel9.authorized_keys.violations, "has no comment") with input as put(ak_good, concat("", [key, "/comment"]), null)
}

test_certificate_fields if {
	cert := "/certificates/system_certs/0"
	every field in ["subject", "key_type", "signature_algorithm"] {
		every op in [{"op": "remove", "path": sprintf("%s/%s", [cert, field])}, {"op": "replace", "path": sprintf("%s/%s", [cert, field]), "value": null}] {
			has(data.cis_rhel9.certificate_validation.violations, sprintf("system_certs[0].%s not collected", [field])) with input as json.patch(cv_good, [op])
		}
	}

	# a certificate may leave its subject empty and name the host in the SAN
	data.cis_rhel9.certificate_validation.compliant with input as put(cv_good, concat("", [cert, "/subject"]), "")

	# a DSA key is weak whatever its size, also when the size was not collected
	dsa := json.patch(cv_good, [{"op": "replace", "path": concat("", [cert, "/key_type"]), "value": "DSA"}, {"op": "remove", "path": concat("", [cert, "/key_bits"])}])
	has(data.cis_rhel9.certificate_validation.violations, "uses weak DSA key") with input as dsa
}

test_unexpected_cas_are_findings_however_they_are_listed if {
	every ca in [{"subject": "CN=x", "issuer": "CN=y"}, {"subject": "CN=x"}, {}, "CN=x", null] {
		vs := data.cis_rhel9.certificate_validation.violations with input as json.patch(cv_good, [{"op": "add", "path": "/certificates/unexpected_cas", "value": [ca]}])
		has(vs, "NIST SC-17: Unexpected CA")
	}
}

test_luks_volume_fields if {
	volume := "/storage_encryption/luks_volumes/0"
	every field, value in {"version": "3", "cipher": null, "active_key_slots": "0,1,2"} {
		vs := data.cis_rhel9.storage_encryption.violations with input as put(se_good, sprintf("%s/%s", [volume, field]), value)
		has(vs, sprintf("storage_encryption.luks_volumes[0].%s", [field]))
	}

	# LUKS 1 is found in either notation
	every version in ["1", 1] {
		has(data.cis_rhel9.storage_encryption.violations, "uses LUKS v1") with input as put(se_good, concat("", [volume, "/version"]), version)
	}
	data.cis_rhel9.storage_encryption.compliant with input as put(se_good, concat("", [volume, "/version"]), 2)
}

test_crypttab_options_must_be_a_list if {
	every value in ["plain", null, {"0": "plain"}] {
		vs := data.cis_rhel9.storage_encryption.violations with input as put(se_good, "/storage_encryption/crypttab_entries/0/options", value)
		has(vs, "crypttab_entries[0].options is not a list")
	}
}

test_offender_lists_are_findings_whatever_the_row_holds if {
	every key, text in {"crypttab_missing_devices": "references missing device", "fstab_unencrypted_data_mounts": "is not backed by a LUKS device"} {
		every row in unreadable_rows {
			vs := data.cis_rhel9.storage_encryption.violations with input as put(se_good, concat("", ["/storage_encryption/", key]), [row])
			has(vs, text)
		}
	}
}
