package stig.amazon_linux_2023_test

import data.stig.amazon_linux_2023
import data.stig.amazon_linux_2023.core
import rego.v1

_status(id, inp) := s if {
	some f in core.findings with input as inp
	f.stig_id == id
	s := f.status
}

# 2026-12-25 validation fixes, each tested both ways against the green fixture

_weak_hashes := json.patch(green_fixture, [{"op": "add", "path": "/crypto_policy_state/hash/-", "value": "SHA1"}])

test_val_crypto_policy_full_passes if {
	_status("AZLX-23-001270", green_fixture) == "Not_a_Finding"
}

test_val_crypto_policy_sha1_is_open if {
	_status("AZLX-23-001270", _weak_hashes) == "Open"
}

test_val_crypto_policy_short_digest_is_open if {
	inp := json.patch(green_fixture, [{"op": "add", "path": "/crypto_policy_state/hash/-", "value": "SHA2-192"}])
	_status("AZLX-23-001270", inp) == "Open"
}

test_val_crypto_policy_missing_hash_is_open if {
	inp := json.patch(green_fixture, [{"op": "replace", "path": "/crypto_policy_state/hash", "value": ["SHA2-256"]}])
	_status("AZLX-23-001270", inp) == "Open"
}

test_val_crypto_policy_small_rsa_is_open if {
	inp := json.patch(green_fixture, [{"op": "replace", "path": "/crypto_policy_state/min_rsa_size", "value": 1024}])
	_status("AZLX-23-001270", inp) == "Open"
}

test_val_crypto_policy_state_absent_is_open if {
	inp := json.patch(green_fixture, [{"op": "remove", "path": "/crypto_policy_state"}])
	_status("AZLX-23-001270", inp) == "Open"
}

test_val_rekeylimit_other_pair_passes if {
	inp := json.patch(green_fixture, [{"op": "replace", "path": "/sshd_config/RekeyLimit", "value": "512M 30m"}])
	_status("AZLX-23-001225", inp) == "Not_a_Finding"
}

test_val_rekeylimit_no_time_is_open if {
	inp := json.patch(green_fixture, [{"op": "replace", "path": "/sshd_config/RekeyLimit", "value": "1G"}])
	_status("AZLX-23-001225", inp) == "Open"
}

test_val_rekeylimit_default_none_is_open if {
	inp := json.patch(green_fixture, [{"op": "replace", "path": "/sshd_config/RekeyLimit", "value": "default none"}])
	_status("AZLX-23-001225", inp) == "Open"
}

test_val_subset_pass_is_not_compliant if {
	r := data.stig.amazon_linux_2023.main.compliance_report with input as green_fixture
	r.failed_controls == 0
	r.compliant == false
	r.standard_total == 187
}

test_val_rekeylimit_zero_amounts_are_open if {
	every v in ["1G 0", "0 1h", "0 0"] {
		_status("AZLX-23-001225", json.patch(green_fixture, [{"op": "replace", "path": "/sshd_config/RekeyLimit", "value": v}])) == "Open"
	}
}
