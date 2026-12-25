package ami_nist_ir7628.unreadable_lists_test

import rego.v1

# Regrade 2026-12-20, M4 class: count() of a text, an object or [null] is above 0, and an unreadable cipher name is
# not shown to be an allowed one.
_compliant(path, value) if {
	doc := json.patch(data.ami_nist_ir7628.all_pass_test.all_pass_ami, [{"op": "replace", "path": path, "value": value}])
	data.ami_nist_ir7628.main.compliance_report.assessed_controls_compliant == true with input as doc
}

test_lists if {
	every path in ["config_management/baseline/components_covered", "config_management/inventory/components"] {
		every bad in [null, "meters", {"a": 1}, [null], [""], [{}]] {
			not _compliant(path, bad)
		}
		_compliant(path, ["meter-1"])
		_compliant(path, [{"id": "meter-1"}])
	}
	every bad in [null, "RC4", [null], ["TLS_AES_256_GCM_SHA384", ""], [{}], ["RC4"]] {
		not _compliant("system_comms/encryption/enabled_ciphers", bad)
	}
	_compliant("system_comms/encryption/enabled_ciphers", ["TLS_AES_256_GCM_SHA384"])
}

test_limits if {
	every bad in [0, -1, 366] {
		not _compliant("system_comms/key_management/master_key_rotation_days", bad)
	}
	_compliant("system_comms/key_management/master_key_rotation_days", 365)
}
