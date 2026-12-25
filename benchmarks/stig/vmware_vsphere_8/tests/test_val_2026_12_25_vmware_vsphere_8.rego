package stig.vmware_vsphere_8_test

import rego.v1

# 2026-12-25 validation fixes, each tested both ways against the green fixture

_val_status(id, inp) := s if {
	some f in data.stig.vmware_vsphere_8.core.findings with input as inp
	f.stig_id == id
	s := f.status
}

test_val_subset_pass_is_not_compliant if {
	r := data.stig.vmware_vsphere_8.main.compliance_report with input as green_fixture
	r.failed_controls == 0
	r.assessed_controls < r.standard_total
	r.compliant == false
}

test_val_shell_timeout_900_passes if {
	_val_status("ESXI-80-000068", green_fixture) == "Not_a_Finding"
}

test_val_shell_timeout_0_is_open if {
	inp := json.patch(green_fixture, [{"op": "replace", "path": "/esxi/advanced_settings/UserVars.ESXiShellInteractiveTimeOut", "value": 0}])
	_val_status("ESXI-80-000068", inp) == "Open"
}

test_val_shell_timeout_over_900_is_open if {
	inp := json.patch(green_fixture, [{"op": "replace", "path": "/esxi/advanced_settings/UserVars.ESXiShellInteractiveTimeOut", "value": 1800}])
	_val_status("ESXI-80-000068", inp) == "Open"
}

test_val_password_quality_exact_passes if {
	_val_status("ESXI-80-000035", green_fixture) == "Not_a_Finding"
}

test_val_password_quality_other_is_open if {
	inp := json.patch(green_fixture, [{"op": "replace", "path": "/esxi/advanced_settings/Security.PasswordQualityControl", "value": "retry=3 min=disabled,disabled,disabled,7,7"}])
	_val_status("ESXI-80-000035", inp) == "Open"
}

test_val_vmotion_not_isolated_is_open if {
	inp := json.patch(green_fixture, [{"op": "replace", "path": "/esxi/vmotion_vlan_isolated", "value": false}])
	_val_status("ESXI-80-000160", inp) == "Open"
}
