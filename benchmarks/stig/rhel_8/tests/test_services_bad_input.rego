package stig.rhel_8.services_bad_input_test

import rego.v1

import data.stig.rhel_8.services

# Bad input never passes (issue #301): an inventory that is not an object is not a collected inventory, and a
# unit or package listed with an invalid state is not "missing from the inventory".

services_pass := {"packages": {"bash": true}, "services": {"sshd": "active"}}

test_services_pass_fixture if {
	r := services.compliance_report with input as services_pass
	r.compliant == true
	r.open_findings == 0
}

test_inventory_that_is_not_an_object_is_missing_evidence if {
	every bad in ["true", "1", "", 1, true, null, ["sshd"]] {
		r := services.compliance_report with input as {"packages": bad, "services": bad}
		r.compliant == false
		r.open_findings == 3
		r.cat_i_open == 2
	}
}

test_services_inventory_string_opens_autofs_only if {
	v := services.violations with input as {"packages": {"bash": true}, "services": "true"}
	v == {"RHEL-08-040070"}
}

test_packages_inventory_string_opens_both_package_rules if {
	v := services.violations with input as {"packages": "true", "services": {"sshd": "active"}}
	v == {"RHEL-08-040000", "RHEL-08-040190"}
}

test_listed_unit_with_invalid_state_is_not_disabled if {
	every bad in [false, true, null, 0, "active", "disabled?"] {
		v := services.violations with input as {"packages": {"bash": true}, "services": {"sshd": "active", "autofs": bad}}
		"RHEL-08-040070" in v
	}
	every good in ["inactive", "masked"] {
		v := services.violations with input as {"packages": {"bash": true}, "services": {"autofs": good}}
		not "RHEL-08-040070" in v
	}
}

test_listed_package_passes_only_as_boolean_false if {
	every bad in [true, "false", null, 0] {
		v := services.violations with input as {"packages": {"bash": true, "telnet-server": bad}, "services": {"sshd": "active"}}
		"RHEL-08-040000" in v
	}
	v := services.violations with input as {"packages": {"bash": true, "telnet-server": false}, "services": {"sshd": "active"}}
	not "RHEL-08-040000" in v
}
