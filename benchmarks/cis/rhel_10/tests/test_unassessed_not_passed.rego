package cis.rhel_10.unassessed_test

import rego.v1

# A control nobody could assess is not a passed control (scripts/check_bad_input_fails.py, unassessed-pass).
test_empty_and_null_facts_pass_nothing if {
	every inp in [{}, {"ansible_facts": null}, {"ansible_facts": {"ansible_packages": {"audit": {"version": null}, "xinetd": {"version": null}}, "ansible_interfaces": [{"ipv6": null}], "system_files": [{"permissions_correct": null}]}}] {
		r := data.cis.rhel_10.main.compliance_report with input as inp
		r.passed_controls == 0
		r.failed_controls == r.total_controls
		r.compliant == false
	}
}

test_null_package_version_is_not_an_installed_package if {
	not data.cis.rhel_10.package_installed("audit") with input as {"ansible_facts": {"ansible_packages": {"audit": {"version": null}}}}
	data.cis.rhel_10.package_installed("audit") with input as {"ansible_facts": {"ansible_packages": {"audit": {"version": "4.0"}}}}
}

test_packages_not_collected_fail_both_package_controls if {
	v := data.cis.rhel_10.violations with input as {"ansible_facts": {}}
	"2.1.1: evidence missing — ansible_facts.ansible_packages not collected" in v
	"4.1.1.1: evidence missing — ansible_facts.ansible_packages not collected" in v
	"6.1.1: evidence missing — ansible_facts.system_files not collected" in v
}
