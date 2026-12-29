package cis_redhat_legacy_test

import rego.v1

# Generated smoke test for benchmarks/cis/os/linux/redhat/cis_policy.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_cis_policy_loads_on_empty_input if {
	m := data.cis_redhat_legacy with input as {}
	is_object(m)
}

test_cis_policy_fail_closed_on_empty_input if {
	data.cis_redhat_legacy.allow == false with input as {}
}

_hardened := {
	"selinux_status": "enforcing",
	"ssh_config": ["AllowGroups wheel"],
	"firewall_enabled": true,
	"os_family": "RedHat",
	"distribution_version": "9.4",
}

# This module's verdict is `allow`, and `failed_controls` is what it reports against it.
test_cis_policy_names_every_control_on_empty_input if {
	data.cis_redhat_legacy.failed_controls == {"selinux", "ssh", "firewall", "os_support"} with input as {}
}

test_cis_policy_passes_the_hardened_host_and_names_the_failed_control if {
	data.cis_redhat_legacy.allow == true with input as _hardened
	count(data.cis_redhat_legacy.failed_controls) == 0 with input as _hardened
	bad := object.union(_hardened, {"selinux_status": "disabled"})
	data.cis_redhat_legacy.allow == false with input as bad
	data.cis_redhat_legacy.failed_controls == {"selinux"} with input as bad
}
