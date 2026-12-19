package cis_rocky_linux_9.boot_security.kernel_args_evidence_test

import data.cis_rocky_linux_9.boot_security as boot
import rego.v1

# 1.4.5: kernel_args that are empty or hold a non-string never pass by themselves and never hide a grub_config finding;
# the evidence rule and the pass rule accept the same shapes (kernel_args_collected).

_bad_grub := "GRUB_CMDLINE_LINUX=\"ro systemd.confirm_spawn=1\""

_good_grub := "GRUB_CMDLINE_LINUX=\"ro quiet\""

_has_145(vs) if {
	some v in vs
	startswith(v, "1.4.5:")
}

_not_met(vs) if {
	some v in vs
	startswith(v, "1.4.5: not met")
}

test_empty_kernel_args_do_not_hide_grub_finding if {
	vs := boot.violations with input as {"boot_security": {"kernel_args": []}, "bootloader": {"grub_config": _bad_grub}}
	_not_met(vs)
}

test_null_kernel_arg_does_not_hide_grub_finding if {
	vs := boot.violations with input as {"boot_security": {"kernel_args": [null]}, "bootloader": {"grub_config": _bad_grub}}
	_not_met(vs)
}

test_malformed_kernel_args_fall_through_to_clean_grub if {
	vs := boot.violations with input as {"boot_security": {"kernel_args": [null]}, "bootloader": {"grub_config": _good_grub}}
	not _has_145(vs)
}

test_malformed_kernel_args_alone_are_missing_evidence if {
	vs := boot.violations with input as {"boot_security": {"kernel_args": [null]}}
	some v in vs
	startswith(v, "1.4.5: evidence missing")
}
