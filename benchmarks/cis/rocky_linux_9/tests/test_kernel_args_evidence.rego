package cis_rocky_linux_9.boot_security.kernel_args_evidence_test

import data.cis_rocky_linux_9.boot_security as boot
import rego.v1

# 1.4.5: the GRUB configuration answers only when kernel_args was not sent at all (absent or null). A kernel_args value
# that was sent and cannot be read (empty, a wrong container, an entry that is not text) is missing evidence, unless the
# GRUB configuration already shows the failure.

_bad_grub := "GRUB_CMDLINE_LINUX=\"ro systemd.confirm_spawn=1\""

_good_grub := "GRUB_CMDLINE_LINUX=\"ro quiet\""

_has_145(vs) if {
	some v in vs
	startswith(v, "1.4.5:")
}

_missing(vs) if {
	some v in vs
	startswith(v, "1.4.5: evidence missing")
}

test_unreadable_kernel_args_are_missing_evidence if {
	every args in [[], [null], [""], ["ro quiet", null], ["ro quiet", " "], "ro quiet", {"0": "ro quiet"}, 1, false] {
		clean := boot.violations with input as {"boot_security": {"kernel_args": args}, "bootloader": {"grub_config": _good_grub}}
		_missing(clean)

		# the GRUB text has the argument: that is a failure, whatever the list could not say
		bad := boot.violations with input as {"boot_security": {"kernel_args": args}, "bootloader": {"grub_config": _bad_grub}}
		"1.4.5: not met — systemd ability to spawn an interactive boot process must be turned off" in bad
	}
}

test_grub_config_answers_when_kernel_args_were_not_sent if {
	every sent in [{}, {"kernel_args": null}] {
		good := boot.violations with input as {"boot_security": sent, "bootloader": {"grub_config": _good_grub}}
		not _has_145(good)
		bad := boot.violations with input as {"boot_security": sent, "bootloader": {"grub_config": _bad_grub}}
		some v in bad
		startswith(v, "1.4.5: not met")
	}
}

test_unreadable_kernel_args_alone_are_missing_evidence if {
	vs := boot.violations with input as {"boot_security": {"kernel_args": [null]}}
	_missing(vs)
}
