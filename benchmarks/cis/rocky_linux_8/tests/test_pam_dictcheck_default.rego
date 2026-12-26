package cis_rocky_linux_8.pam_dictcheck_test

import rego.v1

# Validation 2026-12-25: pwquality checks dictionary words by default; the 5.3.3.2.6 audit only rejects an explicit
# dictcheck=0, so a configuration that does not set dictcheck passes.

_stack := "password    requisite     pam_pwquality.so local_users_only\npassword    sufficient    pam_unix.so sha512 shadow use_authtok"

_pam(conf, stack) := {"pam": {"pwquality_conf_raw": conf, "system_auth": stack, "password_auth": stack}}

test_dictcheck_not_set_passes if {
	data.cis_rocky_linux_8.pam.p_5_3_3_2_6 with input as _pam("minlen = 14\n# dictcheck = 1", _stack)
}

test_dictcheck_one_passes if {
	data.cis_rocky_linux_8.pam.p_5_3_3_2_6 with input as _pam("dictcheck = 1", _stack)
}

test_dictcheck_zero_fails if {
	not data.cis_rocky_linux_8.pam.p_5_3_3_2_6 with input as _pam("dictcheck = 0", _stack)
	not data.cis_rocky_linux_8.pam.p_5_3_3_2_6 with input as _pam("dictcheck = 1\ndictcheck = 0", _stack)
}

test_dictcheck_unreadable_value_fails if {
	not data.cis_rocky_linux_8.pam.p_5_3_3_2_6 with input as _pam("dictcheck = yes", _stack)
}

test_dictcheck_zero_as_module_argument_fails if {
	bad := "password    requisite     pam_pwquality.so local_users_only dictcheck=0\npassword    sufficient    pam_unix.so sha512 shadow use_authtok"
	not data.cis_rocky_linux_8.pam.p_5_3_3_2_6 with input as _pam("minlen = 14", bad)
}
