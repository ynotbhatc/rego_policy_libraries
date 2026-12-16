package cis_amazon_linux_2023.threshold_parsing_test

import rego.v1

# Hand-written (not generated): regression cases for the threshold review of 2026-12-04.
# sudo timestamp_timeout is read as sudoers reads it (a decimal fraction, a quoted value), and a symbolic
# umask is evaluated clause by clause as the benchmark's audit script does.

sudoers(s) := {"sudo": {"sudoers_content": s, "default_timestamp_timeout": 5}}

timeout_findings(s) := n if {
	vs := data.cis_amazon_linux_2023.sudo.violations with input as sudoers(s)
	n := count(vs)
}

test_timestamp_timeout_values_are_read_as_written if {
	data.cis_amazon_linux_2023.sudo.sudo_timeouts == [15] with input as sudoers("Defaults timestamp_timeout=15")
	data.cis_amazon_linux_2023.sudo.sudo_timeouts == [15.5] with input as sudoers("Defaults timestamp_timeout=15.5")
	data.cis_amazon_linux_2023.sudo.sudo_timeouts == [0.5] with input as sudoers("Defaults env_reset, timestamp_timeout = 0.5, use_pty")
	data.cis_amazon_linux_2023.sudo.sudo_timeouts == [99] with input as sudoers("Defaults timestamp_timeout=\"99\"")
	data.cis_amazon_linux_2023.sudo.sudo_timeouts == [5, -1] with input as sudoers("Defaults timestamp_timeout=5\nDefaults:alice timestamp_timeout=-1")
}

# not a number: counted as -1, which the 0..15 range rejects
test_timestamp_timeout_unreadable_value_counts_as_disabled if {
	data.cis_amazon_linux_2023.sudo.sudo_timeouts == [-1] with input as sudoers("Defaults timestamp_timeout=abc")
	data.cis_amazon_linux_2023.sudo.sudo_timeouts == [-1] with input as sudoers("Defaults timestamp_timeout=")
	data.cis_amazon_linux_2023.sudo.sudo_timeouts == [-1] with input as sudoers("Defaults timestamp_timeout=15.")
}

test_timestamp_timeout_within_limit_passes if {
	timeout_findings("Defaults timestamp_timeout=15") == timeout_findings("Defaults timestamp_timeout=5")
	timeout_findings("Defaults timestamp_timeout=2.5") == timeout_findings("Defaults timestamp_timeout=5")
	timeout_findings("Defaults timestamp_timeout=\"15\"") == timeout_findings("Defaults timestamp_timeout=5")
}

# before the fix 15.5 was read as 15 and a quoted value was not read at all
test_timestamp_timeout_fraction_over_limit_fails if {
	timeout_findings("Defaults timestamp_timeout=15.5") == timeout_findings("Defaults timestamp_timeout=5") + 1
}

test_timestamp_timeout_quoted_over_limit_fails if {
	timeout_findings("Defaults timestamp_timeout=\"99\"") == timeout_findings("Defaults timestamp_timeout=5") + 1
}

test_timestamp_timeout_unreadable_fails if {
	timeout_findings("Defaults timestamp_timeout=abc") == timeout_findings("Defaults timestamp_timeout=5") + 1
}

test_pam_symbolic_umask_027_or_stricter_passes if {
	data.cis_amazon_linux_2023.pam.umask_ok("u=rwx,g=rx,o=")
	data.cis_amazon_linux_2023.pam.umask_ok("u=rwx,g=,o=")
	data.cis_amazon_linux_2023.pam.umask_ok("u=rwx,go=")
	data.cis_amazon_linux_2023.pam.umask_ok("a=rwx,g=rx,o=")
	data.cis_amazon_linux_2023.pam.umask_ok("027")
	data.cis_amazon_linux_2023.pam.umask_ok("0077")
}

# each of these passed before the fix
test_pam_symbolic_umask_weaker_than_027_fails if {
	not data.cis_amazon_linux_2023.pam.umask_ok("a=rwx")
	not data.cis_amazon_linux_2023.pam.umask_ok("a=rx")
	not data.cis_amazon_linux_2023.pam.umask_ok("u=rwx,g=rwx,o=")
	not data.cis_amazon_linux_2023.pam.umask_ok("u=rwx,g=rx,o=rx")
	not data.cis_amazon_linux_2023.pam.umask_ok("u=rwx,g=rx,o=,a=rwx")
}

# a class no clause names keeps every permission
test_pam_symbolic_umask_unnamed_class_fails if {
	not data.cis_amazon_linux_2023.pam.umask_ok("u=rwx")
	not data.cis_amazon_linux_2023.pam.umask_ok("u=rwx,g=rx")
	not data.cis_amazon_linux_2023.pam.umask_ok("u=rwx,o=")
}

# relative clauses depend on the mask in force before them and are not accepted
test_pam_symbolic_umask_relative_clause_fails if {
	not data.cis_amazon_linux_2023.pam.umask_ok("g+w")
	not data.cis_amazon_linux_2023.pam.umask_ok("o+rwx")
	not data.cis_amazon_linux_2023.pam.umask_ok("go-w")
	not data.cis_amazon_linux_2023.pam.umask_ok("u=rwx,g=rx,o=,g+w")
}

test_pam_umask_bad_input_fails if {
	not data.cis_amazon_linux_2023.pam.umask_ok("")
	not data.cis_amazon_linux_2023.pam.umask_ok("abc")
	not data.cis_amazon_linux_2023.pam.umask_ok("=")
	not data.cis_amazon_linux_2023.pam.umask_ok(null)
	not data.cis_amazon_linux_2023.pam.umask_ok("022")
}

test_user_group_symbolic_umask_027_or_stricter_passes if {
	data.cis_amazon_linux_2023.user_group.umask_ok("u=rwx,g=rx,o=")
	data.cis_amazon_linux_2023.user_group.umask_ok("u=rwx,g=,o=")
	data.cis_amazon_linux_2023.user_group.umask_ok("u=rwx,go=")
	data.cis_amazon_linux_2023.user_group.umask_ok("a=rwx,g=rx,o=")
	data.cis_amazon_linux_2023.user_group.umask_ok("027")
	data.cis_amazon_linux_2023.user_group.umask_ok("0077")
}

# each of these passed before the fix
test_user_group_symbolic_umask_weaker_than_027_fails if {
	not data.cis_amazon_linux_2023.user_group.umask_ok("a=rwx")
	not data.cis_amazon_linux_2023.user_group.umask_ok("a=rx")
	not data.cis_amazon_linux_2023.user_group.umask_ok("u=rwx,g=rwx,o=")
	not data.cis_amazon_linux_2023.user_group.umask_ok("u=rwx,g=rx,o=rx")
	not data.cis_amazon_linux_2023.user_group.umask_ok("u=rwx,g=rx,o=,a=rwx")
}

# a class no clause names keeps every permission
test_user_group_symbolic_umask_unnamed_class_fails if {
	not data.cis_amazon_linux_2023.user_group.umask_ok("u=rwx")
	not data.cis_amazon_linux_2023.user_group.umask_ok("u=rwx,g=rx")
	not data.cis_amazon_linux_2023.user_group.umask_ok("u=rwx,o=")
}

# relative clauses depend on the mask in force before them and are not accepted
test_user_group_symbolic_umask_relative_clause_fails if {
	not data.cis_amazon_linux_2023.user_group.umask_ok("g+w")
	not data.cis_amazon_linux_2023.user_group.umask_ok("o+rwx")
	not data.cis_amazon_linux_2023.user_group.umask_ok("go-w")
	not data.cis_amazon_linux_2023.user_group.umask_ok("u=rwx,g=rx,o=,g+w")
}

test_user_group_umask_bad_input_fails if {
	not data.cis_amazon_linux_2023.user_group.umask_ok("")
	not data.cis_amazon_linux_2023.user_group.umask_ok("abc")
	not data.cis_amazon_linux_2023.user_group.umask_ok("=")
	not data.cis_amazon_linux_2023.user_group.umask_ok(null)
	not data.cis_amazon_linux_2023.user_group.umask_ok("022")
}
