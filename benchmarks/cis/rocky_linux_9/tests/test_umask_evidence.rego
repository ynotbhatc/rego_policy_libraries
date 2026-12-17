package cis_rocky_linux_9.umask_evidence_test

import rego.v1

# Hand-written (not generated): issue #430. A umask is read from a string only. The JSON number 27 used to be
# printed as "27" and read as octal 027, although decimal 27 is octal 033. A number, any other non-string and
# text that is no umask are evidence the check cannot read: an "evidence invalid" finding, never a pass.

findings(id, i) := {v |
	some v in data.cis_rocky_linux_9.pam.violations with input as i
	startswith(v, concat("", [id, ": "]))
}

unreadable(id, field, got) := sprintf(
	"%s: evidence invalid — %s cannot be read as a umask (got %s): send a string of octal digits such as \"027\"; a JSON number is not read as octal",
	[id, field, got],
)

test_umask_helper_reads_strings_only if {
	data.cis_rocky_linux_9.pam.umask_ok("027")
	data.cis_rocky_linux_9.pam.umask_ok("0077")
	data.cis_rocky_linux_9.pam.umask_ok("u=rwx,g=rx,o=")
	not data.cis_rocky_linux_9.pam.umask_ok("022")
	not data.cis_rocky_linux_9.pam.umask_ok(27)
	not data.cis_rocky_linux_9.pam.umask_ok(23)
	not data.cis_rocky_linux_9.pam.umask_ok(77)
	not data.cis_rocky_linux_9.pam.umask_ok(true)
	not data.cis_rocky_linux_9.pam.umask_ok(["027"])
	data.cis_rocky_linux_9.pam.umask_readable("022")
	data.cis_rocky_linux_9.pam.umask_readable("g+w")
	not data.cis_rocky_linux_9.pam.umask_readable(27)
	not data.cis_rocky_linux_9.pam.umask_readable("abc")
	not data.cis_rocky_linux_9.pam.umask_readable("")
	not data.cis_rocky_linux_9.pam.umask_readable("028")
}

# 5.4.2.6: user_group.root_umask
with_5_4_2_6(v) := object.union({}, {"user_group": {"root_umask": v}})

test_5_4_2_6_number_27_is_unreadable_not_a_pass if {
	i := with_5_4_2_6(27)
	not data.cis_rocky_linux_9.pam.p_5_4_2_6 with input as i
	findings("5.4.2.6", i) == {unreadable("5.4.2.6", "user_group.root_umask", "number 27")}
}

test_5_4_2_6_other_unreadable_values_are_not_a_pass if {
	every bad in [23, 77, 0, true, ["027"], {"umask": "027"}, "abc", "0o", "028"] {
		i := with_5_4_2_6(bad)
		not data.cis_rocky_linux_9.pam.p_5_4_2_6 with input as i
		findings("5.4.2.6", i) == {unreadable("5.4.2.6", "user_group.root_umask", sprintf("%s %s", [type_name(bad), json.marshal(bad)]))}
	}
}

test_5_4_2_6_string_027_or_stricter_passes if {
	every good in ["027", "0027", "077", "0077", "u=rwx,g=rx,o="] {
		i := with_5_4_2_6(good)
		data.cis_rocky_linux_9.pam.p_5_4_2_6 with input as i
		count(findings("5.4.2.6", i)) == 0
	}
}

test_5_4_2_6_string_022_is_not_met if {
	every weak in ["022", "0022", "002", "u=rwx,g=rx,o=rx"] {
		i := with_5_4_2_6(weak)
		not data.cis_rocky_linux_9.pam.p_5_4_2_6 with input as i
		fs := findings("5.4.2.6", i)
		count(fs) == 1
		some f in fs
		startswith(f, "5.4.2.6: not met — ")
	}
}

test_5_4_2_6_missing_or_null_is_evidence_missing if {
	every i in [{}, with_5_4_2_6(null)] {
		not data.cis_rocky_linux_9.pam.p_5_4_2_6 with input as i
		fs := findings("5.4.2.6", i)
		count(fs) == 1
		some f in fs
		startswith(f, "5.4.2.6: evidence missing — ")
	}
}

test_5_4_2_6_control_status_follows if {
	data.cis_rocky_linux_9.pam.control_status["5.4.2.6"] == "fail" with input as with_5_4_2_6(27)
	data.cis_rocky_linux_9.pam.control_status["5.4.2.6"] == "pass" with input as with_5_4_2_6("027")
	data.cis_rocky_linux_9.pam.control_status["5.4.2.6"] == "fail" with input as with_5_4_2_6("022")
	data.cis_rocky_linux_9.pam.control_status["5.4.2.6"] == "evidence_missing" with input as {}
}

# 5.4.3.3: pam.login_defs_umask
with_5_4_3_3(v) := object.union({}, {"pam": {"login_defs_umask": v}})

test_5_4_3_3_number_27_is_unreadable_not_a_pass if {
	i := with_5_4_3_3(27)
	not data.cis_rocky_linux_9.pam.p_5_4_3_3 with input as i
	findings("5.4.3.3", i) == {unreadable("5.4.3.3", "pam.login_defs_umask", "number 27")}
}

test_5_4_3_3_other_unreadable_values_are_not_a_pass if {
	every bad in [23, 77, 0, true, ["027"], {"umask": "027"}, "abc", "0o", "028"] {
		i := with_5_4_3_3(bad)
		not data.cis_rocky_linux_9.pam.p_5_4_3_3 with input as i
		findings("5.4.3.3", i) == {unreadable("5.4.3.3", "pam.login_defs_umask", sprintf("%s %s", [type_name(bad), json.marshal(bad)]))}
	}
}

test_5_4_3_3_string_027_or_stricter_passes if {
	every good in ["027", "0027", "077", "0077", "u=rwx,g=rx,o="] {
		i := with_5_4_3_3(good)
		data.cis_rocky_linux_9.pam.p_5_4_3_3 with input as i
		count(findings("5.4.3.3", i)) == 0
	}
}

test_5_4_3_3_string_022_is_not_met if {
	every weak in ["022", "0022", "002", "u=rwx,g=rx,o=rx"] {
		i := with_5_4_3_3(weak)
		not data.cis_rocky_linux_9.pam.p_5_4_3_3 with input as i
		fs := findings("5.4.3.3", i)
		count(fs) == 1
		some f in fs
		startswith(f, "5.4.3.3: not met — ")
	}
}

test_5_4_3_3_missing_or_null_is_evidence_missing if {
	every i in [{}, with_5_4_3_3(null)] {
		not data.cis_rocky_linux_9.pam.p_5_4_3_3 with input as i
		fs := findings("5.4.3.3", i)
		count(fs) == 1
		some f in fs
		startswith(f, "5.4.3.3: evidence missing — ")
	}
}

test_5_4_3_3_control_status_follows if {
	data.cis_rocky_linux_9.pam.control_status["5.4.3.3"] == "fail" with input as with_5_4_3_3(27)
	data.cis_rocky_linux_9.pam.control_status["5.4.3.3"] == "pass" with input as with_5_4_3_3("027")
	data.cis_rocky_linux_9.pam.control_status["5.4.3.3"] == "fail" with input as with_5_4_3_3("022")
	data.cis_rocky_linux_9.pam.control_status["5.4.3.3"] == "evidence_missing" with input as {}
}

# 5.4.3.4: pam.default_umask
with_5_4_3_4(v) := object.union({}, {"pam": {"default_umask": v}})

test_5_4_3_4_number_27_is_unreadable_not_a_pass if {
	i := with_5_4_3_4(27)
	not data.cis_rocky_linux_9.pam.p_5_4_3_4 with input as i
	findings("5.4.3.4", i) == {unreadable("5.4.3.4", "pam.default_umask", "number 27")}
}

test_5_4_3_4_other_unreadable_values_are_not_a_pass if {
	every bad in [23, 77, 0, true, ["027"], {"umask": "027"}, "abc", "0o", "028"] {
		i := with_5_4_3_4(bad)
		not data.cis_rocky_linux_9.pam.p_5_4_3_4 with input as i
		findings("5.4.3.4", i) == {unreadable("5.4.3.4", "pam.default_umask", sprintf("%s %s", [type_name(bad), json.marshal(bad)]))}
	}
}

test_5_4_3_4_string_027_or_stricter_passes if {
	every good in ["027", "0027", "077", "0077", "u=rwx,g=rx,o="] {
		i := with_5_4_3_4(good)
		data.cis_rocky_linux_9.pam.p_5_4_3_4 with input as i
		count(findings("5.4.3.4", i)) == 0
	}
}

test_5_4_3_4_string_022_is_not_met if {
	every weak in ["022", "0022", "002", "u=rwx,g=rx,o=rx"] {
		i := with_5_4_3_4(weak)
		not data.cis_rocky_linux_9.pam.p_5_4_3_4 with input as i
		fs := findings("5.4.3.4", i)
		count(fs) == 1
		some f in fs
		startswith(f, "5.4.3.4: not met — ")
	}
}

test_5_4_3_4_missing_or_null_is_evidence_missing if {
	every i in [{}, with_5_4_3_4(null)] {
		not data.cis_rocky_linux_9.pam.p_5_4_3_4 with input as i
		fs := findings("5.4.3.4", i)
		count(fs) == 1
		some f in fs
		startswith(f, "5.4.3.4: evidence missing — ")
	}
}

test_5_4_3_4_control_status_follows if {
	data.cis_rocky_linux_9.pam.control_status["5.4.3.4"] == "fail" with input as with_5_4_3_4(27)
	data.cis_rocky_linux_9.pam.control_status["5.4.3.4"] == "pass" with input as with_5_4_3_4("027")
	data.cis_rocky_linux_9.pam.control_status["5.4.3.4"] == "fail" with input as with_5_4_3_4("022")
	data.cis_rocky_linux_9.pam.control_status["5.4.3.4"] == "evidence_missing" with input as {}
}
