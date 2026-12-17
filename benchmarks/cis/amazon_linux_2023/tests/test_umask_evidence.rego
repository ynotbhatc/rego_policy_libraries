package cis_amazon_linux_2023.umask_evidence_test

import rego.v1

# Hand-written (not generated): issue #430. A umask is read from a string only. The JSON number 27 used to be
# printed as "27" and read as octal 027, although decimal 27 is octal 033. A number, any other non-string and
# text that is no umask are evidence the check cannot read: an "evidence invalid" finding, never a pass.

findings(id, i) := {v |
	some v in data.cis_amazon_linux_2023.pam.violations with input as i
	startswith(v, concat("", [id, ": "]))
}

unreadable(id, field, got) := sprintf(
	"%s: evidence invalid — %s cannot be read as a umask (got %s): send a string of octal digits such as \"027\"; a JSON number is not read as octal",
	[id, field, got],
)

test_umask_helper_reads_strings_only if {
	data.cis_amazon_linux_2023.pam.umask_ok("027")
	data.cis_amazon_linux_2023.pam.umask_ok("0077")
	data.cis_amazon_linux_2023.pam.umask_ok("u=rwx,g=rx,o=")
	not data.cis_amazon_linux_2023.pam.umask_ok("022")
	not data.cis_amazon_linux_2023.pam.umask_ok(27)
	not data.cis_amazon_linux_2023.pam.umask_ok(23)
	not data.cis_amazon_linux_2023.pam.umask_ok(77)
	not data.cis_amazon_linux_2023.pam.umask_ok(true)
	not data.cis_amazon_linux_2023.pam.umask_ok(["027"])
	data.cis_amazon_linux_2023.pam.umask_readable("022")
	data.cis_amazon_linux_2023.pam.umask_readable("g+w")
	not data.cis_amazon_linux_2023.pam.umask_readable(27)
	not data.cis_amazon_linux_2023.pam.umask_readable("abc")
	not data.cis_amazon_linux_2023.pam.umask_readable("")
	not data.cis_amazon_linux_2023.pam.umask_readable("028")
}

# 4.6.5: pam.default_umask
with_4_6_5(v) := object.union({}, {"pam": {"default_umask": v}})

test_4_6_5_number_27_is_unreadable_not_a_pass if {
	i := with_4_6_5(27)
	not data.cis_amazon_linux_2023.pam.p_4_6_5 with input as i
	findings("4.6.5", i) == {unreadable("4.6.5", "pam.default_umask", "number 27")}
}

test_4_6_5_other_unreadable_values_are_not_a_pass if {
	every bad in [23, 77, 0, true, ["027"], {"umask": "027"}, "abc", "0o", "028"] {
		i := with_4_6_5(bad)
		not data.cis_amazon_linux_2023.pam.p_4_6_5 with input as i
		findings("4.6.5", i) == {unreadable("4.6.5", "pam.default_umask", sprintf("%s %s", [type_name(bad), json.marshal(bad)]))}
	}
}

test_4_6_5_string_027_or_stricter_passes if {
	every good in ["027", "0027", "077", "0077", "u=rwx,g=rx,o="] {
		i := with_4_6_5(good)
		data.cis_amazon_linux_2023.pam.p_4_6_5 with input as i
		count(findings("4.6.5", i)) == 0
	}
}

test_4_6_5_string_022_is_not_met if {
	every weak in ["022", "0022", "002", "u=rwx,g=rx,o=rx"] {
		i := with_4_6_5(weak)
		not data.cis_amazon_linux_2023.pam.p_4_6_5 with input as i
		fs := findings("4.6.5", i)
		count(fs) == 1
		some f in fs
		startswith(f, "4.6.5: not met — ")
	}
}

test_4_6_5_missing_or_null_is_evidence_missing if {
	every i in [{}, with_4_6_5(null)] {
		not data.cis_amazon_linux_2023.pam.p_4_6_5 with input as i
		fs := findings("4.6.5", i)
		count(fs) == 1
		some f in fs
		startswith(f, "4.6.5: evidence missing — ")
	}
}
