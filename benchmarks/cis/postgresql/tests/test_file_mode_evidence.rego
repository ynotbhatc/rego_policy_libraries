package cis.postgresql_17_test

import rego.v1

import data.cis.postgresql_17 as b

# A file mode is read from a string of octal digits only. A mode that was sent as anything else (a number, a
# boolean, a list, text that is not octal digits, "") fails the recommendation with
# "<id>: evidence invalid — <fact> cannot be read as a file mode (got <type> <value>): ..." in place of the plain
# finding; a missing or null mode is never a pass.

# [id, JSON pointer of the mode, fact as named in the finding, plain finding, a string that fails as "requirement not met"]
_file_mode_cases := [
	["2.2", "/postgresql/file_permissions/extension_directory/mode", "postgresql.file_permissions.extension_directory.mode", "2.2: extension directory must have appropriate ownership and permissions — requirement not met", "0775"],
	["3.1.6", "/postgresql/logging/log_file_mode", "postgresql.logging.log_file_mode", "3.1.6: the log file permissions must match the approved value — requirement not met", "0644"],
]

_file_mode_input(c, value) := json.patch(green, [{"op": "add", "path": c[1], "value": value}])

_file_mode_invalid(vs, c) if {
	some v in vs
	startswith(v, sprintf("%s: evidence invalid — %s cannot be read as a file mode (got ", [c[0], c[2]]))
	endswith(v, "): send a string of octal digits such as \"0644\"; a JSON number is not read as octal")
}

test_file_mode_green_passes if {
	every c in _file_mode_cases {
		c[0] in b.passed with input as green
	}
}

test_file_mode_number_644_is_invalid_evidence if {
	every c in _file_mode_cases {
		inp := _file_mode_input(c, 644)
		not c[0] in b.passed with input as inp
		vs := b.violations with input as inp
		_file_mode_invalid(vs, c)
		not c[3] in vs
		some v in vs
		contains(v, "(got number 644)")
	}
}

test_file_mode_number_420_is_invalid_evidence if {
	every c in _file_mode_cases {
		inp := _file_mode_input(c, 420)
		not c[0] in b.passed with input as inp
		vs := b.violations with input as inp
		_file_mode_invalid(vs, c)
		not c[3] in vs
	}
}

test_file_mode_number_fails_the_report if {
	every c in _file_mode_cases {
		inp := _file_mode_input(c, 644)
		not b.compliant with input as inp
		r := b.compliance_report with input as inp
		r.compliant == false
	}
}

test_file_mode_too_permissive_string_is_not_met if {
	every c in _file_mode_cases {
		inp := _file_mode_input(c, c[4])
		not c[0] in b.passed with input as inp
		vs := b.violations with input as inp
		c[3] in vs
		not _file_mode_invalid(vs, c)
	}
}

test_file_mode_unreadable_values_are_invalid_evidence if {
	every c in _file_mode_cases {
		every m in ["rw-r--r--", "9", "", true, ["0600"]] {
			inp := _file_mode_input(c, m)
			not c[0] in b.passed with input as inp
			vs := b.violations with input as inp
			_file_mode_invalid(vs, c)
			not c[3] in vs
		}
	}
}

test_file_mode_null_is_not_a_pass if {
	every c in _file_mode_cases {
		inp := _file_mode_input(c, null)
		not c[0] in b.passed with input as inp
		vs := b.violations with input as inp
		not _file_mode_invalid(vs, c)
		count([v | some v in vs; startswith(v, concat("", [c[0], ":"]))]) > 0
	}
}

test_file_mode_missing_is_not_a_pass if {
	every c in _file_mode_cases {
		inp := json.patch(green, [{"op": "remove", "path": c[1]}])
		not c[0] in b.passed with input as inp
		vs := b.violations with input as inp
		count([v | some v in vs; startswith(v, concat("", [c[0], ":"]))]) > 0
	}
}

test_file_mode_string_forms_within_the_limit_pass if {
	c := _file_mode_cases[1]
	every m in ["0600", "600", "0o600", "0400"] {
		c[0] in b.passed with input as _file_mode_input(c, m)
	}
	d := _file_mode_cases[0]
	every m in ["0755", "755", "0o755"] {
		d[0] in b.passed with input as _file_mode_input(d, m)
	}
}
