package cis_nginx_1_20_test

import rego.v1

# A file mode is read from a string of octal digits only. A mode that was sent as anything else (a number, a
# boolean, a list, text that is not octal digits, "") fails the recommendation with
# "<id>: evidence invalid — <fact> cannot be read as a file mode (got <type> <value>): ..." in place of the plain
# finding; a missing or null mode is never a pass.

# [id, JSON pointer of one mode, fact as named in the finding, plain finding, one string step too permissive, pointer
# of the whole fact (removing it leaves the evidence missing)]
_mode_cases := [
	["2.3.2", "/nginx/files/dir_modes/~1etc~1nginx", "nginx.files.dir_modes[/etc/nginx]", "2.3.2: access to NGINX directories and files must be restricted", "0755", "/nginx/files/dir_modes"],
	["2.3.2", "/nginx/files/file_modes/~1etc~1nginx~1nginx.conf", "nginx.files.file_modes[/etc/nginx/nginx.conf]", "2.3.2: access to NGINX directories and files must be restricted", "0644", "/nginx/files/file_modes"],
	["2.3.3", "/nginx/pid_file/mode", "nginx.pid_file.mode", "2.3.3: the NGINX process ID (PID) file must be secured", "0664", "/nginx/pid_file/mode"],
	["4.1.3", "/nginx/private_keys/~1etc~1nginx~1ssl~1site.key", "nginx.private_keys[/etc/nginx/ssl/site.key]", "4.1.3: private key permissions must be restricted", "0440", "/nginx/private_keys"],
]

_viol(path, value) := vs if {
	vs := data.cis_nginx_1_20.violations with input as json.patch(data.cis_nginx_1_20_test.green, [{"op": "replace", "path": path, "value": value}])
}

_invalid_in(vs, id, fact) if {
	some v in vs
	startswith(v, sprintf("%s: evidence invalid — %s cannot be read as a file mode (got ", [id, fact]))
	endswith(v, "): send a string of octal digits such as \"0644\"; a JSON number is not read as octal")
}

test_green_has_no_mode_findings if {
	every c in _mode_cases {
		vs := _viol(c[1], "0400")
		not _invalid_in(vs, c[0], c[2])
		not c[3] in vs
	}
}

test_string_modes_within_the_limit_pass if {
	every c in _mode_cases {
		every m in ["0400", "400", "0o400"] {
			vs := _viol(c[1], m)
			not c[3] in vs
			not _invalid_in(vs, c[0], c[2])
		}
	}
}

test_number_644_is_invalid_evidence if {
	every c in _mode_cases {
		vs := _viol(c[1], 644)
		_invalid_in(vs, c[0], c[2])
		not c[3] in vs
		some v in vs
		endswith(v, "): send a string of octal digits such as \"0644\"; a JSON number is not read as octal")
		contains(v, "(got number 644)")
	}
}

test_number_420_is_invalid_evidence if {
	every c in _mode_cases {
		vs := _viol(c[1], 420)
		_invalid_in(vs, c[0], c[2])
		not c[3] in vs
	}
}

test_number_mode_fails_the_report if {
	every c in _mode_cases {
		not data.cis_nginx_1_20.compliant with input as json.patch(data.cis_nginx_1_20_test.green, [{"op": "replace", "path": c[1], "value": 644}])
		r := data.cis_nginx_1_20.compliance_report with input as json.patch(data.cis_nginx_1_20_test.green, [{"op": "replace", "path": c[1], "value": 644}])
		r.compliant == false
	}
}

test_one_step_too_permissive_string_is_not_met if {
	every c in _mode_cases {
		vs := _viol(c[1], c[4])
		c[3] in vs
		not _invalid_in(vs, c[0], c[2])
	}
}

test_unreadable_modes_are_invalid_evidence if {
	every c in _mode_cases {
		every m in ["rw-r--r--", "9", "", true, ["0400"]] {
			vs := _viol(c[1], m)
			_invalid_in(vs, c[0], c[2])
			not c[3] in vs
		}
	}
}

test_null_mode_is_not_a_pass if {
	every c in _mode_cases {
		vs := _viol(c[1], null)
		c[3] in vs
		not _invalid_in(vs, c[0], c[2])
	}
}

test_missing_mode_is_not_a_pass if {
	every c in _mode_cases {
		vs := data.cis_nginx_1_20.violations with input as json.patch(data.cis_nginx_1_20_test.green, [{"op": "remove", "path": c[5]}])
		some v in vs
		startswith(v, concat("", [c[0], ":"]))
	}
}

# a list of modes with one good entry and one unreadable entry fails the control
test_one_unreadable_entry_among_good_ones_fails if {
	inp := json.patch(data.cis_nginx_1_20_test.green, [
		{"op": "add", "path": "/nginx/files/file_modes/~1etc~1nginx~1conf.d~1extra.conf", "value": 640},
		{"op": "add", "path": "/nginx/private_keys/~1etc~1nginx~1ssl~1second.key", "value": 400},
	])
	vs := data.cis_nginx_1_20.violations with input as inp
	_invalid_in(vs, "2.3.2", "nginx.files.file_modes[/etc/nginx/conf.d/extra.conf]")
	_invalid_in(vs, "4.1.3", "nginx.private_keys[/etc/nginx/ssl/second.key]")
	not "2.3.2: access to NGINX directories and files must be restricted" in vs
}
