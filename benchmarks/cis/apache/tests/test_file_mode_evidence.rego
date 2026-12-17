package cis.apache_2_4_test

import rego.v1

# A file mode is read from a string of octal digits only. A mode that was sent as anything else (a number, a
# boolean, a list, text that is not octal digits, "") fails the recommendation with
# "<id>: evidence invalid — <fact> cannot be read as a file mode (got <type> <value>): ..." in place of the plain
# finding; a missing or null mode is never a pass.

# [id, fact as named in the finding, plain finding, a string within the limit, a string one step too permissive]
_cases := [
	["3.7", "apache.core_dump.mode", "3.7: the Core Dump Directory must be Secured", "0750", "0757"],
	["3.8", "apache.lock_file.dir.mode", "3.8: the Lock File must be Secured", "0755", "0775"],
	["3.9", "apache.pid_file.dir.mode", "3.9: the Pid File must be Secured", "0755", "0775"],
	["3.10", "apache.scoreboard.dir.mode", "3.10: the ScoreBoard File must be Secured", "0755", "0775"],
	["7.3", "apache.tls.key_files[0].mode", "7.3: the Server's Private Key must be Protected", "0400", "0640"],
]

_runtime_dir(m) := {"within_docroot": false, "owner": "root", "group": "root", "mode": m, "local_fs": true}

# the green input with the fact of recommendation id carrying mode m (m is removed when it is "__missing__")
_ops(id, m) := ops if {
	id == "3.7"
	ops := [{"op": "add", "path": "/apache/core_dump", "value": {"configured": true, "within_docroot": false, "owner": "root", "group": "apache", "mode": m}}]
}

_ops(id, m) := [{"op": "add", "path": "/apache/lock_file", "value": {"file_mutex": true, "dir": _runtime_dir(m)}}] if id == "3.8"

_ops(id, m) := [{"op": "add", "path": "/apache/pid_file/dir/mode", "value": m}] if id == "3.9"

_ops(id, m) := [{"op": "add", "path": "/apache/scoreboard", "value": {"configured": true, "dir": _runtime_dir(m)}}] if id == "3.10"

_ops(id, m) := [{"op": "add", "path": "/apache/tls/key_files/0/mode", "value": m}] if id == "7.3"

_viol(id, m) := vs if {
	vs := data.cis.apache_2_4.violations with input as json.patch(green, _ops(id, m))
}

_invalid_in(vs, id, fact) if {
	some v in vs
	startswith(v, sprintf("%s: evidence invalid — %s cannot be read as a file mode (got ", [id, fact]))
	endswith(v, "): send a string of octal digits such as \"0644\"; a JSON number is not read as octal")
}

test_string_modes_within_the_limit_pass if {
	every c in _cases {
		vs := _viol(c[0], c[3])
		not c[2] in vs
		not _invalid_in(vs, c[0], c[1])
		count([v | some v in vs; startswith(v, concat("", [c[0], ":"]))]) == 0
	}
}

test_number_644_is_invalid_evidence if {
	every c in _cases {
		vs := _viol(c[0], 644)
		_invalid_in(vs, c[0], c[1])
		not c[2] in vs
		some v in vs
		contains(v, "(got number 644)")
	}
}

test_number_420_is_invalid_evidence if {
	every c in _cases {
		vs := _viol(c[0], 420)
		_invalid_in(vs, c[0], c[1])
		not c[2] in vs
	}
}

test_number_mode_fails_the_report if {
	every c in _cases {
		inp := json.patch(green, _ops(c[0], 644))
		not data.cis.apache_2_4.compliant with input as inp
		r := data.cis.apache_2_4.compliance_report with input as inp
		r.compliant == false
	}
}

test_one_step_too_permissive_string_is_not_met if {
	every c in _cases {
		vs := _viol(c[0], c[4])
		c[2] in vs
		not _invalid_in(vs, c[0], c[1])
	}
}

test_unreadable_modes_are_invalid_evidence if {
	every c in _cases {
		every m in ["rw-r--r--", "9", "", true, ["0400"]] {
			vs := _viol(c[0], m)
			_invalid_in(vs, c[0], c[1])
			not c[2] in vs
		}
	}
}

test_null_mode_is_not_a_pass if {
	every c in _cases {
		vs := _viol(c[0], null)
		c[2] in vs
		not _invalid_in(vs, c[0], c[1])
	}
}

test_missing_mode_is_not_a_pass if {
	every c in _cases {
		ops := array.concat(_ops(c[0], "0400"), [{"op": "remove", "path": _mode_path[c[0]]}])
		vs := data.cis.apache_2_4.violations with input as json.patch(green, ops)
		c[2] in vs
	}
}

_mode_path := {
	"3.7": "/apache/core_dump/mode",
	"3.8": "/apache/lock_file/dir/mode",
	"3.9": "/apache/pid_file/dir/mode",
	"3.10": "/apache/scoreboard/dir/mode",
	"7.3": "/apache/tls/key_files/0/mode",
}

# a list of key files with one good entry and one unreadable entry fails the control
test_one_unreadable_key_file_among_good_ones_fails if {
	good := {"path": "/etc/pki/tls/private/a.key", "owner": "root", "group": "root", "mode": "400"}
	bad := {"path": "/etc/pki/tls/private/b.key", "owner": "root", "group": "root", "mode": 400}
	inp := json.patch(green, [{"op": "replace", "path": "/apache/tls/key_files", "value": [good, bad]}])
	vs := data.cis.apache_2_4.violations with input as inp
	_invalid_in(vs, "7.3", "apache.tls.key_files[1].mode")
	not _invalid_in(vs, "7.3", "apache.tls.key_files[0].mode")
	not "7.3: the Server's Private Key must be Protected" in vs
}
