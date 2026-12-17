package cis.oracle_19c_test

import rego.v1

# A file mode is read from a string of octal digits only. A mode that was sent as anything else (a number, a
# boolean, a list, text that is not octal digits, "") fails the recommendation and is reported as
# "<id>: evidence invalid — <fact> cannot be read as a file mode (got <type> <value>)"; a missing or null mode is
# never a pass.

# [id, rule, title prefix, path under input.oracle, maximum mode (a string one step looser fails)]
_modes := [
	["1.3", "oracle_home_permissions_restricted", "1.3: Oracle Home", ["directories", "oracle_home"], "0775"],
	["1.4", "oracle_base_permissions_restricted", "1.4: Oracle Base", ["directories", "oracle_base"], "0775"],
	["1.9", "oracle_inventory_secured", "1.9: Oracle inventory", ["inventory"], "0664"],
	["1.10", "tnsnames_secured", "1.10: tnsnames.ora", ["network_config", "tnsnames_ora"], "0664"],
	["1.11", "sqlnet_secured", "1.11: sqlnet.ora", ["network_config", "sqlnet_ora"], "0664"],
	["1.12", "listener_ora_secured", "1.12: listener.ora", ["network_config", "listener_ora"], "0664"],
	["2.9", "listener_log_files_protected", "2.9: listener log files", ["listener_log_files"], "0660"],
	["3.5", "audit_files_protected", "3.5: audit files", ["audit_files"], "0660"],
]

_in(path, m) := {"oracle": o} if {
	file := {"owner": "oracle", "group": "oinstall", "mode": m}
	o := _wrap(path, file)
}

# the file entry under its path: one or two levels deep
_wrap(path, file) := {path[0]: file} if count(path) == 1

_wrap(path, file) := {path[0]: {path[1]: file}} if count(path) == 2

_invalid(vs, id, path) if {
	some m in vs
	startswith(m, sprintf("%s: evidence invalid — oracle.%s.mode cannot be read as a file mode (got ", [id, concat(".", path)]))
	contains(m, "): send a string of octal digits such as \"0644\"; a JSON number is not read as octal")
}

_not_met(vs, prefix) if {
	some m in vs
	startswith(m, prefix)
}

test_string_modes_pass if {
	every c in _modes {
		data.cis.oracle_19c[c[1]] with input as _in(c[3], "0640")
		data.cis.oracle_19c[c[1]] with input as _in(c[3], "640")
		data.cis.oracle_19c[c[1]] with input as _in(c[3], "0o600")
	}
}

test_number_644_is_invalid_evidence if {
	every c in _modes {
		not data.cis.oracle_19c[c[1]] with input as _in(c[3], 644)
		vs := data.cis.oracle_19c.violations with input as _in(c[3], 644)
		_invalid(vs, c[0], c[3])
		some m in vs
		contains(m, "(got number 644)")
	}
}

test_number_420_is_invalid_evidence if {
	every c in _modes {
		not data.cis.oracle_19c[c[1]] with input as _in(c[3], 420)
		vs := data.cis.oracle_19c.violations with input as _in(c[3], 420)
		_invalid(vs, c[0], c[3])
	}
}

test_one_step_too_permissive_string_is_not_met if {
	every c in _modes {
		not data.cis.oracle_19c[c[1]] with input as _in(c[3], c[4])
		vs := data.cis.oracle_19c.violations with input as _in(c[3], c[4])
		_not_met(vs, c[2])
		not _invalid(vs, c[0], c[3])
	}
}

test_unreadable_modes_are_invalid_evidence if {
	every c in _modes {
		every m in ["rw-r--r--", "9", "", true, ["0640"]] {
			not data.cis.oracle_19c[c[1]] with input as _in(c[3], m)
			vs := data.cis.oracle_19c.violations with input as _in(c[3], m)
			_invalid(vs, c[0], c[3])
		}
	}
}

test_missing_and_null_mode_never_pass if {
	every c in _modes {
		not data.cis.oracle_19c[c[1]] with input as {}
		not data.cis.oracle_19c[c[1]] with input as _in(c[3], null)
		vs := data.cis.oracle_19c.violations with input as _in(c[3], null)
		_not_met(vs, c[2])
		not _invalid(vs, c[0], c[3])
	}
}

test_unreadable_mode_is_not_compliant if {
	every c in _modes {
		not data.cis.oracle_19c.compliant with input as _in(c[3], 644)
	}
}
