package cis_eks.file_mode_evidence_test

import rego.v1

# A file mode is read from a string of octal digits only. A mode that was sent as anything else (a number, a
# boolean, a list, text that is not octal digits, "") fails the control with an "evidence invalid" finding that names
# the fact, in place of the plain finding; a missing or null mode never passes.

_green := data.cis_eks.main_test.compliant_input

_violations(ops) := v if {
	v := data.cis_eks.main.violations with input as json.patch(_green, ops)
}

_set(path, value) := [{"op": "replace", "path": path, "value": value}]

_ids(v) := {substring(m, 8, indexof(m, ":") - 8) | some m in v}

_invalid(v, id, fact) if {
	some m in v
	startswith(m, sprintf("CIS EKS %s: evidence invalid — ", [id]))
	contains(m, sprintf("%s cannot be read as a file mode (got ", [fact]))
	contains(m, "): send a string of octal digits such as \"0644\"; a JSON number is not read as octal")
}

_looser(v, id) if {
	some m in v
	startswith(m, sprintf("CIS EKS %s: ", [id]))
	contains(m, "looser than 644")
}

_cases := [
	["3.1.1", "/cis_eks/nodes/0/kubeconfig_file/mode", "nodes[0].kubeconfig_file.mode"],
	["3.1.3", "/cis_eks/nodes/1/kubelet_config_file/mode", "nodes[1].kubelet_config_file.mode"],
]

test_green_input_has_no_findings if {
	count(_violations([])) == 0
}

test_string_modes_pass if {
	every c in _cases {
		id := c[0]
		path := c[1]
		every m in ["0644", "644", "0o600", "0400"] {
			not id in _ids(_violations(_set(path, m)))
		}
	}
}

test_number_644_is_invalid_evidence if {
	every c in _cases {
		id := c[0]
		path := c[1]
		fact := c[2]
		v := _violations(_set(path, 644))
		id in _ids(v)
		_invalid(v, id, fact)
		not _looser(v, id)
	}
}

test_number_420_is_invalid_evidence if {
	every c in _cases {
		id := c[0]
		path := c[1]
		fact := c[2]
		v := _violations(_set(path, 420))
		_invalid(v, id, fact)
	}
}

test_number_names_the_type_and_value if {
	v := _violations(_set("/cis_eks/nodes/0/kubeconfig_file/mode", 644))
	"CIS EKS 3.1.1: evidence invalid — nodes[0].kubeconfig_file.mode cannot be read as a file mode (got number 644): send a string of octal digits such as \"0644\"; a JSON number is not read as octal" in v
}

test_one_step_too_permissive_string_is_not_met if {
	every c in _cases {
		id := c[0]
		path := c[1]
		fact := c[2]
		v := _violations(_set(path, "0664"))
		id in _ids(v)
		_looser(v, id)
		not _invalid(v, id, fact)
	}
}

test_unreadable_modes_are_invalid_evidence if {
	every c in _cases {
		id := c[0]
		path := c[1]
		fact := c[2]
		every m in ["rw-r--r--", "9", "", true, ["0644"]] {
			v := _violations(_set(path, m))
			_invalid(v, id, fact)
		}
	}
}

test_missing_and_null_mode_are_not_a_pass if {
	every c in _cases {
		id := c[0]
		path := c[1]
		fact := c[2]
		v := _violations(_set(path, null))
		id in _ids(v)
		not _invalid(v, id, fact)
		w := _violations([{"op": "remove", "path": path}])
		id in _ids(w)
		not _invalid(w, id, fact)
	}
}

test_unreadable_mode_fails_the_report if {
	every c in _cases {
		path := c[1]
		not data.cis_eks.main.compliance_report.compliant with input as json.patch(_green, _set(path, 644))
	}
}

# 3.1.1 leaves out a kubeconfig file the kubelet does not use; its mode is not read, so it is not invalid evidence.
test_absent_kubeconfig_file_mode_is_not_read if {
	ops := [{"op": "replace", "path": "/cis_eks/nodes/0/kubeconfig_file", "value": {"exists": false, "mode": 644}}]
	not "3.1.1" in _ids(_violations(ops))
}
