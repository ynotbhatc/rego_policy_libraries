package cis_docker_test

import rego.v1

# A file mode is read from a string of octal digits only. A mode that was sent as anything else (a number, a
# boolean, a list, text that is not octal digits, "") fails the recommendation with
# "<id>: evidence invalid — <fact> cannot be read as a file mode (got <type> <value>): ..." in place of the plain
# finding; a missing or null mode is never a pass.

# [id, file key, plain finding, a string one step too permissive]
_mode_cases := [
	["3.2", "docker_service", "3.2: the docker.service unit file must have mode 644 or stricter", "0664"],
	["3.4", "docker_socket_unit", "3.4: the docker.socket unit file must have mode 644 or stricter", "0664"],
	["3.6", "etc_docker", "3.6: the /etc/docker directory must have mode 755 or stricter", "0775"],
	["3.10", "tls_ca_cert", "3.10: the daemon TLS CA certificate must have mode 444 or stricter", "0644"],
	["3.12", "tls_server_cert", "3.12: the daemon TLS server certificate must have mode 444 or stricter", "0644"],
	["3.14", "tls_server_key", "3.14: the daemon TLS server key must have mode 400 or stricter", "0440"],
	["3.16", "docker_sock", "3.16: the Docker socket must have mode 660 or stricter", "0664"],
	["3.18", "daemon_json", "3.18: the daemon.json file must have mode 644 or stricter", "0664"],
	["3.20", "etc_default_docker", "3.20: the /etc/default/docker file must have mode 644 or stricter", "0664"],
	["3.21", "etc_sysconfig_docker", "3.21: the /etc/sysconfig/docker file must have mode 644 or stricter", "0664"],
	["3.24", "containerd_sock", "3.24: the containerd socket must have mode 660 or stricter", "0664"],
]

_mpath(c) := sprintf("/docker/files/%s/mode", [c[1]])

_mfact(c) := sprintf("docker.files.%s.mode", [c[1]])

_mviol(path, value) := vs if {
	vs := data.cis_docker.violations with input as json.patch(green, [{"op": "replace", "path": path, "value": value}])
}

_minvalid(vs, id, fact) if {
	some v in vs
	startswith(v, sprintf("%s: evidence invalid — %s cannot be read as a file mode (got ", [id, fact]))
	endswith(v, "): send a string of octal digits such as \"0644\"; a JSON number is not read as octal")
}

test_file_mode_green_has_no_findings if {
	every c in _mode_cases {
		vs := _mviol(_mpath(c), "0400")
		not c[2] in vs
		not _minvalid(vs, c[0], _mfact(c))
	}
}

test_file_mode_number_644_is_invalid_evidence if {
	every c in _mode_cases {
		vs := _mviol(_mpath(c), 644)
		_minvalid(vs, c[0], _mfact(c))
		not c[2] in vs
		some v in vs
		contains(v, "(got number 644)")
	}
}

test_file_mode_number_420_is_invalid_evidence if {
	every c in _mode_cases {
		vs := _mviol(_mpath(c), 420)
		_minvalid(vs, c[0], _mfact(c))
		not c[2] in vs
	}
}

test_file_mode_number_fails_the_report if {
	every c in _mode_cases {
		inp := json.patch(green, [{"op": "replace", "path": _mpath(c), "value": 644}])
		not data.cis_docker.compliant with input as inp
		r := data.cis_docker.compliance_report with input as inp
		r.compliant == false
	}
}

test_file_mode_one_step_too_permissive_string_is_not_met if {
	every c in _mode_cases {
		vs := _mviol(_mpath(c), c[3])
		c[2] in vs
		not _minvalid(vs, c[0], _mfact(c))
	}
}

# all files of the table carry the value at once: one report per value, not one per file and value
test_file_mode_unreadable_values_are_invalid_evidence if {
	every m in ["rw-r--r--", "9", "", true, ["0400"]] {
		vs := data.cis_docker.violations with input as json.patch(green, [{"op": "replace", "path": _mpath(c), "value": m} | some c in _mode_cases])
		every c in _mode_cases {
			_minvalid(vs, c[0], _mfact(c))
			not c[2] in vs
		}
	}
}

test_file_mode_null_is_not_a_pass if {
	every c in _mode_cases {
		vs := _mviol(_mpath(c), null)
		c[2] in vs
		not _minvalid(vs, c[0], _mfact(c))
	}
}

test_file_mode_missing_is_not_a_pass if {
	every c in _mode_cases {
		vs := data.cis_docker.violations with input as json.patch(green, [{"op": "remove", "path": _mpath(c)}])
		c[2] in vs
	}
}

# 3.8: a list of registry certificate files with one good entry and one unreadable entry fails the control
test_file_mode_registry_certs_one_unreadable_among_good_ones_fails if {
	good := {"path": "/etc/docker/certs.d/a/ca.crt", "owner": "root", "group": "root", "mode": "444"}
	bad := {"path": "/etc/docker/certs.d/b/ca.crt", "owner": "root", "group": "root", "mode": 444}
	inp := json.patch(green, [{"op": "replace", "path": "/docker/files/registry_certs", "value": [good, bad]}])
	vs := data.cis_docker.violations with input as inp
	_minvalid(vs, "3.8", "docker.files.registry_certs[1].mode")
	not _minvalid(vs, "3.8", "docker.files.registry_certs[0].mode")
	not "3.8: registry certificate files must have mode 444 or stricter" in vs
}

test_file_mode_registry_certs_string_modes if {
	inp := json.patch(green, [{"op": "replace", "path": "/docker/files/registry_certs/0/mode", "value": "0644"}])
	vs := data.cis_docker.violations with input as inp
	"3.8: registry certificate files must have mode 444 or stricter" in vs
	not _minvalid(vs, "3.8", "docker.files.registry_certs[0].mode")
	ok := data.cis_docker.violations with input as json.patch(green, [{"op": "replace", "path": "/docker/files/registry_certs/0/mode", "value": "0o400"}])
	not "3.8: registry certificate files must have mode 444 or stricter" in ok
}

test_file_mode_registry_certs_number_is_invalid if {
	every m in [444, 420, 644] {
		inp := json.patch(green, [{"op": "replace", "path": "/docker/files/registry_certs/0/mode", "value": m}])
		vs := data.cis_docker.violations with input as inp
		_minvalid(vs, "3.8", "docker.files.registry_certs[0].mode")
		not "3.8: registry certificate files must have mode 444 or stricter" in vs
	}
}
