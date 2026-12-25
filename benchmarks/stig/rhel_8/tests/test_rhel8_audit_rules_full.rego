package stig.rhel_8.audit_rules_full_test

import rego.v1

# Validation 2026-12-25: RHEL-08-030000, -030480, -030490, -030171, -030150 and -030550 match the rules the check
# text lists, token by token. A partial rule (one arch, no -C/-F conditions, no -p wa) is Open.

_a := data.stig.rhel_8.audit_logging

_execve := [
	"-a always,exit -F arch=b32 -S execve -C uid!=euid -F euid=0 -k execpriv",
	"-a always,exit -F arch=b64 -S execve -C uid!=euid -F euid=0 -k execpriv",
	"-a always,exit -F arch=b32 -S execve -C gid!=egid -F egid=0 -k execpriv",
	"-a always,exit -F arch=b64 -S execve -C gid!=egid -F egid=0 -k execpriv",
]

_status(rule, rules) := s if {
	s := _a[sprintf("status_rhel_08_%s", [rule])] with input as {"audit_rules": rules}
}

test_execve_all_four_rules_pass if {
	_status("030000", _execve) == "Not_a_Finding"
}

test_execve_partial_rules_are_open if {
	_status("030000", ["-a always,exit -F arch=b64 -S execve -k x"]) == "Open"
	every i in numbers.range(0, 3) {
		_status("030000", [r | some j, r in _execve; j != i]) == "Open"
	}
	_status("030000", ["# -a always,exit -F arch=b32 -S execve -C uid!=euid -F euid=0 -k execpriv", _execve[1], _execve[2], _execve[3]]) == "Open"
	_status("030000", [concat(" ", [r, "-F uid=1000"]) | some r in _execve]) == "Open"
}

_chown(arch) := sprintf("-a always,exit -F arch=%s -S chown,fchown,fchownat,lchown -F auid>=1000 -F auid!=unset -k perm_mod", [arch])

_chmod(arch) := sprintf("-a always,exit -F arch=%s -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=unset -k perm_mod", [arch])

test_chown_and_chmod_both_arches_pass if {
	_status("030480", [_chown("b32"), _chown("b64")]) == "Not_a_Finding"
	_status("030490", [_chmod("b32"), _chmod("b64")]) == "Not_a_Finding"
	_status("030480", ["-a always,exit -F arch=b32 -S chown -S fchown,fchownat,lchown -F auid>=1000 -F auid!=-1", _chown("b64")]) == "Not_a_Finding"
}

test_chown_and_chmod_partial_rules_are_open if {
	_status("030480", [_chown("b64")]) == "Open"
	_status("030490", [_chmod("b32")]) == "Open"
	_status("030480", ["-a always,exit -F arch=b32 -S chown -k perm_mod", "-a always,exit -F arch=b64 -S chown -k perm_mod"]) == "Open"
	_status("030490", ["-a always,exit -F arch=b32 -S chmod -F auid>=1000 -F auid!=unset", "-a always,exit -F arch=b64 -S chmod -F auid>=1000 -F auid!=unset"]) == "Open"
}

test_watch_rules_need_write_and_attribute if {
	_status("030171", ["-w /etc/sudoers -p wa -k identity"]) == "Not_a_Finding"
	_status("030150", ["-w /etc/passwd -p wa -k identity"]) == "Not_a_Finding"
	_status("030171", ["-w /etc/sudoers -k identity"]) == "Open"
	_status("030150", ["-w /etc/passwd -p r -k identity"]) == "Open"
	_status("030150", ["-w /etc/passwd.bak -p wa"]) == "Open"
	_status("030150", ["# -w /etc/passwd -p wa -k identity"]) == "Open"
}

test_sudo_rule_needs_perm_and_auid if {
	_status("030550", ["-a always,exit -F path=/usr/bin/sudo -F perm=x -F auid>=1000 -F auid!=unset -k priv_cmd"]) == "Not_a_Finding"
	_status("030550", ["-a always,exit -F path=/usr/bin/sudo"]) == "Open"
	_status("030550", ["-a always,exit -F path=/usr/bin/sudo -F perm=x -k priv_cmd"]) == "Open"
	_status("030550", ["-a always,exit -F path=/usr/bin/sudo -F perm=x -F auid>=1000 -F auid!=unset -F uid=0"]) == "Open"
}
