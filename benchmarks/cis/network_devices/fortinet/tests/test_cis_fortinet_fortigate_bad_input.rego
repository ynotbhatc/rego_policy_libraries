package cis_fortinet_fortigate_bad_input_test

import rego.v1

import data.cis_fortinet_fortigate as b

# Bad-input backlog (issue #301): the admin ports are numbers, and a local-in policy is exempt from virtual
# patching only when its action is the FortiOS value "deny".

green := data.cis_fortinet_fortigate_test.g

set(ptr, v) := json.patch(green, [{"op": "replace", "path": ptr, "value": v}])

test_green_is_compliant if {
	b.compliant with input as green
}

test_admin_ports_must_be_numbers if {
	every k in ["admin_port", "admin_sport"] {
		ptr := sprintf("/fortigate_config/system/global/%s", [k])
		vs := b.violations with input as set(ptr, "8443")
		sprintf("2.4.7: evidence invalid — fortigate_config.system.global.%s is not a number (got string)", [k]) in vs
		not b.compliant with input as set(ptr, true)
	}
	not b.compliant with input as set("/fortigate_config/system/global/admin_port", 80)
}

test_local_in_action_other_than_deny_needs_virtual_patch if {
	unpatched := json.patch(green, [
		{"op": "add", "path": "/fortigate_config/firewall/local_in_policy/0/virtual_patch", "value": "disable"},
		{"op": "add", "path": "/fortigate_config/firewall/local_in_policy/0/action", "value": "false"},
	])
	vs := b.violations with input as unpatched
	some m in vs
	startswith(m, "2.4.8:")
	denied := json.patch(green, [
		{"op": "add", "path": "/fortigate_config/firewall/local_in_policy/0/virtual_patch", "value": "disable"},
		{"op": "add", "path": "/fortigate_config/firewall/local_in_policy/0/action", "value": "deny"},
	])
	ds := b.violations with input as denied
	every d in ds {
		not startswith(d, "2.4.8:")
	}
}
