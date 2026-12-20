package cis_fortinet_fortigate_unreadable_evidence_test

import rego.v1

# Evidence that cannot be read, or that holds a form the product's grammar does not have, is a finding of the named
# recommendation. Each case is [recommendation, JSON patch on the passing fixture].
_bad := [
	["4.1.1", [{"op": "replace", "path": "/fortigate_config/firewall/policy/0/srcintf", "value": ""}]],
	["4.1.1", [{"op": "replace", "path": "/fortigate_config/firewall/policy/0/srcintf", "value": []}]],
	["4.1.1", [{"op": "replace", "path": "/fortigate_config/firewall/policy/0/srcintf", "value": null}]],
	["4.1.1", [{"op": "replace", "path": "/fortigate_config/firewall/policy/0/srcintf", "value": [""]}]],
	["4.1.1", [{"op": "replace", "path": "/fortigate_config/firewall/policy/0/dstintf", "value": ""}]],
	["4.1.1", [{"op": "replace", "path": "/fortigate_config/firewall/policy/0/dstintf", "value": []}]],
	["4.1.1", [{"op": "replace", "path": "/fortigate_config/firewall/policy/0/dstintf", "value": null}]],
	["4.1.1", [{"op": "replace", "path": "/fortigate_config/firewall/policy/0/dstintf", "value": [""]}]],
	["4.1.1", [{"op": "replace", "path": "/fortigate_config/firewall/policy/0/dstintf", "value": ["any"]}, {"op": "add", "path": "/fortigate_config/firewall/policy/0/ips_sensor", "value": "other"}]],
	["3.2", [{"op": "remove", "path": "/fortigate_config/firewall/policy/0/service"}]],
	["3.2", [{"op": "replace", "path": "/fortigate_config/firewall/policy/0/service", "value": null}]],
	["3.2", [{"op": "replace", "path": "/fortigate_config/firewall/policy/0/service", "value": {"0": "HTTPS"}}]],
	["3.2", [{"op": "replace", "path": "/fortigate_config/firewall/policy/0/service/0", "value": ""}]],
	["2.3.2", [{"op": "replace", "path": "/fortigate_config/system/snmp/user/0/notify_hosts/0", "value": {}}]],
	["2.4.5", [{"op": "replace", "path": "/fortigate_config/system/interface/0/allowaccess", "value": null}]],
	["2.4.2", [{"op": "replace", "path": "/fortigate_config/system/admin/0/trusthosts", "value": {"0": "10.0.0.0 255.255.255.0"}}]],
	["2.5.3", [{"op": "replace", "path": "/fortigate_config/system/ha/ha_mgmt_interfaces", "value": "unreadable"}]],
	["2.5.3", [{"op": "replace", "path": "/fortigate_config/system/ha/ha_mgmt_interfaces", "value": {"interface": "port8"}}]],
]

# valid forms that must keep passing: [what it is, JSON patch]
_good := [
	["services as one text", [{"op": "replace", "path": "/fortigate_config/firewall/policy/0/service", "value": "HTTPS DNS"}]],
	["access left at its default", [{"op": "remove", "path": "/fortigate_config/system/interface/0/allowaccess"}]],
]

_violations(patch) := vs if {
	vs := data.cis_fortinet_fortigate.violations with input as json.patch(data.cis_fortinet_fortigate_test.green, patch)
}

_survivors := [c |
	some c in _bad
	vs := _violations(c[1])
	count([v | some v in vs; startswith(v, sprintf("%s: ", [c[0]]))]) == 0
]

test_unreadable_evidence_is_a_finding if _survivors == []

_refused := [c[0] | some c in _good; count(_violations(c[1])) > 0]

test_valid_forms_still_pass if _refused == []
