package cis_pfsense_unreadable_evidence_test

import rego.v1

# Evidence that cannot be read, or that holds a form the product's grammar does not have, is a finding of the named
# recommendation. Each case is [recommendation, JSON patch on the passing fixture].
_bad := [
	["4.1.1", [{"op": "replace", "path": "/filter/rule/0", "value": null}]],
	["4.1.1", [{"op": "replace", "path": "/filter/rule/0", "value": "unreadable"}]],
	["4.1.1", [{"op": "replace", "path": "/filter/rule/0", "value": {}}]],
	["4.1.2", [{"op": "replace", "path": "/filter/rule/0/source", "value": null}]],
	["4.1.2", [{"op": "replace", "path": "/filter/rule/0/source", "value": "unreadable"}]],
	["4.1.2", [{"op": "replace", "path": "/filter/rule/0/source", "value": [{"network": "lan"}]}]],
	["4.1.2", [{"op": "replace", "path": "/filter/rule/0/source", "value": {}}]],
	["4.1.3", [{"op": "replace", "path": "/filter/rule/0/protocol", "value": null}]],
	["4.1.6", [{"op": "replace", "path": "/filter/rule/1/icmptype", "value": null}]],
	["4.1.1", [{"op": "replace", "path": "/filter/rule/2/type", "value": 7}]],
	["4.1.1", [{"op": "replace", "path": "/filter/rule/2/type", "value": "unreadable"}]],
	["5.4.3", [{"op": "replace", "path": "/openvpn/openvpn-server", "value": null}]],
	["5.4.3", [{"op": "replace", "path": "/openvpn/openvpn-server", "value": "unreadable"}]],
	["5.5.1", [{"op": "replace", "path": "/openvpn/openvpn-server/0", "value": null}]],
	["5.4.1", [{"op": "replace", "path": "/openvpn/openvpn-server/0/mode", "value": null}]],
	["4.1.2", [{"op": "replace", "path": "/filter/rule/0/source", "value": {"network": "0.0.0.0/0"}}]],
	["4.1.1", [{"op": "replace", "path": "/filter/rule/0/destination", "value": {"address": "::/0", "port": "443"}}]],
	["3.2", [{"op": "replace", "path": "/system/sshguard_threshold", "value": true}]],
	["3.2", [{"op": "replace", "path": "/system/sshguard_threshold", "value": "0"}]],
]

# valid forms that must keep passing: [what it is, JSON patch]
_good := [
	["threshold left blank: the pfSense default is 30", [{"op": "replace", "path": "/system/sshguard_threshold", "value": ""}]],
]

_violations(patch) := vs if {
	vs := data.cis_pfsense.violations with input as json.patch(data.cis_pfsense_test.good_input, patch)
}

_survivors := [c |
	some c in _bad
	vs := _violations(c[1])
	count([v | some v in vs; startswith(v, sprintf("%s: ", [c[0]]))]) == 0
]

test_unreadable_evidence_is_a_finding if _survivors == []

_refused := [c[0] | some c in _good; count(_violations(c[1])) > 0]

test_valid_forms_still_pass if _refused == []
