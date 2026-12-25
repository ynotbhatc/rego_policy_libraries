package cis_opnsense_unreadable_evidence_test

import rego.v1

# Evidence that cannot be read, or that holds a form the product's grammar does not have, is a finding of the named
# recommendation. Each case is [recommendation, JSON patch on the passing fixture].
_bad := [
	["4.1.2", [{"op": "replace", "path": "/OPNsense/Firewall", "value": "unreadable"}]],
	["4.1.2", [{"op": "replace", "path": "/OPNsense/Firewall", "value": [{}]}]],
	["4.1.2", [{"op": "replace", "path": "/OPNsense/Firewall", "value": 7}]],
	["4.1.2", [{"op": "replace", "path": "/OPNsense/Firewall/Filter", "value": "unreadable"}]],
	["4.1.2", [{"op": "replace", "path": "/OPNsense/Firewall/Filter", "value": [{}]}]],
	["4.1.2", [{"op": "replace", "path": "/OPNsense/Firewall/Filter", "value": 7}]],
	["4.1.2", [{"op": "replace", "path": "/OPNsense/Firewall/Filter/rules", "value": "unreadable"}]],
	["4.1.2", [{"op": "replace", "path": "/OPNsense/Firewall/Filter/rules", "value": [{}]}]],
	["4.1.2", [{"op": "replace", "path": "/OPNsense/Firewall/Filter/rules", "value": 7}]],
	["4.1.3", [{"op": "replace", "path": "/OPNsense/Firewall/Filter/rules/rule", "value": "unreadable"}]],
	["6.1", [{"op": "replace", "path": "/OPNsense/Firewall/Filter/rules/rule/0", "value": null}]],
	["6.1", [{"op": "replace", "path": "/OPNsense/Firewall/Filter/rules/rule/0", "value": "unreadable"}]],
	["6.1", [{"op": "replace", "path": "/OPNsense/Firewall/Filter/rules/rule/0", "value": {}}]],
	["4.1.4", [{"op": "replace", "path": "/filter/rule/0", "value": null}]],
	["4.1.4", [{"op": "replace", "path": "/filter/rule/0", "value": "unreadable"}]],
	["4.1.4", [{"op": "replace", "path": "/filter/rule/0", "value": {}}]],
	["6.2", [{"op": "replace", "path": "/filter/rule/0/destination", "value": null}]],
	["6.2", [{"op": "replace", "path": "/filter/rule/0/destination", "value": "unreadable"}]],
	["6.2", [{"op": "replace", "path": "/filter/rule/0/destination", "value": [{"any": ""}]}]],
	["4.1.8", [{"op": "replace", "path": "/filter/rule", "value": null}]],
	["4.1.8", [{"op": "replace", "path": "/filter/rule", "value": "unreadable"}]],
	["1.6", [{"op": "replace", "path": "/OPNsense/Interfaces", "value": null}]],
	["1.6", [{"op": "replace", "path": "/OPNsense/Interfaces", "value": "unreadable"}]],
	["1.6", [{"op": "replace", "path": "/OPNsense/Interfaces", "value": []}]],
	["1.6", [{"op": "replace", "path": "/OPNsense/Interfaces/settings", "value": null}]],
	["1.6", [{"op": "replace", "path": "/OPNsense/Interfaces/settings", "value": "unreadable"}]],
	["1.6", [{"op": "replace", "path": "/OPNsense/Interfaces/settings", "value": {}}]],
]

# valid forms that must keep passing: [what it is, JSON patch]
_good := [
	["no MVC rules: an empty element", [{"op": "replace", "path": "/OPNsense/Firewall/Filter/rules", "value": null}]],
	["no MVC rules: no element", [{"op": "remove", "path": "/OPNsense/Firewall"}]],
]

_violations(patch) := vs if {
	vs := data.cis_opnsense.violations with input as json.patch(data.cis_opnsense_test.good_input, patch)
}

_survivors := [c |
	some c in _bad
	vs := _violations(c[1])
	count([v | some v in vs; startswith(v, sprintf("%s: ", [c[0]]))]) == 0
]

test_unreadable_evidence_is_a_finding if _survivors == []

_refused := [c[0] | some c in _good; count(_violations(c[1])) > 0]

test_valid_forms_still_pass if _refused == []
