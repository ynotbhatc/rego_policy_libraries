package cis_juniper_junos_unreadable_evidence_test

import rego.v1

# Evidence that cannot be read, or that holds a form the product's grammar does not have, is a finding of the named
# recommendation. Each case is [recommendation, JSON patch on the passing fixture].
_bad := [
	["1.1.1", [{"op": "replace", "path": "/junos_config/system/login/user/0/authentication", "value": "unreadable"}]],
	["1.1.1", [{"op": "replace", "path": "/junos_config/system/login/user/0/authentication", "value": [{"encrypted_password": "x"}]}]],
	["1.1.1", [{"op": "replace", "path": "/junos_config/system/login/user/0/authentication", "value": {"encrypted_password": null}}]],
	["UNMAPPED-JUNOS-1.4", [{"op": "replace", "path": "/junos_config/system/ntp/authentication_key", "value": "unreadable"}]],
	["UNMAPPED-JUNOS-1.4", [{"op": "replace", "path": "/junos_config/system/ntp/authentication_key", "value": ["unreadable"]}]],
	["UNMAPPED-JUNOS-1.4", [{"op": "replace", "path": "/junos_config/system/ntp/trusted_key", "value": {"0": "1"}}]],
	["UNMAPPED-JUNOS-1.4", [{"op": "replace", "path": "/junos_config/system/ntp/trusted_key", "value": "unreadable"}]],
	["UNMAPPED-JUNOS-1.1", [{"op": "replace", "path": "/junos_config/system/tacplus_server", "value": {"0": "192.0.2.1"}}]],
]

# valid forms that must keep passing: [what it is, JSON patch]
_good := [
	["servers by address", [{"op": "replace", "path": "/junos_config/system/tacplus_server", "value": ["192.0.2.1"]}]],
]

_violations(patch) := vs if {
	vs := data.cis_juniper_junos.violations with input as json.patch(data.cis_juniper_junos_test.good_input, patch)
}

_survivors := [c |
	some c in _bad
	vs := _violations(c[1])
	count([v | some v in vs; startswith(v, sprintf("%s: ", [c[0]]))]) == 0
]

test_unreadable_evidence_is_a_finding if _survivors == []

_refused := [c[0] | some c in _good; count(_violations(c[1])) > 0]

test_valid_forms_still_pass if _refused == []
