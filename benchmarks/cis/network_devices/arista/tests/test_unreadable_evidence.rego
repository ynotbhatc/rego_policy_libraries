package cis_arista_eos_unreadable_evidence_test

import rego.v1

# Evidence that cannot be read, or that holds a form the product's grammar does not have, is a finding of the named
# recommendation. Each case is [recommendation, JSON patch on the passing fixture].
_bad := [
	["2.5.3", [{"op": "replace", "path": "/eos_config/aaa/authentication", "value": null}]],
	["2.5.3", [{"op": "replace", "path": "/eos_config/aaa/authentication", "value": "unreadable"}]],
	["2.5.3", [{"op": "replace", "path": "/eos_config/aaa/authentication", "value": []}]],
	["2.4.1", [{"op": "replace", "path": "/eos_config/management/console", "value": null}]],
	["2.4.1", [{"op": "replace", "path": "/eos_config/management/console", "value": "unreadable"}]],
	["2.4.1", [{"op": "replace", "path": "/eos_config/management/console", "value": []}]],
	["1.2", [{"op": "replace", "path": "/eos_config/management/security", "value": null}]],
	["1.2", [{"op": "replace", "path": "/eos_config/management/security", "value": "unreadable"}]],
	["1.2", [{"op": "replace", "path": "/eos_config/management/security", "value": []}]],
	["2.6.2", [{"op": "replace", "path": "/eos_config/management/ssh", "value": null}]],
	["2.6.2", [{"op": "replace", "path": "/eos_config/management/ssh", "value": "unreadable"}]],
	["2.6.2", [{"op": "replace", "path": "/eos_config/management/ssh", "value": []}]],
	["2.8", [{"op": "replace", "path": "/eos_config/management/telnet", "value": null}]],
	["2.8", [{"op": "replace", "path": "/eos_config/management/telnet", "value": "unreadable"}]],
	["2.8", [{"op": "replace", "path": "/eos_config/management/telnet", "value": []}]],
	["2.1.4", [{"op": "replace", "path": "/eos_config/aaa", "value": "unreadable"}]],
	["1.1.7", [{"op": "replace", "path": "/eos_config/logging", "value": "unreadable"}]],
	["1.1.7", [{"op": "replace", "path": "/eos_config/logging/hosts/0", "value": ""}]],
	["2.8", [{"op": "replace", "path": "/eos_config/management", "value": "unreadable"}]],
]

# valid forms that must keep passing: [what it is, JSON patch]
_good := [
	["a section the collector did not send: the attested review is the evidence", [{"op": "remove", "path": "/eos_config/management/telnet"}]],
]

_violations(patch) := vs if {
	vs := data.cis_arista_eos.violations with input as json.patch(data.cis_arista_eos_test.good, patch)
}

_survivors := [c |
	some c in _bad
	vs := _violations(c[1])
	count([v | some v in vs; startswith(v, sprintf("%s: ", [c[0]]))]) == 0
]

test_unreadable_evidence_is_a_finding if _survivors == []

_refused := [c[0] | some c in _good; count(_violations(c[1])) > 0]

test_valid_forms_still_pass if _refused == []
