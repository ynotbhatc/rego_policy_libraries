package cis_palo_alto_panos_unreadable_evidence_test

import rego.v1

# Evidence that cannot be read, or that holds a form the product's grammar does not have, is a finding of the named
# recommendation. Each case is [recommendation, JSON patch on the passing fixture].
_bad := [
	["6.7", [{"op": "replace", "path": "/panos_config/rulebase/security/0", "value": null}]],
	["6.7", [{"op": "replace", "path": "/panos_config/rulebase/security/0", "value": "unreadable"}]],
	["6.7", [{"op": "replace", "path": "/panos_config/rulebase/security/0", "value": {}}]],
	["6.7", [{"op": "replace", "path": "/panos_config/rulebase/security/0/action", "value": "permit"}]],
	["6.7", [{"op": "replace", "path": "/panos_config/rulebase/security/0/action", "value": ""}]],
	["6.7", [{"op": "replace", "path": "/panos_config/rulebase/security/0/from", "value": []}]],
	["6.7", [{"op": "remove", "path": "/panos_config/rulebase/security/0/to"}]],
	["7.2", [{"op": "replace", "path": "/panos_config/rulebase/security/0/service/0", "value": null}]],
	["7.2", [{"op": "replace", "path": "/panos_config/rulebase/security/0/service/0", "value": ""}]],
	["7.2", [{"op": "replace", "path": "/panos_config/rulebase/security/0/service/0", "value": {}}]],
	["3.3", [{"op": "replace", "path": "/panos_config/deviceconfig/high_availability/election_option", "value": null}]],
	["3.3", [{"op": "replace", "path": "/panos_config/deviceconfig/high_availability/election_option", "value": "unreadable"}]],
	["7.1", [{"op": "replace", "path": "/panos_config/site/untrusted_zones/0", "value": "untrsut"}]],
	["6.12", [{"op": "replace", "path": "/panos_config/site/internet_zones/0", "value": "untrsut"}]],
	["6.14", [{"op": "replace", "path": "/panos_config/rulebase/security/0/to", "value": ["no-such-zone"]}]],
	["2.8", [{"op": "replace", "path": "/panos_config/rulebase/security/0/from", "value": ["no-such-zone"]}]],
	["7.1", [{"op": "replace", "path": "/panos_config/site/untrusted_zones/0", "value": null}]],
	["6.12", [{"op": "replace", "path": "/panos_config/site/internet_zones/0", "value": ""}]],
]

# valid forms that must keep passing: [what it is, JSON patch]
_good := [
	["a disabled rule is not evaluated", [{"op": "add", "path": "/panos_config/rulebase/security/-", "value": {"name": "old", "disabled": "yes"}}]],
	["a reset action", [{"op": "add", "path": "/panos_config/rulebase/security/-", "value": {"name": "r", "from": ["any"], "to": ["any"], "source": ["any"], "destination": ["any"], "application": ["any"], "service": ["any"], "action": "reset-both"}}]],
]

_violations(patch) := vs if {
	vs := data.cis_palo_alto_panos.violations with input as json.patch(data.cis_palo_alto_panos_test.green, patch)
}

_survivors := [c |
	some c in _bad
	vs := _violations(c[1])
	count([v | some v in vs; startswith(v, sprintf("%s: ", [c[0]]))]) == 0
]

test_unreadable_evidence_is_a_finding if _survivors == []

_refused := [c[0] | some c in _good; count(_violations(c[1])) > 0]

test_valid_forms_still_pass if _refused == []
