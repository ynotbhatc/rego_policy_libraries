# METADATA
# title: "Test - STIG Juniper router RTR: a PIM neighbor-policy must accept by some term"
# custom:
#   class: test
package stig.juniper_router_rtr_pim_neighbor_policy_test

import data.stig.juniper_router_rtr_test.green_fixture
import rego.v1

# JUNI-RT-000790, 2026-12-25: a neighbor-policy whose policy has no accepting term (a term or statement with no then)
# selects no neighbor; it used to pass on the policy's existence alone.
_status(inp) := [f.status | some f in data.stig.juniper_router_rtr.core.findings with input as inp; f.stig_id == "JUNI-RT-000790"][0]

_at := i if {
	some i, p in green_fixture.config["policy-options"]["policy-statement"]
	p.name == "PIM_NBR_POL"
}

test_pim_neighbor_policy_with_accept_passes if _status(green_fixture) == "Not_a_Finding"

test_pim_neighbor_policy_without_an_action_is_open if {
	every patch in [
		[{"op": "remove", "path": sprintf("/config/policy-options/policy-statement/%d/then", [_at])}],
		[{"op": "replace", "path": sprintf("/config/policy-options/policy-statement/%d/then", [_at]), "value": {}}],
		[{"op": "replace", "path": sprintf("/config/policy-options/policy-statement/%d/then", [_at]), "value": {"reject": [null]}}],
	] {
		_status(json.patch(green_fixture, patch)) == "Open"
	}
}
