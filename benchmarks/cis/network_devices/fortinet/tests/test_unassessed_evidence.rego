package cis_fortinet_fortigate_bad_input_test_unassessed_evidence_test

import data.cis_fortinet_fortigate_bad_input_test.green as fixture
import rego.v1

# No control counts as passed without evidence (scripts/check_bad_input_fails.py, unassessed-pass).
# _all_null is the passing fixture with every leaf set to null: every scalar, and every list or object that holds nothing.

_ptr(p) := concat("/", array.concat([""], [replace(replace(sprintf("%v", [k]), "~", "~0"), "/", "~1") | some k in p]))

_all_null(doc) := json.patch(doc, [{"op": "replace", "path": _ptr(p), "value": null} |
	walk(doc, [p, v])
	count(p) > 0
	_is_leaf(v)
])

_is_leaf(v) if {
	not is_object(v)
	not is_array(v)
}

_is_leaf(v) if {
	is_object(v)
	count(v) == 0
}

_is_leaf(v) if {
	is_array(v)
	count(v) == 0
}

test_all_null_facts_report_counts_no_unassessed_control_as_passed if {
	r := data.cis_fortinet_fortigate.compliance_report with input as _all_null(fixture)
	r.compliant == false
	r.failed_controls >= 1
	r.passed_controls == 0
}

# FortiOS leaves default values out of `show`: a policy without action is a deny policy, and a local-in policy id sent
# as text is still a policy; neither is evidence that was not collected
test_policy_without_action_and_text_policy_id_are_readable if {
	pols := [object.remove(p, ["action"]) | some p in fixture.fortigate_config.firewall.policy]
	lip := [object.union(p, {"policyid": "7"}) | some p in fixture.fortigate_config.firewall.local_in_policy]
	inp := json.patch(fixture, [
		{"op": "replace", "path": "/fortigate_config/firewall/policy", "value": pols},
		{"op": "replace", "path": "/fortigate_config/firewall/local_in_policy", "value": lip},
	])
	r := data.cis_fortinet_fortigate.compliance_report with input as inp
	every v in r.violations {
		not contains(v, "firewall.policy not collected")
		not contains(v, "local_in_policy not collected")
	}
}

test_policy_with_a_null_action_is_not_readable if {
	pols := [object.union(p, {"action": null}) | some p in fixture.fortigate_config.firewall.policy]
	inp := json.patch(fixture, [{"op": "replace", "path": "/fortigate_config/firewall/policy", "value": pols}])
	r := data.cis_fortinet_fortigate.compliance_report with input as inp
	some v in r.violations
	contains(v, "firewall.policy not collected")
}
