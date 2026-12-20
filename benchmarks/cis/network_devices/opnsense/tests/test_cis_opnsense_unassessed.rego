# No control counts as passed without evidence (CIS OPNsense v1.0.0): a firewall rule whose action was not collected
# cannot be judged by the allow and deny rule controls.

package cis_opnsense.unassessed_test

import rego.v1

_null_rule := {"filter": {"rule": []}, "OPNsense": {"Firewall": {"Filter": {"rules": {"rule": [{"action": null, "enabled": null}]}}}}}

test_rule_without_action_fails_the_rule_controls if {
	failing := data.cis_opnsense.failing_controls with input as _null_rule
	every id in ["4.1.2", "4.1.3", "6.1", "6.2"] {
		id in failing
	}
}

test_no_input_passes_nothing if {
	data.cis_opnsense.main.compliance_report.passed_controls == 0 with input as {}
}
