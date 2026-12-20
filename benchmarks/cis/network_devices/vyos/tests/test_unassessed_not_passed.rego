package cis_vyos.unassessed_test

import rego.v1

# A control nobody could assess is not a passed control (scripts/check_bad_input_fails.py, unassessed-pass).
test_empty_and_null_sections_pass_nothing if {
	every inp in [{}, {"service": null, "system": null, "firewall": null, "interfaces": null}] {
		r := data.cis_vyos.main.compliance_report with input as inp
		r.passed_controls == 0
		r.failed_controls == r.total_controls
		r.compliant == false
	}
}

test_ssh_settings_fail_when_service_tree_is_missing if {
	v := data.cis_vyos.main.compliance_report.violations with input as {"system": {}}
	every id in ["1.1.2", "1.1.3", "1.1.4", "1.1.5"] {
		some m in v
		startswith(m, concat(" ", [id, "evidence missing"]))
	}
}

test_firewall_settings_fail_when_no_ruleset_is_defined if {
	v := data.cis_vyos.main.compliance_report.violations with input as {"service": {}}
	every id in ["3.1.2", "3.1.3", "3.1.4", "3.1.5"] {
		some m in v
		startswith(m, id)
	}
}

# SSH that cannot be judged fails the four SSH settings, whatever the reason: no ssh node, "yes", true, null.
test_ssh_settings_fail_whenever_ssh_could_not_be_judged if {
	every doc in [{"service": {"ssh": "yes"}}, {"service": {"ssh": true}}, {"service": {"ssh": null}}, {"service": {}}] {
		v := data.cis_vyos.main.compliance_report.violations with input as doc
		every id in ["1.1.2", "1.1.3", "1.1.4", "1.1.5"] {
			some m in v
			startswith(m, id)
		}
	}
}

test_null_is_not_a_set_valueless_node if {
	v := data.cis_vyos.main.compliance_report.violations with input as {"service": {"ssh": {"disable-password-authentication": null}}}
	some m in v
	startswith(m, "1.1.3 evidence invalid")
}
