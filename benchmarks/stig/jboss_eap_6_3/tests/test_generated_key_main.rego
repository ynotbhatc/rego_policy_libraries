# Written by tools/stig_generators/main_tests.py; edit there, not here.
# Entry point stig_jboss_eap_6_3.main: empty input, the platform's green fixture, and that fixture with one fact removed.
package stig_jboss_eap_6_3.main_test

import data.stig.jboss_eap_6_3_test as fx
import rego.v1

_open(r) := {x.rule | some x in r.rule_results; x.status == "Open"}

# every open rule is also reported as a violation of the entry point
_named(r, ids) if {
	every id in ids {
		some v in r.violations
		contains(json.marshal(v), id)
	}
}

test_generated_key_main_empty_input_fails_closed if {
	r := data.stig_jboss_eap_6_3.main.compliance_report with input as {}
	r.compliant == false
	r.facts_supplied == false
	r.framework_key == "stig_jboss_eap_6_3"
	r.total_controls == 67
	r.failed_controls == 67
	count(r.violations) > 0
	some v in r.violations
	contains(json.marshal(v), "FAIL-CLOSED")
}

test_generated_key_main_green_fixture if {
	r := data.stig_jboss_eap_6_3.main.compliance_report with input as fx.green_fixture
	r.compliant == true
	r.facts_supplied == true
	r.total_controls == 67
	_open(r) == set()
	count(r.violations) == 0
}

test_generated_key_main_removed_fact_opens_named_rules if {
	r := data.stig_jboss_eap_6_3.main.compliance_report with input as json.remove(fx.green_fixture, ["/attest/jboss_app_logs_identify_hosted_application"])
	r.compliant == false
	_open(r) == {"JBOS-AS-000120"}
	_named(r, _open(r))
}
