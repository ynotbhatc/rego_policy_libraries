# Written by tools/stig_generators/main_tests.py; edit there, not here.
# Entry point stig_rhel8.main: empty input, the platform's green fixture, and that fixture with one fact removed.
package stig_rhel8.main_test

import data.stig.rhel_8.all_pass_test as fx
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
	r := data.stig_rhel8.main.compliance_report with input as {}
	r.compliant == false
	r.facts_supplied == false
	r.framework_key == "stig_rhel8"
	r.total_controls == 59
	r.failed_controls == 59
	count(r.violations) > 0
	some v in r.violations
	contains(json.marshal(v), "FAIL-CLOSED")
}

test_generated_key_main_green_fixture if {
	r := data.stig_rhel8.main.compliance_report with input as fx.all_pass_rhel8
	r.compliant == false
	r.facts_supplied == true
	r.total_controls == 59
	_open(r) == set()
	count(r.violations) == 0

	# assesses part of its STIG, so never compliant
	r.assessed_controls < r.standard_total
}

test_generated_key_main_removed_fact_opens_named_rules if {
	r := data.stig_rhel8.main.compliance_report with input as json.remove(fx.all_pass_rhel8, ["/aide_config"])
	r.compliant == false
	_open(r) == {"RHEL-08-010360"}
	_named(r, _open(r))
}
