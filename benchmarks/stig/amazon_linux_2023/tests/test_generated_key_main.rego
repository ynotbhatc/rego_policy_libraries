# Written by tools/stig_generators/main_tests.py; edit there, not here.
# Entry point stig_amazon_linux_2023.main: empty input, the platform's green fixture, and that fixture with one fact removed.
package stig_amazon_linux_2023.main_test

import data.stig.amazon_linux_2023_test as fx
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
	r := data.stig_amazon_linux_2023.main.compliance_report with input as {}
	r.compliant == false
	r.facts_supplied == false
	r.framework_key == "stig_amazon_linux_2023"
	r.total_controls == 23
	r.failed_controls == 23
	count(r.violations) > 0
	some v in r.violations
	contains(json.marshal(v), "FAIL-CLOSED")
}

test_generated_key_main_green_fixture if {
	r := data.stig_amazon_linux_2023.main.compliance_report with input as fx.green_fixture
	r.compliant == false
	r.facts_supplied == true
	r.total_controls == 23
	_open(r) == set()
	count(r.violations) == 0

	# assesses part of its STIG, so never compliant
	r.assessed_controls < r.standard_total
}

test_generated_key_main_removed_fact_opens_named_rules if {
	r := data.stig_amazon_linux_2023.main.compliance_report with input as json.remove(fx.green_fixture, ["/crypto_policy/openssh_client_ciphers"])
	r.compliant == false
	_open(r) == {"AZLX-23-001206"}
	_named(r, _open(r))
}
