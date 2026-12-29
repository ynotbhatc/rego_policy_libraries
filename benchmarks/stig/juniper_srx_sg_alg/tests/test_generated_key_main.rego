# Written by tools/stig_generators/main_tests.py; edit there, not here.
# Entry point stig_juniper_srx_sg_alg.main: empty input, the platform's green fixture, and that fixture with one fact removed.
package stig_juniper_srx_sg_alg.main_test

import data.stig.juniper_srx_sg_alg_test as fx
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
	r := data.stig_juniper_srx_sg_alg.main.compliance_report with input as {}
	r.compliant == false
	r.facts_supplied == false
	r.framework_key == "stig_juniper_srx_sg_alg"
	r.total_controls == 24
	r.failed_controls == 24
	count(r.violations) > 0
	some v in r.violations
	contains(json.marshal(v), "FAIL-CLOSED")
}

test_generated_key_main_green_fixture if {
	r := data.stig_juniper_srx_sg_alg.main.compliance_report with input as fx.green_fixture
	r.compliant == true
	r.facts_supplied == true
	r.total_controls == 24
	_open(r) == set()
	count(r.violations) == 0
}

test_generated_key_main_removed_fact_opens_named_rules if {
	r := data.stig_juniper_srx_sg_alg.main.compliance_report with input as json.remove(fx.green_fixture, ["/attest/authoritative_threat_alerts_configured"])
	r.compliant == false
	_open(r) == {"JUSX-AG-000147"}
	_named(r, _open(r))
}
