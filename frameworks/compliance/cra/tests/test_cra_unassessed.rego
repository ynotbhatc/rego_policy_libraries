# A check nobody could judge is not a passed check (scripts/check_bad_input_fails.py, unassessed-pass).
package cra.unassessed_test

import rego.v1

import data.cra.main

test_empty_and_null_documents_pass_nothing if {
	every doc in [{}, {"manufacturer": null, "importer": null, "distributor": null}] {
		r := main.compliance_report with input as doc
		r.passed_controls == 0
		r.failed_controls == r.total_controls
		r.compliant == false
	}
}

# one gate fact not stated: the checks it switches on are unassessed, not met
test_importer_gate_covers_every_check_it_switches_on if {
	r := data.cra.importer_obligations.compliance_report with input as {"importer": {"non_conformity_known": null}}
	r.controls_unassessed == 1
}

test_distributor_gates_cover_every_check_they_switch_on if {
	r := data.cra.distributor_obligations.compliance_report with input as {}
	r.controls_unassessed == 2
}

test_manufacturer_support_period_gate_covers_the_years_check if {
	r := data.cra.manufacturer_obligations.compliance_report with input as {"manufacturer": {"support_period": {"declared": null}}}
	r.controls_unassessed == 1
	r2 := data.cra.manufacturer_obligations.compliance_report with input as {"manufacturer": {"support_period": {"declared": true}}}
	r2.controls_unassessed == 0
}
