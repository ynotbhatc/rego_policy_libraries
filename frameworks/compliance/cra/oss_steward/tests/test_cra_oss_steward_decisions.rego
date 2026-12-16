package cra.oss_steward_test

import rego.v1

# decisions 2026-10-19: undeclared Art. 3(14) threshold facts are "applicability not determined".

m := data.cra.oss_steward

test_steward_empty_input_is_not_compliant if {
	not m.compliant with input as {}
	count([x | some x in m.violation with input as {}; contains(x, "applicability not determined")]) == 1
}

test_steward_one_declared_false_element_is_not_a_steward if {
	m.compliant with input as {"oss_steward": {"is_legal_person": false}}
}

test_steward_partially_declared_true_elements_are_undetermined if {
	i := {"oss_steward": {"is_legal_person": true, "not_manufacturer_of_product": true}}
	not m.compliant with input as i
	some x in m.violation with input as i
	contains(x, "ensures_product_viability")
}

test_steward_all_declared_and_met_still_requires_art24_policy if {
	i := {"oss_steward": {
		"is_legal_person": true, "not_manufacturer_of_product": true, "provides_systematic_sustained_support": true,
		"ensures_product_viability": true, "oss_product_intended_for_commercial_activities": true,
		"involved_in_development": false, "provides_development_infrastructure": false,
	}}
	not m.compliant with input as i
	count([x | some x in m.violation with input as i; contains(x, "applicability not determined")]) == 0
}

# Review 2026-12-16 (defect 12): on an empty document the good-practice check is not switched on, and
# `good_practice_met` said true. It is false until the Art. 3(14) classification is determined.
test_oss_steward_good_practice_is_not_met_when_nothing_was_assessed if {
	every doc in [{}, {"oss_steward": {}}, {"oss_steward": {"is_legal_person": true}}, {"oss_steward": {"is_legal_person": "false"}}, {"oss_steward": null}] {
		r := data.cra.oss_steward.compliance_report with input as doc
		r.good_practice_count == 0
		r.good_practice_met == false
	}
	not_a_steward := data.cra.oss_steward.compliance_report with input as {"oss_steward": {"is_legal_person": false}}
	not_a_steward.good_practice_met == true
	not_a_steward.compliant == true
}
