package ai_governance.classification_test

import rego.v1

# Generated smoke test for governance/ai/action_classification.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_action_classification_loads_on_empty_input if {
	m := data.ai_governance.classification with input as {}
	is_object(m)
}

# A classifier, not a verdict: authorization reads the risk level. Nothing stated is judged as the strictest one.
test_an_unstated_action_is_critical if {
	r := data.ai_governance.classification.classification_report with input as {}
	r.action_stated == false
	r.risk_level == "critical"
	r.requires_approval == true
	r.requires_multi_approval == true
}

test_a_known_action_is_classified_by_its_name if {
	read := data.ai_governance.classification.classification_report with input as {"action": "view_inventory"}
	read.risk_level == "read_only"
	read.requires_approval == false
	jewel := data.ai_governance.classification.classification_report with input as {"action": "Disable_Control"}
	jewel.risk_level == "critical"
	jewel.jewel_class == "business_rules"
	jewel.requires_multi_approval == true
}
