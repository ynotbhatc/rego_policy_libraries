package cra.essential_requirements_test

import rego.v1

# Generated smoke test for frameworks/compliance/cra/essential_requirements/cra_essential_requirements.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_cra_essential_requirements_loads_on_empty_input if {
	m := data.cra.essential_requirements with input as {}
	is_object(m)
}

test_cra_essential_requirements_report_wellformed_on_empty_input if {
	report := data.cra.essential_requirements.compliance_report with input as {}
	is_object(report)
	count(report) > 0
}

test_cra_essential_requirements_fail_closed_on_empty_input if {
	report := data.cra.essential_requirements.compliance_report with input as {}
	not object.get(report, "compliant", false) == true
}

# Review 2026-12-16 (defect 11): the report said 21 controls for 20 checks. Every check of this module reads one
# yes/no fact with no condition, so an empty document raises each of them once.
test_cra_essential_requirements_counts_the_checks_it_holds if {
	r := data.cra.essential_requirements.compliance_report with input as {}
	r.violation_count == 20
	r.controls_evaluated == 20
}

test_cra_essential_requirements_one_gap_is_one_finding if {
	facts := {
		"security_by_design": {"threat_modeled": true, "documented_assessment": true},
		"default_config": {"secure_out_of_box": true, "allows_reset_to_secure_defaults": true},
		"vulnerability_protection": {"security_updates_distinct": true, "automatic_updates_default": true},
		"access_protection": {"authentication_state_of_the_art": true, "identity_access_management": true},
		"confidentiality": {"data_at_rest_encrypted": true, "data_in_transit_encrypted": true},
		"integrity": {"code_signing_enforced": true, "tamper_detection": true},
		"data_minimization": {"only_necessary_data_processed": true},
		"availability": {"dos_protection": true, "essential_functions_preserved": true},
		"attack_surface": {"external_interfaces_minimized": true},
		"exploitation_mitigation": {"techniques_implemented": true},
		"logging": {"security_events_recorded": true, "user_can_opt_out": true},
		"data_deletion": {"secure_erase_available": true},
	}
	ok := data.cra.essential_requirements.compliance_report with input as {"essential_requirements": facts}
	ok.compliant == true
	count([1 | some _, section in facts; some _, _ in section]) == ok.controls_evaluated
	gap := json.patch(facts, [{"op": "replace", "path": "/logging/user_can_opt_out", "value": false}])
	bad := data.cra.essential_requirements.compliance_report with input as {"essential_requirements": gap}
	bad.compliant == false
	bad.violation_count == 1
}
