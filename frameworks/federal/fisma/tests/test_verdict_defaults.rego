package fisma.verdict_defaults_test

import rego.v1

# Two verdict rules had no default and were undefined on empty input (audit 2026-12-14 follow-up): a consumer that
# reads them got nothing where "not ready" and "not compliant" was meant. The reports that embed them stay defined.

test_continuous_monitoring_ready_is_false_not_undefined if {
	data.fisma.ato.continuous_monitoring_ready == false with input as {}
	data.fisma.ato.ato_ready == false with input as {}
	data.fisma.ato.ato_decision_recommendation == "DENY" with input as {}
	is_object(data.fisma.ato.ato_assessment) with input as {}
}

test_regulatory_reporting_compliant_is_false_not_undefined if {
	data.fisma.continuous_monitoring.regulatory_reporting_compliant == false with input as {}
	data.fisma.continuous_monitoring.continuous_monitoring_compliant == false with input as {}
	is_object(data.fisma.continuous_monitoring.continuous_monitoring_assessment) with input as {}
}

test_fisma_main_report_defined_and_not_compliant_on_empty_input if {
	r := data.fisma.main.compliance_report with input as {}
	r.compliant == false
}
