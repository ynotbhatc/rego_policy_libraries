package cicd.pipeline_test

import rego.v1

# Generated smoke test for enforcement/cicd/cicd_pipeline.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_cicd_pipeline_loads_on_empty_input if {
	m := data.cicd.pipeline with input as {}
	is_object(m)
}

test_cicd_pipeline_report_wellformed_on_empty_input if {
	report := data.cicd.pipeline.compliance_report with input as {}
	is_object(report)
	count(report) > 0
}

test_cicd_pipeline_fail_closed_on_empty_input if {
	data.cicd.pipeline.compliance_report.compliant == false with input as {}
	data.cicd.pipeline.compliant == false with input as {}
}

test_cicd_pipeline_violations_on_empty_input if {
	count(data.cicd.pipeline.violations) > 0 with input as {}
}
