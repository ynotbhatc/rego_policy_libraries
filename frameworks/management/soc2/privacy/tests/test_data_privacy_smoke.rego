package soc2.privacy.data_privacy_test

import rego.v1

# Generated smoke test for frameworks/management/soc2/privacy/data_privacy.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_data_privacy_loads_on_empty_input if {
	m := data.soc2.privacy.data_privacy with input as {}
	is_object(m)
}

test_data_privacy_fail_closed_on_empty_input if {
	data.soc2.privacy.data_privacy.international_privacy_compliant == false with input as {}
	data.soc2.privacy.data_privacy.openshift_privacy_compliant == false with input as {}
	data.soc2.privacy.data_privacy.overall_privacy_compliant == false with input as {}
	data.soc2.privacy.data_privacy.privacy_collection_compliant == false with input as {}
	data.soc2.privacy.data_privacy.privacy_disclosure_compliant == false with input as {}
	data.soc2.privacy.data_privacy.privacy_governance_compliant == false with input as {}
	data.soc2.privacy.data_privacy.privacy_operations_compliant == false with input as {}
	data.soc2.privacy.data_privacy.privacy_processing_compliant == false with input as {}
}

test_data_privacy_violations_on_empty_input if {
	count(data.soc2.privacy.data_privacy.privacy_findings) > 0 with input as {}
}
