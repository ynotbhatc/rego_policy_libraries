package soc2.infrastructure.security_test

import rego.v1

# Generated smoke test for frameworks/management/soc2/infrastructure/security/security_infrastructure.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_security_infrastructure_loads_on_empty_input if {
	m := data.soc2.infrastructure.security with input as {}
	is_object(m)
}

test_security_infrastructure_fail_closed_on_empty_input if {
	data.soc2.infrastructure.security.cloud_security_compliant == false with input as {}
	data.soc2.infrastructure.security.data_security_compliant == false with input as {}
	data.soc2.infrastructure.security.endpoint_security_compliant == false with input as {}
	data.soc2.infrastructure.security.identity_access_compliant == false with input as {}
	data.soc2.infrastructure.security.network_security_compliant == false with input as {}
	data.soc2.infrastructure.security.overall_security_infrastructure_compliant == false with input as {}
	data.soc2.infrastructure.security.security_governance_compliant == false with input as {}
	data.soc2.infrastructure.security.security_monitoring_compliant == false with input as {}
	data.soc2.infrastructure.security.security_operations_compliant == false with input as {}
	data.soc2.infrastructure.security.security_training_compliant == false with input as {}
	data.soc2.infrastructure.security.vulnerability_management_compliant == false with input as {}
}

test_security_infrastructure_violations_on_empty_input if {
	count(data.soc2.infrastructure.security.security_infrastructure_findings) > 0 with input as {}
}
