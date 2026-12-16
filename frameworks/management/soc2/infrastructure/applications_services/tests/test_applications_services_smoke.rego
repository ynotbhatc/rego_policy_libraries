package soc2.infrastructure.applications_services_test

import rego.v1

# Generated smoke test for frameworks/management/soc2/infrastructure/applications_services/applications_services.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_applications_services_loads_on_empty_input if {
	m := data.soc2.infrastructure.applications_services with input as {}
	is_object(m)
}

test_applications_services_fail_closed_on_empty_input if {
	data.soc2.infrastructure.applications_services.application_architecture_compliant == false with input as {}
	data.soc2.infrastructure.applications_services.application_data_protection_compliant == false with input as {}
	data.soc2.infrastructure.applications_services.application_governance_compliant == false with input as {}
	data.soc2.infrastructure.applications_services.application_monitoring_compliant == false with input as {}
	data.soc2.infrastructure.applications_services.application_resilience_compliant == false with input as {}
	data.soc2.infrastructure.applications_services.application_security_compliant == false with input as {}
	data.soc2.infrastructure.applications_services.cloud_native_compliant == false with input as {}
	data.soc2.infrastructure.applications_services.devops_security_compliant == false with input as {}
	data.soc2.infrastructure.applications_services.microservices_container_compliant == false with input as {}
	data.soc2.infrastructure.applications_services.overall_applications_services_compliant == false with input as {}
	data.soc2.infrastructure.applications_services.third_party_security_compliant == false with input as {}
}

test_applications_services_violations_on_empty_input if {
	count(data.soc2.infrastructure.applications_services.applications_services_findings) > 0 with input as {}
}
