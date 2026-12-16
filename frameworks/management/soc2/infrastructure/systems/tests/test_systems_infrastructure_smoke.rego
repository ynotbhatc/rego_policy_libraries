package soc2.infrastructure.systems_test

import rego.v1

# Generated smoke test for frameworks/management/soc2/infrastructure/systems/systems_infrastructure.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_systems_infrastructure_loads_on_empty_input if {
	m := data.soc2.infrastructure.systems with input as {}
	is_object(m)
}

test_systems_infrastructure_fail_closed_on_empty_input if {
	data.soc2.infrastructure.systems.cloud_systems_compliant == false with input as {}
	data.soc2.infrastructure.systems.container_orchestration_compliant == false with input as {}
	data.soc2.infrastructure.systems.disaster_recovery_ready == false with input as {}
	data.soc2.infrastructure.systems.orchestration_security_compliant == false with input as {}
	data.soc2.infrastructure.systems.os_hardening_compliant == false with input as {}
	data.soc2.infrastructure.systems.overall_systems_infrastructure_compliant == false with input as {}
	data.soc2.infrastructure.systems.system_logging_compliant == false with input as {}
	data.soc2.infrastructure.systems.systems_architecture_compliant == false with input as {}
	data.soc2.infrastructure.systems.systems_management_compliant == false with input as {}
	data.soc2.infrastructure.systems.systems_monitoring_compliant == false with input as {}
	data.soc2.infrastructure.systems.systems_resilience_compliant == false with input as {}
	data.soc2.infrastructure.systems.systems_security_compliant == false with input as {}
}

test_systems_infrastructure_violations_on_empty_input if {
	count(data.soc2.infrastructure.systems.systems_infrastructure_findings) > 0 with input as {}
}
