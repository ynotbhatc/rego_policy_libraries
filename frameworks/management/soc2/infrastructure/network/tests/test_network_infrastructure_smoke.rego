package soc2.infrastructure.network_test

import rego.v1

# Generated smoke test for frameworks/management/soc2/infrastructure/network/network_infrastructure.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_network_infrastructure_loads_on_empty_input if {
	m := data.soc2.infrastructure.network with input as {}
	is_object(m)
}

test_network_infrastructure_fail_closed_on_empty_input if {
	data.soc2.infrastructure.network.cloud_network_compliant == false with input as {}
	data.soc2.infrastructure.network.firewall_controls_compliant == false with input as {}
	data.soc2.infrastructure.network.network_architecture_compliant == false with input as {}
	data.soc2.infrastructure.network.network_encryption_compliant == false with input as {}
	data.soc2.infrastructure.network.network_forensics_ready == false with input as {}
	data.soc2.infrastructure.network.network_monitoring_compliant == false with input as {}
	data.soc2.infrastructure.network.network_resilience_compliant == false with input as {}
	data.soc2.infrastructure.network.network_security_compliant == false with input as {}
	data.soc2.infrastructure.network.network_segmentation_compliant == false with input as {}
	data.soc2.infrastructure.network.openshift_network_compliant == false with input as {}
	data.soc2.infrastructure.network.overall_network_infrastructure_compliant == false with input as {}
	data.soc2.infrastructure.network.wireless_security_compliant == false with input as {}
}

test_network_infrastructure_violations_on_empty_input if {
	count(data.soc2.infrastructure.network.network_infrastructure_findings) > 0 with input as {}
}
