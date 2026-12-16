package soc2.infrastructure.storage_test

import rego.v1

# Generated smoke test for frameworks/management/soc2/infrastructure/storage/storage_infrastructure.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_storage_infrastructure_loads_on_empty_input if {
	m := data.soc2.infrastructure.storage with input as {}
	is_object(m)
}

test_storage_infrastructure_fail_closed_on_empty_input if {
	data.soc2.infrastructure.storage.cloud_storage_compliant == false with input as {}
	data.soc2.infrastructure.storage.container_storage_compliant == false with input as {}
	data.soc2.infrastructure.storage.overall_storage_infrastructure_compliant == false with input as {}
	data.soc2.infrastructure.storage.storage_access_compliant == false with input as {}
	data.soc2.infrastructure.storage.storage_architecture_compliant == false with input as {}
	data.soc2.infrastructure.storage.storage_backup_compliant == false with input as {}
	data.soc2.infrastructure.storage.storage_disaster_recovery_ready == false with input as {}
	data.soc2.infrastructure.storage.storage_encryption_compliant == false with input as {}
	data.soc2.infrastructure.storage.storage_governance_compliant == false with input as {}
	data.soc2.infrastructure.storage.storage_lifecycle_compliant == false with input as {}
	data.soc2.infrastructure.storage.storage_monitoring_compliant == false with input as {}
	data.soc2.infrastructure.storage.storage_resilience_compliant == false with input as {}
}

test_storage_infrastructure_violations_on_empty_input if {
	count(data.soc2.infrastructure.storage.storage_infrastructure_findings) > 0 with input as {}
}
