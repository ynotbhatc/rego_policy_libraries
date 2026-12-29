package digital_sovereignty_entrypoint_test

# Every section package of this directory answers at compliance_report with the value of report,
# and is not compliant when no evidence is supplied.

import rego.v1

_input := {"collection_timestamp": "2026-01-01T00:00:00Z", "attest": {}}

test_digital_sovereignty_ai_sovereignty_compliance_report_entrypoint if {
	r := data.digital_sovereignty.ai_sovereignty.compliance_report with input as _input
	r == data.digital_sovereignty.ai_sovereignty.report with input as _input
	empty := data.digital_sovereignty.ai_sovereignty.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_digital_sovereignty_breach_notification_sovereignty_compliance_report_entrypoint if {
	r := data.digital_sovereignty.breach_notification_sovereignty.compliance_report with input as _input
	r == data.digital_sovereignty.breach_notification_sovereignty.report with input as _input
	empty := data.digital_sovereignty.breach_notification_sovereignty.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_digital_sovereignty_cryptographic_sovereignty_compliance_report_entrypoint if {
	r := data.digital_sovereignty.cryptographic_sovereignty.compliance_report with input as _input
	r == data.digital_sovereignty.cryptographic_sovereignty.report with input as _input
	empty := data.digital_sovereignty.cryptographic_sovereignty.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_digital_sovereignty_cyber_resilience_sovereignty_compliance_report_entrypoint if {
	r := data.digital_sovereignty.cyber_resilience_sovereignty.compliance_report with input as _input
	r == data.digital_sovereignty.cyber_resilience_sovereignty.report with input as _input
	empty := data.digital_sovereignty.cyber_resilience_sovereignty.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_digital_sovereignty_data_residency_compliance_report_entrypoint if {
	r := data.digital_sovereignty.data_residency.compliance_report with input as _input
	r == data.digital_sovereignty.data_residency.report with input as _input
	empty := data.digital_sovereignty.data_residency.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_digital_sovereignty_dora_sovereignty_compliance_report_entrypoint if {
	r := data.digital_sovereignty.dora_sovereignty.compliance_report with input as _input
	r == data.digital_sovereignty.dora_sovereignty.report with input as _input
	empty := data.digital_sovereignty.dora_sovereignty.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_digital_sovereignty_geopolitical_sovereignty_compliance_report_entrypoint if {
	r := data.digital_sovereignty.geopolitical_sovereignty.compliance_report with input as _input
	r == data.digital_sovereignty.geopolitical_sovereignty.report with input as _input
	empty := data.digital_sovereignty.geopolitical_sovereignty.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_digital_sovereignty_infrastructure_sovereignty_compliance_report_entrypoint if {
	r := data.digital_sovereignty.infrastructure_sovereignty.compliance_report with input as _input
	r == data.digital_sovereignty.infrastructure_sovereignty.report with input as _input
	empty := data.digital_sovereignty.infrastructure_sovereignty.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_digital_sovereignty_network_sovereignty_compliance_report_entrypoint if {
	r := data.digital_sovereignty.network_sovereignty.compliance_report with input as _input
	r == data.digital_sovereignty.network_sovereignty.report with input as _input
	empty := data.digital_sovereignty.network_sovereignty.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_digital_sovereignty_operational_sovereignty_compliance_report_entrypoint if {
	r := data.digital_sovereignty.operational_sovereignty.compliance_report with input as _input
	r == data.digital_sovereignty.operational_sovereignty.report with input as _input
	empty := data.digital_sovereignty.operational_sovereignty.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_digital_sovereignty_software_sovereignty_compliance_report_entrypoint if {
	r := data.digital_sovereignty.software_sovereignty.compliance_report with input as _input
	r == data.digital_sovereignty.software_sovereignty.report with input as _input
	empty := data.digital_sovereignty.software_sovereignty.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}
