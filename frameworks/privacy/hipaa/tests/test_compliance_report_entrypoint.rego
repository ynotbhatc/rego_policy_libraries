package hipaa_entrypoint_test

# Every section package of this directory answers at compliance_report with the value of report,
# and is not compliant when no evidence is supplied.

import rego.v1

_input := {"collection_timestamp": "2026-01-01T00:00:00Z", "attest": {}}

test_hipaa_hitech_compliance_report_entrypoint if {
	r := data.hipaa.hitech.compliance_report with input as _input
	r == data.hipaa.hitech.report with input as _input
	empty := data.hipaa.hitech.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_hipaa_privacy_rule_compliance_report_entrypoint if {
	r := data.hipaa.privacy_rule.compliance_report with input as _input
	r == data.hipaa.privacy_rule.report with input as _input
	empty := data.hipaa.privacy_rule.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_hipaa_security_rule_compliance_report_entrypoint if {
	r := data.hipaa.security_rule.compliance_report with input as _input
	r == data.hipaa.security_rule.report with input as _input
	empty := data.hipaa.security_rule.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}
