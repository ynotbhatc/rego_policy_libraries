package nerc_cip_entrypoint_test

# Every section package of this directory answers at compliance_report with the value of report,
# and is not compliant when no evidence is supplied.

import rego.v1

_input := {"collection_timestamp": "2026-01-01T00:00:00Z", "attest": {}}

test_nerc_cip_main_compliance_report_entrypoint if {
	r := data.nerc_cip_main.compliance_report with input as _input
	object.remove(r, ["compliant", "violations"]) == data.nerc_cip_main.report with input as _input
	empty := data.nerc_cip_main.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}
