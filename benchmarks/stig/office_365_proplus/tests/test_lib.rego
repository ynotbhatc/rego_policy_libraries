# The registry helper every Office 365 ProPlus STIG rule reads through: input with no `registry` key is missing
# evidence, a wrong value is a failed check.
package stig.office_365_proplus.lib_test

import data.stig.office_365_proplus.lib
import data.stig.office_365_proplus.main
import data.stig.office_365_proplus.rules_co
import rego.v1

_key := `HKLM\SOFTWARE\Policies\Example`

test_input_without_registry_is_missing_evidence if {
	lib.missing_hklm([_key]) == ["registry"] with input as {}
	lib.missing_hklm([_key]) == ["registry"] with input as {"attest": {}}
	rules_co.detail_o365_co_000027 == "O365-CO-000027: evidence missing — registry not collected" with input as {}
	rules_co.status_o365_co_000027 == "Open" with input as {}
}

test_wrong_registry_value_is_a_failed_check if {
	facts := {"registry": {`HKLM\software\microsoft\office\common\com compatibility`: {"exists": true, "values": {"COMMENT": "other"}}}}
	rules_co.status_o365_co_000027 == "Open" with input as facts
	startswith(rules_co.detail_o365_co_000027, "O365-CO-000027: check failed") with input as facts
}

test_without_registry_the_control_result_is_evidence_missing if {
	r := main.compliance_report with input as {"attest": {"x": true}}
	some c in r.control_results
	c.id == "O365-CO-000027"
	c.status == "evidence_missing"
}
