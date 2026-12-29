# The framework-key bridge cis_windows_2019.main (/v1/data/cis_windows_2019/main/compliance_report).
package cis_windows_2019.main_test

import rego.v1

import data.cis_windows_2019.main as bridge
import data.cis_windows_server_2019.main as master

_ms := data.cis_windows_server_2019_tests.fixtures_test.fixture_ms

_dc := data.cis_windows_server_2019_tests.fixtures_test.fixture_dc

_auto_logon_on := json.patch(_ms, [{
	"op": "replace",
	"path": ["registry", "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "AutoAdminLogon"],
	"value": "1",
}])

test_empty_input_is_not_compliant_and_says_why if {
	r := bridge.compliance_report with input as {}
	r.compliant == false
	r.facts_supplied == false
	r.framework_key == "cis_windows_2019"
	some v in r.violations
	is_object(v)
	v.control == "FAIL-CLOSED"
	r.violation_count == count(r.violations)
	not bridge.compliant with input as {}
}

test_compliant_member_server_passes_through_the_bridge if {
	r := bridge.compliance_report with input as _ms
	r.compliant == true
	r.facts_supplied == true
	r.violation_count == 0
	r.failed_controls == 0
	bridge.compliant with input as _ms
}

test_compliant_domain_controller_passes_through_the_bridge if {
	r := bridge.compliance_report with input as _dc
	r.compliant == true
	r.violation_count == 0
}

test_a_failed_recommendation_reaches_the_bridge if {
	upstream := master.compliance_report with input as _auto_logon_on
	r := bridge.compliance_report with input as _auto_logon_on
	r.compliant == false
	not bridge.compliant with input as _auto_logon_on
	count(upstream.violations) == 1
	{v | some v in r.violations} == {v | some v in upstream.violations}
	some v in r.violations
	startswith(v, "CIS 18.5.1:")
	r.violation_count == 1
}
