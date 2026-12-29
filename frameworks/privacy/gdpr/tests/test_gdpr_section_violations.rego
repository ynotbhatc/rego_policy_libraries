# The `violations` of the four GDPR section reports: empty input names every unmet check, a passing input names
# none, and one failing fact names its check.
package gdpr.section_violations_test

import rego.v1

import data.gdpr.all_pass_test
import data.gdpr.compliance
import data.gdpr.controller_processor
import data.gdpr.cookies_tracking
import data.gdpr.data_transfers

_pass := all_pass_test.gdpr_all_pass

_ids(violations) := {v.control | some v in violations}

test_empty_input_compliance_has_violations if {
	r := compliance.compliance_report with input as {}
	not r.compliant
	count(r.violations) == 20
}

test_empty_input_controller_processor_has_violations if {
	r := controller_processor.compliance_report with input as {}
	not r.compliant
	count(r.violations) == 13
}

test_empty_input_cookies_tracking_has_violations if {
	r := cookies_tracking.compliance_report with input as {}
	not r.compliant
	count(r.violations) == 15
}

test_empty_input_data_transfers_has_violations if {
	r := data_transfers.compliance_report with input as {}
	not r.compliant
	"international_transfers" in _ids(r.violations)
}

test_passing_input_has_no_violations if {
	compliance.compliance_report.violations == [] with input as _pass
	controller_processor.compliance_report.violations == [] with input as _pass
	cookies_tracking.compliance_report.violations == [] with input as _pass
	data_transfers.compliance_report.violations == [] with input as _pass
}

test_no_transfers_has_no_violations if {
	facts := {"gdpr": {"international_transfers": {"occur": false}}}
	data_transfers.compliance_report.violations == [] with input as facts
}

test_one_failing_check_compliance if {
	facts := object.union(_pass, {"gdpr": {"dpia": {"results": {"documented": false}}}})
	r := compliance.compliance_report with input as facts
	_ids(r.violations) == {"dpia_process"}
	r.violations[0].article == "Art. 35"
}

test_one_failing_check_controller_processor if {
	facts := object.union(_pass, {"gdpr": {"supervisory_authority": {"cooperation": {"policy": false}}}})
	r := controller_processor.compliance_report with input as facts
	_ids(r.violations) == {"supervisory_authority_cooperation"}
}

test_one_failing_check_cookies_tracking if {
	facts := object.union(_pass, {"cookies": {"notice": {"available": false}}})
	r := cookies_tracking.compliance_report with input as facts
	_ids(r.violations) == {"cookie_notice"}
}

test_malformed_parameter_block_is_a_violation if {
	facts := object.union(_pass, {"cookies": {"org_defined": "24"}})
	r := cookies_tracking.compliance_report with input as facts
	_ids(r.violations) == {"organization_parameters"}
}

test_one_failing_check_data_transfers if {
	facts := object.union(_pass, {"gdpr": {"transfers": {"inventory": {"maintained": false}}}})
	r := data_transfers.compliance_report with input as facts
	_ids(r.violations) == {"transfer_inventory"}
}

test_unstated_fact_violation_takes_the_finding_article if {
	r := compliance.compliance_report with input as {}
	some v in r.violations
	v.control == "dpo_requirements"
	v.article == "Art. 37"
	contains(v.title, "Art. 37")
}
