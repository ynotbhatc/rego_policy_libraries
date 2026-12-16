package supply_chain.slsa_no_input_test

import rego.v1

import data.supply_chain.slsa_governance as slsa

# OPA queried with no input document at all (not {}): the governance report is defined and not compliant, exactly
# as on {} (issue #301). A test without `with input` evaluates with no input document.
test_compliance_report_defined_without_input_document if {
	e := slsa.compliance_report with input as {}
	slsa.compliance_report == e
	slsa.compliance_report.compliant == false
	slsa.compliance_report.controls_checked == {"provenance": false, "signing": false, "sbom": false, "dependencies": false, "licenses": false}
}
