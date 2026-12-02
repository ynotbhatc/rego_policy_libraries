# No input document at all (issue #301, section scan of 2026-11-28).
#
# A query sent without an input document leaves `input` undefined, and object.get(input, ...) undefined with it.
# Five family reports (CM, PT, RA, SR, SI) then wrote no finding and reported compliant: true; eight more
# (CA, AU, IA, IR, MA, MP, PE, SA) and AC reported fewer findings than on {}. Each family now reads a defaulted
# input document, so no input reads exactly as the empty document: not compliant, the same findings.
# The tests below carry no `with input as`: the test runner evaluates them with no input document.
package nist.sp800_53.no_input_document_test

import rego.v1

test_ac_no_input_document_reads_as_empty_input if {
	r := data.nist.sp800_53.access_control.compliance_report
	r.compliant == false
	r.violation_count > 0
	empty := data.nist.sp800_53.access_control.compliance_report with input as {}
	r.violations == empty.violations
}

test_ca_no_input_document_reads_as_empty_input if {
	r := data.nist.sp800_53.assessment_authorization.compliance_report
	r.compliant == false
	r.violation_count > 0
	empty := data.nist.sp800_53.assessment_authorization.compliance_report with input as {}
	r.violations == empty.violations
}

test_au_no_input_document_reads_as_empty_input if {
	r := data.nist.sp800_53.audit_accountability.compliance_report
	r.compliant == false
	r.violation_count > 0
	empty := data.nist.sp800_53.audit_accountability.compliance_report with input as {}
	r.violations == empty.violations
}

test_cm_no_input_document_reads_as_empty_input if {
	r := data.nist.sp800_53.configuration_management.compliance_report
	r.compliant == false
	r.violation_count > 0
	empty := data.nist.sp800_53.configuration_management.compliance_report with input as {}
	r.violations == empty.violations
}

test_ia_no_input_document_reads_as_empty_input if {
	r := data.nist.sp800_53.identification_authentication.compliance_report
	r.compliant == false
	r.violation_count > 0
	empty := data.nist.sp800_53.identification_authentication.compliance_report with input as {}
	r.violations == empty.violations
}

test_ir_no_input_document_reads_as_empty_input if {
	r := data.nist.sp800_53.incident_response.compliance_report
	r.compliant == false
	r.violation_count > 0
	empty := data.nist.sp800_53.incident_response.compliance_report with input as {}
	r.violations == empty.violations
}

test_ma_no_input_document_reads_as_empty_input if {
	r := data.nist.sp800_53.maintenance.compliance_report
	r.compliant == false
	r.violation_count > 0
	empty := data.nist.sp800_53.maintenance.compliance_report with input as {}
	r.violations == empty.violations
}

test_mp_no_input_document_reads_as_empty_input if {
	r := data.nist.sp800_53.media_protection.compliance_report
	r.compliant == false
	r.violation_count > 0
	empty := data.nist.sp800_53.media_protection.compliance_report with input as {}
	r.violations == empty.violations
}

test_pe_no_input_document_reads_as_empty_input if {
	r := data.nist.sp800_53.physical_environmental.compliance_report
	r.compliant == false
	r.violation_count > 0
	empty := data.nist.sp800_53.physical_environmental.compliance_report with input as {}
	r.violations == empty.violations
}

test_pt_no_input_document_reads_as_empty_input if {
	r := data.nist.sp800_53.pii_processing_transparency.compliance_report
	r.compliant == false
	r.violation_count > 0
	empty := data.nist.sp800_53.pii_processing_transparency.compliance_report with input as {}
	r.violations == empty.violations
}

test_ra_no_input_document_reads_as_empty_input if {
	r := data.nist.sp800_53.risk_assessment.compliance_report
	r.compliant == false
	r.violation_count > 0
	empty := data.nist.sp800_53.risk_assessment.compliance_report with input as {}
	r.violations == empty.violations
}

test_sr_no_input_document_reads_as_empty_input if {
	r := data.nist.sp800_53.supply_chain_risk.compliance_report
	r.compliant == false
	r.violation_count > 0
	empty := data.nist.sp800_53.supply_chain_risk.compliance_report with input as {}
	r.violations == empty.violations
}

test_sc_no_input_document_reads_as_empty_input if {
	r := data.nist.sp800_53.system_communications.compliance_report
	r.compliant == false
	r.violation_count > 0
	empty := data.nist.sp800_53.system_communications.compliance_report with input as {}
	r.violations == empty.violations
}

test_si_no_input_document_reads_as_empty_input if {
	r := data.nist.sp800_53.system_information_integrity.compliance_report
	r.compliant == false
	r.violation_count > 0
	empty := data.nist.sp800_53.system_information_integrity.compliance_report with input as {}
	r.violations == empty.violations
}

test_sa_no_input_document_reads_as_empty_input if {
	r := data.nist.sp800_53.system_services_acquisition.compliance_report
	r.compliant == false
	r.violation_count > 0
	empty := data.nist.sp800_53.system_services_acquisition.compliance_report with input as {}
	r.violations == empty.violations
}
