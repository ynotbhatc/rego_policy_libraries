package dora.rts_applicability_validation_test

import rego.v1

# Validation 2026-12-25: RTS 2025/1190 binds only entities identified for TLPT (DORA Art.26(8), RTS Art.9(1));
# RTS 2025/532 only where ICT services supporting critical or important functions are subcontracted.

test_tlpt_not_designated_is_not_applicable if {
	r := data.dora.rts_tlpt.compliance_report with input as {"resilience_testing": {"tlpt": {"designated": false}}}
	r.compliant == true
	r.violation_count == 0
	r.not_applicable_controls == 31
	r.passed_controls == 0
}

test_tlpt_designation_absent_keeps_every_row if {
	r := data.dora.rts_tlpt.compliance_report with input as {}
	r.violation_count == 31
	r.not_applicable_controls == 0
}

test_tlpt_designation_as_string_keeps_every_row if {
	r := data.dora.rts_tlpt.compliance_report with input as {"resilience_testing": {"tlpt": {"designated": "false"}}}
	r.violation_count == 31
}

test_subcontracting_not_used_is_not_applicable if {
	r := data.dora.rts_subcontracting.compliance_report with input as {"third_party_risk": {"subcontracting": {"cif_services_subcontracted": false}}}
	r.compliant == true
	r.not_applicable_controls == 30
}

test_subcontracting_used_keeps_every_row if {
	r := data.dora.rts_subcontracting.compliance_report with input as {"third_party_risk": {"subcontracting": {"cif_services_subcontracted": true}}}
	r.violation_count == 30
}

test_main_counts_rts_rows_not_applicable if {
	r := data.dora.main.compliance_report with input as {"resilience_testing": {"tlpt": {"designated": false}}, "third_party_risk": {"subcontracting": {"cif_services_subcontracted": false}}}
	r.not_applicable_controls >= 62
	not_designated := data.dora.main.violations with input as {"resilience_testing": {"tlpt": {"designated": false}}}
	every v in not_designated {
		not startswith(v, "DORA Art.26:")
	}
	empty := data.dora.main.violations with input as {}
	some w in empty
	startswith(w, "DORA Art.26:")
	(r.passed_controls + r.failed_controls) + r.not_applicable_controls == r.total_controls
}
