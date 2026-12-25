package report_counts_g_test

import rego.v1

# Batch G: passed_controls / failed_controls / total_controls (and not applicable) on the main reports of
# nist.sp800_53 (+ the nist_800_53 bridge), eu_ai_act, iso27701, pci_dss, soc2, tisax and scuba_m365.
# Each framework: partly failing input gives three numbers that add up, the passing fixture gives failed 0
# and passed == total (minus not applicable), empty input gives passed 0 and failed == total (minus n/a).

_sums(r) if r.passed_controls + r.failed_controls == r.total_controls

# ── nist.sp800_53 and the nist_800_53 bridge ────────────────────────────────

_nist_pass := data.nist.sp800_53.main_test.fully_compliant_input

test_nist_pass if {
	r := data.nist.sp800_53.main.compliance_report with input as _nist_pass
	r.failed_controls == 0
	r.passed_controls == r.total_controls
	r.total_controls == 546
	b := data.nist_800_53.main.compliance_report with input as _nist_pass
	b.failed_controls == 0
	b.passed_controls == 546
}

test_nist_empty if {
	r := data.nist.sp800_53.main.compliance_report with input as {}
	r.passed_controls == 0
	r.failed_controls == r.total_controls
	r.compliant == false
	b := data.nist_800_53.main.compliance_report with input as {}
	b.passed_controls == 0
	b.failed_controls == 546
	b.compliant == false
}

test_nist_partial if {
	inp := object.union(_nist_pass, {"sc_controls": object.union(_nist_pass.sc_controls, {"secure_dns": {"authoritative_signed": false, "resolver_validates": false}})})
	r := data.nist.sp800_53.main.compliance_report with input as inp
	r.failed_controls == 2
	r.passed_controls == 544
	_sums(r)
	r.compliant == false
	b := data.nist_800_53.main.compliance_report with input as inp
	b.passed_controls == 544
	b.failed_controls == 2
}

# One section removed from the passing input: every control that reads it stops being a pass.
test_nist_section_removed_drops_passed_by_all_its_controls if {
	inp := json.remove(_nist_pass, ["/sc_controls"])
	r := data.nist.sp800_53.main.compliance_report with input as inp
	r.failed_controls > 2
	r.passed_controls == r.total_controls - r.failed_controls
}

# ── eu_ai_act ───────────────────────────────────────────────────────────────

test_eu_pass_minimal if {
	r := data.eu_ai_act.main.compliance_report with input as data.eu_ai_act.main_test.clean_minimal
	r.compliant == true
	r.total_controls == 5
	r.failed_controls == 0
	r.passed_controls == 1
	r.not_applicable_controls == 4
}

test_eu_empty if {
	r := data.eu_ai_act.main.compliance_report with input as {}
	r.passed_controls == 0

	# no tier stated: nothing is shown to be out of scope
	r.failed_controls == 5
	r.not_applicable_controls == 0
	(r.passed_controls + r.failed_controls) + r.not_applicable_controls == r.total_controls
	r.compliant == false
}

# Facts but no classification: the gate is shut, the prohibited module is not counted as passed.
test_eu_unclassified_is_failed_not_passed if {
	inp := {"eu_ai_act": object.remove(data.eu_ai_act.main_test.clean_minimal.eu_ai_act, ["system_classification"])}
	r := data.eu_ai_act.main.compliance_report with input as inp
	r.compliant == false
	r.passed_controls == 0
	r.failed_controls >= 1
}

test_eu_partial if {
	inp := json.patch(data.eu_ai_act.main_test.clean_minimal, [{"op": "replace", "path": "/eu_ai_act/prohibited/csam/can_generate_csam", "value": true}])
	r := data.eu_ai_act.main.compliance_report with input as inp
	r.compliant == false
	r.failed_controls == 1
	r.passed_controls == 0
	(r.passed_controls + r.failed_controls) + r.not_applicable_controls == r.total_controls
}

# ── iso27701 ────────────────────────────────────────────────────────────────

test_iso27701_pass if {
	r := data.iso27701.main.compliance_report with input as data.iso27701.main_test._good
	r.compliant == true
	r.failed_controls == 0
	r.passed_controls == r.total_controls
	r.total_controls > 0
}

test_iso27701_empty if {
	r := data.iso27701.main.compliance_report with input as {}
	r.passed_controls == 0
	r.failed_controls == r.total_controls
	r.compliant == false
}

test_iso27701_partial if {
	good := data.iso27701.main_test._good
	some id, _ in good.iso27701.attestations
	inp := json.remove(good, [concat("/", ["", "iso27701", "attestations", id])])
	r := data.iso27701.main.compliance_report with input as inp
	r.compliant == false
	r.failed_controls == 1
	r.passed_controls == r.total_controls - 1
}

# ── tisax ───────────────────────────────────────────────────────────────────

test_tisax_pass if {
	r := data.tisax.main.compliance_report with input as data.tisax.main_test._good
	r.compliant == true
	r.failed_controls == 0
	r.passed_controls == r.total_controls
	r.total_controls > 0
}

test_tisax_empty if {
	r := data.tisax.main.compliance_report with input as {}
	r.passed_controls == 0
	r.failed_controls == r.total_controls
	r.compliant == false
}

test_tisax_partial if {
	good := data.tisax.main_test._good
	some id, _ in good.tisax.attestations
	inp := json.remove(good, [concat("/", ["", "tisax", "attestations", id])])
	r := data.tisax.main.compliance_report with input as inp
	r.compliant == false
	r.failed_controls == 1
	r.passed_controls == r.total_controls - 1
}

# ── soc2 ────────────────────────────────────────────────────────────────────

test_soc2_pass if {
	r := data.soc2.main.compliance_report with input as data.soc2.common_criteria_test.fixture
	r.compliant == true
	r.failed_controls == 0
	r.passed_controls == r.total_controls
	r.total_controls > 0
}

test_soc2_empty if {
	r := data.soc2.main.compliance_report with input as {}
	r.passed_controls == 0
	r.failed_controls == r.total_controls
	r.compliant == false
}

test_soc2_partial if {
	inp := json.patch(data.soc2.common_criteria_test.fixture, [{"op": "replace", "path": "/soc2/attestations/CC1.1/attested", "value": false}])
	r := data.soc2.main.compliance_report with input as inp
	r.compliant == false
	r.failed_controls == 1
	r.passed_controls == r.total_controls - 1
}

# ── pci_dss ─────────────────────────────────────────────────────────────────

test_pci_pass if {
	r := data.pci_dss.main.compliance_report with input as data.pci_dss_tests.main_evidence_test._all_pass
	r.compliant == true
	r.total_controls == 14
	r.failed_controls == 0
	r.passed_controls == 14
}

test_pci_empty if {
	r := data.pci_dss.main.compliance_report with input as {}
	r.passed_controls == 0
	r.failed_controls == r.total_controls
	r.total_controls == 14
	r.compliant == false
}

# A gap only in a gate (CDE scope) is a failed unit even though all twelve requirements pass.
test_pci_gate_only_gap_is_failed if {
	inp := json.remove(data.pci_dss_tests.main_evidence_test._all_pass, ["/pci/cde"])
	r := data.pci_dss.main.compliance_report with input as inp
	r.compliant == false
	r.failed_controls >= 1
	_sums(r)
}

test_pci_one_requirement_failed if {
	inp := object.union(data.pci_dss_tests.main_evidence_test._all_pass, {"pci": {"audit_logs": {"data": {"user_identification": false}}}})
	r := data.pci_dss.main.compliance_report with input as inp
	r.compliant == false
	r.failed_controls >= 1
	_sums(r)
	r.passed_controls == r.total_controls - r.failed_controls
}

# ── scuba_m365 ──────────────────────────────────────────────────────────────

test_scuba_pass if {
	r := data.scuba_m365.main.compliance_report with input as data.scuba_m365.main_test.compliant_input
	r.compliant == true
	r.failed_controls == 0
	r.passed_controls == r.total_controls
	r.total_controls == 109
}

test_scuba_empty if {
	r := data.scuba_m365.main.compliance_report with input as {}
	r.passed_controls == 0
	r.failed_controls == 109
	r.compliant == false
}

# One whole product removed: its policies are failed (evidence missing), not passed.
test_scuba_product_removed if {
	inp := json.remove(data.scuba_m365.main_test.compliant_input, ["/scuba/powerbi"])
	r := data.scuba_m365.main.compliance_report with input as inp
	r.compliant == false
	r.failed_controls == 8
	r.passed_controls == 101
	_sums(r)
}
