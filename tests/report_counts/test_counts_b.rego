# Control counts of the report contract for batch B: passed + failed (+ not applicable) = total, failed 0 when compliant,
# passed 0 and failed = total on empty input, a missing fact moves exactly one control from passed to failed.
package report_counts_b_test

import rego.v1

# ---- COPPA ----
test_coppa_counts if {
	good := data.coppa.main_test.compliant_input
	g := data.coppa.main.compliance_report with input as good
	g.compliant == true
	g.failed_controls == 0
	g.passed_controls == g.total_controls

	part := json.remove(good, ["coppa/notice/online_notice_posted", "coppa/security/written_program"])
	p := data.coppa.main.compliance_report with input as part
	p.compliant == false
	p.failed_controls == 2
	p.passed_controls == p.total_controls - 2

	e := data.coppa.main.compliance_report with input as {}
	e.compliant == false
	e.passed_controls == 0
	e.failed_controls == e.total_controls
}

# ---- FERPA ----
test_ferpa_counts if {
	good := data.ferpa.main_test.compliant_input
	g := data.ferpa.main.compliance_report with input as good
	g.compliant == true
	g.failed_controls == 0
	g.passed_controls == g.total_controls

	part := json.remove(good, ["ferpa/notification/published", "ferpa/consent/records_retained", "ferpa/program/leu_records_separated"])
	p := data.ferpa.main.compliance_report with input as part
	p.compliant == false
	p.failed_controls == 3
	p.passed_controls == p.total_controls - 3

	e := data.ferpa.main.compliance_report with input as {}
	e.compliant == false
	e.passed_controls == 0
	e.failed_controls == e.total_controls
}

# ---- ITAR ----
test_itar_counts if {
	good := data.itar.main_test.compliant_input
	g := data.itar.main.compliance_report with input as good
	g.compliant == true
	g.failed_controls == 0
	g.passed_controls == g.total_controls

	part := json.remove(good, ["registration/ddtc_current", "records/access_logging"])
	p := data.itar.main.compliance_report with input as part
	p.compliant == false
	p.failed_controls == 2
	p.passed_controls == p.total_controls - 2

	e := data.itar.main.compliance_report with input as {}
	e.compliant == false
	e.passed_controls == 0
	e.failed_controls == e.total_controls
}

# ---- ISO/IEC 42001 ----
# The role finding and the issues finding both belong to control 4.1: failing both counts one control.
test_iso_42001_counts if {
	good := data.iso_42001.main_test.conformant_input
	g := data.iso_42001.main.compliance_report with input as good
	g.assessed_checks_compliant == true
	g.compliant == false
	g.failed_controls == 0
	g.passed_controls == g.total_controls

	part := json.remove(good, ["context/internal_external_issues_determined", "organization_role", "leadership/ai_policy_established"])
	p := data.iso_42001.main.compliance_report with input as part
	p.compliant == false
	p.violation_count == 3
	p.failed_controls == 2
	p.passed_controls == p.total_controls - 2

	e := data.iso_42001.main.compliance_report with input as {}
	e.compliant == false
	e.passed_controls == 0
	e.failed_controls == e.total_controls
}

# ---- NIST SP 800-82 ----
test_nist_800_82_counts if {
	good := data.nist_800_82.main_evidence_test.all_pass
	g := data.nist_800_82.main.compliance_report with input as good
	g.compliant == true
	g.failed_controls == 0
	g.passed_controls == g.total_controls

	part := json.remove(good, ["risk_assessment/ot_specific/conducted", "contingency/backup/ot_configurations"])
	p := data.nist_800_82.main.compliance_report with input as part
	p.compliant == false
	p.failed_controls == 2
	p.passed_controls == p.total_controls - 2

	e := data.nist_800_82.main.compliance_report with input as {}
	e.compliant == false
	e.passed_controls == 0
	e.failed_controls == e.total_controls
}

# A target_impact error is a profile finding, not a control: no control is failed by it, but the
# report is non-compliant, so at least one control counts as failed and the sum still holds.
test_nist_800_82_profile_error_is_not_a_control if {
	good := data.nist_800_82.main_evidence_test.all_pass
	r := data.nist_800_82.main.compliance_report with input as object.union(good, {"nist_800_82": {"target_impact": "bogus"}})
	r.compliant == false
	r.violation_count == 1
	r.failed_controls == 1
	r.passed_controls == r.total_controls - 1
}

# ---- NSA/CISA Kubernetes ----
test_nsa_cisa_k8s_counts if {
	good := data.nsa_cisa_k8s.main_test.compliant_input
	g := data.nsa_cisa_k8s.main.compliance_report with input as good
	g.compliant == true
	g.failed_controls == 0
	g.passed_controls == g.total_controls

	part := json.remove(good, ["nsa_cisa/pod_security/nonroot_containers", "nsa_cisa/updates/cis_benchmark_adherence"])
	p := data.nsa_cisa_k8s.main.compliance_report with input as part
	p.compliant == false
	p.failed_controls == 2
	p.passed_controls == p.total_controls - 2

	e := data.nsa_cisa_k8s.main.compliance_report with input as {}
	e.compliant == false
	e.passed_controls == 0
	e.failed_controls == e.total_controls
}

# ---- CIS GKE ----
test_cis_gke_counts if {
	good := data.cis_gke.main_test.compliant_input
	g := data.cis_gke.main.compliance_report with input as good
	g.compliant == true
	g.failed_controls == 0
	g.passed_controls == g.total_controls

	part := json.remove(good, ["cis_gke/node_files/kubeconfig_owner_root", "cis_gke/network/cni_supports_network_policies"])
	p := data.cis_gke.main.compliance_report with input as part
	p.compliant == false
	p.failed_controls == 2
	p.passed_controls == p.total_controls - 2

	e := data.cis_gke.main.compliance_report with input as {}
	e.compliant == false
	e.passed_controls == 0
	e.failed_controls == e.total_controls
}
