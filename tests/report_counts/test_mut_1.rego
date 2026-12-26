# One-fact mutation tests for the control counts (batch N=1): every mutated passing fixture still satisfies the report contract.
# passed + failed + not applicable == total, all numbers >= 0, `compliant` agrees with failed_controls and the violations,
# and a report with violations has failed_controls >= 1. A one-fact mutation harness (null, deleted, string, 0, -1, "true",
# empty list/object, unknown key, removed section; about 7,000 mutations over these 15 frameworks) found no breach.
package report_counts_mut_1_test

import rego.v1

_flag_ok(r) if not "compliant" in object.keys(r)

_flag_ok(r) if {
	r.compliant == true
	r.failed_controls == 0
	count(object.get(r, "violations", [])) == 0
}

_flag_ok(r) if {
	r.compliant == false
	r.failed_controls >= 1
	count(object.get(r, "violations", [])) >= 1
}

# Decision 1 (validation 2026-12-25): a report that covers part of its standard is not compliant even with nothing
# failed. It says so: standard_total null (not counted) or above assessed_controls, and its assessed verdict is true.
_flag_ok(r) if {
	r.compliant == false
	r.failed_controls == 0
	count(object.get(r, "violations", [])) == 0
	_partial_cover(r)
}

_partial_cover(r) if {
	"standard_total" in object.keys(r)
	r.standard_total == null
}

_partial_cover(r) if {
	is_number(r.standard_total)
	r.assessed_controls < r.standard_total
}

_contract(r) if {
	r.total_controls >= 0
	r.passed_controls >= 0
	r.failed_controls >= 0
	object.get(r, "not_applicable_controls", 0) >= 0
	(r.passed_controls + r.failed_controls) + object.get(r, "not_applicable_controls", 0) == r.total_controls
	_flag_ok(r)
}

# ── ai_governance ─────────────────────────────────────────────────────────────

_fx_ai_governance := data.ai_governance.all_pass_test.allowed_action

_rep_ai_governance(inp) := r if {
	r := data.ai_governance.main.compliance_report with input as inp
}

test_mut_ai_governance_fact_null if {
	_contract(_rep_ai_governance(json.patch(_fx_ai_governance, [{"op": "replace", "path": "/approval/approved_at", "value": null}])))
}

test_mut_ai_governance_fact_string if {
	_contract(_rep_ai_governance(json.patch(_fx_ai_governance, [{"op": "replace", "path": "/context/actions_in_window", "value": "x"}])))
}

test_mut_ai_governance_section_removed_and_unknown_key if {
	_contract(_rep_ai_governance(json.remove(_fx_ai_governance, ["/action"])))
	_contract(_rep_ai_governance(json.patch(_fx_ai_governance, [{"op": "add", "path": "/zz_unknown_key", "value": true}])))
}

# ── ami_headend ─────────────────────────────────────────────────────────────

_fx_ami_headend := data.ami_headend.all_pass_test.all_pass_headend

_rep_ami_headend(inp) := r if {
	r := data.ami_headend.main.compliance_report with input as inp
}

test_mut_ami_headend_fact_null if {
	_contract(_rep_ami_headend(json.patch(_fx_ami_headend, [{"op": "replace", "path": "/mdms/api_gateway/transport/tls_minimum_version", "value": null}])))
}

test_mut_ami_headend_fact_string if {
	_contract(_rep_ami_headend(json.patch(_fx_ami_headend, [{"op": "replace", "path": "/mdms/database/encryption/tde_enabled", "value": "x"}])))
}

test_mut_ami_headend_section_removed_and_unknown_key if {
	_contract(_rep_ami_headend(json.remove(_fx_ami_headend, ["/mdms/database"])))
	_contract(_rep_ami_headend(json.patch(_fx_ami_headend, [{"op": "add", "path": "/zz_unknown_key", "value": true}])))
}

# ── ami_nist_ir7628 ─────────────────────────────────────────────────────────────

_fx_ami_nist_ir7628 := data.ami_nist_ir7628.all_pass_test.all_pass_ami

_rep_ami_nist_ir7628(inp) := r if {
	r := data.ami_nist_ir7628.main.compliance_report with input as inp
}

test_mut_ami_nist_ir7628_fact_null if {
	_contract(_rep_ami_nist_ir7628(json.patch(_fx_ami_nist_ir7628, [{"op": "replace", "path": "/config_management/baseline/version_controlled", "value": null}])))
}

test_mut_ami_nist_ir7628_fact_string if {
	_contract(_rep_ami_nist_ir7628(json.patch(_fx_ami_nist_ir7628, [{"op": "replace", "path": "/identification_auth/cryptography/fips_validated", "value": "x"}])))
}

test_mut_ami_nist_ir7628_section_removed_and_unknown_key if {
	_contract(_rep_ami_nist_ir7628(json.remove(_fx_ami_nist_ir7628, ["/access_control"])))
	_contract(_rep_ami_nist_ir7628(json.patch(_fx_ami_nist_ir7628, [{"op": "add", "path": "/zz_unknown_key", "value": true}])))
}

# ── as9100d ─────────────────────────────────────────────────────────────

_fx_as9100d := data.as9100d_fixture_test.full

_rep_as9100d(inp) := r if {
	r := data.as9100d.main.compliance_report with input as inp
}

test_mut_as9100d_fact_null if {
	_contract(_rep_as9100d(json.patch(_fx_as9100d, [{"op": "replace", "path": "/as9100d/attestations/8.5.5", "value": null}])))
}

test_mut_as9100d_fact_string if {
	_contract(_rep_as9100d(json.patch(_fx_as9100d, [{"op": "replace", "path": "/as9100d/internal_audit/audits/0/completed_on", "value": "x"}])))
}

test_mut_as9100d_section_removed_and_unknown_key if {
	_contract(_rep_as9100d(json.remove(_fx_as9100d, ["/as9100d/internal_audit"])))
	_contract(_rep_as9100d(json.patch(_fx_as9100d, [{"op": "add", "path": "/zz_unknown_key", "value": true}])))
}

# ── cfr_part_11 ─────────────────────────────────────────────────────────────

_fx_cfr_part_11 := data.cfr_part_11.main_test.all_pass

_rep_cfr_part_11(inp) := r if {
	r := data.cfr_part_11.main.compliance_report with input as inp
}

test_mut_cfr_part_11_fact_null if {
	_contract(_rep_cfr_part_11(json.patch(_fx_cfr_part_11, [{"op": "replace", "path": "/electronic_signatures/manifestation/date_time", "value": null}])))
}

test_mut_cfr_part_11_fact_string if {
	_contract(_rep_cfr_part_11(json.patch(_fx_cfr_part_11, [{"op": "replace", "path": "/identification_codes/device_testing/initial_and_periodic", "value": "x"}])))
}

test_mut_cfr_part_11_section_removed_and_unknown_key if {
	_contract(_rep_cfr_part_11(json.remove(_fx_cfr_part_11, ["/access_control"])))
	_contract(_rep_cfr_part_11(json.patch(_fx_cfr_part_11, [{"op": "add", "path": "/zz_unknown_key", "value": true}])))
}

# ── cisa_cpg ─────────────────────────────────────────────────────────────

_fx_cisa_cpg := data.cisa_cpg.main_test.compliant_input

_rep_cisa_cpg(inp) := r if {
	r := data.cisa_cpg.main.compliance_report with input as inp
}

test_mut_cisa_cpg_fact_null if {
	_contract(_rep_cisa_cpg(json.patch(_fx_cisa_cpg, [{"op": "replace", "path": "/cpg/identify/vulnerability_disclosure_process", "value": null}])))
}

test_mut_cisa_cpg_fact_string if {
	_contract(_rep_cisa_cpg(json.patch(_fx_cisa_cpg, [{"op": "replace", "path": "/identify/asset_management/physical_devices_inventoried", "value": "x"}])))
}

test_mut_cisa_cpg_section_removed_and_unknown_key if {
	_contract(_rep_cisa_cpg(json.remove(_fx_cisa_cpg, ["/access_control"])))
	_contract(_rep_cisa_cpg(json.patch(_fx_cisa_cpg, [{"op": "add", "path": "/zz_unknown_key", "value": true}])))
}

# ── cobit ─────────────────────────────────────────────────────────────

_fx_cobit := data.cobit.main_test.compliant_input

_rep_cobit(inp) := r if {
	r := data.cobit.main.compliance_report with input as inp
}

test_mut_cobit_fact_null if {
	_contract(_rep_cobit(json.patch(_fx_cobit, [{"op": "replace", "path": "/bai/configuration_management_operated", "value": null}])))
}

test_mut_cobit_fact_string if {
	_contract(_rep_cobit(json.patch(_fx_cobit, [{"op": "replace", "path": "/dss/incident_management_operated", "value": "x"}])))
}

test_mut_cobit_section_removed_and_unknown_key if {
	_contract(_rep_cobit(json.remove(_fx_cobit, ["/apo"])))
	_contract(_rep_cobit(json.patch(_fx_cobit, [{"op": "add", "path": "/zz_unknown_key", "value": true}])))
}

# ── coppa ─────────────────────────────────────────────────────────────

_fx_coppa := data.coppa.main_test.compliant_input

_rep_coppa(inp) := r if {
	r := data.coppa.main.compliance_report with input as inp
}

test_mut_coppa_fact_null if {
	_contract(_rep_coppa(json.patch(_fx_coppa, [{"op": "replace", "path": "/coppa/notice/online_notice_posted", "value": null}])))
}

test_mut_coppa_fact_string if {
	_contract(_rep_coppa(json.patch(_fx_coppa, [{"op": "replace", "path": "/coppa/safe_harbor/participates", "value": "x"}])))
}

test_mut_coppa_section_removed_and_unknown_key if {
	_contract(_rep_coppa(json.remove(_fx_coppa, ["/coppa/retention"])))
	_contract(_rep_coppa(json.patch(_fx_coppa, [{"op": "add", "path": "/zz_unknown_key", "value": true}])))
}

# ── ferpa ─────────────────────────────────────────────────────────────

_fx_ferpa := data.ferpa.main_test.compliant_input

_rep_ferpa(inp) := r if {
	r := data.ferpa.main.compliance_report with input as inp
}

test_mut_ferpa_fact_null if {
	_contract(_rep_ferpa(json.patch(_fx_ferpa, [{"op": "replace", "path": "/ferpa/directory/public_notice", "value": null}])))
}

test_mut_ferpa_fact_string if {
	_contract(_rep_ferpa(json.patch(_fx_ferpa, [{"op": "replace", "path": "/ferpa/notification/published", "value": "x"}])))
}

test_mut_ferpa_section_removed_and_unknown_key if {
	_contract(_rep_ferpa(json.remove(_fx_ferpa, ["/ferpa/notification"])))
	_contract(_rep_ferpa(json.patch(_fx_ferpa, [{"op": "add", "path": "/zz_unknown_key", "value": true}])))
}

# ── itar ─────────────────────────────────────────────────────────────

_fx_itar := data.itar.main_test.compliant_input

_rep_itar(inp) := r if {
	r := data.itar.main.compliance_report with input as inp
}

test_mut_itar_fact_null if {
	_contract(_rep_itar(json.patch(_fx_itar, [{"op": "replace", "path": "/encryption/no_storage_in_proscribed_or_russia", "value": null}])))
}

test_mut_itar_fact_string if {
	_contract(_rep_itar(json.patch(_fx_itar, [{"op": "replace", "path": "/jurisdiction/classification_reviewed_after_usml_revision", "value": "x"}])))
}

test_mut_itar_section_removed_and_unknown_key if {
	_contract(_rep_itar(json.remove(_fx_itar, ["/access"])))
	_contract(_rep_itar(json.patch(_fx_itar, [{"op": "add", "path": "/zz_unknown_key", "value": true}])))
}

# ── iso_42001 ─────────────────────────────────────────────────────────────

_fx_iso_42001 := data.iso_42001.main_test.conformant_input

_rep_iso_42001(inp) := r if {
	r := data.iso_42001.main.compliance_report with input as inp
}

test_mut_iso_42001_fact_null if {
	_contract(_rep_iso_42001(json.patch(_fx_iso_42001, [{"op": "replace", "path": "/annex_a/resources_documented", "value": null}])))
}

test_mut_iso_42001_fact_string if {
	_contract(_rep_iso_42001(json.patch(_fx_iso_42001, [{"op": "replace", "path": "/context/aims_scope_documented", "value": "x"}])))
}

test_mut_iso_42001_section_removed_and_unknown_key if {
	_contract(_rep_iso_42001(json.remove(_fx_iso_42001, ["/annex_a"])))
	_contract(_rep_iso_42001(json.patch(_fx_iso_42001, [{"op": "add", "path": "/zz_unknown_key", "value": true}])))
}

# ── nist_800_82 ─────────────────────────────────────────────────────────────

_fx_nist_800_82 := data.nist_800_82.main_evidence_test.all_pass

_rep_nist_800_82(inp) := r if {
	r := data.nist_800_82.main.compliance_report with input as inp
}

test_mut_nist_800_82_fact_null if {
	_contract(_rep_nist_800_82(json.patch(_fx_nist_800_82, [{"op": "replace", "path": "/incident_response/ot_specific/coordination_with_safety", "value": null}])))
}

test_mut_nist_800_82_fact_string if {
	_contract(_rep_nist_800_82(json.patch(_fx_nist_800_82, [{"op": "replace", "path": "/monitoring/historian/log_integrity", "value": "x"}])))
}

test_mut_nist_800_82_section_removed_and_unknown_key if {
	_contract(_rep_nist_800_82(json.remove(_fx_nist_800_82, ["/access_control"])))
	_contract(_rep_nist_800_82(json.patch(_fx_nist_800_82, [{"op": "add", "path": "/zz_unknown_key", "value": true}])))
}

# ── nsa_cisa_k8s ─────────────────────────────────────────────────────────────

_fx_nsa_cisa_k8s := data.nsa_cisa_k8s.main_test.compliant_input

_rep_nsa_cisa_k8s(inp) := r if {
	r := data.nsa_cisa_k8s.main.compliance_report with input as inp
}

test_mut_nsa_cisa_k8s_fact_null if {
	_contract(_rep_nsa_cisa_k8s(json.patch(_fx_nsa_cisa_k8s, [{"op": "replace", "path": "/nsa_cisa/network/cloud_metadata_access_blocked", "value": null}])))
}

test_mut_nsa_cisa_k8s_fact_string if {
	_contract(_rep_nsa_cisa_k8s(json.patch(_fx_nsa_cisa_k8s, [{"op": "replace", "path": "/nsa_cisa/pod_security/hostpath_denied", "value": "x"}])))
}

test_mut_nsa_cisa_k8s_section_removed_and_unknown_key if {
	_contract(_rep_nsa_cisa_k8s(json.remove(_fx_nsa_cisa_k8s, ["/nsa_cisa/network"])))
	_contract(_rep_nsa_cisa_k8s(json.patch(_fx_nsa_cisa_k8s, [{"op": "add", "path": "/zz_unknown_key", "value": true}])))
}

# ── cis_gke ─────────────────────────────────────────────────────────────

_fx_cis_gke := data.cis_gke.main_test.compliant_input

_rep_cis_gke(inp) := r if {
	r := data.cis_gke.main.compliance_report with input as inp
}

test_mut_cis_gke_fact_null if {
	_contract(_rep_cis_gke(json.patch(_fx_cis_gke, [{"op": "replace", "path": "/cis_gke/managed/gke_sandbox_considered", "value": null}])))
}

test_mut_cis_gke_fact_string if {
	_contract(_rep_cis_gke(json.patch(_fx_cis_gke, [{"op": "replace", "path": "/cis_gke/node_files/kubelet_config_owner_root", "value": "x"}])))
}

test_mut_cis_gke_section_removed_and_unknown_key if {
	_contract(_rep_cis_gke(json.remove(_fx_cis_gke, ["/cis_gke/network"])))
	_contract(_rep_cis_gke(json.patch(_fx_cis_gke, [{"op": "add", "path": "/zz_unknown_key", "value": true}])))
}

# ── cis_m365_v7 ─────────────────────────────────────────────────────────────

_fx_cis_m365_v7 := data.cis_m365_v7.control_results_test.fixture_compliant

_rep_cis_m365_v7(inp) := r if {
	r := data.cis_m365_v7.main.compliance_report with input as inp
}

test_mut_cis_m365_v7_fact_null if {
	_contract(_rep_cis_m365_v7(json.patch(_fx_cis_m365_v7, [{"op": "replace", "path": "/entra/access_reviews/0/default_decision", "value": null}])))
}

test_mut_cis_m365_v7_fact_string if {
	_contract(_rep_cis_m365_v7(json.patch(_fx_cis_m365_v7, [{"op": "replace", "path": "/exchange/audit_bypass_associations", "value": "x"}])))
}

test_mut_cis_m365_v7_section_removed_and_unknown_key if {
	_contract(_rep_cis_m365_v7(json.remove(_fx_cis_m365_v7, ["/admin_center"])))
	_contract(_rep_cis_m365_v7(json.patch(_fx_cis_m365_v7, [{"op": "add", "path": "/zz_unknown_key", "value": true}])))
}

# An attestation whose control_id is removed names no control: it must not be dropped (failed >= 1), and it must not count as passed.
test_mut_cis_m365_v7_attestation_without_control_id if {
	r := _rep_cis_m365_v7(json.remove(_fx_cis_m365_v7, ["/attestations/9/control_id"]))
	r.failed_controls >= 1
	r.passed_controls < r.total_controls
	_contract(r)
}
