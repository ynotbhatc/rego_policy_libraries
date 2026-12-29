package nist_ssdf.main_test

import rego.v1

import data.nist_ssdf.main

# A fully-hardened SDLC posture — every discrete check passes.
compliant_input := {
	"organization": {
		"security_requirements_defined": true, "third_party_requirements_communicated": true,
		"requirements_maintained": true, "roles_defined": true, "role_training_provided": true,
		"management_commitment": true, "security_criteria_defined": true,
	},
	"toolchain": {
		"specified": true, "tools_securely_operated": true, "artifacts_collected": true,
		"security_check_data_collected": true,
	},
	"environments": {"separated": true, "endpoints_secured": true},
	"source_control": {"access_controlled": true, "branch_protection": true, "change_tracking": true},
	"provenance": {"integrity_verification": true, "present": true},
	"signing": {"artifacts_signed": true},
	"release_management": {"releases_archived": true, "sbom_generated": true},
	"design": {"threat_model_performed": true, "security_requirements_tracked": true, "standardized_security_features": true, "design_review_performed": true},
	"dependencies": {"vetted_components": true, "internal_components_secured": true, "sca_enabled": true, "vulnerability_scanned": true},
	"coding": {"secure_coding_standards": true},
	"build": {"hardening_flags": true, "tool_configurations_approved": true},
	"code_review": {"peer_review_required": true},
	"sast": {"enabled": true},
	"testing": {"security_testing_planned": true, "dast_enabled": true},
	"configuration": {"secure_defaults": true, "defaults_verified": true},
	"vulnerability_management": {
		"monitoring_enabled": true, "code_reviewed_for_vulnerabilities": true, "disclosure_program": true, "response_process": true,
		"triage_process": true, "remediation_sla_defined": true, "root_cause_analysis": true,
		"root_cause_trend_analysis": true, "systemic_review": true, "process_improvement": true,
	},
}

# ── Fully-compliant posture ───────────────────────────────────────────────────

test_fully_compliant_is_compliant if {
	main.compliant with input as compliant_input
}

test_fully_compliant_scores_100 if {
	main.compliance_percentage == 100 with input as compliant_input
}

test_fully_compliant_has_42_controls if {
	main.total_controls == 42 with input as compliant_input
}

test_fully_compliant_no_violations if {
	count(main.all_violations) == 0 with input as compliant_input
}

# ── Empty input must NOT collapse to null (loud failure, low score) ────────────

test_empty_input_is_noncompliant if {
	not main.compliant with input as {}
}

test_empty_input_reports_all_failing if {
	main.compliance_percentage == 0 with input as {}
}

test_empty_input_report_is_defined if {
	# report must resolve (not undefined/null) even with no facts
	r := main.compliance_report with input as {}
	is_object(r)
	r.compliant == false
}

# ── A single missing control fails exactly one check ──────────────────────────

test_single_gap_fails_one_control if {
	gapped := object.union(compliant_input, {"sast": {"enabled": false}})
	count(main.all_violations) == 1 with input as gapped
}

test_single_gap_flags_pw_7_2 if {
	gapped := object.union(compliant_input, {"sast": {"enabled": false}})
	viols := main.all_violations with input as gapped
	viols == ["PW.7.2: Automated static analysis (SAST) is not enabled in the pipeline"]
}

# ── Per-group reports resolve ─────────────────────────────────────────────────

test_practice_groups_present if {
	report := main.compliance_report with input as compliant_input
	count(report.practice_groups) == 4
}

# ── Validation 2026-12-25: checks keyed to the SP 800-218 v1.1 task they implement ─────────────────────────

_ssdf_ids(vs) := {split(v, ":")[0] | some v in vs}

test_val_rv_1_2_is_code_review_not_disclosure if {
	inp := json.patch(compliant_input, [{"op": "replace", "path": "/vulnerability_management/code_reviewed_for_vulnerabilities", "value": false}])
	_ssdf_ids(data.nist_ssdf.rv.violations) == {"RV.1.2"} with input as inp
}

test_val_rv_1_3_needs_disclosure_and_remediation if {
	no_disclosure := json.patch(compliant_input, [{"op": "replace", "path": "/vulnerability_management/disclosure_program", "value": false}])
	_ssdf_ids(data.nist_ssdf.rv.violations) == {"RV.1.3"} with input as no_disclosure
	no_process := json.patch(compliant_input, [{"op": "replace", "path": "/vulnerability_management/response_process", "value": false}])
	_ssdf_ids(data.nist_ssdf.rv.violations) == {"RV.1.3"} with input as no_process
}

test_val_po_1_2_and_1_3_keyed_to_their_tasks if {
	a := json.patch(compliant_input, [{"op": "replace", "path": "/organization/requirements_maintained", "value": false}])
	_ssdf_ids(data.nist_ssdf.po.violations) == {"PO.1.2"} with input as a
	b := json.patch(compliant_input, [{"op": "replace", "path": "/organization/third_party_requirements_communicated", "value": false}])
	_ssdf_ids(data.nist_ssdf.po.violations) == {"PO.1.3"} with input as b
}

test_val_po_3_2_reads_tool_operation if {
	a := json.patch(compliant_input, [{"op": "remove", "path": "/toolchain/tools_securely_operated"}])
	_ssdf_ids(data.nist_ssdf.po.violations) == {"PO.3.2"} with input as a
	old := json.patch(a, [{"op": "add", "path": "/toolchain/security_integrated", "value": true}])
	_ssdf_ids(data.nist_ssdf.po.violations) == {"PO.3.2"} with input as old
}

test_val_pw_6_2_reads_tool_configurations if {
	a := json.patch(compliant_input, [{"op": "replace", "path": "/build/tool_configurations_approved", "value": false}])
	_ssdf_ids(data.nist_ssdf.pw.violations) == {"PW.6.2"} with input as a
	old := json.patch(a, [{"op": "remove", "path": "/build/tool_configurations_approved"}, {"op": "add", "path": "/build/integrity_verified", "value": true}])
	_ssdf_ids(data.nist_ssdf.pw.violations) == {"PW.6.2"} with input as old
}
