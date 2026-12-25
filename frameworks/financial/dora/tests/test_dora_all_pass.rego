# All-pass fixture for the DORA entrypoint (dora.main.compliance_report): every fact the five dora modules read,
# set to the value that satisfies it (Level-1 checks, RTS 2025/532, RTS 2025/1190, RTS 2024/1774 Title II with
# every obligation attested, and the optional cryptographic inventory evidence). Dates are relative to the
# fixture's own assessment_date, so nothing expires.

package dora.all_pass_test

import rego.v1

import data.dora.main
import data.dora.rts_ict_risk

dora_all_pass := {
	"assessment_date": "2026-12-01",
	"entity_name": "Example Bank AG",
	"entity_type": "credit_institution",
	"ict_risk_management": {
		"governance_framework": {"documented": true},
		"risk_appetite": {"defined": true},
		"asset_inventory": {"maintained": true},
		"threat_intelligence": {"process_exists": true},
		"recovery_objectives": {"rto_defined": true, "rpo_defined": true},
		"backup_policy": {"documented": true},
		"patch_management": {"process_exists": true},
		"encryption": {"in_transit": true, "at_rest": true},
		"mfa": {"enabled": true},
		"privileged_access": {"managed": true},
		"annual_review": {"completed": true},
	},
	"incident_reporting": {
		"classification_process": {"documented": true},
		"initial_notification": {"within_4_hours": true, "within_24_hours_of_awareness": true},
		"intermediate_report": {"within_72_hours": true},
		"final_report": {"within_1_month": true},
		"incident_register": {"maintained": true},
		"root_cause_analysis": {"performed": true},
	},
	"resilience_testing": {
		"basic_testing": {"annual": true},
		"test_results": {"remediated": true},
		"continuity_drills": {"conducted": true},
		"tlpt": {
			"conducted": true,
			"scope_determination": {"performed": true},
			"organisation": {"control_team_lead_appointed": true, "secrecy_controls_established": true},
			"risk_management": {"live_system_risk_assessed": true, "pooled_joint_assessed": true},
			"providers": {
				"selection_evidence_collected": true,
				"ti_team_requirements_met": true,
				"red_team_requirements_met": true,
				"restoration_procedures_agreed": true,
				"prohibited_activities_defined": true,
				"compliance_documented": true,
			},
			"preparation": {
				"initiation_submitted_3_months": true,
				"control_team_established": true,
				"scope_spec_approved_by_board": true,
				"providers_contracted_before_testing": true,
			},
			"threat_intelligence": {
				"targeted_scenarios_produced": true,
				"min_three_scenarios_selected": true,
				"report_approved": true,
			},
			"red_team": {
				"test_plan_approved": true,
				"active_phase_min_12_weeks": true,
				"weekly_reporting": true,
				"legup_and_suspension_procedures": true,
			},
			"closure": {
				"red_team_report_4_weeks": true,
				"blue_team_report_10_weeks": true,
				"purple_teaming_conducted": true,
				"summary_report_8_weeks": true,
			},
			"remediation": {"plan_submitted_8_weeks": true},
			"attestation": {"obtained": true},
			"internal_testers": {"policy_established": true, "authority_approved_and_disclosed": true},
			"frequency": {"three_year_cycle_met": true},
		},
	},
	"third_party_risk": {
		"register": {"maintained": true},
		"contracts": {"exit_strategy": true, "audit_rights": true, "sla_defined": true},
		"concentration_risk": {"assessed": true},
		"critical_providers": {"identified": true},
		"due_diligence": {"performed": true},
		"subcontracting": {
			"risk_assessment": {
				"covers_chain_complexity": true,
				"periodic_review_performed": true,
				"independent_of_provider": true,
			},
			"group_consistency": {"ensured": true},
			"permissibility_decision": {"documented": true},
			"due_diligence": {
				"provider_vetting_capability_verified": true,
				"full_chain_identified": true,
				"regulatory_compliance_enabled": true,
				"access_rights_parity_verified": true,
				"provider_monitoring_capacity_verified": true,
				"entity_monitoring_capacity_verified": true,
				"failure_impact_assessed": true,
				"location_risk_assessed": true,
				"concentration_risk_assessed": true,
				"supervisory_access_obstacles_assessed": true,
			},
			"contract": {
				"eligible_services_specified": true,
				"provider_responsibility_clause": true,
				"monitoring_reporting_obligations": true,
				"data_location_specified": true,
				"flow_down_obligations": true,
				"chain_continuity_required": true,
				"security_standards_specified": true,
				"audit_rights_flow_down": true,
				"material_change_notification_clause": true,
				"termination_rights_clause": true,
				"remediation_timeline_documented": true,
			},
			"material_changes": {
				"notice_period_defined": true,
				"approval_before_implementation": true,
				"risk_tolerance_objection_process": true,
			},
			"termination": {"triggers_defined": true},
		},
	},
	"information_sharing": {"arrangements": {"in_place": true, "authority_notified": true}},
	"dora": {"rts": {
		"simplified_framework": false,
		"central_counterparty": false,
		"central_securities_depository": false,
		"trading_venue": false,
		"microenterprise": false,
		"obligations": {id: true | some id, _ in rts_ict_risk.obligations},
	}},
	"pqc": {
		"assessment_date": "2026-12-01",
		"inventory": {"reviewed_date": "2026-06-30", "migration_plan_exists": true},
		"crypto_inventory": [{"asset": "payments-api-tls", "algorithm": "ECDHE-P256", "usage": "key_establishment"}],
	},
}

test_dora_all_pass_is_compliant if {
	r := main.compliance_report with input as dora_all_pass
	r.compliant == true
	r.violation_count == 0
	count(r.violations) == 0
	r.total_controls > 0
	r.compliance_score == 100
	r.failed_controls == 0
	r.input_contract_violations == 0
}

test_dora_all_pass_missing_level1_fact_is_named if {
	inp := json.remove(dora_all_pass, ["ict_risk_management/mfa"])
	r := main.compliance_report with input as inp
	r.compliant == false
	"DORA Art.9: Multi-factor authentication not enforced for ICT system access" in r.violations
}

test_dora_all_pass_string_true_is_not_evidence if {
	inp := object.union(dora_all_pass, {"third_party_risk": {"subcontracting": {"contract": {"termination_rights_clause": "true"}}}})
	r := main.compliance_report with input as inp
	r.compliant == false
	count([m | some m in r.violations; contains(m, "RTS 2025/532 Art.4(1)(l)")]) == 1
}

test_dora_all_pass_stale_inventory_review_is_named if {
	inp := object.union(dora_all_pass, {"pqc": {"assessment_date": "2026-12-01", "inventory": {"reviewed_date": "2025-01-15", "migration_plan_exists": true}}})
	r := main.compliance_report with input as inp
	r.compliant == false
	count([m | some m in r.violations; contains(m, "Art.8(4), Art.8(6)")]) == 1
}

test_dora_all_pass_unattested_rts_row_is_named if {
	inp := object.union(dora_all_pass, {"dora": {"rts": object.union(dora_all_pass.dora.rts, {"obligations": object.union(dora_all_pass.dora.rts.obligations, {"Art.7(2)": false})})}})
	r := main.compliance_report with input as inp
	r.compliant == false
	r.failed_controls == 1
}

# The same entity declared as a central counterparty, a central securities depository and a trading venue:
# the role-specific RTS 2024/1774 rows (Art.16(2), 17(2), 24(2)-(4), 25(3)-(4)) are open and attested.
dora_all_roles_all_pass := object.union(dora_all_pass, {"dora": {"rts": {
	"central_counterparty": true,
	"central_securities_depository": true,
	"trading_venue": true,
}}})

test_dora_all_roles_all_pass_is_compliant if {
	r := main.compliance_report with input as dora_all_roles_all_pass
	r.compliant == true
	r.violation_count == 0
	r.compliance_score == 100
	r.total_controls > main.compliance_report.total_controls with input as dora_all_pass
}

test_dora_all_roles_unattested_role_row_is_named if {
	inp := object.union(dora_all_roles_all_pass, {"dora": {"rts": {"obligations": {"Art.24(4)(b)": false}}}})
	r := main.compliance_report with input as inp
	r.compliant == false
	r.failed_controls == 1
	count([m | some m in r.violations; contains(m, "Art.24(4)(b)")]) == 1
}

# An input-contract finding (gate undeclared) is not a control; the score must not read 100 beside compliant: false.
test_dora_undeclared_gate_caps_the_score_below_100 if {
	inp := json.remove(dora_all_pass, ["dora/rts/simplified_framework"])
	r := main.compliance_report with input as inp
	r.compliant == false
	r.input_contract_violations == 1
	r.compliance_score == 99
}

test_dora_undeclared_microenterprise_caps_the_score_below_100 if {
	inp := object.union(dora_all_pass, {"dora": {"rts": {"microenterprise": "true"}}})
	r := main.compliance_report with input as inp
	r.compliant == false
	r.compliance_score == 99
}

# The simplified ICT risk management framework (Title III, entities under Article 16(1)): the 80 Title III rows
# are the ones evaluated, the roles are not read.
dora_title_iii_all_pass := object.union(dora_all_pass, {"dora": {"rts": {"simplified_framework": true}}})

test_dora_title_iii_all_pass_is_compliant if {
	r := main.compliance_report with input as dora_title_iii_all_pass
	r.compliant == true
	r.violation_count == 0
	r.compliance_score == 100
	r.control_summary.rts_2024_1774_ict_risk_management.title_evaluated == "III"
}

test_dora_title_iii_unattested_row_is_named if {
	inp := object.union(dora_title_iii_all_pass, {"dora": {"rts": {"obligations": {"Art.35(1)(c)": false}}}})
	r := main.compliance_report with input as inp
	r.compliant == false
	count([m | some m in r.violations; contains(m, "Art.35(1)(c)")]) == 1
}
