# All-pass fixture for the FISMA entrypoint (fisma.main.compliance_report): every fact fisma_main.rego reads under
# input.fisma (the seven RMF steps), with rows for the lists it iterates (common controls, information types,
# tailored and compensating controls, plan of action rows). Dates are not compared to the clock. The org_defined
# block is optional (library default 95 percent applies) and is supplied here at that default.

package fisma.all_pass_test

import rego.v1

import data.fisma.main

fisma_all_pass := {
	"org_defined": {"control_implementation_minimum_percent": 95},
	"fisma": {
		"prepare": {
			"risk_strategy": {"documented": true, "approved": true, "communicated": true, "review_frequency_defined": true},
			"roles": {
				"authorizing_official": {"assigned": true},
				"senior_agency_iso": {"assigned": true},
				"system_owner": {"assigned": true},
				"information_system_security_officer": {"assigned": true},
				"control_assessor": {"assigned": true},
			},
			"common_controls": [{"provider_organization": "Example Agency Enterprise IT", "authorization_status": "authorized", "inheritance_documented": true}],
			"impact_prioritization": {
				"high_impact_systems_identified": true,
				"moderate_impact_systems_identified": true,
				"low_impact_systems_identified": true,
				"prioritization_criteria_documented": true,
			},
			"continuous_monitoring": {
				"strategy_documented": true,
				"frequency_defined": true,
				"automation_level_defined": true,
				"reporting_requirements_defined": true,
			},
		},
		"categorize": {
			"system_categorization": {
				"confidentiality_impact": "moderate",
				"integrity_impact": "moderate",
				"availability_impact": "low",
				"overall_impact": "moderate",
			},
			"information_types": [{
				"type_name": "Administrative records",
				"confidentiality_impact": "moderate",
				"integrity_impact": "moderate",
				"availability_impact": "low",
				"rationale": "Mapped from NIST SP 800-60 volume II",
			}],
			"impact_analysis": {
				"methodology_documented": true,
				"assumptions_documented": true,
				"risk_factors_identified": true,
				"business_impact_assessed": true,
			},
			"approval": {
				"system_owner_approved": true,
				"senior_agency_iso_reviewed": true,
				"authorizing_official_endorsed": true,
			},
		},
		"select": {
			"control_baselines": {
				"baseline_applied": "moderate",
				"nist_sp_800_53_revision": "5",
				"selected_controls": ["AC-2", "AU-2", "IA-2"],
			},
			"tailoring": {
				"tailoring_applied": true,
				"tailored_controls": [{"control_id": "AC-2", "tailoring_action": "modify", "rationale": "Parameter set by agency policy", "approval_documented": true}],
			},
			"compensating_controls_used": true,
			"compensating_controls": [{
				"baseline_control_id": "IA-2(1)",
				"compensating_control_id": "AC-3",
				"rationale": "Legacy console cannot enforce multi-factor authentication",
				"risk_acceptance_documented": true,
			}],
			"allocation": {
				"system_specific_controls_identified": true,
				"hybrid_controls_identified": true,
				"common_controls_identified": true,
				"responsibility_matrix_documented": true,
			},
		},
		"implement": {
			"controls": {"implementation_percentage": 97, "configuration_management_applied": true, "change_control_applied": true},
			"documentation": {
				"control_descriptions_complete": true,
				"implementation_guidance_followed": true,
				"responsible_entities_identified": true,
				"implementation_parameters_documented": true,
			},
			"ssp": {
				"document_exists": true,
				"current_version": true,
				"complete_control_descriptions": true,
				"system_boundary_documented": true,
				"interconnections_documented": true,
			},
			"evidence": {
				"artifacts_collected": true,
				"testing_results_documented": true,
				"configuration_baselines_established": true,
				"procedures_documented": true,
			},
		},
		"assess": {
			"assessment": {
				"independent_assessor": true,
				"assessment_plan_approved": true,
				"all_controls_assessed": true,
				"assessment_procedures_nist_800_53a": true,
			},
			"procedures": {
				"examine_procedures_used": true,
				"interview_procedures_used": true,
				"test_procedures_used": true,
				"depth_coverage_adequate": true,
			},
			"findings": {
				"security_assessment_report_complete": true,
				"deficiencies_identified": true,
				"recommendations_provided": true,
				"risk_ratings_assigned": true,
			},
			"remediation": {
				"open_weaknesses_count": 1,
				"plan_of_actions": [{
					"finding_id": "F-001",
					"remediation_strategy": "Patch the affected component",
					"target_completion_date": "2027-06-30",
					"responsible_party": "System owner",
					"risk_level": "low",
				}],
			},
		},
		"authorize": {
			"package": {
				"system_security_plan_current": true,
				"security_assessment_report_current": true,
				"plan_of_action_milestones_current": true,
				"risk_assessment_current": true,
			},
			"risk_assessment": {
				"methodology_documented": true,
				"threat_analysis_completed": true,
				"vulnerability_analysis_completed": true,
				"risk_determination_documented": true,
				"residual_risk_acceptable": true,
			},
			"decision": {
				"authorizing_official_decision": "authorize",
				"decision_rationale_documented": true,
				"authorization_letter_issued": true,
				"authorization_expiration_date": "2029-12-31",
				"authorization_current": true,
				"interim_conditions_met": false,
			},
			"terms_conditions": {
				"authorization_boundary_defined": true,
				"authorization_period_defined": true,
				"conditions_compliance_required": true,
				"reporting_requirements_defined": true,
			},
		},
		"monitor": {
			"continuous_monitoring": {
				"strategy_implemented": true,
				"automated_tools_deployed": true,
				"manual_assessments_scheduled": true,
				"frequency_requirements_met": true,
			},
			"configuration_management": {
				"baseline_configurations_maintained": true,
				"change_control_enforced": true,
				"configuration_deviations_tracked": true,
				"unauthorized_changes_detected": true,
			},
			"reporting": {
				"security_status_reports_current": true,
				"metrics_collection_automated": true,
				"dashboard_updates_current": true,
				"escalation_procedures_followed": true,
			},
			"ongoing_assessments": {
				"risk_reassessments_scheduled": true,
				"control_assessments_ongoing": true,
				"threat_intelligence_integrated": true,
				"vulnerability_assessments_current": true,
			},
		},
	},
}

test_fisma_all_pass_is_compliant if {
	r := main.compliance_report with input as fisma_all_pass
	r.compliant == true
	r.violation_count == 0
	count(r.violations) == 0
	r.total_controls > 0
	r.failed_controls == 0
	r.compliance_score == 100
	r.compliance_level == "COMPLIANT"
}

test_fisma_all_pass_low_implementation_percentage_is_named if {
	inp := object.union(fisma_all_pass, {"fisma": {"implement": {"controls": {"implementation_percentage": 80}}}})
	r := main.compliance_report with input as inp
	r.compliant == false
	count([v | some v in r.violations; v.rmf_step == "RMF-I"]) == 1
}

test_fisma_all_pass_missing_authorization_decision_is_named if {
	inp := json.remove(fisma_all_pass, ["fisma/authorize/decision/authorizing_official_decision"])
	r := main.compliance_report with input as inp
	r.compliant == false
	count([v | some v in r.violations; v.rmf_step == "RMF-R"]) == 1
}

test_fisma_all_pass_string_true_is_not_evidence if {
	inp := object.union(fisma_all_pass, {"fisma": {"monitor": {"reporting": {"dashboard_updates_current": "true"}}}})
	r := main.compliance_report with input as inp
	r.compliant == false
	count([v | some v in r.violations; v.rmf_step == "RMF-M"]) == 1
}

# A baseline used as published and nothing open: no tailored or compensating controls (declared with the boolean
# false), and no open weaknesses (an empty plan of action with a count of zero).
fisma_all_pass_nothing_to_tailor := object.union(fisma_all_pass, {"fisma": {
	"select": {
		"tailoring": {"tailoring_applied": false, "tailored_controls": []},
		"compensating_controls_used": false,
		"compensating_controls": [],
	},
	"assess": {"remediation": {"open_weaknesses_count": 0, "plan_of_actions": []}},
}})

test_fisma_all_pass_nothing_to_tailor_is_compliant if {
	r := main.compliance_report with input as fisma_all_pass_nothing_to_tailor
	r.compliant == true
	r.violation_count == 0
	r.compliance_score == 100
}

test_fisma_empty_tailoring_needs_the_declaration if {
	inp := json.remove(fisma_all_pass_nothing_to_tailor, ["fisma/select/tailoring/tailoring_applied"])
	r := main.compliance_report with input as inp
	r.compliant == false
	count([v | some v in r.violations; v.rmf_step == "RMF-S"]) == 1
}

test_fisma_empty_plan_of_action_needs_a_zero_count if {
	inp := object.union(fisma_all_pass_nothing_to_tailor, {"fisma": {"assess": {"remediation": {"open_weaknesses_count": "0"}}}})
	r := main.compliance_report with input as inp
	r.compliant == false
	count([v | some v in r.violations; v.rmf_step == "RMF-A"]) == 1
}

# A malformed org_defined block is a finding, not a step failure: the score must not read 100 beside compliant: false.
test_fisma_malformed_org_defined_caps_the_score_below_100 if {
	inp := object.union(fisma_all_pass, {"org_defined": null})
	r := main.compliance_report with input as inp
	r.compliant == false
	r.compliance_score == 99
	r.compliance_level == "SUBSTANTIALLY_COMPLIANT"
}
