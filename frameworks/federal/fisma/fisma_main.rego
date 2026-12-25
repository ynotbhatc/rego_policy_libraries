# METADATA
# title: "Federal Information Security Modernization Act (FISMA) 2014 Implementation"
# custom:
#   class: compliance
#   framework: fisma
#   source: nist
#   domains: [us-federal]
#   coverage:
#     checks: 5
#     cited: 2
#     density: orchestrator
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.7.0
package fisma.main

import rego.v1

# Federal Information Security Modernization Act (FISMA) 2014 Implementation
# Comprehensive FISMA compliance framework based on NIST RMF and SP 800-53
# Implements all 7 RMF steps: Prepare, Categorize, Select, Implement, Assess, Authorize, Monitor

# FISMA Core Requirements
default fisma_compliant := false

fisma_compliant if {
	# a malformed input.org_defined block is a finding (see _op_block_findings)
	not _op_block_not_object
	rmf_step_1_prepare_compliant
	rmf_step_2_categorize_compliant
	rmf_step_3_select_compliant
	rmf_step_4_implement_compliant
	rmf_step_5_assess_compliant
	rmf_step_6_authorize_compliant
	rmf_step_7_monitor_compliant
}

# RMF Step 1: PREPARE - Essential activities to prepare for risk management
default rmf_step_1_prepare_compliant := false

rmf_step_1_prepare_compliant if {
	organizational_risk_strategy_established
	risk_management_roles_defined
	common_controls_identified
	impact_level_prioritization_established
	continuous_monitoring_strategy_established
}

organizational_risk_strategy_established if {
	input.fisma.prepare.risk_strategy.documented == true
	input.fisma.prepare.risk_strategy.approved == true
	input.fisma.prepare.risk_strategy.communicated == true
	input.fisma.prepare.risk_strategy.review_frequency_defined == true
}

risk_management_roles_defined if {
	input.fisma.prepare.roles.authorizing_official.assigned == true
	input.fisma.prepare.roles.senior_agency_iso.assigned == true
	input.fisma.prepare.roles.system_owner.assigned == true
	input.fisma.prepare.roles.information_system_security_officer.assigned == true
	input.fisma.prepare.roles.control_assessor.assigned == true
}

common_controls_identified if {
	_listed(input.fisma.prepare.common_controls)
	every control in input.fisma.prepare.common_controls {
		_text(control.provider_organization)
		control.authorization_status in ["authorized", "not_authorized", "under_assessment"]
		control.inheritance_documented == true
	}
}

impact_level_prioritization_established if {
	input.fisma.prepare.impact_prioritization.high_impact_systems_identified == true
	input.fisma.prepare.impact_prioritization.moderate_impact_systems_identified == true
	input.fisma.prepare.impact_prioritization.low_impact_systems_identified == true
	input.fisma.prepare.impact_prioritization.prioritization_criteria_documented == true
}

continuous_monitoring_strategy_established if {
	input.fisma.prepare.continuous_monitoring.strategy_documented == true
	input.fisma.prepare.continuous_monitoring.frequency_defined == true
	input.fisma.prepare.continuous_monitoring.automation_level_defined == true
	input.fisma.prepare.continuous_monitoring.reporting_requirements_defined == true
}

# RMF Step 2: CATEGORIZE - Categorize systems and information based on impact analysis
default rmf_step_2_categorize_compliant := false

rmf_step_2_categorize_compliant if {
	system_security_categorization_completed
	information_types_identified
	impact_analysis_documented
	security_categorization_approved
}

system_security_categorization_completed if {
	input.fisma.categorize.system_categorization.confidentiality_impact in ["low", "moderate", "high"]
	input.fisma.categorize.system_categorization.integrity_impact in ["low", "moderate", "high"]
	input.fisma.categorize.system_categorization.availability_impact in ["low", "moderate", "high"]
	input.fisma.categorize.system_categorization.overall_impact in ["low", "moderate", "high"]
}

# FIPS 199: the impact values are LOW, MODERATE and HIGH; NOT APPLICABLE is allowed only for the confidentiality of an
# information type. Every row must state all three (null or another word is not an impact level).
information_types_identified if {
	_listed(input.fisma.categorize.information_types)
	every info_type in input.fisma.categorize.information_types {
		_text(info_type.type_name)
		_impact(info_type.confidentiality_impact, {"low", "moderate", "high", "not_applicable", "n/a"})
		_impact(info_type.integrity_impact, {"low", "moderate", "high"})
		_impact(info_type.availability_impact, {"low", "moderate", "high"})
		_text(info_type.rationale)
	}
}

_impact(value, allowed) if {
	is_string(value)
	replace(lower(trim_space(value)), " ", "_") in allowed
}

impact_analysis_documented if {
	input.fisma.categorize.impact_analysis.methodology_documented == true
	input.fisma.categorize.impact_analysis.assumptions_documented == true
	input.fisma.categorize.impact_analysis.risk_factors_identified == true
	input.fisma.categorize.impact_analysis.business_impact_assessed == true
}

security_categorization_approved if {
	input.fisma.categorize.approval.system_owner_approved == true
	input.fisma.categorize.approval.senior_agency_iso_reviewed == true
	input.fisma.categorize.approval.authorizing_official_endorsed == true
}

# RMF Step 3: SELECT - Select appropriate security controls
default rmf_step_3_select_compliant := false

rmf_step_3_select_compliant if {
	security_control_baselines_selected
	control_tailoring_completed
	compensating_controls_identified
	security_control_allocation_documented
}

security_control_baselines_selected if {
	input.fisma.select.control_baselines.baseline_applied in ["low", "moderate", "high"]
	input.fisma.select.control_baselines.nist_sp_800_53_revision == "5"
	_listed(input.fisma.select.control_baselines.selected_controls)
}

# NIST SP 800-53 Rev 5 PL-11: "Tailor the selected control baseline by applying specified tailoring actions."
# PL-2a: the plan includes "a rationale for any tailoring decisions". A baseline used as published is possible, so an
# empty tailored_controls passes only when input.fisma.select.tailoring.tailoring_applied is the boolean false.
control_tailoring_completed if {
	_tailored_controls_evidence
	every tailored in input.fisma.select.tailoring.tailored_controls {
		_text(tailored.control_id)
		tailored.tailoring_action in ["add", "remove", "modify", "substitute"]
		_text(tailored.rationale)
		tailored.approval_documented == true
	}
}

# PL-11 discussion: tailoring includes "selecting compensating controls". None may be needed, so an empty
# compensating_controls passes only when input.fisma.select.compensating_controls_used is the boolean false.
compensating_controls_identified if {
	_compensating_controls_evidence
	every comp in input.fisma.select.compensating_controls {
		_text(comp.baseline_control_id)
		_text(comp.compensating_control_id)
		_text(comp.rationale)
		comp.risk_acceptance_documented == true
	}
}

# fisma.select.tailoring.tailored_controls is evidence only as an array (missing, null or another type is missing
# evidence). Empty passes only when fisma.select.tailoring.tailoring_applied is the boolean false; a non-empty list
# with that fact false is a contradiction, and with it null or not a boolean it is evidence that cannot be read.
_tailored_controls_evidence if {
	_listed(input.fisma.select.tailoring.tailored_controls)
	object.get(input.fisma.select.tailoring, "tailoring_applied", true) == true
}

_tailored_controls_evidence if {
	input.fisma.select.tailoring.tailored_controls == []
	_no_tailored_controls_declared
}

_no_tailored_controls_declared if input.fisma.select.tailoring.tailoring_applied == false

# fisma.select.compensating_controls is evidence only as an array (missing, null or another type is missing evidence).
# Empty passes only when fisma.select.compensating_controls_used is the boolean false; a non-empty list with that fact
# false is a contradiction, and with it null or not a boolean it is evidence that cannot be read.
_compensating_controls_evidence if {
	_listed(input.fisma.select.compensating_controls)
	object.get(input.fisma.select, "compensating_controls_used", true) == true
}

_compensating_controls_evidence if {
	input.fisma.select.compensating_controls == []
	_no_compensating_controls_declared
}

_no_compensating_controls_declared if input.fisma.select.compensating_controls_used == false

_text(value) if {
	is_string(value)
	trim_space(value) != ""
}

security_control_allocation_documented if {
	input.fisma.select.allocation.system_specific_controls_identified == true
	input.fisma.select.allocation.hybrid_controls_identified == true
	input.fisma.select.allocation.common_controls_identified == true
	input.fisma.select.allocation.responsibility_matrix_documented == true
}

# RMF Step 4: IMPLEMENT - Implement security controls
default rmf_step_4_implement_compliant := false

rmf_step_4_implement_compliant if {
	security_controls_implemented
	implementation_documented
	system_security_plan_developed
	control_implementation_evidence_available
}

# Library values, not figures from FISMA or the NIST Risk Management Framework (threshold review 2026-12-04).
# SP 800-37 Rev 2 Task I-1 reads "Implement the controls in the security and privacy plans." and states no
# percentage (https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-37r2.pdf). The share of
# controls that must be implemented before this check passes is therefore the organization's:
# input.org_defined.control_implementation_minimum_percent, a number above 0 and at most 100. When it is absent
# the library default of 95 applies (the number compared before 2026-12-16). A value that is supplied but is
# not such a number does not pass.
_impl_min_default := 95

_impl_min_supplied := object.get(input, ["org_defined", "control_implementation_minimum_percent"], null)

_impl_min := _impl_min_default if _impl_min_supplied == null

_impl_min := _impl_min_supplied if {
	is_number(_impl_min_supplied)
	_impl_min_supplied > 0
	_impl_min_supplied <= 100
}

default _impl_min_applied := null

_impl_min_applied := _impl_min

_impl_min_basis := "library default, not a figure from FISMA or SP 800-37; set input.org_defined.control_implementation_minimum_percent" if _impl_min_supplied == null

_impl_min_basis := "organization-defined, input.org_defined.control_implementation_minimum_percent" if {
	_impl_min_supplied != null
	_impl_min
}

_impl_min_basis := "not usable: input.org_defined.control_implementation_minimum_percent must be a number above 0 and at most 100" if {
	_impl_min_supplied != null
	not _impl_min
}

security_controls_implemented if {
	is_number(input.fisma.implement.controls.implementation_percentage)
	input.fisma.implement.controls.implementation_percentage >= _impl_min
	input.fisma.implement.controls.implementation_percentage <= 100
	input.fisma.implement.controls.configuration_management_applied == true
	input.fisma.implement.controls.change_control_applied == true
}

implementation_documented if {
	input.fisma.implement.documentation.control_descriptions_complete == true
	input.fisma.implement.documentation.implementation_guidance_followed == true
	input.fisma.implement.documentation.responsible_entities_identified == true
	input.fisma.implement.documentation.implementation_parameters_documented == true
}

system_security_plan_developed if {
	input.fisma.implement.ssp.document_exists == true
	input.fisma.implement.ssp.current_version == true
	input.fisma.implement.ssp.complete_control_descriptions == true
	input.fisma.implement.ssp.system_boundary_documented == true
	input.fisma.implement.ssp.interconnections_documented == true
}

control_implementation_evidence_available if {
	input.fisma.implement.evidence.artifacts_collected == true
	input.fisma.implement.evidence.testing_results_documented == true
	input.fisma.implement.evidence.configuration_baselines_established == true
	input.fisma.implement.evidence.procedures_documented == true
}

# RMF Step 5: ASSESS - Assess security control effectiveness
default rmf_step_5_assess_compliant := false

rmf_step_5_assess_compliant if {
	security_control_assessment_completed
	assessment_procedures_followed
	assessment_findings_documented
	remediation_plans_developed
}

security_control_assessment_completed if {
	input.fisma.assess.assessment.independent_assessor == true
	input.fisma.assess.assessment.assessment_plan_approved == true
	input.fisma.assess.assessment.all_controls_assessed == true
	input.fisma.assess.assessment.assessment_procedures_nist_800_53a == true
}

assessment_procedures_followed if {
	input.fisma.assess.procedures.examine_procedures_used == true
	input.fisma.assess.procedures.interview_procedures_used == true
	input.fisma.assess.procedures.test_procedures_used == true
	input.fisma.assess.procedures.depth_coverage_adequate == true
}

assessment_findings_documented if {
	input.fisma.assess.findings.security_assessment_report_complete == true
	input.fisma.assess.findings.deficiencies_identified == true
	input.fisma.assess.findings.recommendations_provided == true
	input.fisma.assess.findings.risk_ratings_assigned == true
}

# NIST SP 800-53 Rev 5 CA-5a: the POA&M documents "the planned remediation actions of the organization to correct
# weaknesses or deficiencies noted during the assessment of the controls and to reduce or eliminate known
# vulnerabilities in the system". plan_of_actions must be an array; an empty one passes only when
# input.fisma.assess.remediation.open_weaknesses_count is the number 0 (the fact fisma.ato reads for its POA&M).
remediation_plans_developed if {
	_poam_tracks_open_weaknesses
	every poa in input.fisma.assess.remediation.plan_of_actions {
		_text(poa.finding_id)
		_text(poa.remediation_strategy)
		_text(poa.target_completion_date)
		_text(poa.responsible_party)
		poa.risk_level in ["low", "moderate", "high", "very_high"]
	}
}

_poam_tracks_open_weaknesses if {
	_listed(input.fisma.assess.remediation.plan_of_actions)
}

_poam_tracks_open_weaknesses if {
	input.fisma.assess.remediation.plan_of_actions == []
	input.fisma.assess.remediation.open_weaknesses_count == 0
}

# RMF Step 6: AUTHORIZE - Make risk-based authorization decision
default rmf_step_6_authorize_compliant := false

rmf_step_6_authorize_compliant if {
	authorization_package_complete
	risk_assessment_conducted
	authorization_decision_documented
	authorization_granted
	terms_conditions_established
}

authorization_package_complete if {
	input.fisma.authorize["package"].system_security_plan_current == true
	input.fisma.authorize["package"].security_assessment_report_current == true
	input.fisma.authorize["package"].plan_of_action_milestones_current == true
	input.fisma.authorize["package"].risk_assessment_current == true
}

risk_assessment_conducted if {
	input.fisma.authorize.risk_assessment.methodology_documented == true
	input.fisma.authorize.risk_assessment.threat_analysis_completed == true
	input.fisma.authorize.risk_assessment.vulnerability_analysis_completed == true
	input.fisma.authorize.risk_assessment.risk_determination_documented == true
	input.fisma.authorize.risk_assessment.residual_risk_acceptable == true
}

# A decision of any kind (including "deny") that is documented and issued
# completes the paperwork; it does not authorize the system.
authorization_decision_documented if {
	input.fisma.authorize.decision.authorizing_official_decision in ["authorize", "deny", "interim_authorize"]
	input.fisma.authorize.decision.decision_rationale_documented == true
	input.fisma.authorize.decision.authorization_letter_issued == true
}

# Decision 2026-10-19: the system is authorized only by an "authorize" or
# "interim_authorize" decision. A documented denial leaves RMF-R non-compliant.
default authorization_granted := false

authorization_granted if {
	input.fisma.authorize.decision.authorizing_official_decision == "authorize"
	_authorization_date_current
}

authorization_granted if {
	input.fisma.authorize.decision.authorizing_official_decision == "interim_authorize"
	not _authorization_expired
}

# ── authorization expiry (2026-12-25 validation) ────────────────────────────────────────────────────────
# authorization_expiration_date (YYYY-MM-DD) is compared with input.fisma.assessment_date (YYYY-MM-DD) when it is
# given, else with the evaluation time. A date before that day is an expired authorization whatever the self-reported
# authorization_current says; a date that cannot be read is not a current authorization.
_auth_expiration_ns := time.parse_ns("2006-01-02", input.fisma.authorize.decision.authorization_expiration_date) if {
	is_string(input.fisma.authorize.decision.authorization_expiration_date)
}

_assessment_day_ns := time.parse_ns("2006-01-02", input.fisma.assessment_date) if {
	is_string(input.fisma.assessment_date)
} else := time.now_ns()

_authorization_expired if _auth_expiration_ns < _assessment_day_ns

_authorization_date_current if _auth_expiration_ns >= _assessment_day_ns

terms_conditions_established if {
	input.fisma.authorize.terms_conditions.authorization_boundary_defined == true
	input.fisma.authorize.terms_conditions.authorization_period_defined == true
	input.fisma.authorize.terms_conditions.conditions_compliance_required == true
	input.fisma.authorize.terms_conditions.reporting_requirements_defined == true
}

# RMF Step 7: MONITOR - Monitor security controls on an ongoing basis
default rmf_step_7_monitor_compliant := false

rmf_step_7_monitor_compliant if {
	continuous_monitoring_implemented
	configuration_management_monitored
	security_status_reporting_current
	ongoing_risk_assessments_conducted
}

continuous_monitoring_implemented if {
	input.fisma.monitor.continuous_monitoring.strategy_implemented == true
	input.fisma.monitor.continuous_monitoring.automated_tools_deployed == true
	input.fisma.monitor.continuous_monitoring.manual_assessments_scheduled == true
	input.fisma.monitor.continuous_monitoring.frequency_requirements_met == true
}

configuration_management_monitored if {
	input.fisma.monitor.configuration_management.baseline_configurations_maintained == true
	input.fisma.monitor.configuration_management.change_control_enforced == true
	input.fisma.monitor.configuration_management.configuration_deviations_tracked == true
	input.fisma.monitor.configuration_management.unauthorized_changes_detected == true
}

security_status_reporting_current if {
	input.fisma.monitor.reporting.security_status_reports_current == true
	input.fisma.monitor.reporting.metrics_collection_automated == true
	input.fisma.monitor.reporting.dashboard_updates_current == true
	input.fisma.monitor.reporting.escalation_procedures_followed == true
}

ongoing_risk_assessments_conducted if {
	input.fisma.monitor.ongoing_assessments.risk_reassessments_scheduled == true
	input.fisma.monitor.ongoing_assessments.control_assessments_ongoing == true
	input.fisma.monitor.ongoing_assessments.threat_intelligence_integrated == true
	input.fisma.monitor.ongoing_assessments.vulnerability_assessments_current == true
}

# FISMA Compliance Scoring
# The share of the seven RMF steps that pass. A malformed input.org_defined block is a finding that makes the
# report non-compliant without failing a step, so the score is capped at 99 while it stands: 100 means compliant.
fisma_compliance_score := min([99, _step_score]) if _op_block_not_object

else := _step_score

_step_score := score if {
	total_checks := 7
	passed_checks := count([check |
		checks := [
			rmf_step_1_prepare_compliant,
			rmf_step_2_categorize_compliant,
			rmf_step_3_select_compliant,
			rmf_step_4_implement_compliant,
			rmf_step_5_assess_compliant,
			rmf_step_6_authorize_compliant,
			rmf_step_7_monitor_compliant,
		]
		check := checks[_]
		check == true
	])
	score := (passed_checks * 100) / total_checks
}

# FISMA Violations
fisma_violations := violations if {
	prepare_violations := [violation |
		not rmf_step_1_prepare_compliant
		violation := {
			"rmf_step": "RMF-P",
			"step_name": "Prepare",
			"severity": "high",
			"description": "Organizational preparation for risk management is incomplete",
			"remediation": "Complete risk strategy, role assignments, and common control identification",
		}
	]

	categorize_violations := [violation |
		not rmf_step_2_categorize_compliant
		violation := {
			"rmf_step": "RMF-C",
			"step_name": "Categorize",
			"severity": "critical",
			"description": "System security categorization is incomplete or incorrect",
			"remediation": "Complete FIPS 199 categorization and obtain required approvals",
		}
	]

	select_violations := [violation |
		not rmf_step_3_select_compliant
		violation := {
			"rmf_step": "RMF-S",
			"step_name": "Select",
			"severity": "high",
			"description": "Security control selection and tailoring is incomplete",
			"remediation": "Apply appropriate control baselines and complete tailoring decisions",
		}
	]

	implement_violations := [violation |
		not rmf_step_4_implement_compliant
		violation := {
			"rmf_step": "RMF-I",
			"step_name": "Implement",
			"severity": "critical",
			"description": sprintf("Security control implementation is incomplete (minimum implemented share applied: %v percent; %s)", [_impl_min_applied, _impl_min_basis]),
			"remediation": "Complete control implementation and develop System Security Plan",
		}
	]

	assess_violations := [violation |
		not rmf_step_5_assess_compliant
		violation := {
			"rmf_step": "RMF-A",
			"step_name": "Assess",
			"severity": "high",
			"description": "Security control assessment is incomplete",
			"remediation": "Complete independent assessment and document findings",
		}
	]

	authorize_violations := [violation |
		not rmf_step_6_authorize_compliant
		violation := {
			"rmf_step": "RMF-R",
			"step_name": "Authorize",
			"severity": "critical",
			"description": "System authorization is incomplete or expired",
			"remediation": "Complete authorization package and obtain ATO decision",
		}
	]

	monitor_violations := [violation |
		not rmf_step_7_monitor_compliant
		violation := {
			"rmf_step": "RMF-M",
			"step_name": "Monitor",
			"severity": "high",
			"description": "Continuous monitoring is not properly implemented",
			"remediation": "Implement continuous monitoring strategy and maintain current security status",
		}
	]

	step_violations := array.concat(prepare_violations, array.concat(categorize_violations, array.concat(select_violations, array.concat(implement_violations, array.concat(assess_violations, array.concat(authorize_violations, monitor_violations))))))
	violations := array.concat(_op_block_findings, step_violations)
}

# FISMA Compliance Level Determination
# The 70 / 85 / 95 bands are this library's reporting scale and are not taken from FISMA, the RMF or the IG
# FISMA metrics; the label is a summary of the score and decides nothing (compliance_status does).
# "COMPLIANT" is given only when fisma_compliant holds as well (threshold review 2026-12-04: the label was
# decided by the score alone); a score of 95 or more without it reads "SUBSTANTIALLY_COMPLIANT".
fisma_compliance_level := "COMPLIANT" if {
	is_number(fisma_compliance_score)
	fisma_compliance_score >= 95
	fisma_compliant
}

fisma_compliance_level := "SUBSTANTIALLY_COMPLIANT" if {
	is_number(fisma_compliance_score)
	fisma_compliance_score >= 95
	not fisma_compliant
}

fisma_compliance_level := "SUBSTANTIALLY_COMPLIANT" if {
	is_number(fisma_compliance_score)
	fisma_compliance_score >= 85
	fisma_compliance_score < 95
}

fisma_compliance_level := "PARTIALLY_COMPLIANT" if {
	is_number(fisma_compliance_score)
	fisma_compliance_score >= 70
	fisma_compliance_score < 85
}

fisma_compliance_level := "NON_COMPLIANT" if {
	is_number(fisma_compliance_score)
	fisma_compliance_score < 70
}

# Authorization Status Determination
authorization_status := "AUTHORIZED" if {
	input.fisma.authorize.decision.authorizing_official_decision == "authorize"
	_stated(input.fisma.authorize.decision.authorization_expiration_date)
	_authorization_date_current
	input.fisma.authorize.decision.authorization_current == true
}

authorization_status := "INTERIM_AUTHORIZED" if {
	input.fisma.authorize.decision.authorizing_official_decision == "interim_authorize"
	input.fisma.authorize.decision.interim_conditions_met == true
}

authorization_status := "DENIED" if {
	input.fisma.authorize.decision.authorizing_official_decision == "deny"
}

authorization_status := "NOT_AUTHORIZED" if {
	not input.fisma.authorize.decision.authorizing_official_decision
}

authorization_status := "EXPIRED" if {
	input.fisma.authorize.decision.authorizing_official_decision == "authorize"
	input.fisma.authorize.decision.authorization_current == false
}

authorization_status := "EXPIRED" if {
	input.fisma.authorize.decision.authorizing_official_decision == "authorize"
	_authorization_expired
}

# FISMA Assessment Report
# ── Organization parameters in the report (review 2026-12-16) ────────────────────────────────
# A parameter block that is present must be an object: a string or an array used to be ignored without a word.
# Every parameter this module applies is listed in the report (organization_parameters) with the value applied,
# this library's default and where the value came from. Each value looser than the default (a larger "max"
# limit, a smaller "min" limit) gets a notice, also listed in parameter_notices. A notice is information: it
# does not change which values pass.
_op_path := "input.org_defined"

_op_spec := {
	"control_implementation_minimum_percent": {"default": 95, "limit": "min"},
}

_op_block_not_object := type_name(block) if {
	block := object.get(input, ["org_defined"], {})
	not is_object(block)
}

_op_raw(name) := object.get(input, ["org_defined", name], null)

default _op_applied(_) := null

_op_applied("control_implementation_minimum_percent") := _impl_min

_op_source(name) := "organization" if {
	_op_raw(name) != null
	_op_applied(name) == _op_raw(name)
} else := "not usable" if {
	_op_raw(name) != null
	_op_applied(name) == null
} else := "library default" if {
	_op_applied(name) != null
} else := "not supplied"

_op_looser(name) if {
	_op_source(name) == "organization"
	is_number(_op_spec[name].default)
	_op_spec[name].limit == "max"
	_op_applied(name) > _op_spec[name].default
}

_op_looser(name) if {
	_op_source(name) == "organization"
	is_number(_op_spec[name].default)
	_op_spec[name].limit == "min"
	_op_applied(name) < _op_spec[name].default
}

_op_notice(name) := sprintf("%s.%s is %v, looser than this library's default of %v; the organization set it", [_op_path, name, _op_applied(name), _op_spec[name].default])

_op_notice_part(name) := {"looser_than_default": true, "notice": _op_notice(name)} if {
	_op_looser(name)
} else := {"looser_than_default": false}

organization_parameters := [object.union(
	{
		"name": name,
		"path": sprintf("%s.%s", [_op_path, name]),
		"value": _op_applied(name),
		"library_default": _op_spec[name].default,
		"source": _op_source(name),
		"limit": _op_spec[name].limit,
	},
	_op_notice_part(name),
) |
	some name in sort(object.keys(_op_spec))
]

parameter_notices := [_op_notice(name) |
	some name in sort(object.keys(_op_spec))
	_op_looser(name)
]

_op_block_findings := [finding |
	t := _op_block_not_object
	finding := {
		"rmf_step": "INPUT",
		"step_name": "Organization-defined parameters",
		"severity": "high",
		"description": sprintf("input.org_defined is not an object (got %s); this library's defaults apply", [t]),
		"remediation": "Send input.org_defined as an object of named values, or leave it out to use the library defaults",
	}
]

fisma_assessment := {
	"organization_parameters": organization_parameters,
	"parameter_notices": parameter_notices,
	"compliance_status": fisma_compliant == true,
	"compliance_score": fisma_compliance_score,
	"compliance_level": fisma_compliance_level,
	"compliance_level_basis": "library reporting scale (70 / 85 / 95); not taken from FISMA, the RMF or the IG FISMA metrics",
	"control_implementation_minimum_percent": {"applied": _impl_min_applied, "basis": _impl_min_basis},
	"rmf_steps": [
		{
			"step": "RMF-P",
			"name": "Prepare",
			"compliant": rmf_step_1_prepare_compliant == true,
			"description": "Essential activities to prepare the organization to manage security and privacy risks",
		},
		{
			"step": "RMF-C",
			"name": "Categorize",
			"compliant": rmf_step_2_categorize_compliant == true,
			"description": "Categorize the system and information processed, stored, and transmitted",
		},
		{
			"step": "RMF-S",
			"name": "Select",
			"compliant": rmf_step_3_select_compliant == true,
			"description": "Select the set of NIST SP 800-53 controls to protect the system",
		},
		{
			"step": "RMF-I",
			"name": "Implement",
			"compliant": rmf_step_4_implement_compliant == true,
			"description": "Implement the controls and document how controls are deployed",
		},
		{
			"step": "RMF-A",
			"name": "Assess",
			"compliant": rmf_step_5_assess_compliant == true,
			"description": "Assess the controls to determine if they are implemented correctly and effective",
		},
		{
			"step": "RMF-R",
			"name": "Authorize",
			"compliant": rmf_step_6_authorize_compliant == true,
			"description": "Make a risk-based decision to authorize the system to operate",
		},
		{
			"step": "RMF-M",
			"name": "Monitor",
			"compliant": rmf_step_7_monitor_compliant == true,
			"description": "Monitor the system and its controls on an ongoing basis",
		},
	],
	"total_violations": count(fisma_violations),
	"violations": fisma_violations,
}

# FISMA Metadata
fisma_metadata := {
	"framework_name": "Federal Information Security Modernization Act (FISMA)",
	"version": "2014",
	"implementation_standard": "NIST Risk Management Framework (RMF)",
	"control_catalog": "NIST SP 800-53 Revision 5",
	"last_updated": "2025-01-06",
	"regulatory_authority": "Office of Management and Budget (OMB)",
	"applicable_entities": ["Federal agencies", "Federal contractors", "Federal information systems"],
	"enforcement_mechanism": "OMB oversight and reporting requirements",
	"penalties": "Varies by agency policy and contract requirements",
	"scope": "All federal information systems and data",
}

# Framework-key entrypoint: the product reads /v1/data/fisma/main/compliance_report. This package
# names its report `fisma_assessment`; expose it under the shared name with an explicit `compliant` and a
# fail-closed default so the entrypoint is never undefined.
default compliance_report := {
	"framework_key": "fisma",
	"compliant": false,
	"fail_closed": true,
	"violations": [{"control": "FAIL-CLOSED", "title": "no report produced for fisma; this is not a passing result"}],
	"violation_count": 1,
	"failed_controls": 1,
	"passed_controls": 0,
	"total_controls": 1,
}

# The product reads violations, violation_count and total_controls: the seven RMF steps are the controls this
# assessment decides on. total_controls is 7 (it was max(7, count(findings)), which counted findings as controls);
# failed_controls counts the steps not met (a step fails when its evidence is missing too); a report that is not
# compliant has at least one failed control, also when only the input.org_defined finding is open.
total_controls := 7

_steps_met := count([s |
	some s in [
		rmf_step_1_prepare_compliant,
		rmf_step_2_categorize_compliant,
		rmf_step_3_select_compliant,
		rmf_step_4_implement_compliant,
		rmf_step_5_assess_compliant,
		rmf_step_6_authorize_compliant,
		rmf_step_7_monitor_compliant,
	]
	s == true
])

_failed_at_least := 0 if {
	_entrypoint_compliant
} else := 1

failed_controls := max([total_controls - _steps_met, _failed_at_least])

passed_controls := total_controls - failed_controls

compliance_report := object.union(fisma_assessment, {
	"framework_key": "fisma",
	"compliant": _entrypoint_compliant,
	"violation_count": count(fisma_violations),
	"failed_controls": failed_controls,
	"passed_controls": passed_controls,
	"total_controls": total_controls,
})

default _entrypoint_compliant := false

_entrypoint_compliant if fisma_assessment.compliance_status == true

# A fact that states something: a text that is not blank, a number, or a list or object that holds at least one such
# value. `x != ""` was true for null, true and [null].
_stated(value) if {
	is_string(value)
	trim_space(value) != ""
}

_stated(value) if is_number(value)

_stated(value) if {
	some entry in value
	not entry in {null, ""}
	not entry in [[], {}]
}

# An evidence list: an array with at least one entry, each entry a text, a number or an object that states something.
# count() alone also accepts a text, an object and [null].
_listed(value) if {
	is_array(value)
	count(value) > 0
	every entry in value {
		_stated(entry)
	}
}
