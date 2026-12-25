# METADATA
# title: "Authority to Operate (ATO) Assessment Policy"
# custom:
#   class: compliance
#   framework: fisma
#   source: nist
#   domains: [us-federal]
#   coverage:
#     checks: 10
#     cited: 4
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: none
#     guard: n/a
#     as_of: v2.7.0
package fisma.ato

import rego.v1

# Authority to Operate (ATO) Assessment Policy
# RMF Step 6: Authorize - Risk-based authorization decision for federal information systems
# Evaluates readiness for ATO based on complete authorization package and risk assessment

# Main ATO Readiness Assessment
default ato_ready := false

ato_ready if {
	# a malformed input.org_defined block is a finding (see _op_block_findings)
	not _op_block_not_object
	authorization_package_complete
	risk_assessment_acceptable
	security_controls_effective
	plan_of_actions_acceptable
	authorizing_official_prepared
	ongoing_authorization_considerations
}

# Authorization Package Completeness
default authorization_package_complete := false

authorization_package_complete if {
	system_security_plan_adequate
	security_assessment_report_adequate
	plan_of_action_milestones_adequate
	risk_assessment_report_adequate
	supporting_documentation_complete
}

system_security_plan_adequate if {
	input.ato.authorization_package.ssp.document_current == true
	input.ato.authorization_package.ssp.version_approved == true
	input.ato.authorization_package.ssp.system_categorization_documented == true
	input.ato.authorization_package.ssp.control_implementation_documented == true
	input.ato.authorization_package.ssp.system_boundary_defined == true
	input.ato.authorization_package.ssp.interconnections_documented == true
	input.ato.authorization_package.ssp.responsible_parties_identified == true
}

security_assessment_report_adequate if {
	input.ato.authorization_package.sar.independent_assessment_conducted == true
	input.ato.authorization_package.sar.assessment_procedures_followed == true
	input.ato.authorization_package.sar.all_controls_assessed == true
	input.ato.authorization_package.sar.findings_documented == true
	input.ato.authorization_package.sar.recommendations_provided == true
	input.ato.authorization_package.sar.risk_ratings_assigned == true
	input.ato.authorization_package.sar.assessment_current == true
}

# NIST SP 800-53 Rev 5 CA-5a: the POA&M documents "the planned remediation actions of the organization to correct
# weaknesses or deficiencies noted during the assessment of the controls and to reduce or eliminate known
# vulnerabilities in the system". Facts (input.ato.authorization_package.poam): action_items must be an array; an empty
# one is adequate only when open_weaknesses_count is 0 and no identified_vulnerabilities are listed.
default plan_of_action_milestones_adequate := false

plan_of_action_milestones_adequate if {
	count(poam_evidence_findings) == 0
	_poam.risk_tolerance_acceptable == true
}

_poam := input.ato.authorization_package.poam

poam_evidence_findings contains "NIST SP 800-53 CA-5: evidence missing: input.ato.authorization_package.poam.action_items must be an array of POA&M items (a missing POA&M is not an empty one)" if {
	not _poam_items_is_array
}

poam_evidence_findings contains "NIST SP 800-53 CA-5: the POA&M has no items; that is adequate only when input.ato.authorization_package.poam.open_weaknesses_count is the number 0" if {
	_poam.action_items == []
	not _no_open_weaknesses
}

poam_evidence_findings contains msg if {
	_poam.action_items == []
	known := input.ato.risk_assessment.vulnerabilities.identified_vulnerabilities
	is_array(known)
	count(known) > 0
	msg := sprintf("NIST SP 800-53 CA-5: the POA&M has no items but risk_assessment.vulnerabilities.identified_vulnerabilities lists %d", [count(known)])
}

poam_evidence_findings contains msg if {
	_poam_items_is_array
	some i, item in _poam.action_items
	not _poam_item_complete(item)
	msg := sprintf("NIST SP 800-53 CA-5: POA&M item %d is incomplete: it needs non-empty strings weakness_id, description, resources_required, completion_date and a listed risk_rating and status", [i])
}

_poam_items_is_array if is_array(_poam.action_items)

_no_open_weaknesses if _poam.open_weaknesses_count == 0

_poam_item_complete(item) if {
	item.risk_rating in ["low", "moderate", "high", "very_high"]
	item.status in ["ongoing", "completed", "delayed", "not_started"]
	every field in ["weakness_id", "description", "resources_required", "completion_date"] {
		is_string(item[field])
		trim_space(item[field]) != ""
	}
}

risk_assessment_report_adequate if {
	input.ato.authorization_package.risk_assessment.methodology_documented == true
	input.ato.authorization_package.risk_assessment.threat_sources_identified == true
	input.ato.authorization_package.risk_assessment.vulnerabilities_identified == true
	input.ato.authorization_package.risk_assessment.likelihood_determined == true
	input.ato.authorization_package.risk_assessment.impact_analyzed == true
	input.ato.authorization_package.risk_assessment.risk_determination_made == true
	input.ato.authorization_package.risk_assessment.current_assessment == true
}

supporting_documentation_complete if {
	input.ato.authorization_package.supporting_docs.contingency_plan_current == true
	input.ato.authorization_package.supporting_docs.configuration_management_plan == true
	input.ato.authorization_package.supporting_docs.incident_response_plan == true
	input.ato.authorization_package.supporting_docs.continuous_monitoring_plan == true
	input.ato.authorization_package.supporting_docs.privacy_impact_assessment == true
	input.ato.authorization_package.supporting_docs.interconnection_agreements == true
}

# Risk Assessment and Acceptability
default risk_assessment_acceptable := false

risk_assessment_acceptable if {
	threat_assessment_comprehensive
	vulnerability_assessment_current
	risk_analysis_thorough
	residual_risk_acceptable
}

threat_assessment_comprehensive if {
	_listed(input.ato.risk_assessment.threats.threat_sources)
	every threat in input.ato.risk_assessment.threats.threat_sources {
		_stated(threat.threat_source)
		_stated(threat.threat_events)
		threat.likelihood in ["very_low", "low", "moderate", "high", "very_high"]
		_stated(threat.threat_scenario)
	}
	input.ato.risk_assessment.threats.threat_intelligence_considered == true
}

vulnerability_assessment_current if {
	input.ato.risk_assessment.vulnerabilities.vulnerability_scan_current == true
	input.ato.risk_assessment.vulnerabilities.penetration_test_current == true
	input.ato.risk_assessment.vulnerabilities.configuration_review_current == true
	input.ato.risk_assessment.vulnerabilities.code_review_conducted == true
	is_array(input.ato.risk_assessment.vulnerabilities.identified_vulnerabilities)
}

risk_analysis_thorough if {
	input.ato.risk_assessment.analysis.threat_vulnerability_pairing == true
	input.ato.risk_assessment.analysis.likelihood_determination == true
	input.ato.risk_assessment.analysis.impact_analysis == true
	input.ato.risk_assessment.analysis.risk_calculation == true
	input.ato.risk_assessment.analysis.uncertainty_factors_considered == true
}

residual_risk_acceptable if {
	input.ato.risk_assessment.residual_risk.overall_risk_level in ["low", "moderate"]
	input.ato.risk_assessment.residual_risk.high_risks_mitigated == true
	input.ato.risk_assessment.residual_risk.risk_tolerance_within_limits == true
	input.ato.risk_assessment.residual_risk.compensating_controls_effective == true
}

# Security Controls Effectiveness
default security_controls_effective := false

security_controls_effective if {
	control_implementation_verified
	control_testing_adequate
	control_deficiencies_addressed
	control_inheritance_validated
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

# The interim and conditional outcomes of ato_decision_recommendation use two more library values. SP 800-37
# Rev 2 Task R-4 lists the outputs "Authorization to operate, authorization to use, common control
# authorization; denial of ..." and states neither figure:
#   input.org_defined.interim_authorization_critical_items_days   default 90  critical POA&M items close within
#   input.org_defined.conditional_authorization_max_poam_items    default 10  open POA&M items at most
# Each must be a number above zero when supplied; a supplied value that is not closes that branch.
_ato_param_defaults := {
	"interim_authorization_critical_items_days": 90,
	"conditional_authorization_max_poam_items": 10,
}

_ato_param_supplied(name) := object.get(input, ["org_defined", name], null)

_ato_param(name) := _ato_param_defaults[name] if _ato_param_supplied(name) == null

default _ato_param_applied(_) := null

_ato_param_applied(name) := _ato_param(name)

_ato_param(name) := v if {
	v := _ato_param_supplied(name)
	is_number(v)
	v > 0
}

control_implementation_verified if {
	is_number(input.ato.controls.implementation.implementation_percentage)
	input.ato.controls.implementation.implementation_percentage >= _impl_min
	input.ato.controls.implementation.implementation_percentage <= 100
	input.ato.controls.implementation.evidence_artifacts_available == true
	input.ato.controls.implementation.configuration_verified == true
	input.ato.controls.implementation.procedures_documented == true
}

control_testing_adequate if {
	input.ato.controls.testing.examine_procedures_conducted == true
	input.ato.controls.testing.interview_procedures_conducted == true
	input.ato.controls.testing.test_procedures_conducted == true
	input.ato.controls.testing.sampling_adequate == true
	input.ato.controls.testing.independent_testing == true
}

control_deficiencies_addressed if {
	input.ato.controls.deficiencies.critical_deficiencies_resolved == true
	input.ato.controls.deficiencies.high_deficiencies_plan_approved == true
	input.ato.controls.deficiencies.moderate_deficiencies_documented == true
	input.ato.controls.deficiencies.compensating_controls_implemented == true
}

control_inheritance_validated if {
	input.ato.controls.inheritance.common_controls_authorized == true
	input.ato.controls.inheritance.inheritance_documented == true
	input.ato.controls.inheritance.provider_assessments_current == true
	input.ato.controls.inheritance.responsibility_matrix_accurate == true
}

# Plan of Action and Milestones (POA&M) Acceptability
default plan_of_actions_acceptable := false

plan_of_actions_acceptable if {
	poam_completeness_adequate
	remediation_plans_reasonable
	resource_allocation_adequate
	timeline_realistic
}

poam_completeness_adequate if {
	input.ato.poam.completeness.all_weaknesses_documented == true
	input.ato.poam.completeness.root_cause_analysis_conducted == true
	input.ato.poam.completeness.risk_ratings_accurate == true
	input.ato.poam.completeness.dependencies_identified == true
}

remediation_plans_reasonable if {
	input.ato.poam.remediation.strategies_documented == true
	input.ato.poam.remediation.alternative_approaches_considered == true
	input.ato.poam.remediation.cost_benefit_analyzed == true
	input.ato.poam.remediation.feasibility_assessed == true
}

resource_allocation_adequate if {
	input.ato.poam.resources.funding_identified == true
	input.ato.poam.resources.personnel_assigned == true
	input.ato.poam.resources.technical_resources_available == true
	input.ato.poam.resources.vendor_support_confirmed == true
}

timeline_realistic if {
	input.ato.poam.timeline.milestones_reasonable == true
	input.ato.poam.timeline.dependencies_considered == true
	input.ato.poam.timeline.contingency_planning == true
	input.ato.poam.timeline.progress_tracking_implemented == true
}

# Authorizing Official Preparedness
default authorizing_official_prepared := false

authorizing_official_prepared if {
	ao_role_understanding
	risk_decision_framework
	oversight_mechanisms
	accountability_measures
}

ao_role_understanding if {
	input.ato.authorizing_official.role.authority_documented == true
	input.ato.authorizing_official.role.responsibilities_understood == true
	input.ato.authorizing_official.role.accountability_accepted == true
	input.ato.authorizing_official.role.decision_criteria_established == true
}

risk_decision_framework if {
	input.ato.authorizing_official.decision_framework.risk_tolerance_defined == true
	input.ato.authorizing_official.decision_framework.decision_criteria_documented == true
	input.ato.authorizing_official.decision_framework.escalation_procedures == true
	input.ato.authorizing_official.decision_framework.review_process_established == true
}

oversight_mechanisms if {
	input.ato.authorizing_official.oversight.monitoring_requirements_defined == true
	input.ato.authorizing_official.oversight.reporting_requirements_established == true
	input.ato.authorizing_official.oversight.review_cycles_scheduled == true
	input.ato.authorizing_official.oversight.performance_metrics_defined == true
}

accountability_measures if {
	input.ato.authorizing_official.accountability.responsibility_matrix_signed == true
	input.ato.authorizing_official.accountability.delegation_documented == true
	input.ato.authorizing_official.accountability.backup_ao_identified == true
	input.ato.authorizing_official.accountability.succession_planning == true
}

# Ongoing Authorization Considerations
default ongoing_authorization_considerations := false

ongoing_authorization_considerations if {
	continuous_monitoring_ready
	reauthorization_planning
	change_management_integration
	incident_response_coordination
}

# False, not undefined, until it holds (audit 2026-12-14 follow-up).
default continuous_monitoring_ready := false

continuous_monitoring_ready if {
	input.ato.ongoing.continuous_monitoring.strategy_approved == true
	input.ato.ongoing.continuous_monitoring.tools_configured == true
	input.ato.ongoing.continuous_monitoring.procedures_documented == true
	input.ato.ongoing.continuous_monitoring.reporting_established == true
}

reauthorization_planning if {
	input.ato.ongoing.reauthorization.schedule_established == true
	input.ato.ongoing.reauthorization.triggers_defined == true
	input.ato.ongoing.reauthorization.process_documented == true
	input.ato.ongoing.reauthorization.resource_planning == true
}

change_management_integration if {
	input.ato.ongoing.change_management.change_control_process == true
	input.ato.ongoing.change_management.impact_assessment_procedures == true
	input.ato.ongoing.change_management.authorization_updates == true
	input.ato.ongoing.change_management.stakeholder_notification == true
}

incident_response_coordination if {
	input.ato.ongoing.incident_response.incident_procedures_current == true
	input.ato.ongoing.incident_response.coordination_mechanisms == true
	input.ato.ongoing.incident_response.impact_assessment_process == true
	input.ato.ongoing.incident_response.authorization_review_triggers == true
}

# ATO Decision Recommendation
# A complete rule evaluated as a single else-chain so exactly one outcome can
# fire. Order is most restrictive first: when several outcomes would apply, the
# more conservative one wins (previously AUTHORIZE and AUTHORIZE_WITH_CONDITIONS
# could both fire and make the rule a conflict error). Any package that no
# branch covers falls through to DENY (fail closed).
default ato_decision_recommendation := "DENY"

# regal ignore:rule-assigns-default
ato_decision_recommendation := "DENY" if {
	input.ato.risk_assessment.residual_risk.overall_risk_level in ["high", "very_high"]
} else := "DENY" if {
	not authorization_package_complete
} else := "INTERIM_AUTHORIZE" if {
	input.ato.risk_assessment.residual_risk.overall_risk_level == "moderate"
	input.ato.controls.deficiencies.critical_deficiencies_resolved == false
	is_number(input.ato.poam.timeline.critical_items_timeline)
	input.ato.poam.timeline.critical_items_timeline > 0
	input.ato.poam.timeline.critical_items_timeline <= _ato_param("interim_authorization_critical_items_days")
} else := "AUTHORIZE_WITH_CONDITIONS" if {
	security_controls_effective
	input.ato.risk_assessment.residual_risk.overall_risk_level == "moderate"
	_listed(input.ato.authorization_package.poam.action_items)
	count(input.ato.authorization_package.poam.action_items) <= _ato_param("conditional_authorization_max_poam_items")
} else := "AUTHORIZE" if {
	ato_ready
	input.ato.risk_assessment.residual_risk.overall_risk_level in ["low", "moderate"]
	input.ato.controls.deficiencies.critical_deficiencies_resolved == true
}

# ATO Readiness Score
ato_readiness_score := score if {
	total_areas := 6
	passed_areas = count([area |
		areas = [
			authorization_package_complete,
			risk_assessment_acceptable,
			security_controls_effective,
			plan_of_actions_acceptable,
			authorizing_official_prepared,
			ongoing_authorization_considerations,
		]
		area = areas[_]
		area == true
	])
	score := (passed_areas * 100) / total_areas
}

# ATO Deficiencies
ato_deficiencies := deficiencies if {
	package_deficiencies = [deficiency |
		not authorization_package_complete
		deficiency = {
			"area": "Authorization Package",
			"severity": "critical",
			"description": "Authorization package is incomplete or inadequate",
			"remediation": "Complete SSP, SAR, POA&M, risk assessment, and supporting documentation",
		}
	]

	risk_deficiencies = [deficiency |
		not risk_assessment_acceptable
		deficiency = {
			"area": "Risk Assessment",
			"severity": "high",
			"description": "Risk assessment is inadequate or residual risk is unacceptable",
			"remediation": "Conduct comprehensive threat and vulnerability assessments, analyze risks thoroughly",
		}
	]

	control_deficiencies = [deficiency |
		not security_controls_effective
		deficiency = {
			"area": "Security Controls",
			"severity": "critical",
			"description": "Security controls are not effectively implemented or tested",
			"remediation": "Complete control implementation, conduct adequate testing, address deficiencies",
		}
	]

	poam_deficiencies = [deficiency |
		not plan_of_actions_acceptable
		deficiency = {
			"area": "Plan of Action and Milestones",
			"severity": "high",
			"description": "POA&M is incomplete or remediation plans are inadequate",
			"remediation": "Develop complete remediation plans with realistic timelines and adequate resources",
		}
	]

	ao_deficiencies = [deficiency |
		not authorizing_official_prepared
		deficiency = {
			"area": "Authorizing Official Preparedness",
			"severity": "medium",
			"description": "Authorizing Official is not adequately prepared for risk-based decision",
			"remediation": "Establish decision framework, oversight mechanisms, and accountability measures",
		}
	]

	ongoing_deficiencies = [deficiency |
		not ongoing_authorization_considerations
		deficiency = {
			"area": "Ongoing Authorization",
			"severity": "medium",
			"description": "Ongoing authorization considerations are not adequately addressed",
			"remediation": "Prepare continuous monitoring, reauthorization planning, and change management integration",
		}
	]

	area_deficiencies := array.concat(package_deficiencies, array.concat(risk_deficiencies, array.concat(control_deficiencies, array.concat(poam_deficiencies, array.concat(ao_deficiencies, ongoing_deficiencies)))))
	deficiencies := array.concat(_op_block_findings, area_deficiencies)
}

# ATO Assessment Report
# ── Organization parameters in the report (review 2026-12-16) ────────────────────────────────
# A parameter block that is present must be an object: a string or an array used to be ignored without a word.
# Every parameter this module applies is listed in the report (organization_parameters) with the value applied,
# this library's default and where the value came from. Each value looser than the default (a larger "max"
# limit, a smaller "min" limit) gets a notice, also listed in parameter_notices. A notice is information: it
# does not change which values pass.
_op_path := "input.org_defined"

_op_spec := {
	"conditional_authorization_max_poam_items": {"default": 10, "limit": "max"},
	"control_implementation_minimum_percent": {"default": 95, "limit": "min"},
	"interim_authorization_critical_items_days": {"default": 90, "limit": "max"},
}

_op_block_not_object := type_name(block) if {
	block := object.get(input, ["org_defined"], {})
	not is_object(block)
}

_op_raw(name) := object.get(input, ["org_defined", name], null)

default _op_applied(_) := null

_op_applied("control_implementation_minimum_percent") := _impl_min

_op_applied(name) := _ato_param(name) if name in object.keys(_ato_param_defaults)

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
		"area": "Organization-defined parameters",
		"severity": "high",
		"description": sprintf("input.org_defined is not an object (got %s); this library's defaults apply", [t]),
		"remediation": "Send input.org_defined as an object of named values, or leave it out to use the library defaults",
	}
]

ato_assessment := {
	"organization_parameters": organization_parameters,
	"parameter_notices": parameter_notices,
	"ato_ready": ato_ready == true,
	"readiness_score": ato_readiness_score,
	"decision_recommendation": ato_decision_recommendation,
	"decision_recommendation_basis": "library heuristic; SP 800-37 Rev 2 leaves the decision to the authorizing official and states no item count, day count or implementation percentage",
	"organization_defined": {
		"control_implementation_minimum_percent": {"applied": _impl_min_applied, "basis": _impl_min_basis},
		"interim_authorization_critical_items_days": _ato_param_applied("interim_authorization_critical_items_days"),
		"conditional_authorization_max_poam_items": _ato_param_applied("conditional_authorization_max_poam_items"),
	},
	"assessment_areas": [
		{
			"area": "Authorization Package",
			"ready": authorization_package_complete == true,
			"description": "Completeness of authorization package documentation",
		},
		{
			"area": "Risk Assessment",
			"ready": risk_assessment_acceptable == true,
			"description": "Adequacy of risk assessment and residual risk acceptability",
		},
		{
			"area": "Security Controls",
			"ready": security_controls_effective == true,
			"description": "Effectiveness of security control implementation and testing",
		},
		{
			"area": "Plan of Action and Milestones",
			"ready": plan_of_actions_acceptable == true,
			"description": "Adequacy of remediation plans and timelines",
		},
		{
			"area": "Authorizing Official Preparedness",
			"ready": authorizing_official_prepared == true,
			"description": "Readiness of Authorizing Official for risk-based decision",
		},
		{
			"area": "Ongoing Authorization",
			"ready": ongoing_authorization_considerations == true,
			"description": "Preparedness for ongoing authorization and monitoring",
		},
	],
	"poam_evidence_findings": poam_evidence_findings,
	"total_deficiencies": count(ato_deficiencies),
	"deficiencies": ato_deficiencies,
}

# ATO Metadata
ato_metadata := {
	"framework": "NIST Risk Management Framework (RMF)",
	"rmf_step": "RMF-R (Authorize)",
	"purpose": "Authority to Operate readiness assessment",
	"authority": "Authorizing Official risk-based decision",
	"scope": "Federal information systems subject to FISMA requirements",
	"decision_types": ["Authorize", "Authorize with Conditions", "Interim Authorize", "Deny"],
	"last_updated": "2025-01-06",
}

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
