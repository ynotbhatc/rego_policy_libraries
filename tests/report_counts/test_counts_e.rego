# Batch E: uniform control counts (passed_controls, failed_controls, total_controls) in compliance_report.
package report_counts_e_test

import rego.v1

_ids(t) := sort([id | some id, _ in t])

_part(t) := {id: true | some id in array.slice(_ids(t), 2, count(t))}

_all(t) := {id: true | some id, _ in t}

# ---- NIST AI 600-1
_gai := data.nist.ai_600_1.main

test_600_1_partial if {
	r := _gai.compliance_report with input as {"nist_ai_600_1": {"scope": {"generative_ai": true}, "actions": _part(_gai.actions)}}
	r.total_controls == 212
	r.failed_controls == 2
	r.passed_controls == 210
	r.compliant == false
}

test_600_1_all_true if {
	r := _gai.compliance_report with input as {"nist_ai_600_1": {"scope": {"generative_ai": true}, "actions": _all(_gai.actions)}}
	r.failed_controls == 0
	r.passed_controls == 212
	r.compliant == true
}

test_600_1_out_of_scope if {
	r := _gai.compliance_report with input as {"nist_ai_600_1": {"scope": {"generative_ai": false}}}
	r.failed_controls == 0
	r.passed_controls == 0
	r.not_applicable_controls == 212
	r.compliant == true
}

test_600_1_empty if {
	r := _gai.compliance_report with input as {}
	r.failed_controls == 212
	r.passed_controls == 0
	r.compliant == false
}

# ---- NIST AI RMF 1.0 (and the nist_ai_rmf key bridge)
_rmf_facts := {
	"govern": {
		"ai_governance_roles_defined": true,
		"ai_risk_tolerance_defined": true,
		"team_diversity_considered": true,
		"organizational_training_on_ai_risk": true,
	},
	"map": {"intended_use_documented": true},
	"measure": {
		"ai_risk_metrics_defined": true,
		"bias_testing_conducted": true,
		"performance_monitored_post_deployment": true,
		"privacy_risk_assessed": true,
		"explainability_assessed": true,
		"regular_risk_assessments": true,
	},
	"manage": {
		"risk_treatment_plans_documented": true,
		"human_override_available": true,
		"retire_plan_documented": true,
	},
	"ai_system": {"name": "ResumeRanker", "fairness_assessed": true},
	"assessment_date": "2026-10-14",
}

_rmf_subs := data.nist.ai_rmf.main.subcategories

_rmf_att := {sid: true | some sid, s in _rmf_subs; s.basis == "attestation"}

_rmf_green := object.union(_rmf_facts, {
	"nist_ai_rmf": {"subcategories": _rmf_att},
	"nist_ai_600_1": {"scope": {"generative_ai": false}},
})

test_ai_rmf_green if {
	r := data.nist.ai_rmf.main.compliance_report with input as _rmf_green
	r.compliant == true
	r.total_controls == 72
	r.failed_controls == 0
	r.passed_controls == 72
}

test_ai_rmf_two_attestations_removed if {
	two := array.slice(_ids(_rmf_att), 0, 2)
	inp := object.union(object.remove(_rmf_green, ["nist_ai_rmf"]), {"nist_ai_rmf": {"subcategories": object.remove(_rmf_att, two)}})
	r := data.nist.ai_rmf.main.compliance_report with input as inp
	r.compliant == false
	r.failed_controls == 2
	r.passed_controls == 70
	r.total_controls == 72
}

test_ai_rmf_profile_in_scope_partial if {
	inp := object.union(_rmf_green, {"nist_ai_600_1": {"scope": {"generative_ai": true}, "actions": _part(data.nist.ai_600_1.main.actions)}})
	r := data.nist.ai_rmf.main.compliance_report with input as inp
	r.total_controls == 284
	r.failed_controls == 2
	r.passed_controls == 282
	r.compliant == false
}

test_ai_rmf_empty if {
	r := data.nist.ai_rmf.main.compliance_report with input as {}
	r.failed_controls == 72
	r.passed_controls == 0
	r.compliant == false
}

test_ai_rmf_bridge_green if {
	r := data.nist_ai_rmf.main.compliance_report with input as _rmf_green
	r.compliant == true
	r.failed_controls == 0
	r.passed_controls == 72
}

test_ai_rmf_bridge_partial if {
	two := array.slice(_ids(_rmf_att), 0, 2)
	inp := object.union(object.remove(_rmf_green, ["nist_ai_rmf"]), {"nist_ai_rmf": {"subcategories": object.remove(_rmf_att, two)}})
	r := data.nist_ai_rmf.main.compliance_report with input as inp
	r.failed_controls == 2
	r.passed_controls == 70
}

test_ai_rmf_bridge_empty if {
	r := data.nist_ai_rmf.main.compliance_report with input as {}
	r.failed_controls == 72
	r.passed_controls == 0
	r.compliant == false
}

# ---- NIST CSF 2.0 (and the nist_csf key bridge)
_csf_facts := {
	"identify": {
		"asset_management": {"physical_devices_inventoried": true, "organizational_communication_mapped": true, "resources_prioritized": true},
		"risk_assessment": {
			"asset_vulnerabilities_identified": true, "cyber_threat_intelligence_received": true,
			"threats_identified_and_documented": true, "potential_impacts_identified": true, "risk_determined": true,
		},
	},
	"detect": {
		"anomalies_events": {"detected_events_analyzed": true, "event_data_aggregated": true, "impact_determined": true},
		"continuous_monitoring": {"network_monitored": true, "physical_environment_monitored": true, "external_provider_activity_monitored": true},
	},
	"respond": {
		"analysis": {"vulnerability_disclosures_addressed": true},
		"communications": {"events_reported_within_criteria": true, "information_shared_with_stakeholders": true},
		"mitigation": {"incidents_contained": true},
	},
	"recover": {"recovery_planning": {"recovery_plan_executed": true}},
	"governance": {"risk_calculation": {"standardized_methodology": true, "consistent_metrics": true, "regular_monitoring": true}},
	"access_control": {
		"identity_proofing": {"verification_processes": true, "credential_binding": true, "assertion_mechanisms": true},
		"authentication": {"strong_authentication": true, "device_authentication": true, "multi_factor_required": true},
		"permissions": {"least_privilege_implemented": true, "separation_of_duties": true, "regular_access_reviews": true},
		"physical_access": {"controlled_access_points": true, "visitor_management": true, "monitoring_systems": true},
	},
	"awareness_training": {"all_users_trained": true, "regular_updates": true, "role_specific_training": true},
	"data_security": {
		"at_rest": {"encryption_implemented": true, "access_controls": true, "integrity_monitoring": true},
		"in_transit": {"encryption_required": true, "secure_protocols": true, "integrity_verification": true},
		"availability": {"capacity_planning": true, "redundancy_implemented": true, "performance_monitoring": true},
	},
	"information_protection": {"backups": {"regular_backups": true, "tested_restoration": true, "secure_storage": true}},
}

_csf_att := {sid: true | some sid, s in data.nist.csf.main.subcategories; s.basis == "attestation"}

_csf_green := object.union(_csf_facts, {"nist_csf": {"subcategories": _csf_att}})

test_csf_green if {
	r := data.nist.csf.main.compliance_report with input as _csf_green
	r.compliant == true
	r.total_controls == 106
	r.failed_controls == 0
	r.passed_controls == 106
}

test_csf_three_attestations_removed if {
	three := array.slice(_ids(_csf_att), 0, 3)
	inp := object.union(object.remove(_csf_green, ["nist_csf"]), {"nist_csf": {"subcategories": object.remove(_csf_att, three)}})
	r := data.nist.csf.main.compliance_report with input as inp
	r.compliant == false
	r.failed_controls == 3
	r.passed_controls == 103
}

test_csf_one_fact_removed_fails_its_controls if {
	inp := json.remove(_csf_green, ["recover"])
	r := data.nist.csf.main.compliance_report with input as inp
	r.compliant == false
	r.failed_controls >= 1
	r.failed_controls == count({s | some s, v in r.subcategories; v.satisfied == false})
	r.passed_controls == 106 - r.failed_controls
}

test_csf_empty if {
	r := data.nist.csf.main.compliance_report with input as {}
	r.failed_controls == 106
	r.passed_controls == 0
	r.compliant == false
}

test_csf_bridge_green if {
	r := data.nist_csf.main.compliance_report with input as _csf_green
	r.compliant == true
	r.failed_controls == 0
	r.passed_controls == 106
}

test_csf_bridge_partial if {
	three := array.slice(_ids(_csf_att), 0, 3)
	inp := object.union(object.remove(_csf_green, ["nist_csf"]), {"nist_csf": {"subcategories": object.remove(_csf_att, three)}})
	r := data.nist_csf.main.compliance_report with input as inp
	r.failed_controls == 3
	r.passed_controls == 103
}

test_csf_bridge_empty if {
	r := data.nist_csf.main.compliance_report with input as {}
	r.failed_controls == 106
	r.passed_controls == 0
}

# ---- NIST SP 800-37 RMF
_rmf_t := data.nist.rmf.main.tasks

_rmf_gates := {"uses_tailored_baselines_or_profiles": true, "prioritizes_systems_within_impact_level": true}

test_rmf_all_true if {
	r := data.nist.rmf.main.compliance_report with input as {"nist_rmf": object.union(_rmf_gates, {"tasks": _all(_rmf_t)})}
	r.compliant == true
	r.failed_controls == 0
	r.passed_controls == count(_rmf_t)
}

test_rmf_partial if {
	r := data.nist.rmf.main.compliance_report with input as {"nist_rmf": object.union(_rmf_gates, {"tasks": _part(_rmf_t)})}
	r.failed_controls == 2
	r.passed_controls == count(_rmf_t) - 2
	r.total_controls == count(_rmf_t)
}

test_rmf_gate_off_is_not_applicable if {
	inp := {"nist_rmf": {"uses_tailored_baselines_or_profiles": false, "prioritizes_systems_within_impact_level": false, "tasks": _all(_rmf_t)}}
	r := data.nist.rmf.main.compliance_report with input as inp
	r.tasks_not_applicable > 0
	r.failed_controls == 0
	r.passed_controls + r.tasks_not_applicable == r.total_controls
}

test_rmf_empty if {
	r := data.nist.rmf.main.compliance_report with input as {}
	r.failed_controls == count(_rmf_t)
	r.passed_controls == 0
	r.compliant == false
}

# ---- NIST SP 800-160 Vol. 2
_a160 := data.nist.sp800_160v2.main.approaches

test_160v2_all_true if {
	r := data.nist.sp800_160v2.main.compliance_report with input as {"nist_sp_800_160v2": {"approaches": _all(_a160)}}
	r.compliant == true
	r.failed_controls == 0
	r.passed_controls == count(_a160)
	r.not_applicable_controls == 0
}

test_160v2_partial if {
	r := data.nist.sp800_160v2.main.compliance_report with input as {"nist_sp_800_160v2": {"approaches": _part(_a160)}}
	r.failed_controls == 2
	r.passed_controls == count(_a160) - 2
}

test_160v2_gate_selects_one_technique if {
	r := data.nist.sp800_160v2.main.compliance_report with input as {"nist_sp_800_160v2": {"approaches": _all(_a160), "scope": {"techniques_selected": ["redundancy"]}}}
	r.compliant == true
	r.failed_controls == 0
	r.not_applicable_controls > 0
	r.passed_controls + r.not_applicable_controls == r.total_controls
}

test_160v2_empty if {
	r := data.nist.sp800_160v2.main.compliance_report with input as {}
	r.failed_controls == count(_a160)
	r.passed_controls == 0
	r.compliant == false
}
