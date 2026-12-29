# METADATA
# title: "NERC CIP (Critical Infrastructure Protection) Standards — Self-Contained Evaluator"
# custom:
#   class: ot
#   framework: nerc_cip
#   source: nerc
#   domains: [ot, energy, bulk-electric]
#   coverage:
#     checks: 16
#     cited: 2
#     density: orchestrator
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package nerc_cip_main

import rego.v1

# NERC CIP (Critical Infrastructure Protection) Standards — product entrypoint (framework key nerc_cip)
# Covers CIP-002 through CIP-015.
#
# Regulatory Authority: North American Electric Reliability Corporation (NERC)
# Enforced by: FERC (US), applicable provincial regulators (Canada)
#
# Each standard's verdict is taken from its section module (validation 2026-12-25, decision 2): CIP-002 to CIP-014
# from nerc_cip.cip_002 ... nerc_cip.cip_014 and CIP-015 from nerc_cip_cip015. This package reads those modules'
# rules (it calls no function of another package, so every file still loads on its own). Until 2026-12-25 it judged
# each standard on a few booleans of its own and the reviewed section logic (CIP-004 R5, CIP-007 35/15 days, CIP-008
# R4, CIP-009/010 15 months, CIP-014 30 months ...) never ran for the product.
#
# For each standard, in this order:
#   not applicable  the section module says the standard does not apply (CIP-004 to CIP-011 and CIP-013 section
#                   4.2.3.5: every system rated low; CIP-015 section 4.2.3.6: no high and no medium with ERC)
#   not assessed    none of the input keys the standard owns (_owned_keys) was supplied. Not assessed is not passed:
#                   the standard counts as failed and gets one finding naming the keys.
#   compliant / non_compliant   the section module's verdict and findings.
# An impact rating that cannot be read keeps a system in scope (decision 6), as in every section module.
import data.nerc_cip.cip_002 as _s002
import data.nerc_cip.cip_003 as _s003
import data.nerc_cip.cip_004 as _s004
import data.nerc_cip.cip_005 as _s005
import data.nerc_cip.cip_006 as _s006
import data.nerc_cip.cip_007 as _s007
import data.nerc_cip.cip_008 as _s008
import data.nerc_cip.cip_009 as _s009
import data.nerc_cip.cip_010 as _s010
import data.nerc_cip.cip_011 as _s011
import data.nerc_cip.cip_012 as _s012
import data.nerc_cip.cip_013 as _s013
import data.nerc_cip.cip_014 as _s014

import data.nerc_cip_cip015

# The input keys each standard owns (the top-level keys its section module reads that no other standard needs most).
# Keys several sections read (bes_cyber_systems is CIP-002's, personnel CIP-004's; electronic_access_control_systems,
# physical_access_control_systems, transient_cyber_assets and network_port_management are not listed) do not make
# a standard assessed on their own.
_owned_keys := {
	"CIP-002": ["bes_cyber_systems", "attachment1", "categorization_documentation", "bes_environment_changes"],
	"CIP-003": ["cybersecurity_organization", "cybersecurity_policies", "information_sharing_plan", "low_impact_plan", "removable_media"],
	"CIP-004": ["personnel", "bcsi_access", "cyber_security_training", "personnel_role_changes", "security_awareness"],
	"CIP-005": ["electronic_access_points", "electronic_security_perimeter_ids", "electronic_security_perimeters", "remote_access", "remote_access_sessions"],
	"CIP-006": ["physical_security_perimeters", "physical_access_alerting", "physical_access_controls", "physical_locations", "physical_security_plan", "protected_cyber_assets", "standalone_bes_cyber_assets", "visitor_control_program"],
	"CIP-007": ["patch_management", "malicious_code_protection", "malicious_code_response", "password_policy", "ports_and_services", "security_event_alerting", "security_monitoring", "security_patches", "system_access_controls", "system_configurations", "user_accounts"],
	"CIP-008": ["incident_response_plan", "incident_identification", "incident_response_team", "incident_response_testing", "reportable_cyber_incidents"],
	"CIP-009": ["recovery_plans", "backup_procedures", "qualifying_recovery_events", "recovery_team", "recovery_testing"],
	"CIP-010": ["baseline_configurations", "configuration_change_management", "configuration_changes", "configuration_monitoring", "software_integrity", "vulnerability_assessments", "vulnerability_monitoring"],
	"CIP-011": ["information_protection", "bcsi_access_list", "bcsi_storage", "bcsi_third_party_sharing", "bcsi_transmissions", "bes_cyber_system_information", "information_access", "information_disposal", "media_disposals", "system_redeployments"],
	"CIP-012": ["control_center_communications", "communication_contingency", "communication_monitoring"],
	"CIP-013": ["supply_chain_plan", "supply_chain_incident_response", "supply_chain_monitoring", "vendor_contracts", "vendor_risk_assessments", "vendors"],
	"CIP-014": ["transmission_risk_assessment", "applicable_transmission_stations", "station_security_plans", "transmission_topology_changes"],
	"CIP-015": ["insm"],
}

_supplied(k) if {
	is_object(input)
	object.get(input, k, null) != null
}

_assessed(std) if {
	some k in _owned_keys[std]
	_supplied(k)
}

_not_assessed_finding(std) := {
	"standard": std,
	"requirement": "(all)",
	"severity": "high",
	"status": "not_assessed",
	"description": sprintf("%s not assessed — none of its facts (%s) were supplied; a standard that is not assessed is not passed", [std, concat(", ", [sprintf("input.%s", [k]) | some k in _owned_keys[std]])]),
	"remediation": sprintf("Collect the %s facts listed in frameworks/critical_infrastructure/nerc_cip/DATA_SOURCES.md", [std]),
}

# CIP-002: BES Cyber System Categorization
default _na_002 := false

default cip_002_status := "not_assessed"

cip_002_status := "not_applicable" if _na_002

else := "compliant" if {
	_assessed("CIP-002")
	_s002.compliant == true
} else := "non_compliant" if _assessed("CIP-002")

default cip_002_compliant := false

cip_002_compliant if cip_002_status in {"compliant", "not_applicable"}

_violations_002 contains v if {
	cip_002_status == "non_compliant"
	some v in _s002.violations
}

_violations_002 contains _not_assessed_finding("CIP-002") if cip_002_status == "not_assessed"

# CIP-003: Security Management Controls
default _na_003 := false

default cip_003_status := "not_assessed"

cip_003_status := "not_applicable" if _na_003

else := "compliant" if {
	_assessed("CIP-003")
	_s003.compliant == true
} else := "non_compliant" if _assessed("CIP-003")

default cip_003_compliant := false

cip_003_compliant if cip_003_status in {"compliant", "not_applicable"}

_violations_003 contains v if {
	cip_003_status == "non_compliant"
	some v in _s003.violations
}

_violations_003 contains _not_assessed_finding("CIP-003") if cip_003_status == "not_assessed"

# CIP-004: Personnel and Training
default _na_004 := false

_na_004 if _s004.report.applicable == false

default cip_004_status := "not_assessed"

cip_004_status := "not_applicable" if _na_004

else := "compliant" if {
	_assessed("CIP-004")
	_s004.compliant == true
} else := "non_compliant" if _assessed("CIP-004")

default cip_004_compliant := false

cip_004_compliant if cip_004_status in {"compliant", "not_applicable"}

_violations_004 contains v if {
	cip_004_status == "non_compliant"
	some v in _s004.violations
}

_violations_004 contains _not_assessed_finding("CIP-004") if cip_004_status == "not_assessed"

# CIP-005: Electronic Security Perimeters
default _na_005 := false

_na_005 if _s005.report.applicable == false

default cip_005_status := "not_assessed"

cip_005_status := "not_applicable" if _na_005

else := "compliant" if {
	_assessed("CIP-005")
	_s005.compliant == true
} else := "non_compliant" if _assessed("CIP-005")

default cip_005_compliant := false

cip_005_compliant if cip_005_status in {"compliant", "not_applicable"}

_violations_005 contains v if {
	cip_005_status == "non_compliant"
	some v in _s005.violations
}

_violations_005 contains _not_assessed_finding("CIP-005") if cip_005_status == "not_assessed"

# CIP-006: Physical Security of BES Cyber Systems
default _na_006 := false

_na_006 if _s006.report.applicable == false

default cip_006_status := "not_assessed"

cip_006_status := "not_applicable" if _na_006

else := "compliant" if {
	_assessed("CIP-006")
	_s006.compliant == true
} else := "non_compliant" if _assessed("CIP-006")

default cip_006_compliant := false

cip_006_compliant if cip_006_status in {"compliant", "not_applicable"}

_violations_006 contains v if {
	cip_006_status == "non_compliant"
	some v in _s006.violations
}

_violations_006 contains _not_assessed_finding("CIP-006") if cip_006_status == "not_assessed"

# CIP-007: Systems Security Management
default _na_007 := false

_na_007 if _s007.report.applicable == false

default cip_007_status := "not_assessed"

cip_007_status := "not_applicable" if _na_007

else := "compliant" if {
	_assessed("CIP-007")
	_s007.compliant == true
} else := "non_compliant" if _assessed("CIP-007")

default cip_007_compliant := false

cip_007_compliant if cip_007_status in {"compliant", "not_applicable"}

_violations_007 contains v if {
	cip_007_status == "non_compliant"
	some v in _s007.violations
}

_violations_007 contains _not_assessed_finding("CIP-007") if cip_007_status == "not_assessed"

# CIP-008: Incident Reporting and Response Planning
default _na_008 := false

_na_008 if _s008.report.applicable == false

default cip_008_status := "not_assessed"

cip_008_status := "not_applicable" if _na_008

else := "compliant" if {
	_assessed("CIP-008")
	_s008.compliant == true
} else := "non_compliant" if _assessed("CIP-008")

default cip_008_compliant := false

cip_008_compliant if cip_008_status in {"compliant", "not_applicable"}

_violations_008 contains v if {
	cip_008_status == "non_compliant"
	some v in _s008.violations
}

_violations_008 contains _not_assessed_finding("CIP-008") if cip_008_status == "not_assessed"

# CIP-009: Recovery Plans for BES Cyber Systems
default _na_009 := false

_na_009 if _s009.report.applicable == false

default cip_009_status := "not_assessed"

cip_009_status := "not_applicable" if _na_009

else := "compliant" if {
	_assessed("CIP-009")
	_s009.compliant == true
} else := "non_compliant" if _assessed("CIP-009")

default cip_009_compliant := false

cip_009_compliant if cip_009_status in {"compliant", "not_applicable"}

_violations_009 contains v if {
	cip_009_status == "non_compliant"
	some v in _s009.violations
}

_violations_009 contains _not_assessed_finding("CIP-009") if cip_009_status == "not_assessed"

# CIP-010: Configuration Change Management
default _na_010 := false

_na_010 if _s010.report.applicable == false

default cip_010_status := "not_assessed"

cip_010_status := "not_applicable" if _na_010

else := "compliant" if {
	_assessed("CIP-010")
	_s010.compliant == true
} else := "non_compliant" if _assessed("CIP-010")

default cip_010_compliant := false

cip_010_compliant if cip_010_status in {"compliant", "not_applicable"}

_violations_010 contains v if {
	cip_010_status == "non_compliant"
	some v in _s010.violations
}

_violations_010 contains _not_assessed_finding("CIP-010") if cip_010_status == "not_assessed"

# CIP-011: Information Protection
default _na_011 := false

_na_011 if _s011.report.applicable == false

default cip_011_status := "not_assessed"

cip_011_status := "not_applicable" if _na_011

else := "compliant" if {
	_assessed("CIP-011")
	_s011.compliant == true
} else := "non_compliant" if _assessed("CIP-011")

default cip_011_compliant := false

cip_011_compliant if cip_011_status in {"compliant", "not_applicable"}

_violations_011 contains v if {
	cip_011_status == "non_compliant"
	some v in _s011.violations
}

_violations_011 contains _not_assessed_finding("CIP-011") if cip_011_status == "not_assessed"

# CIP-012: Communications Between Control Centers
default _na_012 := false

# CIP-012-2 section 4.1: nerc_cip.cip_012 is not applicable when control_center_communications
# .entity_has_control_centers is false (finding #17); the section decides, so a direct query agrees.
_na_012 if _s012.report.applicable == false

default cip_012_status := "not_assessed"

cip_012_status := "not_applicable" if _na_012

else := "compliant" if {
	_assessed("CIP-012")
	_s012.compliant == true
} else := "non_compliant" if _assessed("CIP-012")

default cip_012_compliant := false

cip_012_compliant if cip_012_status in {"compliant", "not_applicable"}

_violations_012 contains v if {
	cip_012_status == "non_compliant"
	some v in _s012.violations
}

_violations_012 contains _not_assessed_finding("CIP-012") if cip_012_status == "not_assessed"

# CIP-013: Supply Chain Risk Management
default _na_013 := false

_na_013 if _s013.report.applicable == false

default cip_013_status := "not_assessed"

cip_013_status := "not_applicable" if _na_013

else := "compliant" if {
	_assessed("CIP-013")
	_s013.compliant == true
} else := "non_compliant" if _assessed("CIP-013")

default cip_013_compliant := false

cip_013_compliant if cip_013_status in {"compliant", "not_applicable"}

_violations_013 contains v if {
	cip_013_status == "non_compliant"
	some v in _s013.violations
}

_violations_013 contains _not_assessed_finding("CIP-013") if cip_013_status == "not_assessed"

# CIP-014: Physical Security of Transmission Stations
default _na_014 := false

# CIP-014-3 section 4.1: nerc_cip.cip_014 is not applicable when transmission_risk_assessment
# .registered_transmission_owner and .notified_transmission_operator are both false (finding #17). A Transmission
# Owner whose risk assessment identified no station is not exempt.
_na_014 if _s014.report.applicable == false

default cip_014_status := "not_assessed"

cip_014_status := "not_applicable" if _na_014

else := "compliant" if {
	_assessed("CIP-014")
	_s014.compliant == true
} else := "non_compliant" if _assessed("CIP-014")

default cip_014_compliant := false

cip_014_compliant if cip_014_status in {"compliant", "not_applicable"}

_violations_014 contains v if {
	cip_014_status == "non_compliant"
	some v in _s014.violations
}

_violations_014 contains _not_assessed_finding("CIP-014") if cip_014_status == "not_assessed"

# CIP-015: Internal Network Security Monitoring
default _na_015 := false

_na_015 if nerc_cip_cip015.not_applicable == true

default cip_015_status := "not_assessed"

cip_015_status := "not_applicable" if _na_015

else := "compliant" if {
	_assessed("CIP-015")
	nerc_cip_cip015.cip_015_compliant == true
} else := "non_compliant" if _assessed("CIP-015")

default cip_015_compliant := false

cip_015_compliant if cip_015_status in {"compliant", "not_applicable"}

_violations_015 contains v if {
	cip_015_status == "non_compliant"
	some v in nerc_cip_cip015.cip_015_violations
}

_violations_015 contains _not_assessed_finding("CIP-015") if cip_015_status == "not_assessed"

# =============================================================================
# Names kept for existing readers of /v1/data/nerc_cip_main (the product playbook reads these): each now carries the
# section module's findings for its standard, or the not-assessed finding, so an empty set still means "no finding".
# =============================================================================

organization_violations := _violations_003

personnel_violations := _violations_004

security_perimeter_violations := _violations_005

physical_security_violations := _violations_006

system_security_violations := _violations_007

incident_response_violations := _violations_008

recovery_plan_violations := _violations_009

config_management_violations := _violations_010

information_protection_violations := _violations_011

comms_protection_violations := _violations_012

supply_chain_violations := _violations_013

cip_002_violations := _violations_002

cip_014_violations := _violations_014

cip_015_violations := _violations_015

default all_bes_cyber_systems_categorized := false

all_bes_cyber_systems_categorized if _s002.all_bes_cyber_systems_categorized == true

default system_security_management_compliant := false

system_security_management_compliant if cip_007_compliant

default recovery_plans_compliant := false

recovery_plans_compliant if cip_009_compliant

default configuration_change_management_compliant := false

configuration_change_management_compliant if cip_010_compliant

default communication_protection_implemented := false

communication_protection_implemented if cip_012_compliant

# =============================================================================
# OVERALL COMPLIANCE
# =============================================================================

_status := {
	"CIP-002": cip_002_status,
	"CIP-003": cip_003_status,
	"CIP-004": cip_004_status,
	"CIP-005": cip_005_status,
	"CIP-006": cip_006_status,
	"CIP-007": cip_007_status,
	"CIP-008": cip_008_status,
	"CIP-009": cip_009_status,
	"CIP-010": cip_010_status,
	"CIP-011": cip_011_status,
	"CIP-012": cip_012_status,
	"CIP-013": cip_013_status,
	"CIP-014": cip_014_status,
	"CIP-015": cip_015_status,
}

standards_not_applicable := sort([std | some std, st in _status; st == "not_applicable"])

standards_not_assessed := sort([std | some std, st in _status; st == "not_assessed"])

# Requirement parts the section modules do not evaluate (decision 1, validation 2026-12-25). A standard that is not
# applicable has none to report. While an applicable standard has one, the entry point is not compliant:
# assessed_parts_compliant is the verdict for the parts that are evaluated.
_not_implemented := {
	"CIP-002": _s002.not_implemented,
	"CIP-003": _s003.not_implemented,
	"CIP-004": _s004.not_implemented,
	"CIP-005": _s005.not_implemented,
	"CIP-006": _s006.not_implemented,
	"CIP-007": _s007.not_implemented,
	"CIP-008": _s008.not_implemented,
	"CIP-009": _s009.not_implemented,
	"CIP-010": _s010.not_implemented,
	"CIP-011": _s011.not_implemented,
	"CIP-012": _s012.not_implemented,
	"CIP-013": _s013.not_implemented,
	"CIP-014": _s014.not_implemented,
	"CIP-015": [],
}

requirement_parts_not_assessed := {std: parts |
	some std, parts in _not_implemented
	_status[std] in {"compliant", "non_compliant", "not_assessed"}
	count(parts) > 0
}

default assessed_parts_compliant := false

assessed_parts_compliant if {
	every _, st in _status {
		st in {"compliant", "not_applicable"}
	}
}

default nerc_cip_compliant := false

nerc_cip_compliant if {
	assessed_parts_compliant
	count(requirement_parts_not_assessed) == 0
}

# =============================================================================
# COMPLIANCE SCORING
# =============================================================================

standards_total := count(_status)

# the standards that pass on their own evidence; the ones that do not apply are counted apart, and a standard that
# was not assessed is never counted as passing
standards_passing := count([std | some std, st in _status; st == "compliant"])

# applicable standards that were assessed (decision 1: report how much of the standard was assessed)
assessed_controls := (standards_total - count(standards_not_applicable)) - count(standards_not_assessed)

_applicable_total := standards_total - count(standards_not_applicable)

nerc_cip_compliance_score := (standards_passing * 100) / _applicable_total if _applicable_total > 0

else := 100

# =============================================================================
# VIOLATION AGGREGATION
# =============================================================================

_ordered := [
	_violations_002, _violations_003, _violations_004, _violations_005, _violations_006, _violations_007,
	_violations_008, _violations_009, _violations_010, _violations_011, _violations_012, _violations_013,
	_violations_014, _violations_015,
]

all_violations := [v | some vs in _ordered; some v in vs]

nerc_cip_violations := all_violations

# =============================================================================
# COMPLIANCE LEVEL
# =============================================================================

nerc_cip_compliance_level := "COMPLIANT" if {
	nerc_cip_compliant
} else := "SUBSTANTIALLY_COMPLIANT" if {
	is_number(nerc_cip_compliance_score)
	nerc_cip_compliance_score >= 85
} else := "PARTIALLY_COMPLIANT" if {
	is_number(nerc_cip_compliance_score)
	nerc_cip_compliance_score >= 70
} else := "NON_COMPLIANT"

# =============================================================================
# FULL COMPLIANCE REPORT
# =============================================================================

_titles := {
	"CIP-002": "BES Cyber System Categorization",
	"CIP-003": "Security Management Controls",
	"CIP-004": "Personnel and Training",
	"CIP-005": "Electronic Security Perimeters",
	"CIP-006": "Physical Security of BES Cyber Systems",
	"CIP-007": "Systems Security Management",
	"CIP-008": "Incident Reporting and Response Planning",
	"CIP-009": "Recovery Plans for BES Cyber Systems",
	"CIP-010": "Configuration Change Management",
	"CIP-011": "Information Protection",
	"CIP-012": "Communications Between Control Centers",
	"CIP-013": "Supply Chain Risk Management",
	"CIP-014": "Physical Security of Transmission Stations",
	"CIP-015": "Internal Network Security Monitoring",
}

_findings_count := {
	"CIP-002": count(_violations_002),
	"CIP-003": count(_violations_003),
	"CIP-004": count(_violations_004),
	"CIP-005": count(_violations_005),
	"CIP-006": count(_violations_006),
	"CIP-007": count(_violations_007),
	"CIP-008": count(_violations_008),
	"CIP-009": count(_violations_009),
	"CIP-010": count(_violations_010),
	"CIP-011": count(_violations_011),
	"CIP-012": count(_violations_012),
	"CIP-013": count(_violations_013),
	"CIP-014": count(_violations_014),
	"CIP-015": count(_violations_015),
}

report := {
	"standard": "NERC CIP — Critical Infrastructure Protection",
	"standards_covered": "CIP-002 through CIP-015",
	"overall_compliant": nerc_cip_compliant,
	"assessed_parts_compliant": assessed_parts_compliant,
	"requirement_parts_not_assessed": requirement_parts_not_assessed,
	"compliance_score": nerc_cip_compliance_score,
	"compliance_level": nerc_cip_compliance_level,
	"standards_passing": standards_passing,
	"standards_total": standards_total,
	"standard_total": standards_total,
	"assessed_controls": assessed_controls,
	"standards_not_applicable": standards_not_applicable,
	"standards_not_assessed": standards_not_assessed,
	"standards": {std: {
		"title": _titles[std],
		"status": st,
		"compliant": st in {"compliant", "not_applicable"},
		"finding_count": _findings_count[std],
		"parts_not_assessed": object.get(requirement_parts_not_assessed, std, []),
	} |
		some std, st in _status
	},
	"evaluated_by": "section modules nerc_cip.cip_002 to nerc_cip.cip_014 and nerc_cip_cip015",
	"control_results": control_results,
	"control_result_counts": control_result_counts,
	"violation_summary": {"total": count(all_violations)},
	"metadata": {
		"policy_name": "NERC CIP Critical Infrastructure Protection Standards",
		"version": "4.0",
		"regulatory_authority": "North American Electric Reliability Corporation (NERC)",
		"enforced_by": "FERC (US) / Provincial Regulators (Canada)",
	},
}

# Library entrypoint name; `report` stays for existing callers. The two keys every compliance_report carries
# (compliant, violations) are added here, from the values `report` is built on.
compliance_report := object.union(report, {
	"compliant": nerc_cip_compliant,
	"violations": all_violations,
})

# =============================================================================
# PER-REQUIREMENT RESULTS: the union of the section modules' control_results
# =============================================================================
#
# control_results: every row of every section report's control_results (CIP-002 to CIP-014 from nerc_cip.cip_0NN,
# CIP-015 from nerc_cip_cip015), in standard order, passes included. Each row's id is "<standard version> <key>"
# (for example "CIP-007-6 R2_3_patches_applied"), so the union has no duplicate and two versions never share an id.
# The section module decides each row; this package changes a row only where its own verdict for the standard says
# more:
#   not_applicable standard   every row not_applicable (the section module agrees: it reads the same exemption)
#   not_assessed standard     none of the standard's facts was supplied: a row that would pass or not apply is
#                             evidence_missing (not_attested when its basis is attestation), and every row lists the
#                             not-assessed finding. Not assessed is never passed.
# control_result_counts counts the rows per status. total_controls of nerc_cip.main counts standards (14), not rows:
# the rows in scope are the sum over the standards of their own total_controls minus not_applicable_controls.

_section_rows := {
	"CIP-002": _s002.control_results,
	"CIP-003": _s003.control_results,
	"CIP-004": _s004.control_results,
	"CIP-005": _s005.control_results,
	"CIP-006": _s006.control_results,
	"CIP-007": _s007.control_results,
	"CIP-008": _s008.control_results,
	"CIP-009": _s009.control_results,
	"CIP-010": _s010.control_results,
	"CIP-011": _s011.control_results,
	"CIP-012": _s012.control_results,
	"CIP-013": _s013.control_results,
	"CIP-014": _s014.control_results,
	"CIP-015": nerc_cip_cip015.control_results,
}

_rollup_row(std, row) := object.union(row, {"status": "not_applicable", "in_scope": false, "findings": []}) if {
	_status[std] == "not_applicable"
} else := object.union(row, {"status": _missing_status(row), "in_scope": true, "findings": [_not_assessed_finding(std)]}) if {
	_status[std] == "not_assessed"
	row.status in {"pass", "not_applicable"}
} else := object.union(row, {"findings": array.concat(row.findings, [_not_assessed_finding(std)])}) if {
	_status[std] == "not_assessed"
} else := row

_missing_status(row) := "not_attested" if row.basis == "attestation"

else := "evidence_missing"

control_results := [_rollup_row(std, row) |
	some std in sort(object.keys(_section_rows))
	some row in _section_rows[std]
]

control_result_counts := {s: n |
	some s in ["pass", "fail", "evidence_missing", "not_attested", "not_applicable"]
	n := count([r | some r in control_results; r.status == s])
}
