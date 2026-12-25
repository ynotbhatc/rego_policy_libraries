# METADATA
# title: "NIST IR 7628 Rev 1 - Smart Grid Cybersecurity"
# custom:
#   class: ot
#   framework: ami
#   source: nist
#   domains: [ot, energy, smart-grid]
#   coverage:
#     checks: 1
#     cited: 1
#     density: orchestrator
#     basis: role
#     tested: true
#     entrypoint: none
#     guard: n/a
#     as_of: v2.4.2
package ami.nist_ir7628.complete

import rego.v1

import data.ami.nist_ir7628.access_control
import data.ami.nist_ir7628.audit
import data.ami.nist_ir7628.config_management
import data.ami.nist_ir7628.identification_auth
import data.ami.nist_ir7628.incident_response
import data.ami.nist_ir7628.system_comms

# NIST IR 7628 Rev 1 - Smart Grid Cybersecurity
# Master Orchestrator — aggregates all control family assessments
# OPA endpoint: /v1/data/ami/nist_ir7628/complete
#
# Partial coverage (decision 1, validation 2026-12-25): six of the 19 Rev 1 families are assessed (SG.AC, SG.AU,
# SG.IA, SG.SC, SG.CM, SG.IR; 32 requirements). SG.AT, SG.CA, SG.CP, SG.ID, SG.MA, SG.MP, SG.PE, SG.PL, SG.PM,
# SG.PS, SG.RA, SG.SA and SG.SI have no check. `compliant` is therefore false and compliance_level never says
# "compliant"; assessed_families_compliant is the result for the six families. The numeric limits in the family
# modules (session timeouts, key-rotation days, reporting hours) are organisation-defined parameters chosen by
# this library; Rev 1 does not set them.

# Aggregate violations from all control families using nested concat
# (Rego v1: array.concat takes exactly 2 arrays)
violations_ac_au := array.concat(
	[v | v := access_control.violations[_]],
	[v | v := audit.violations[_]],
)

violations_ia_sc := array.concat(
	[v | v := identification_auth.violations[_]],
	[v | v := system_comms.violations[_]],
)

violations_cm_ir := array.concat(
	[v | v := config_management.violations[_]],
	[v | v := incident_response.violations[_]],
)

violations_first_half := array.concat(violations_ac_au, violations_ia_sc)

all_violations := array.concat(violations_first_half, violations_cm_ir)

families_not_assessed := ["SG.AT", "SG.CA", "SG.CP", "SG.ID", "SG.MA", "SG.MP", "SG.PE", "SG.PL", "SG.PM", "SG.PS", "SG.RA", "SG.SA", "SG.SI"]

# Result for the six families assessed
default assessed_families_compliant := false

assessed_families_compliant if {
	count(all_violations) == 0
}

# Overall compliance: never true while a Rev 1 family is not assessed
default compliant := false

compliant if {
	assessed_families_compliant
	count(families_not_assessed) == 0
}

# Compliance score (percentage of control families passing)
control_families_total := 6

control_families_passing := count([1 |
	families := [
		access_control.compliant,
		audit.compliant,
		identification_auth.compliant,
		system_comms.compliant,
		config_management.compliant,
		incident_response.compliant,
	]
	families[_] == true
])

compliance_score := (control_families_passing * 100) / control_families_total

# Compliance level
compliance_level := "compliant_for_assessed_families" if {
	compliance_score == 100
}

compliance_level := "mostly_compliant" if {
	is_number(compliance_score)
	compliance_score >= 80
	compliance_score < 100
}

compliance_level := "partially_compliant" if {
	is_number(compliance_score)
	compliance_score >= 50
	compliance_score < 80
}

compliance_level := "non_compliant" if {
	is_number(compliance_score)
	compliance_score < 50
}

# Full assessment report
compliance_assessment := {
	"framework": "NIST IR 7628 Rev 1",
	"framework_name": "Guidelines for Smart Grid Cybersecurity",
	"scope": "AMI 2.0 - Advanced Metering Infrastructure",
	"compliance_level": compliance_level,
	"compliant": compliant,
	"assessed_families_compliant": assessed_families_compliant,
	"families_not_assessed": families_not_assessed,
	"scope_note": "Partial: six of the 19 NISTIR 7628 Rev 1 families (32 requirements)",
	"compliance_score": compliance_score,
	"total_violations": count(all_violations),
	"all_violations": all_violations,
	"control_families": {
		"SG.AC": access_control.compliance_report,
		"SG.AU": audit.compliance_report,
		"SG.IA": identification_auth.compliance_report,
		"SG.SC": system_comms.compliance_report,
		"SG.CM": config_management.compliance_report,
		"SG.IR": incident_response.compliance_report,
	},
}
