# METADATA
# title: "NIST SP 800-171 Rev 3 - Risk Assessment (RA) Requirements"
# custom:
#   class: compliance
#   framework: nist_sp_800_171
#   source: nist
#   domains: [us-federal, security-controls]
#   coverage:
#     checks: 4
#     cited: 3
#     expected: 2
#     found: 4
#     scope: module
#     density: over
#     basis: declared-total
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.7.0
package nist.sp800_171.risk_assessment

import rego.v1

# NIST SP 800-171 Rev 3 - Risk Assessment (RA) Requirements
#
# Ids are NIST SP 800-171 Rev 3 element identifiers from the NIST CPRT export
# (https://csrc.nist.gov/extensions/nudp/services/json/nudp/framework/version/SP_800_171_3_0_0/export/json?element=all, sha256 19d18ef88700e468..., retrieved 2026-10-13).
# The fact checks below were written against the Rev 2 statements; each is re-keyed to the Rev 3
# requirement that carries its Rev 2 slot. A Rev 2 slot withdrawn in Rev 3 with "Incorporated into"
# is keyed to the incorporating requirement(s); one withdrawn as "Addressed by", recategorized as
# NCO, technology-specific or for consistency with SP 800-53 is retired: its rule is kept for lineage
# but it emits no violation and is not a Rev 3 control. Rev 3 status per requirement (attestation
# plus these facts) is computed by nist_800_171_main.rego (package nist_800_171.main).
# Family: 03.11 Risk Assessment — Protecting Controlled Unclassified Information (CUI)

# 03.11.01 Risk Assessment (Rev 2 3.11.1): Periodically assess the risk to organizational operations, organizational assets,
#          and individuals, resulting from the operation of organizational systems and the
#          associated processing, storage, or transmission of CUI. Rev 3 03.11.01.b: "Update risk assessments
#          [Assignment: organization-defined frequency]." The fact performed_annually keeps its historical name;
#          it attests that the assessment is updated at the organization-defined frequency.
default risk_assessment_performed := false

risk_assessment_performed if {
	input.nist_800_171.risk_assessment.assessment.performed_annually == true
	input.nist_800_171.risk_assessment.assessment.covers_operations == true
	input.nist_800_171.risk_assessment.assessment.covers_assets == true
	input.nist_800_171.risk_assessment.assessment.covers_individuals == true
	input.nist_800_171.risk_assessment.assessment.results_documented == true
}

# 03.11.02 Vulnerability Monitoring and Scanning (Rev 2 3.11.2): Scan for vulnerabilities in organizational systems and applications periodically
#          and when new vulnerabilities affecting those systems are identified
default vulnerability_scanning := false

vulnerability_scanning if {
	input.nist_800_171.risk_assessment.vulnerability_scanning.periodic_scans_performed == true
	input.nist_800_171.risk_assessment.vulnerability_scanning.triggered_on_new_vulnerabilities == true
	input.nist_800_171.risk_assessment.vulnerability_scanning.covers_all_systems == true
	input.nist_800_171.risk_assessment.vulnerability_scanning.results_documented == true
}

# 03.11.02 (Rev 2 3.11.3, withdrawn in Rev 3: Incorporated into 03.11.02.): Remediate vulnerabilities in accordance with risk assessments
#          03.11.02.b: "Remediate system vulnerabilities within [Assignment: organization-defined response
#          times]." The response times are the organization's (_odp: critical_vulnerability_remediation_days,
#          high_vulnerability_remediation_days). A negative number of days is not a measurement and does not pass.

# Organization-defined parameters (threshold review 2026-12-04). NIST SP 800-171 Rev 3 leaves these values to
# the organization ("[Assignment: organization-defined ...]", SP 800-171A ODP statements "... is defined";
# NIST CPRT export cited above). The organization's value is read from input.nist_800_171.org_defined.<name>.
# When a name is absent, the library default below applies: it is the number this module compared against
# before 2026-12-16 and is NOT a figure from SP 800-171. A value that is supplied but is not a number above
# zero does not pass (0 and negative values stand for "never" or "no limit" on most platforms).
_odp_defaults := {
	"critical_vulnerability_remediation_days": 15, # 03.11.02.b, A.03.11.02.ODP[03]
	"high_vulnerability_remediation_days": 30, # 03.11.02.b, A.03.11.02.ODP[03]
}

_odp_supplied(name) := object.get(input, ["nist_800_171", "org_defined", name], null)

_odp(name) := _odp_defaults[name] if _odp_supplied(name) == null

_odp(name) := v if {
	v := _odp_supplied(name)
	is_number(v)
	v > 0
}

_odp_text(name) := sprintf("%v (library default, not a figure from SP 800-171; set input.nist_800_171.org_defined.%s)", [_odp_defaults[name], name]) if _odp_supplied(name) == null

_odp_text(name) := sprintf("%v (organization-defined, input.nist_800_171.org_defined.%s)", [_odp(name), name]) if {
	_odp_supplied(name) != null
	_odp(name)
}

_odp_text(name) := sprintf("not usable: input.nist_800_171.org_defined.%s is %s, and it must be a number above zero", [name, json.marshal(_odp_supplied(name))]) if {
	_odp_supplied(name) != null
	not _odp(name)
}

default vulnerability_remediation := false

vulnerability_remediation if {
	input.nist_800_171.risk_assessment.remediation.risk_based_prioritization == true
	is_number(input.nist_800_171.risk_assessment.remediation.critical_days)
	input.nist_800_171.risk_assessment.remediation.critical_days >= 0
	input.nist_800_171.risk_assessment.remediation.critical_days <= _odp("critical_vulnerability_remediation_days")
	is_number(input.nist_800_171.risk_assessment.remediation.high_days)
	input.nist_800_171.risk_assessment.remediation.high_days >= 0
	input.nist_800_171.risk_assessment.remediation.high_days <= _odp("high_vulnerability_remediation_days")
	input.nist_800_171.risk_assessment.remediation.tracking_system == true
}

# Violations set
violations contains msg if {
	not risk_assessment_performed
	msg := "NIST SP 800-171 03.11.01: Risk assessments must be performed and updated at the organization-defined frequency (03.11.01.b names no interval), covering operations, assets, individuals, and CUI handling"
}

violations contains msg if {
	not vulnerability_scanning
	msg := "NIST SP 800-171 03.11.02: Vulnerability scans must be performed periodically and triggered when new vulnerabilities affecting systems are identified"
}

violations contains msg if {
	not vulnerability_remediation
	msg := sprintf("NIST SP 800-171 03.11.02 (Rev 2 3.11.3, withdrawn in Rev 3: Incorporated into 03.11.02.): Vulnerabilities must be remediated within the organization-defined response times (03.11.02.b names no number): this check needs critical within %s days and high within %s days", [_odp_text("critical_vulnerability_remediation_days"), _odp_text("high_vulnerability_remediation_days")])
}

# Compliance aggregation
default compliant := false

compliant if count(violations) == 0

# ── Organization parameters in the report (review 2026-12-16) ────────────────────────────────
# A parameter block that is present must be an object: a string or an array used to be ignored without a word.
# Every parameter this module applies is listed in the report (organization_parameters) with the value applied,
# this library's default and where the value came from. Each value looser than the default (a larger "max"
# limit, a smaller "min" limit) gets a notice, also listed in parameter_notices. A notice is information: it
# does not change which values pass.
_op_path := "input.nist_800_171.org_defined"

_op_limits := {"critical_vulnerability_remediation_days": "max", "high_vulnerability_remediation_days": "max"}

_op_spec := {name: {"default": d, "limit": _op_limits[name]} | some name, d in _odp_defaults}

_op_block_not_object := type_name(block) if {
	block := object.get(input, ["nist_800_171", "org_defined"], {})
	not is_object(block)
}

_op_raw(name) := _odp_supplied(name)

default _op_applied(_) := null

_op_applied(name) := _odp(name)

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

violations contains msg if {
	t := _op_block_not_object
	msg := sprintf("NIST SP 800-171 organization-defined parameters: input.nist_800_171.org_defined is not an object (got %s); this library's defaults apply", [t])
}

compliance_report := {
	"organization_parameters": organization_parameters,
	"parameter_notices": parameter_notices,
	"family": "03.11 Risk Assessment",
	"standard": "NIST SP 800-171 Rev 3",
	"total_controls": 2,
	"violations": violations,
	"compliant": compliant,
	"controls": {
		"03.11.01_risk_assessment_performed": risk_assessment_performed,
		"03.11.02_vulnerability_scanning": vulnerability_scanning,
		"03.11.02_vulnerability_remediation": vulnerability_remediation,
	},
}
