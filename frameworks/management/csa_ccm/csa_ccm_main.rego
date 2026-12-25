# METADATA
# title: "Csa Ccm Main"
# custom:
#   class: compliance
#   framework: csa_ccm
#   source: csa
#   domains: [cloud]
#   coverage:
#     checks: 16
#     cited: 16
#     expected: 197
#     found: 16
#     scope: directory
#     density: sparse
#     basis: declared-total
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package csa_ccm.main

import rego.v1

# Control ids are those of CSA CCM v4.0 (197 control specifications in 17 domains). Audit 2026-11-30: before it the
# ids did not follow the matrix from IAM-02 on (password checks sat under IAM-11, MFA under IAM-03, the logging
# section was shifted, A&A-07, IVS-10, IVS-11 and others do not exist). Each check now sits under the control whose
# subject it tests; tests/test_csa_ccm_control_ids.rego locks every id to the fact it reads.
#
# Assessed: 126 of the 197 controls have at least one check (549 checks in 16 domain modules, 538 of them under a
# CCM control and 11 under library ids, see below). The other 71 are NOT
# assessed and are reported as controls_not_checked, never as passed: A&A 01, 04; AIS 03; BCR 05; CCC 05; CEK 02, 05, 07, 08, 09, 11, 15, 16, 17, 18, 19, 20; DCS 01, 02, 03, 04, 05, 06, 07, 08, 09, 10, 11, 12, 13, 14, 15; DSP 07, 08, 13, 14, 15, 18; GRC 04, 08; HRS 03, 04, 07, 08, 12, 13; IAM 04, 09, 11, 12; IVS 01, 05, 07, 08; LOG 10, 11, 12, 13; SEF 02; STA 02, 03, 04, 06, 10, 11, 12; TVM 02; UEM 03, 10, 11, 12.
# The datacenter security domain (DCS, 15 controls) has no module at all.
#
# A check whose subject has no control of its own in v4.0 stays under the nearest control and is listed in the
# CHANGELOG as a decision (API security has no control before v4.1, certificate management, key storage, insider
# threat, e-discovery, removable media, NAC, SBOM and zero trust have none in any version read). The audit of
# 2026-12-14 found more subjects filed under a control that tests something else, and no CCM v4.0 control title
# in this repository matches them: single sign-on, identity federation, SSO session timeout and account lockout
# and the preference for managed identities over static service account credentials sat under IAM-14 (strong
# authentication), and the continuous control-monitoring checks under A&A-04
# (requirements compliance). Eleven checks are now reported under library ids, which are not CCM control ids:
# LIB-SSO (single sign-on, its federation to the enterprise identity provider, its session timeout: 3 checks),
# LIB-LOCKOUT (account lockout policy and threshold: 2), LIB-FED (identity federation to the enterprise
# directory: 1), LIB-MANAGED-ID (managed identities preferred over static service account credentials: 1) and LIB-CCMON (continuous control monitoring: 4). A LIB- id is listed in library_finding_ids and
# takes no part in controls_checked, failed_controls or passed_controls; A&A-04 has no check of its own and is
# among the controls not checked. These subjects are parked: no title was invented to place them, and if the
# owner names the CCM v4.0 control one belongs to, its id changes in the module, in
# tests/test_csa_ccm_control_ids.rego and in the CHANGELOG together. The audit of 2026-12-07 moved seven checks to
# the control whose title they match: directory synchronisation to IAM-07, separate administrative accounts to IAM-10, audit logging
# enabled to LOG-08, network traffic monitoring to LOG-03, the review of cryptography when standards change and
# the migration plan to CEK-06, and the search for deprecated algorithms to CEK-04. IAM-09 (segregation of
# privileged access roles) and CEK-09 (encryption and key management audit) are no longer assessed. The
# version stays v4.0; a move to v4.1 (207 controls, renumbered infrastructure domain I&S) is the owner's decision.
#
# UNVERIFIED: the control titles were taken from CSA's own "Implementing CCM" pages (IAM, LOG, TVM, GRC, IVS, IPY,
# CCC, HRS, SEF, STA) and, for A&A, AIS, BCR, CEK, DSP and UEM, from two public secondary tables that agree
# (Open Security Architecture for v4.0, MITRE CTID mappings for v4.1). CSA's own workbook was not downloaded.
# Which control a check belongs to is a judgement from the control title and, where CSA published it, its
# description; it was not checked against the full specification text.

import data.csa_ccm.application_security
import data.csa_ccm.audit_assurance
import data.csa_ccm.business_continuity
import data.csa_ccm.change_control
import data.csa_ccm.cryptography
import data.csa_ccm.data_security
import data.csa_ccm.endpoint_management
import data.csa_ccm.governance
import data.csa_ccm.human_resources
import data.csa_ccm.identity_access
import data.csa_ccm.incident_management
import data.csa_ccm.infrastructure
import data.csa_ccm.interoperability
import data.csa_ccm.logging_monitoring
import data.csa_ccm.supply_chain
import data.csa_ccm.threat_vulnerability

default overall_compliant := false

domain_reports := {
	"audit_assurance": {
		"compliant": audit_assurance.compliant,
		"details": audit_assurance.compliance_report,
	},
	"application_security": {
		"compliant": application_security.compliant,
		"details": application_security.compliance_report,
	},
	"business_continuity": {
		"compliant": business_continuity.compliant,
		"details": business_continuity.compliance_report,
	},
	"change_control": {
		"compliant": change_control.compliant,
		"details": change_control.compliance_report,
	},
	"cryptography": {
		"compliant": cryptography.compliant,
		"details": cryptography.compliance_report,
	},
	"data_security": {
		"compliant": data_security.compliant,
		"details": data_security.compliance_report,
	},
	"governance": {
		"compliant": governance.compliant,
		"details": governance.compliance_report,
	},
	"human_resources": {
		"compliant": human_resources.compliant,
		"details": human_resources.compliance_report,
	},
	"identity_access": {
		"compliant": identity_access.compliant,
		"details": identity_access.compliance_report,
	},
	"interoperability": {
		"compliant": interoperability.compliant,
		"details": interoperability.compliance_report,
	},
	"infrastructure": {
		"compliant": infrastructure.compliant,
		"details": infrastructure.compliance_report,
	},
	"logging_monitoring": {
		"compliant": logging_monitoring.compliant,
		"details": logging_monitoring.compliance_report,
	},
	"incident_management": {
		"compliant": incident_management.compliant,
		"details": incident_management.compliance_report,
	},
	"supply_chain": {
		"compliant": supply_chain.compliant,
		"details": supply_chain.compliance_report,
	},
	"threat_vulnerability": {
		"compliant": threat_vulnerability.compliant,
		"details": threat_vulnerability.compliance_report,
	},
	"endpoint_management": {
		"compliant": endpoint_management.compliant,
		"details": endpoint_management.compliance_report,
	},
}

domains_passing := count([domain |
	some domain
	report := domain_reports[domain]
	report.compliant == true
])

overall_compliant if {
	audit_assurance.compliant
	application_security.compliant
	business_continuity.compliant
	change_control.compliant
	cryptography.compliant
	data_security.compliant
	governance.compliant
	human_resources.compliant
	identity_access.compliant
	interoperability.compliant
	infrastructure.compliant
	logging_monitoring.compliant
	incident_management.compliant
	supply_chain.compliant
	threat_vulnerability.compliant
	endpoint_management.compliant
}

# Every domain module's findings in one sorted list. The report used to carry a hardcoded empty list, so a
# failing run stored no findings.
_violations := sort({v |
	some d in [
		application_security.violations,
		audit_assurance.violations,
		business_continuity.violations,
		change_control.violations,
		cryptography.violations,
		data_security.violations,
		endpoint_management.violations,
		governance.violations,
		human_resources.violations,
		identity_access.violations,
		incident_management.violations,
		infrastructure.violations,
		interoperability.violations,
		logging_monitoring.violations,
		supply_chain.violations,
		threat_vulnerability.violations,
	]
	some v in d
})

# Controls and findings are counted separately. A control can carry several checks, so `violations` holds
# one finding per failed check (up to checks_total) while failed_controls counts the distinct control ids
# those findings belong to. A control id can also be checked from more than one domain module (a check sits
# under the control whose subject it tests, wherever its fact is collected), so controls_checked is the
# number of DISTINCT control ids across the modules, never the sum of the per-module counts. The modules
# carry checks for controls_checked of the 197 declared controls; the rest have no check here and are
# reported as controls_not_checked, never as passed:
#   passed_controls + failed_controls + controls_not_checked == total_controls
_total_controls := 197

# A finding under a LIB- id is a library check on a subject CCM v4.0 has no control for; it is not a CCM
# control, so it is listed in library_finding_ids and takes no part in the control counts.
_finding_ids := {id |
	some msg in _violations
	id := split(msg, ":")[0]
}

_failed_control_ids := sort({id | some id in _finding_ids; not startswith(id, "LIB-")})

_library_finding_ids := sort({id | some id in _finding_ids; startswith(id, "LIB-")})

_checked_control_ids := sort({id |
	some report in domain_reports
	some id in report.details.control_ids
})

_controls_checked := count(_checked_control_ids)

_checks_total := sum([report.details.checks_total | some report in domain_reports])

# Partial coverage (decision 1, validation 2026-12-25): `compliant` and `overall_compliant` are true only when every
# one of the 197 controls is assessed and passes. While controls are not checked (71 today, the DCS domain among
# them) the report is not compliant; `assessed_controls_compliant` gives the result for the controls assessed.
default whole_standard_compliant := false

whole_standard_compliant if {
	overall_compliant
	_controls_checked == _total_controls
}

compliance_report := {
	"framework": "Cloud Security Alliance Cloud Controls Matrix (CSA CCM)",
	"compliant": whole_standard_compliant,
	"assessed_controls_compliant": overall_compliant,
	"assessed_controls": _controls_checked,
	"standard_total": _total_controls,
	"standard_total_source": "CSA CCM v4.0: 197 control specifications in 17 domains",
	"total_controls": _total_controls,
	"controls_checked": _controls_checked,
	"checked_control_ids": _checked_control_ids,
	"controls_not_checked": _total_controls - _controls_checked,
	"failed_controls": count(_failed_control_ids),
	"passed_controls": _controls_checked - count(_failed_control_ids),
	"failed_control_ids": _failed_control_ids,
	"library_finding_ids": _library_finding_ids,
	"checks_total": _checks_total,
	"violations": _violations,
	"violation_count": count(_violations),
	"counting": "violations lists one finding per failed check (checks_total checks); failed_controls counts the distinct controls those findings belong to; controls_not_checked have no check in this module",
	"standard": "CSA Cloud Controls Matrix (CCM) v4.0",
	"overall_compliant": whole_standard_compliant,
	"domains_passing": domains_passing,
	"domains_total": 16,
	"standard_domains": 17,
	"domains": domain_reports,
}
