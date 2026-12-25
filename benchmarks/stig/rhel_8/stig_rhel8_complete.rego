# METADATA
# title: "DISA STIG for RHEL 8 - Master Aggregator"
# custom:
#   class: security
#   framework: stig_rhel_8
#   source: disa
#   domains: [linux, rhel]
#   coverage:
#     checks: 3
#     cited: 3
#     expected: 371
#     found: 59
#     scope: directory
#     density: sparse
#     basis: declared-total
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package stig.rhel_8

# DISA STIG for RHEL 8 - Master Aggregator
# STIG Version: V2R9 | Released: 30 Sep 2026
# Endpoints: POST http://localhost:8181/v1/data/stig/rhel_8/stig_assessment
#            POST http://localhost:8181/v1/data/stig/rhel_8/main/compliance_report  (fail-closed alias)

# Implemented: 58 of 371 RHEL 8 V2R9 rules, stamped from the October 2026 SRG-STIG library XCCDF on 2026-11-10 and
# re-checked against DISA's standalone U_RHEL_8_V2R9_STIG.zip on 2026-11-21 (V2R9 adds RHEL-08-010287, -010293 and
# -030565 and removes RHEL-08-010471). The remaining 313 are tracked follow-up, not silent absence.

import rego.v1

import data.stig.rhel_8.account_auth
import data.stig.rhel_8.audit_logging
import data.stig.rhel_8.configuration_management
import data.stig.rhel_8.file_permissions
import data.stig.rhel_8.network
import data.stig.rhel_8.services
import data.stig.rhel_8.ssh_config

# =============================================================================
# AGGREGATE ALL FINDINGS
# =============================================================================

_step1 := array.concat(configuration_management.findings, services.findings)
_step2 := array.concat(_step1, ssh_config.findings)
_step3 := array.concat(_step2, account_auth.findings)
_step4 := array.concat(_step3, audit_logging.findings)
_step5 := array.concat(_step4, network.findings)
all_findings := array.concat(_step5, file_permissions.findings)

# =============================================================================
# COUNTS
# =============================================================================

cat_i_open contains f if {
	some f in all_findings
	f.severity == "CAT I"
	f.status == "Open"
}

cat_ii_open contains f if {
	some f in all_findings
	f.severity == "CAT II"
	f.status == "Open"
}

open_count := count([f | some f in all_findings; f.status == "Open"])

not_a_finding_count := count([f | some f in all_findings; f.status == "Not_a_Finding"])

# =============================================================================
# COMPLIANCE
# =============================================================================

default overall_compliant := false

overall_compliant if count(cat_i_open) == 0

default fully_compliant := false

fully_compliant if open_count == 0

# =============================================================================
# MASTER ASSESSMENT REPORT
# =============================================================================

stig_assessment := {
	"metadata": {
		"stig_title": "Red Hat Enterprise Linux 8 Security Technical Implementation Guide",
		"version": "V2R9",
		"release_date": "2026-08-21",
		"platform": "RHEL 8",
		"assessed_host": object.get(input, ["system_info", "hostname"], "unknown"),
		"os_version": object.get(input, ["system_info", "os_version"], "unknown"),
	},
	"summary": {
		"total_findings": count(all_findings),
		"open": open_count,
		"not_a_finding": not_a_finding_count,
		"cat_i_open": count(cat_i_open),
		"cat_ii_open": count(cat_ii_open),
		"overall_compliant": overall_compliant,
		"fully_compliant": fully_compliant,
	},
	"module_status": {
		"configuration_management": configuration_management.compliant,
		"services": services.compliant,
		"ssh_config": ssh_config.compliant,
		"account_auth": account_auth.compliant,
		"audit_logging": audit_logging.compliant,
		"network": network.compliant,
		"file_permissions": file_permissions.compliant,
	},
	"findings": all_findings,
}

# =============================================================================
# UNIFORM LIBRARY ENTRYPOINT CONTRACT
# =============================================================================
# Consumed by the stig.rhel_8.main alias's fail-closed gate (see
# stig_rhel_8_main.rego): total_controls + open_findings are required.
# total_controls is derived from the module finding arrays, never hard-coded.

open_findings := [f | some f in all_findings; f.status == "Open"]

compliance_report := {
	# every rule's DISA status (Not_a_Finding, Open, Not_Applicable, Not_Reviewed), for rollups such as
	# crosswalk.correlation; violations stay the open findings
	"rule_results": [{"rule": f.stig_id, "status": f.status} | some f in all_findings],
	"total_controls": count(all_findings),
	"open_findings": open_findings,
	"passed_controls": count(all_findings) - count(open_findings),
	"failed_controls": count(open_findings),
	# the rules this module assesses against the rules the STIG release holds; compliant needs both equal
	"assessed_controls": count(all_findings),
	"standard_total": standard_total,
	"compliant": whole_standard_compliant,
}

# V2R9 (30 Sep 2026) holds 371 rules; the rules no module implements are not assessed
standard_total := 371

# true only when every rule of the release is assessed and none is open: a pass on a subset is not a
# STIG pass (partial coverage is reported through assessed_controls and standard_total)
default whole_standard_compliant := false

whole_standard_compliant if {
	fully_compliant
	count(all_findings) == standard_total
}
