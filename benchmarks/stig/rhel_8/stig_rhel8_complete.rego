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
	"control_results": control_results,
	"control_result_counts": control_result_counts,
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

# BEGIN control_results (generated by tools/stig_generators/control_results.py; edit there, not here)
# =============================================================================
# PER-CONTROL RESULTS: one row per rule, passes included
# =============================================================================
#
# control_results[i] = {id, vuln_id, status, basis, in_scope, profile, findings}: one row per entry of all_findings
# (the module's own rule enumeration, in its order). The status is read from the finding each rule's predicates
# produce, never from a second copy of the check:
#   no input at all                                  -> evidence_missing (fail closed, as .main reports it)
#   Not_a_Finding                                    -> pass
#   Not_Applicable                                   -> not_applicable
#   Not_Reviewed; Open with a "not attested" detail,
#     or Open on an attestation-only rule with none  -> not_attested
#   Open with an "evidence missing / invalid /
#     incomplete" detail                             -> evidence_missing
#   Open otherwise, or any other status              -> fail
# A module whose findings carry no detail cannot tell absent evidence from a failed check: its Open rows read fail.
# in_scope is true on every row because the STIG total_controls counts every rule, Not_Applicable included (so
# pass + not_applicable == passed_controls). STIG has no profiles: profile is []. Rows carry ids and statuses and
# the library's own detail message, never DISA text (no rule title, check or fix text).

CONTROL_STATUSES := ["pass", "fail", "evidence_missing", "not_attested", "not_applicable"]

default _cr_facts_supplied := false

_cr_facts_supplied if count(object.keys(input)) > 0

_cr_detail(f) := d if {
	d := object.get(f, "detail", "")
	is_string(d)
} else := ""

_cr_status(f) := "evidence_missing" if {
	not _cr_facts_supplied
} else := "pass" if {
	f.status == "Not_a_Finding"
} else := "not_applicable" if {
	f.status == "Not_Applicable"
} else := "not_attested" if {
	f.status == "Not_Reviewed"
} else := "not_attested" if {
	f.status == "Open"
	regex.match(`^[^:]+: not attested`, _cr_detail(f))
} else := "not_attested" if {
	f.status == "Open"
	_cr_detail(f) == ""
	object.get(f, "check_type", "") == "attestation"
} else := "evidence_missing" if {
	f.status == "Open"
	regex.match(`^[^:]+: evidence (missing|invalid|incomplete)`, _cr_detail(f))
} else := "fail"

_cr_basis(f) := "attestation" if object.get(f, "check_type", "") == "attestation"

else := "evidence"

_cr_findings(s, f) := [d] if {
	s in {"fail", "evidence_missing", "not_attested"}
	d := _cr_detail(f)
	d != ""
} else := []

control_results := [r |
	some f in all_findings
	s := _cr_status(f)
	r := {
		"id": f.stig_id,
		"vuln_id": object.get(f, "vuln_id", ""),
		"status": s,
		"basis": _cr_basis(f),
		"in_scope": true,
		"profile": [],
		"findings": _cr_findings(s, f),
	}
]

_cr_statuses := [r.status | some r in control_results]

control_result_counts := {s: n |
	some s in CONTROL_STATUSES
	n := count([x | some x in _cr_statuses; x == s])
}

# END control_results
