# METADATA
# title: "DISA STIG for Oracle Linux 8 - Master Aggregator"
# custom:
#   class: security
#   framework: stig_oracle_linux_8
#   source: disa
#   domains: [linux, oracle]
#   coverage:
#     checks: 9
#     cited: 2
#     expected: 378
#     found: 95
#     scope: directory
#     density: sparse
#     basis: declared-total
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package stig.oracle_linux_8

# DISA STIG for Oracle Linux 8 - Master Aggregator
# STIG Version: V2R10 | Released: 30 Sep 2026
# Aggregates all modules: configuration_management, services, software_integrity,
#   file_permissions, audit_logging, ssh_config, account_auth, network, pki_crypto
#
# Endpoints: POST http://localhost:8181/v1/data/stig/oracle_linux_8/stig_assessment
#            POST http://localhost:8181/v1/data/stig/oracle_linux_8/main/compliance_report  (fail-closed alias)

# Implemented: 95 of 378 V2R10 rules, each from the reviewed table ol8_rules.py
# (tools/stig_generators/gen_rhel9.py oracle_linux_8). The remaining 283 are tracked follow-up, not silent absence.

# Implemented: 68 of 378 Oracle Linux 8 V2R10 rules — those whose DISA title matches a rule the
# Oracle Linux 9 modules implement. The remaining 310 are tracked follow-up, not silent absence.

import rego.v1

import data.stig.oracle_linux_8.account_auth
import data.stig.oracle_linux_8.audit_logging
import data.stig.oracle_linux_8.configuration_management
import data.stig.oracle_linux_8.file_permissions
import data.stig.oracle_linux_8.network
import data.stig.oracle_linux_8.pki_crypto
import data.stig.oracle_linux_8.services
import data.stig.oracle_linux_8.software_integrity
import data.stig.oracle_linux_8.ssh_config

# =============================================================================
# MODULE FINDING SETS
# =============================================================================

cm_findings := configuration_management.findings

svc_findings := services.findings

si_findings := software_integrity.findings

fp_findings := file_permissions.findings

al_findings := audit_logging.findings

ssh_findings := ssh_config.findings

aa_findings := account_auth.findings

net_findings := network.findings

pki_findings := pki_crypto.findings

# =============================================================================
# AGGREGATE ALL FINDINGS
# =============================================================================

# Build the complete findings list by successively concatenating module arrays
_findings_step1 := array.concat(cm_findings, svc_findings)

_findings_step2 := array.concat(_findings_step1, si_findings)

_findings_step3 := array.concat(_findings_step2, fp_findings)

_findings_step4 := array.concat(_findings_step3, al_findings)

_findings_step5 := array.concat(_findings_step4, ssh_findings)

_findings_step6 := array.concat(_findings_step5, aa_findings)

_findings_step7 := array.concat(_findings_step6, net_findings)

all_findings := array.concat(_findings_step7, pki_findings)

# =============================================================================
# SEVERITY COUNTS
# =============================================================================

cat_i_open_findings contains f if {
	some f in all_findings
	f.severity == "CAT I"
	f.status == "Open"
}

cat_ii_open_findings contains f if {
	some f in all_findings
	f.severity == "CAT II"
	f.status == "Open"
}

cat_iii_open_findings contains f if {
	some f in all_findings
	f.severity == "CAT III"
	f.status == "Open"
}

total_findings := count(all_findings)

open_findings_count := count([f | some f in all_findings; f.status == "Open"])

not_a_finding_count := count([f | some f in all_findings; f.status == "Not_a_Finding"])

not_applicable_count := count([f | some f in all_findings; f.status == "Not_Applicable"])

not_reviewed_count := count([f | some f in all_findings; f.status == "Not_Reviewed"])

# =============================================================================
# COMPLIANCE DETERMINATION
# =============================================================================

# Overall compliant: no CAT I findings open
default overall_compliant := false

overall_compliant if {
	count(cat_i_open_findings) == 0
}

# Fully compliant: no findings open at any severity
default fully_compliant := false

fully_compliant if {
	open_findings_count == 0
}

# =============================================================================
# MODULE COMPLIANCE STATUS
# =============================================================================

module_status := {
	"configuration_management": configuration_management.compliant,
	"services": services.compliant,
	"software_integrity": software_integrity.compliant,
	"file_permissions": file_permissions.compliant,
	"audit_logging": audit_logging.compliant,
	"ssh_config": ssh_config.compliant,
	"account_auth": account_auth.compliant,
	"network": network.compliant,
	"pki_crypto": pki_crypto.compliant,
}

# =============================================================================
# MASTER ASSESSMENT REPORT
# =============================================================================

stig_assessment := {
	"metadata": {
		"stig_title": "Oracle Linux 8 Security Technical Implementation Guide",
		"version": "V2R10",
		"release_date": "2026-08-24",
		"platform": "Oracle Linux 8",
		"assessed_host": object.get(input, ["system_info", "hostname"], "unknown"),
		"os_version": object.get(input, ["system_info", "os_version"], "unknown"),
	},
	"summary": {
		"total_findings": total_findings,
		"open": open_findings_count,
		"not_a_finding": not_a_finding_count,
		"not_applicable": not_applicable_count,
		"not_reviewed": not_reviewed_count,
		"cat_i_open": count(cat_i_open_findings),
		"cat_ii_open": count(cat_ii_open_findings),
		"cat_iii_open": count(cat_iii_open_findings),
		"overall_compliant": overall_compliant,
		"fully_compliant": fully_compliant,
	},
	"module_status": module_status,
	"findings": all_findings,
}

# =============================================================================
# UNIFORM LIBRARY ENTRYPOINT CONTRACT
# =============================================================================
# Consumed by the stig.oracle_linux_8.main alias's fail-closed gate (see
# stig_oracle_linux_8_main.rego): total_controls + open_findings are required.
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

# V2R10 (30 Sep 2026) holds 378 rules; the rules no module implements are not assessed
standard_total := 378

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
