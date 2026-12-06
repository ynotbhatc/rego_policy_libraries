# METADATA
# title: "DISA STIG — Google Chrome Current Windows Security Technical Implementation Guide — Master Aggregator"
# custom:
#   class: security
#   framework: stig_google_chrome
#   source: disa
#   domains: [windows, endpoint]
#   coverage:
#     checks: 2
#     cited: 2
#     density: orchestrator
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.5.0
package stig.google_chrome

# DISA STIG — Google Chrome Current Windows Security Technical Implementation Guide — Master Aggregator
# V2R11 | Release: 11 Benchmark Date: 02 Jul 2025
# Coverage: 46 of 46 rules (0 CAT I): 42 machine-checked, 4 machine-checked plus an attestation,
# 0 attestation-only. 32 rules re-derived from the check text by the generator's extractor,
# 14 hand entries with their reason. Rule IDs verified against the DISA XCCDF on 2026-12-05.

import rego.v1

import data.stig.google_chrome.rules

all_findings := rules.findings

open_findings := [f | some f in all_findings; f.status == "Open"]

not_reviewed_findings := [f | some f in all_findings; f.status == "Not_Reviewed"]

unresolved_findings := array.concat(open_findings, not_reviewed_findings)

cat_i_open := [f | some f in open_findings; f.severity == "CAT I"]

default overall_compliant := false

overall_compliant if count(cat_i_open) == 0

default fully_compliant := false

fully_compliant if count(unresolved_findings) == 0

stig_assessment := {
	"metadata": {
		"stig_title": "Google Chrome Current Windows Security Technical Implementation Guide",
		"version": "V2R11",
		"release": "Release: 11 Benchmark Date: 02 Jul 2025",
		"platform": "Google Chrome Current Windows",
		"assessed_host": object.get(input, ["system_info", "hostname"], "unknown"),
	},
	"summary": {
		"total_findings": count(all_findings),
		"open": count(open_findings),
		"not_a_finding": count([f | some f in all_findings; f.status == "Not_a_Finding"]),
		"not_applicable": count([f | some f in all_findings; f.status == "Not_Applicable"]),
		"not_reviewed": count(not_reviewed_findings),
		"cat_i_open": count(cat_i_open),
		"overall_compliant": overall_compliant,
		"fully_compliant": fully_compliant,
	},
	"findings": all_findings,
}

# Uniform library entrypoint contract (consumed by the .main alias's fail-closed gate).
compliance_report := {
	# every rule's DISA status (Not_a_Finding, Open, Not_Applicable, Not_Reviewed), for rollups such as
	# crosswalk.correlation; open_findings are the unresolved ones (Open and Not_Reviewed)
	"rule_results": [{"rule": f.stig_id, "status": f.status} | some f in all_findings],
	"total_controls": count(all_findings),
	"open_findings": unresolved_findings,
	"passed_controls": count(all_findings) - count(unresolved_findings),
	"failed_controls": count(unresolved_findings),
	"compliant": fully_compliant,
}
