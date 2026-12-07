# METADATA
# title: "DISA STIG — Microsoft Windows Server Domain Name System (DNS) Security Technical Implementation Guide — Master Aggregator"
# custom:
#   class: security
#   framework: stig_windows_server_dns
#   source: disa
#   domains: [windows, network]
#   coverage:
#     checks: 2
#     cited: 2
#     density: orchestrator
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.5.0
package stig.windows_server_dns

# DISA STIG — Microsoft Windows Server Domain Name System (DNS) Security Technical Implementation Guide — Master Aggregator
# V2R6 | Release: 6 Benchmark Date: 30 Sep 2026
# Coverage: 80 of 80 rules (5 CAT I): 53 machine-checked,
# 3 machine-checked plus an attestation, 24 attestation-only.
# Rule IDs verified against the DISA XCCDF on 2026-12-05.

import rego.v1

import data.stig.windows_server_dns.core

all_findings := core.findings

open_findings := [f | some f in all_findings; f.status == "Open"]

cat_i_open := [f | some f in open_findings; f.severity == "CAT I"]

default overall_compliant := false

overall_compliant if count(cat_i_open) == 0

default fully_compliant := false

fully_compliant if count(open_findings) == 0

stig_assessment := {
	"metadata": {
		"stig_title": "Microsoft Windows Server Domain Name System (DNS) Security Technical Implementation Guide",
		"version": "V2R6",
		"release": "Release: 6 Benchmark Date: 30 Sep 2026",
		"platform": "Microsoft Windows Server DNS",
		"assessed_host": object.get(input, ["system_info", "hostname"], "unknown"),
	},
	"summary": {
		"total_findings": count(all_findings),
		"open": count(open_findings),
		"not_a_finding": count([f | some f in all_findings; f.status == "Not_a_Finding"]),
		"not_applicable": count([f | some f in all_findings; f.status == "Not_Applicable"]),
		"cat_i_open": count(cat_i_open),
		"overall_compliant": overall_compliant,
		"fully_compliant": fully_compliant,
	},
	"findings": all_findings,
}

# Uniform library entrypoint contract (consumed by the .main alias's
# fail-closed gate): total_controls + open_findings are required.
compliance_report := {
	# every rule's DISA status (Not_a_Finding, Open, Not_Applicable, Not_Reviewed), for rollups such as
	# crosswalk.correlation; violations stay the open findings
	"rule_results": [{"rule": f.stig_id, "status": f.status} | some f in all_findings],
	"total_controls": count(all_findings),
	"open_findings": open_findings,
	"passed_controls": count(all_findings) - count(open_findings),
	"failed_controls": count(open_findings),
	"compliant": fully_compliant,
}
