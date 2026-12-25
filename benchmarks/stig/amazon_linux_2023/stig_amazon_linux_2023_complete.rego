# METADATA
# title: "Amazon Linux 2023 must use a Linux Security Module configured to enforce limits on system services. — Master Aggregator"
# custom:
#   class: security
#   framework: stig_amazon_linux_2023
#   source: disa
#   domains: [linux, amazon-linux]
#   coverage:
#     checks: 2
#     cited: 2
#     expected: 187
#     found: 23
#     scope: directory
#     density: sparse
#     basis: declared-total
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package stig.amazon_linux_2023

# DISA STIG — Amazon Linux 2023 Security Technical Implementation Guide — Master Aggregator
# V1R5 | Release: 5 Benchmark Date: 30 Sep 2026
# Coverage: 23 of 187 rules (19 CAT I of 21); remainder is follow-up work.
# Rule IDs verified against the October 2026 SRG-STIG library on 2026-11-10.

import rego.v1

import data.stig.amazon_linux_2023.core

all_findings := core.findings

open_findings := [f | some f in all_findings; f.status == "Open"]
cat_i_open := [f | some f in open_findings; f.severity == "CAT I"]

default overall_compliant := false

overall_compliant if count(cat_i_open) == 0

default fully_compliant := false

fully_compliant if count(open_findings) == 0

stig_assessment := {
	"metadata": {
		"stig_title": "Amazon Linux 2023 Security Technical Implementation Guide",
		"version": "V1R5",
		"release": "Release: 5 Benchmark Date: 30 Sep 2026",
		"platform": "Amazon Linux 2023",
		"assessed_host": object.get(input, ["system_info", "hostname"], "unknown"),
	},
	"summary": {
		"total_findings": count(all_findings),
		"open": count(open_findings),
		"not_a_finding": count(all_findings) - count(open_findings),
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
	# the rules this module assesses against the rules the STIG release holds; compliant needs both equal
	"assessed_controls": count(all_findings),
	"standard_total": standard_total,
	"compliant": whole_standard_compliant,
}

# V1R5 holds 187 rules (21 CAT I); the rules not in core.rego are not assessed
standard_total := 187

# true only when every rule of the release is assessed and none is open: a pass on a subset is not a
# STIG pass (partial coverage is reported through assessed_controls and standard_total)
default whole_standard_compliant := false

whole_standard_compliant if {
	fully_compliant
	count(all_findings) == standard_total
}
