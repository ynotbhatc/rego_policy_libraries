# METADATA
# title: "DISA STIG — MS SQL Server 2016 Instance Security Technical Implementation Guide — Master Aggregator"
# custom:
#   class: security
#   framework: stig_ms_sql_2016
#   source: disa
#   domains: [database, mssql]
#   coverage:
#     checks: 2
#     cited: 2
#     expected: 84
#     found: 13
#     scope: directory
#     density: sparse
#     basis: declared-total
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package stig.ms_sql_2016

# DISA STIG — MS SQL Server 2016 Instance Security Technical Implementation Guide — Master Aggregator
# V3R6 | Release: 6 Benchmark Date: 05 Jan 2026
# Coverage: 13 of 84 rules (13 of 13 CAT I).
# Rule IDs verified against the July 2026 SRG-STIG library on 2026-09-03; re-stamped from the October 2026 SRG-STIG library on 2026-12-25.

import rego.v1

import data.stig.ms_sql_2016.core

all_findings := core.findings

open_findings := [f | some f in all_findings; f.status == "Open"]
cat_i_open := [f | some f in open_findings; f.severity == "CAT I"]

default overall_compliant := false

overall_compliant if count(cat_i_open) == 0

default fully_compliant := false

fully_compliant if count(open_findings) == 0

stig_assessment := {
	"metadata": {
		"stig_title": "MS SQL Server 2016 Instance Security Technical Implementation Guide",
		"version": "V3R6",
		"release": "Release: 6 Benchmark Date: 05 Jan 2026",
		"platform": "MS SQL Server 2016 Instance",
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

# Uniform library entrypoint contract.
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

# V3R6 holds 84 rules (13 CAT I); the rules not in core.rego are not assessed
standard_total := 84

# true only when every rule of the release is assessed and none is open: a pass on a subset is not a
# STIG pass (partial coverage is reported through assessed_controls and standard_total)
default whole_standard_compliant := false

whole_standard_compliant if {
	fully_compliant
	count(all_findings) == standard_total
}
