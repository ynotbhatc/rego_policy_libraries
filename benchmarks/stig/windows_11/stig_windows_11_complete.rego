# METADATA
# title: "DISA STIG — Microsoft Windows 11 Security Technical Implementation Guide — Master Aggregator"
# custom:
#   class: security
#   framework: stig_windows_11
#   source: disa
#   domains: [windows]
#   coverage:
#     checks: 2
#     cited: 2
#     expected: 257
#     found: 117
#     scope: directory
#     density: sparse
#     basis: declared-total
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package stig.windows_11

# DISA STIG — Microsoft Windows 11 Security Technical Implementation Guide — Master Aggregator
# V2R11 | Release: 11 Benchmark Date: 30 Sep 2026
# Coverage: 117 auto-derived registry rules across 3 generated modules; 140 rules of 257 not yet implemented (non-registry or complex).
# Rule IDs verified against the October 2026 SRG-STIG library on 2026-11-10.

import rego.v1

import data.stig.windows_11.registry_cc
import data.stig.windows_11.registry_other
import data.stig.windows_11.registry_so

_f_0 := registry_cc.findings
_f_1 := registry_other.findings
_f_2 := registry_so.findings

_acc_1 := array.concat(_f_0, _f_1)
_acc_2 := array.concat(_acc_1, _f_2)
all_findings := _acc_2

open_findings := [f | some f in all_findings; f.status == "Open"]
cat_i_open := [f | some f in open_findings; f.severity == "CAT I"]

default overall_compliant := false

overall_compliant if count(cat_i_open) == 0

default fully_compliant := false

fully_compliant if count(open_findings) == 0

stig_assessment := {
	"metadata": {
		"stig_title": "Microsoft Windows 11 Security Technical Implementation Guide",
		"version": "V2R11",
		"release": "Release: 11 Benchmark Date: 30 Sep 2026",
		"platform": "Windows 11",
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
# fail-closed gate).
compliance_report := {
	# every rule's DISA status (Not_a_Finding, Open, Not_Applicable, Not_Reviewed), for rollups such as
	# crosswalk.correlation; violations stay the open findings
	"rule_results": [{"rule": f.stig_id, "status": f.status} | some f in all_findings],
	"total_controls": count(all_findings),
	"open_findings": open_findings,
	"passed_controls": count(all_findings) - count(open_findings),
	"failed_controls": count(open_findings),
	"not_applicable_controls": count([f | some f in all_findings; f.status == "Not_Applicable"]),
	# the rules this module assesses against the rules the STIG release holds; compliant needs both equal
	"assessed_controls": count(all_findings),
	"standard_total": standard_total,
	"compliant": whole_standard_compliant,
}

# V2R11 holds 257 rules (27 CAT I); the rules no module implements are not assessed
standard_total := 257

# true only when every rule of the release is assessed and none is open: a pass on the registry subset is
# not a STIG pass (partial coverage is reported through assessed_controls and standard_total)
default whole_standard_compliant := false

whole_standard_compliant if {
	fully_compliant
	count(all_findings) == standard_total
}
