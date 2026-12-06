# METADATA
# title: "DISA STIG — Cisco NX OS Switch RTR Security Technical Implementation Guide — Master Aggregator"
# custom:
#   class: security
#   framework: stig_cisco_nx_os_switch_rtr
#   source: disa
#   domains: [network, cisco]
#   coverage:
#     checks: 2
#     cited: 2
#     density: orchestrator
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.5.0
package stig.cisco_nx_os_switch_rtr

# DISA STIG — Cisco NX OS Switch RTR Security Technical Implementation Guide — Master Aggregator
# V3R4 | Release: 4 Benchmark Date: 01 Apr 2026
# Coverage: 78 of 78 rules (7 CAT I): 65 machine-checked,
# 12 machine-checked plus a named attestation, 1 attestation-only.
# Rule IDs verified against the DISA XCCDF on 2026-12-05 (tools/stig_generators/gen_cisco.py).

import rego.v1

import data.stig.cisco_nx_os_switch_rtr.core

all_findings := core.findings

open_findings := [f | some f in all_findings; f.status == "Open"]

cat_i_open := [f | some f in open_findings; f.severity == "CAT I"]

not_applicable := [f | some f in all_findings; f.status == "Not_Applicable"]

default overall_compliant := false

overall_compliant if count(cat_i_open) == 0

default fully_compliant := false

fully_compliant if count(open_findings) == 0

stig_assessment := {
	"metadata": {
		"stig_title": "Cisco NX OS Switch RTR Security Technical Implementation Guide",
		"version": "V3R4",
		"release": "Release: 4 Benchmark Date: 01 Apr 2026",
		"platform": "Cisco NX-OS Switch (RTR)",
		"assessed_host": object.get(input, ["system_info", "hostname"], "unknown"),
	},
	"summary": {
		"total_findings": count(all_findings),
		"open": count(open_findings),
		"not_applicable": count(not_applicable),
		"not_a_finding": (count(all_findings) - count(open_findings)) - count(not_applicable),
		"cat_i_open": count(cat_i_open),
		"overall_compliant": overall_compliant,
		"fully_compliant": fully_compliant,
	},
	"findings": all_findings,
}

# Uniform library entrypoint contract (consumed by the .main alias's
# fail-closed gate): total_controls + open_findings are required.
compliance_report := {
	# every rule's DISA status (Not_a_Finding, Open, Not_Applicable), for rollups such as
	# crosswalk.correlation; violations stay the open findings
	"rule_results": [{"rule": f.stig_id, "status": f.status} | some f in all_findings],
	# Cisco rule ids are shared between STIGs (CISC-ND-* is in the IOS XE and the NX-OS NDM STIG):
	# crosswalk.correlation reads this to pick the STIG's own 800-53 mapping for a shared id
	"benchmark": "stig_cisco_nx_os_switch_rtr",
	"total_controls": count(all_findings),
	"open_findings": open_findings,
	"passed_controls": count(all_findings) - count(open_findings),
	"failed_controls": count(open_findings),
	"compliant": fully_compliant,
}
