# METADATA
# title: "DISA STIG — MongoDB Enterprise Advanced 7.x Security Technical Implementation Guide — Master Aggregator"
# custom:
#   class: security
#   framework: stig_mongodb_enterprise_7
#   source: disa
#   domains: [database]
#   coverage:
#     checks: 2
#     cited: 2
#     density: orchestrator
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.5.0
package stig.mongodb_enterprise_7

# DISA STIG — MongoDB Enterprise Advanced 7.x Security Technical Implementation Guide — Master Aggregator
# V1R2 | Release: 2 Benchmark Date: 01 Jul 2026
# Coverage: 51 of 51 rules (12 CAT I): 19 machine-checked,
# 11 machine-checked plus an attestation, 21 attestation-only.
# Rule IDs, severities and titles from DISA's XCCDF (tools/stig_generators/gen_nosql_mariadb.py).

import rego.v1

import data.stig.mongodb_enterprise_7.core

all_findings := core.findings

open_findings := [f | some f in all_findings; f.status == "Open"]

cat_i_open := [f | some f in open_findings; f.severity == "CAT I"]

default overall_compliant := false

overall_compliant if count(cat_i_open) == 0

default fully_compliant := false

fully_compliant if count(open_findings) == 0

stig_assessment := {
	"metadata": {
		"stig_title": "MongoDB Enterprise Advanced 7.x Security Technical Implementation Guide",
		"version": "V1R2",
		"release": "Release: 2 Benchmark Date: 01 Jul 2026",
		"platform": "MongoDB Enterprise Advanced 7.x",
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

# Uniform library entrypoint contract (consumed by the .main alias's fail-closed gate).
compliance_report := {
	# every rule's DISA status (Not_a_Finding, Open, Not_Applicable), for rollups such as
	# crosswalk.correlation; open_findings stay the open findings
	"rule_results": [{"rule": f.stig_id, "status": f.status} | some f in all_findings],
	"total_controls": count(all_findings),
	"open_findings": open_findings,
	"passed_controls": count(all_findings) - count(open_findings),
	"failed_controls": count(open_findings),
	"compliant": fully_compliant,
}
