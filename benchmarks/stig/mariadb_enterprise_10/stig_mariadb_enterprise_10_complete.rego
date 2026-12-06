# METADATA
# title: "DISA STIG — MariaDB Enterprise 10.x Security Technical Implementation Guide — Master Aggregator"
# custom:
#   class: security
#   framework: stig_mariadb_enterprise_10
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
package stig.mariadb_enterprise_10

# DISA STIG — MariaDB Enterprise 10.x Security Technical Implementation Guide — Master Aggregator
# V2R6 | Release: 6 Benchmark Date: 30 Sep 2026
# Coverage: 107 of 107 rules (14 CAT I): 25 machine-checked,
# 31 machine-checked plus an attestation, 51 attestation-only.
# Rule IDs, severities and titles from DISA's XCCDF (tools/stig_generators/gen_nosql_mariadb.py).

import rego.v1

import data.stig.mariadb_enterprise_10.core

all_findings := core.findings

open_findings := [f | some f in all_findings; f.status == "Open"]

cat_i_open := [f | some f in open_findings; f.severity == "CAT I"]

default overall_compliant := false

overall_compliant if count(cat_i_open) == 0

default fully_compliant := false

fully_compliant if count(open_findings) == 0

stig_assessment := {
	"metadata": {
		"stig_title": "MariaDB Enterprise 10.x Security Technical Implementation Guide",
		"version": "V2R6",
		"release": "Release: 6 Benchmark Date: 30 Sep 2026",
		"platform": "MariaDB Enterprise 10.x",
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
