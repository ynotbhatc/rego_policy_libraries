package supply_chain.slsa_numeric_guards_test

import rego.v1

# null sorts below every number: a CVE with no numeric CVSS score must still produce a finding.
test_null_cvss_score_is_a_finding if {
	vs := data.supply_chain.slsa_governance.violations with input as {"dependencies": {"packages": [{"name": "lib", "version": "1.0.0", "vulnerabilities": [{"cve_id": "CVE-2026-0001", "cvss_score": null}]}]}}
	some v in vs
	contains(v, "no numeric CVSS score")
}

test_string_cvss_score_is_a_finding if {
	vs := data.supply_chain.slsa_governance.violations with input as {"dependencies": {"packages": [{"name": "lib", "version": "1.0.0", "vulnerabilities": [{"cve_id": "CVE-2026-0001", "cvss_score": "9.8"}]}]}}
	some v in vs
	contains(v, "no numeric CVSS score")
}

test_numeric_cvss_score_no_type_finding if {
	vs := data.supply_chain.slsa_governance.violations with input as {"dependencies": {"packages": [{"name": "lib", "version": "1.0.0", "vulnerabilities": [{"cve_id": "CVE-2026-0001", "cvss_score": 3.1}]}]}}
	every v in vs {
		not contains(v, "no numeric CVSS score")
	}
}

# A string required level ("3" sorts above every number) must be reported, not silently compared.
test_string_required_level_is_a_finding if {
	vs := data.supply_chain.slsa_governance.violations with input as {"policy": {"required_slsa_level": "1"}}
	"SLSA Level: evidence missing - input.policy.required_slsa_level is not a number" in vs
}

test_null_required_level_is_a_finding if {
	vs := data.supply_chain.slsa_governance.violations with input as {"policy": {"required_slsa_level": null}}
	"SLSA Level: evidence missing - input.policy.required_slsa_level is not a number" in vs
}

test_text_required_level_is_a_finding_and_default_applies if {
	vs := data.supply_chain.slsa_governance.violations with input as {"policy": {"required_slsa_level": "x"}}
	"SLSA Level: evidence missing - input.policy.required_slsa_level is not a number" in vs
	"SLSA Source track: Source code not in a version control system (Source Level 1: Version controlled)" in vs
}

test_numeric_required_level_unchanged if {
	vs := data.supply_chain.slsa_governance.violations with input as {"policy": {"required_slsa_level": 3}}
	not "SLSA Level: evidence missing - input.policy.required_slsa_level is not a number" in vs
	"SLSA Level 3: Build platform is not hardened (shared/mutable environment)" in vs
}

# Threshold review 2026-12-04, G14: a required level of 0 or below came from the caller's own input and switched
# every level gate off. It is reported, and the default of 2 applies.
test_required_level_below_one_is_reported_and_default_applies if {
	every bad in [0, -1, 0.5] {
		vs := data.supply_chain.slsa_governance.violations with input as {"policy": {"required_slsa_level": bad}}
		some v in vs
		contains(v, "below SLSA level 1; the default of 2 applies")
		2 == data.supply_chain.slsa_governance.required_slsa_level with input as {"policy": {"required_slsa_level": bad}}
	}
}

test_required_level_one_or_more_is_used_as_set if {
	every ok in [1, 2, 3] {
		ok == data.supply_chain.slsa_governance.required_slsa_level with input as {"policy": {"required_slsa_level": ok}}
		vs := data.supply_chain.slsa_governance.violations with input as {"policy": {"required_slsa_level": ok}}
		every v in vs {
			not contains(v, "below SLSA level 1")
		}
	}
}
