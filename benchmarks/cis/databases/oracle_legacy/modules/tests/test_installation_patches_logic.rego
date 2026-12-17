package cis_oracle.installation_patches_test

import rego.v1

# Validation fix 2026-10-17: permission regex allowed group/other write bits and rejected "0755";
# numeric version strings were flagged; missing oracle_home evidence passed.

base := {
	"oracle_version": {"supported": true, "version": "19c"},
	"critical_patches": {"days_since_last_patch": 10, "critical_missing": 0},
	"oracle_home": {"permissions": "755", "owner": "oracle", "group": "oinstall"},
	"oracle_inventory": {"exists": true, "permissions": "755"},
}

with_home(h) := object.union(object.remove(base, ["oracle_home"]), {"oracle_home": h})

test_base_compliant if {
	data.cis_oracle.installation_patches.compliant with input as base
}

test_group_write_mode_violates if {
	not data.cis_oracle.installation_patches.compliant with input as with_home({"permissions": "752", "owner": "oracle", "group": "dba"})
}

test_leading_zero_mode_ok if {
	data.cis_oracle.installation_patches.compliant with input as with_home({"permissions": "0755", "owner": "oracle", "group": "dba"})
}

test_stricter_mode_ok if {
	data.cis_oracle.installation_patches.compliant with input as with_home({"permissions": "750", "owner": "oracle", "group": "dba"})
}

test_inventory_group_write_violates if {
	inp := object.union(object.remove(base, ["oracle_inventory"]), {"oracle_inventory": {"exists": true, "permissions": "775"}})
	not data.cis_oracle.installation_patches.compliant with input as inp
}

test_numeric_version_ok if {
	inp := object.union(object.remove(base, ["oracle_version"]), {"oracle_version": {"supported": true, "version": "19.3.0.0.0"}})
	data.cis_oracle.installation_patches.compliant with input as inp
}

test_old_numeric_version_violates if {
	inp := object.union(object.remove(base, ["oracle_version"]), {"oracle_version": {"supported": true, "version": "12.2.0.1"}})
	not data.cis_oracle.installation_patches.compliant with input as inp
}

test_missing_oracle_home_violates if {
	not data.cis_oracle.installation_patches.compliant with input as object.remove(base, ["oracle_home"])
}

# #300 type traps: a non-number critical_missing is evidence missing; real numbers keep their behaviour.
test_critical_missing_number_type_traps if {
	"CIS 1.1: evidence missing — critical_patches.critical_missing is not a number" in data.cis_oracle.installation_patches.installation_violations with input as {"critical_patches": {"critical_missing": "1"}}
	"CIS 1.1: evidence missing — critical_patches.critical_missing is not a number" in data.cis_oracle.installation_patches.installation_violations with input as {"critical_patches": {"critical_missing": null}}
	"CIS 1.1: evidence missing — critical_patches.critical_missing is not a number" in data.cis_oracle.installation_patches.installation_violations with input as {"critical_patches": {"critical_missing": "not-a-number"}}
	not "CIS 1.1: evidence missing — critical_patches.critical_missing is not a number" in data.cis_oracle.installation_patches.installation_violations with input as {"critical_patches": {"critical_missing": 0}}
	not "CIS 1.1: 3 critical security patches are missing" in data.cis_oracle.installation_patches.installation_violations with input as {"critical_patches": {"critical_missing": 0}}
	"CIS 1.1: 3 critical security patches are missing" in data.cis_oracle.installation_patches.installation_violations with input as {"critical_patches": {"critical_missing": 3}}
}

# #425: the patch-age rule allows at most 90 days. The boundary: exactly 90 is no finding, 91 is, and the
# message states the limit the rule applies and that 90 days is this library's value, not a CIS number.
with_patch_age(d) := object.union(object.remove(base, ["critical_patches"]), {"critical_patches": {"days_since_last_patch": d, "critical_missing": 0}})

patch_age_findings(d) := {v |
	some v in data.cis_oracle.installation_patches.installation_violations with input as with_patch_age(d)
	startswith(v, "CIS 1.1: Last patch was applied")
}

test_patch_age_of_exactly_90_days_is_no_finding if {
	count(patch_age_findings(90)) == 0
	data.cis_oracle.installation_patches.compliant with input as with_patch_age(90)
	count(patch_age_findings(0)) == 0
}

test_patch_age_of_91_days_is_a_finding if {
	patch_age_findings(91) == {"CIS 1.1: Last patch was applied 91 days ago (at most 90 days is allowed; 90 days is this library's value, not a number from the CIS benchmark)"}
	not data.cis_oracle.installation_patches.compliant with input as with_patch_age(91)
	count(patch_age_findings(365)) == 1
}

# the message no longer states a limit the rule does not apply
test_patch_age_message_does_not_say_less_than_90 if {
	every v in patch_age_findings(91) {
		not contains(v, "< 90")
	}
}

# a patch age that is not a number is evidence missing, never a pass
test_patch_age_wrong_type_is_evidence_missing if {
	every d in ["90", null, "x", true] {
		"CIS 1.1: evidence missing — critical_patches.days_since_last_patch is not a number" in data.cis_oracle.installation_patches.installation_violations with input as with_patch_age(d)
		not data.cis_oracle.installation_patches.compliant with input as with_patch_age(d)
	}
}
