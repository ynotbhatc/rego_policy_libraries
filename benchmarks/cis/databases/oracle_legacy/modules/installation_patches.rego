# METADATA
# title: "CIS Oracle Database 19c Benchmark - Section 1"
# custom:
#   class: security
#   framework: cis_databases
#   source: cis
#   domains: [database, oracle]
#   coverage:
#     checks: 16
#     cited: 3
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.5.0
package cis_oracle.installation_patches

# CIS Oracle Database 19c Benchmark - Section 1
# Installation and Patches
# Validates Oracle version and patch levels

import rego.v1

# =============================================================================
# MAIN COMPLIANCE RULES
# =============================================================================

default compliant := false

# Yes/no facts (oracle_version.supported, oracle_inventory.exists) pass only as the boolean true: the
# library rule since #358 / #361. Boolean false keeps the plain finding; a missing or non-boolean value
# says why it did not count (audit 2026-11-29 sweep: `not x` read the string "false" as true).
_bool_problem(obj, field) := "" if {
	object.get(obj, field, null) == false
} else := sprintf(" [evidence missing: %s not collected]", [field]) if {
	object.get(obj, field, null) == null
} else := sprintf(" [evidence invalid: %s is not a boolean (got %s)]", [field, type_name(obj[field])])

# The whole input, or {} when there is none, so the report is defined on any input.
default _doc := {}

_doc := input if is_object(input)

default _missing_patches := []

_missing_patches := input.critical_patches.missing_patches if is_array(input.critical_patches.missing_patches)

default _version := {}

_version := input.oracle_version if is_object(input.oracle_version)

default _inventory := {}

_inventory := input.oracle_inventory if is_object(input.oracle_inventory)

compliant if {
	count(violations) == 0
}

violations := [v | some v in installation_violations]

# =============================================================================
# CIS 1.1 - ORACLE VERSION AND PATCHES
# =============================================================================

installation_violations contains violation if {
	not input.oracle_version.supported == true
	violation := sprintf("CIS 1.1: Oracle version %v is not supported (end of support: %v)%s", [
		object.get(_version, "version", "unknown"),
		object.get(_version, "end_of_support", "unknown"),
		_bool_problem(_version, "supported"),
	])
}

installation_violations contains violation if {
	input.oracle_version.version
	not regex.match(`^(19|21|23)([^0-9]|$)`, lower(sprintf("%v", [input.oracle_version.version])))
	violation := sprintf("CIS 1.1: Oracle version %s is not a recommended version (use 19c, 21c, or 23c)", [input.oracle_version.version])
}

installation_violations contains violation if {
	some patch in input.critical_patches.missing_patches
	violation := sprintf("CIS 1.1: Critical patch %s (released %s) is not installed - %s", [
		object.get(patch, "patch_id", "unknown"),
		object.get(patch, "release_date", "unknown"),
		object.get(patch, "description", "no description"),
	])
}

# Patch age: at most 90 days since the last patch was applied (exactly 90 is not a finding, 91 is).
# The 90 days is this library's value, not a number from the CIS benchmark.
installation_violations contains violation if {
	is_number(input.critical_patches.days_since_last_patch)
	input.critical_patches.days_since_last_patch > 90
	violation := sprintf("CIS 1.1: Last patch was applied %d days ago (at most 90 days is allowed; 90 days is this library's value, not a number from the CIS benchmark)", [input.critical_patches.days_since_last_patch])
}

installation_violations contains violation if {
	not is_number(object.get(_doc, ["critical_patches", "days_since_last_patch"], null))
	violation := "CIS 1.1: evidence missing — critical_patches.days_since_last_patch is not a number"
}

installation_violations contains violation if {
	is_number(input.critical_patches.critical_missing)
	input.critical_patches.critical_missing > 0
	violation := sprintf("CIS 1.1: %d critical security patches are missing", [input.critical_patches.critical_missing])
}

installation_violations contains violation if {
	not is_number(object.get(_doc, ["critical_patches", "critical_missing"], null))
	violation := "CIS 1.1: evidence missing — critical_patches.critical_missing is not a number"
}

# =============================================================================
# ORACLE HOME PERMISSIONS
# =============================================================================

# Parse an octal permission string ("644", "0644", "0o644") to an integer; undefined if not octal.
octal(s) := n if {
	t := trim_prefix(lower(trim_space(sprintf("%v", [s]))), "0o")
	regex.match(`^[0-7]{1,4}$`, t)
	p := concat("", [substring("0000", 0, 4 - count(t)), t])
	ds := [to_number(substring(p, i, 1)) | some i in numbers.range(0, 3)]
	n := ((ds[0] * 512) + (ds[1] * 64)) + ((ds[2] * 8) + ds[3])
}

# true when mode grants nothing beyond max (both octal strings)
mode_within(mode, max) if bits.and(octal(mode), bits.and(bits.negate(octal(max)), 4095)) == 0

# Evidence: oracle_home must carry permissions, owner and group
installation_violations contains violation if {
	some key in ["permissions", "owner", "group"]
	not oracle_home_has(key)
	violation := sprintf("CIS 1.1: evidence missing — oracle_home.%s not collected", [key])
}

# Present means a non-empty string; a mistyped value is missing evidence, and the value checks below
# read only strings, so one gap is one finding.
oracle_home_has(key) if {
	is_string(input.oracle_home[key])
	input.oracle_home[key] != ""
}

installation_violations contains violation if {
	input.oracle_inventory.exists == true
	not is_string(object.get(_inventory, "permissions", null))
	violation := "CIS 1.1: evidence missing — oracle_inventory.permissions not collected"
}

installation_violations contains violation if {
	oracle_home_has("permissions")
	not mode_within(input.oracle_home.permissions, "0755")
	violation := sprintf("CIS 1.1: ORACLE_HOME permissions %s are too permissive (should be 755 or stricter, or not parseable as an octal mode)", [input.oracle_home.permissions])
}

installation_violations contains violation if {
	oracle_home_has("owner")
	input.oracle_home.owner != "oracle"
	violation := sprintf("CIS 1.1: ORACLE_HOME owner is '%s' (should be 'oracle')", [input.oracle_home.owner])
}

installation_violations contains violation if {
	oracle_home_has("group")
	not contains(input.oracle_home.group, "dba")
	not contains(input.oracle_home.group, "oinstall")
	violation := sprintf("CIS 1.1: ORACLE_HOME group is '%s' (should be 'dba' or 'oinstall')", [input.oracle_home.group])
}

# =============================================================================
# ORACLE INVENTORY
# =============================================================================

installation_violations contains violation if {
	not input.oracle_inventory.exists == true
	violation := sprintf("CIS 1.1: Oracle inventory (oraInventory) does not exist or is not accessible%s", [_bool_problem(_inventory, "exists")])
}

installation_violations contains violation if {
	input.oracle_inventory.exists == true
	is_string(input.oracle_inventory.permissions)
	not mode_within(input.oracle_inventory.permissions, "0755")
	violation := sprintf("CIS 1.1: Oracle inventory permissions %s are too permissive", [input.oracle_inventory.permissions])
}

# =============================================================================
# REPORTING
# =============================================================================

report := {
	"compliant": compliant,
	"total_violations": count(violations),
	"violations": violations,
	"oracle_version": {
		"version": object.get(_doc, ["oracle_version", "version"], null),
		"supported": object.get(_doc, ["oracle_version", "supported"], null),
		"end_of_support": object.get(_doc, ["oracle_version", "end_of_support"], null),
	},
	"patch_status": {
		"last_patch_date": object.get(_doc, ["critical_patches", "last_patch_date"], null),
		"days_since_last_patch": object.get(_doc, ["critical_patches", "days_since_last_patch"], null),
		"critical_missing": object.get(_doc, ["critical_patches", "critical_missing"], null),
		"total_missing": count(_missing_patches),
	},
	"risk_level": risk_level,
	"collection_timestamp": object.get(_doc, ["collection_timestamp"], null),
}

risk_level := "critical" if {
	is_number(input.critical_patches.critical_missing)
	input.critical_patches.critical_missing > 0
} else := "critical" if {
	not input.oracle_version.supported == true
} else := "high" if {
	is_number(input.critical_patches.days_since_last_patch)
	input.critical_patches.days_since_last_patch > 180
} else := "medium" if {
	count(_missing_patches) > 0
} else := "low"

# The entrypoint every module exposes (CONTRIBUTING.md): `report` above, unchanged, plus the control counts the
# product reads. One control is one recommendation id this module files findings under (every finding starts
# "CIS <id>:"); a control fails when a finding carries its id. total_violations stays the finding count: one
# recommendation can yield several findings. With no facts supplied every control fails, and a report that is not
# compliant never states zero failed controls.
_control_ids := {"1.1"}

total_controls := count(_control_ids)

_failed_ids contains id if {
	some v in violations
	m := regex.find_all_string_submatch_n(`^CIS ([0-9.]+):`, v, 1)
	count(m) == 1
	id := m[0][1]
}

# A control is passed only when its own facts were collected and none of its findings fired: every control whose
# fact is absent has an evidence-missing finding under its own id (above), so the failed controls are the ids the
# findings carry. Until 2026-12-16 any non-empty input counted every control without a finding as passed, so
# {"x": 1} reported controls passed that had never been looked at.
default failed_controls := 0

failed_controls := max([count(_failed_ids & _control_ids), 1]) if not compliant

compliance_report := object.union(report, {
	"total_controls": total_controls,
	"failed_controls": failed_controls,
	"passed_controls": total_controls - failed_controls,
})
