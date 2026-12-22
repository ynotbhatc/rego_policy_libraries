# METADATA
# title: "CIS Ubuntu 20.04 LTS Benchmark (module numbering) - Section 1.1: Filesystem Configuration"
# custom:
#   class: security
#   framework: cis_ubuntu_20_04
#   source: cis
#   domains: [linux, ubuntu]
#   coverage:
#     checks: 13
#     cited: 4
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.5.0
package cis_ubuntu_20_04.filesystem

# CIS Ubuntu 20.04 LTS Benchmark (module numbering) - Section 1.1: Filesystem Configuration
# Numbering: the section and recommendation numbers in this file are this module's own, an earlier layout of
# the benchmark. They do not follow the numbering of v3.0.0 (see cis_ubuntu_20_04_complete.rego).
# This module implements full validation logic for filesystem partitioning, mount options, and USB storage

import rego.v1

# =============================================================================
# MAIN COMPLIANCE RULES
# =============================================================================

default compliant := false

compliant if {
	count(violations) == 0
}

# The input document, or an empty object when OPA is queried with no input document at all. object.get(input, ...)
# is undefined then, so every evidence finding built on it would vanish (and the report with it); reading the
# facts through this rule makes "no input" the same as "empty input".
default input_doc := {}

input_doc := input

# =============================================================================
# FILESYSTEM MODULE VIOLATIONS (CIS 1.1.1.x)
# =============================================================================

filesystem_module_violations contains violation if {
	some module in input.disabled_filesystem_modules.modules
	module.compliant == false
	violation := sprintf("CIS 1.1.1.x: Filesystem module '%s' is not disabled (loaded: %v, disabled: %v)", [
		object.get(module, "module", "not collected"),
		object.get(module, "loaded", "not collected"),
		object.get(module, "disabled", "not collected"),
	])
}

# loaded / disabled are the facts the row's verdict summarises. They are optional detail, but when a row sends
# them they are read: a module that is loaded, or not disabled, is a finding whatever the row's compliant flag
# says, and a value that is not a boolean is not an answer.
filesystem_module_violations contains violation if {
	some module in input.disabled_filesystem_modules.modules
	module.loaded == true
	violation := sprintf("CIS 1.1.1.x: Filesystem module '%s' is not disabled (loaded: %v, disabled: %v)", [
		object.get(module, "module", "not collected"),
		object.get(module, "loaded", "not collected"),
		object.get(module, "disabled", "not collected"),
	])
}

filesystem_module_violations contains violation if {
	some module in input.disabled_filesystem_modules.modules
	module.disabled == false
	violation := sprintf("CIS 1.1.1.x: Filesystem module '%s' is not disabled (loaded: %v, disabled: %v)", [
		object.get(module, "module", "not collected"),
		object.get(module, "loaded", "not collected"),
		object.get(module, "disabled", "not collected"),
	])
}

filesystem_module_violations contains msg if {
	is_array(input.disabled_filesystem_modules.modules)
	some i, row in input.disabled_filesystem_modules.modules
	some key in ["loaded", "disabled"]
	v := object.get(row, key, null)
	not is_null(v)
	not is_boolean(v)
	msg := sprintf("CIS 1.1.1.x: evidence missing — disabled_filesystem_modules.modules[%d].%s is not a boolean (got %s)", [i, key, type_name(v)])
}

# =============================================================================
# PARTITION VIOLATIONS (CIS 1.1.2 - 1.1.10)
# =============================================================================

partition_violations contains violation if {
	some partition in input.required_partitions.partitions
	partition.exists == false
	violation := sprintf("CIS 1.1.%s: Separate partition for %s does not exist", [
		object.get(partition, "cis_id", "not collected"),
		object.get(partition, "mount_point", "not collected"),
	])
}

# =============================================================================
# MOUNT OPTION VIOLATIONS (CIS 1.1.x)
# =============================================================================

mount_option_violations contains violation if {
	some mount in input.mount_options.mounts
	mount.compliant == false
	violation := sprintf("CIS %s: %s is missing mount options: %s", [
		object.get(mount, "cis_id", "not collected"),
		object.get(mount, "mount_point", "not collected"),
		option_names(object.get(mount, "missing_options", [])),
	])
}

# the names for the finding only: a list that cannot be read must not take the finding away
option_names(v) := concat(", ", v) if {
	is_array(v)
	every name in v { is_string(name) }
} else := "not collected"

# =============================================================================
# STICKY BIT VIOLATIONS (CIS 1.1.22)
# =============================================================================

sticky_bit_violations contains violation if {
	some dir in input.sticky_bit_check.world_writable_dirs
	dir.has_sticky_bit == false
	violation := sprintf("CIS 1.1.22: World-writable directory %s does not have sticky bit set", [object.get(dir, "path", "not collected")])
}

# =============================================================================
# USB STORAGE VIOLATIONS (CIS 1.1.24)
# =============================================================================

usb_storage_violation contains violation if {
	input.usb_storage_disabled.loaded == true
	violation := "CIS 1.1.24: USB storage driver is loaded (should be disabled)"
}

usb_storage_violation contains violation if {
	input.usb_storage_disabled.disabled == false
	violation := "CIS 1.1.24: USB storage driver is not disabled in modprobe"
}

# =============================================================================
# EVIDENCE: missing collector data must not pass
# =============================================================================

usb_storage_violation contains violation if {
	is_null(object.get(input_doc, ["usb_storage_disabled", "loaded"], null))
	is_null(object.get(input_doc, ["usb_storage_disabled", "disabled"], null))
	violation := "CIS 1.1.24: evidence missing — usb_storage_disabled not collected"
}

# yes/no fields of collected rows: every row must answer with a boolean
filesystem_module_violations contains msg if {
	is_array(input.disabled_filesystem_modules.modules)
	some i, row in input.disabled_filesystem_modules.modules
	some key in ["compliant"]
	msg := sprintf("CIS 1.1.1.x: evidence missing — disabled_filesystem_modules.modules[%d].%s %s", [i, key, row_flag_problem(row, key)])
}

# yes/no fields of collected rows: every row must answer with a boolean
partition_violations contains msg if {
	is_array(input.required_partitions.partitions)
	some i, row in input.required_partitions.partitions
	some key in ["exists"]
	msg := sprintf("CIS 1.1.2: evidence missing — required_partitions.partitions[%d].%s %s", [i, key, row_flag_problem(row, key)])
}

# yes/no fields of collected rows: every row must answer with a boolean
mount_option_violations contains msg if {
	is_array(input.mount_options.mounts)
	some i, row in input.mount_options.mounts
	some key in ["compliant"]
	msg := sprintf("CIS 1.1.x: evidence missing — mount_options.mounts[%d].%s %s", [i, key, row_flag_problem(row, key)])
}

# yes/no fields of collected rows: every row must answer with a boolean
sticky_bit_violations contains msg if {
	is_array(input.sticky_bit_check.world_writable_dirs)
	some i, row in input.sticky_bit_check.world_writable_dirs
	some key in ["has_sticky_bit"]
	msg := sprintf("CIS 1.1.22: evidence missing — sticky_bit_check.world_writable_dirs[%d].%s %s", [i, key, row_flag_problem(row, key)])
}

# both USB storage facts are read, so both must be boolean answers (with neither sent, the finding above says so)
usb_storage_violation contains msg if {
	some key in ["loaded", "disabled"]
	some other in ["loaded", "disabled"]
	not is_null(object.get(input_doc, ["usb_storage_disabled", other], null))
	msg := flag_evidence("CIS 1.1.24", ["usb_storage_disabled", key])
}

# a row says something about the module, mount point or directory it names: without the name it says nothing
row_names := {
	"CIS 1.1.1.x": ["disabled_filesystem_modules", "modules", "module"],
	"CIS 1.1.2": ["required_partitions", "partitions", "mount_point"],
	"CIS 1.1.x": ["mount_options", "mounts", "mount_point"],
	"CIS 1.1.22": ["sticky_bit_check", "world_writable_dirs", "path"],
}

unnamed_rows contains msg if {
	some prefix, [section, list, key] in row_names
	is_array(input[section][list])
	some i, row in input[section][list]
	is_object(row)
	not name_given(object.get(row, key, null))
	msg := sprintf("%s: evidence missing — %s.%s[%d].%s is not a name (got %s)", [prefix, section, list, i, key, type_name(object.get(row, key, null))])
}

name_given(v) if {
	is_string(v)
	trim_space(v) != ""
}

filesystem_module_violations contains msg if {
	some msg in unnamed_rows
	startswith(msg, "CIS 1.1.1.x: ")
}

partition_violations contains msg if {
	some msg in unnamed_rows
	startswith(msg, "CIS 1.1.2: ")
}

mount_option_violations contains msg if {
	some msg in unnamed_rows
	startswith(msg, "CIS 1.1.x: ")
}

sticky_bit_violations contains msg if {
	some msg in unnamed_rows
	startswith(msg, "CIS 1.1.22: ")
}

# =============================================================================
# AGGREGATE ALL VIOLATIONS
# =============================================================================

violations := array.concat(
	array.concat(
		array.concat([violation | some violation in filesystem_module_violations], [violation | some violation in partition_violations]),
		[violation | some violation in mount_option_violations],
	),
	array.concat([violation | some violation in sticky_bit_violations], [violation | some violation in usb_storage_violation]),
)

# =============================================================================
# COMPLIANCE REPORT
# =============================================================================

# ---------------------------------------------------------------------------
# Evidence rule: a yes/no fact is answered only by a JSON boolean. A missing fact, null, a string
# ("true", "false", "no") or a number is an evidence problem: the control fails and the finding names it.
# ---------------------------------------------------------------------------
flag_problem(path) := "not collected" if is_null(object.get(input_doc, path, null))

flag_problem(path) := sprintf("is not a boolean (got %s)", [type_name(v)]) if {
	v := object.get(input_doc, path, null)
	not is_null(v)
	not is_boolean(v)
}

flag_evidence(prefix, path) := sprintf("%s: evidence missing — %s %s", [prefix, concat(".", path), flag_problem(path)])

# the same for a yes/no field of one collected row
row_flag_problem(row, key) := "not collected" if is_null(object.get(row, key, null))

row_flag_problem(row, key) := sprintf("is not a boolean (got %s)", [type_name(v)]) if {
	v := object.get(row, key, null)
	not is_null(v)
	not is_boolean(v)
}

# ---------------------------------------------------------------------------
# Lists the checks above iterate. `some row in x` over something that is not a list, and a comparison on an entry
# of another kind than its rule reads, are undefined: they give no finding, and the control counted as passed. So each
# of these lists must be a list, and each entry readable. One line per list: [finding prefix, input path, kinds of
# entry, "sent" (must be there, may be empty) / "entries" (must hold at least one) / "optional" (another fact of the
# section answers without it; checked when it is there)].
# ---------------------------------------------------------------------------
list_facts := [
	["CIS 1.1.1.x", ["disabled_filesystem_modules", "modules"], {"object"}, "entries"],
	["CIS 1.1.2", ["required_partitions", "partitions"], {"object"}, "entries"],
	["CIS 1.1.x", ["mount_options", "mounts"], {"object"}, "entries"],
	["CIS 1.1.22", ["sticky_bit_check", "world_writable_dirs"], {"object"}, "sent"],
]

list_violations contains msg if {
	some [prefix, path, kinds, need] in list_facts
	some problem in list_problems(path, kinds, need)
	msg := sprintf("%s: evidence missing — %s%s", [prefix, concat(".", path), problem])
}

list_problems(path, _, need) := {" not collected"} if {
	need != "optional"
	is_null(object.get(input_doc, path, null))
}

list_problems(path, _, "optional") := {" is not a list (got null)"} if {
	is_null(object.get(input_doc, path, null))
	list_sent(path)
}

list_problems(path, _, _) := {sprintf(" is not a list (got %s)", [type_name(v)])} if {
	v := object.get(input_doc, path, null)
	not is_null(v)
	not is_array(v)
}

list_problems(path, _, "entries") := {" not collected"} if object.get(input_doc, path, null) == []

list_problems(path, kinds, _) := {sprintf("[%d] %s", [i, problem]) | some i, row in v; problem := entry_problem(row, kinds)} if {
	v := object.get(input_doc, path, null)
	is_array(v)
	count(v) > 0
}

# the key is in the input document, whatever it holds
list_sent(path) if {
	parent := object.get(input_doc, array.slice(path, 0, count(path) - 1), {})
	path[count(path) - 1] in object.keys(parent)
}

entry_problem(row, kinds) := sprintf("cannot be read (got %s, expected %s)", [type_name(row), concat(" or ", sort(kinds))]) if not type_name(row) in kinds

entry_problem(row, kinds) := "is empty" if {
	"string" in kinds
	trim_space(row) == ""
}

filesystem_module_violations contains msg if {
	some msg in list_violations
	startswith(msg, "CIS 1.1.1.x: ")
}

partition_violations contains msg if {
	some msg in list_violations
	startswith(msg, "CIS 1.1.2: ")
}

mount_option_violations contains msg if {
	some msg in list_violations
	startswith(msg, "CIS 1.1.x: ")
}

sticky_bit_violations contains msg if {
	some msg in list_violations
	startswith(msg, "CIS 1.1.22: ")
}

compliance_report := {
	"section": "1.1",
	"description": "Filesystem Configuration",
	"compliant": compliant,
	"total_violations": count(violations),
	"violations": violations,
}
