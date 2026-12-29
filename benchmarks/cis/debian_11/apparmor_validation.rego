# METADATA
# title: "DERIVED from CIS Ubuntu Linux 20.04 LTS Benchmark v3.0.0 — applied to Debian 11 (provenance: see README) - Section 1.6: Mandatory Access..."
# custom:
#   class: security
#   framework: cis_debian_11
#   source: cis
#   domains: [linux, debian]
#   coverage:
#     checks: 21
#     cited: 4
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package cis_debian_11.apparmor

# DERIVED from CIS Ubuntu Linux 20.04 LTS Benchmark v3.0.0 — applied to Debian 11 (provenance: see README) - Section 1.6: Mandatory Access Controls
# Numbering: the section and recommendation numbers in this file are those of benchmarks/cis/ubuntu_20_04,
# an earlier layout of the Ubuntu benchmark. They do not follow the numbering of the Ubuntu v3.0.0 text and
# are not CIS Debian Linux 11 Benchmark numbers (see cis_debian_11_complete.rego).
# Ubuntu uses AppArmor instead of SELinux

import rego.v1

default compliant := false

compliant if {
	count(violations) == 0
}

# The input document, or an empty object when OPA is queried with no input document at all. object.get(input, ...)
# is undefined then, so every evidence finding built on it would vanish (and the report with it); reading the
# facts through this rule makes "no input" the same as "empty input".
default input_doc := {}

input_doc := input

# a number sent as its own field: a JSON number, or the plain decimal text of a whole one, because an Ansible template
# gives "365" where 365 was meant. Nothing else is read: not null, a boolean, an empty or padded text, or digits with a
# leading zero. File modes are not numbers and have their own rule.
number_of(v) := v if is_number(v)

number_of(v) := to_number(v) if {
	is_string(v)
	regex.match(`^-?(0|[1-9][0-9]*)$`, v)
}

violations := array.concat(
	[v | some v in install_violations],
	array.concat([v | some v in service_violations], [v | some v in profile_violations]),
)

# CIS 1.6.1.1: AppArmor must be present
install_violations contains msg if {
	input.apparmor.installed == false
	msg := "CIS 1.6.1.1: AppArmor is not installed"
}

install_violations contains msg if {
	input.apparmor.utils_installed == false
	msg := "CIS 1.6.1.1: apparmor-utils is not installed"
}

# CIS 1.6.1.2: AppArmor must be turned on in the bootloader configuration
service_violations contains msg if {
	input.apparmor.bootloader_enabled == false
	msg := "CIS 1.6.1.2: AppArmor is not enabled in bootloader (apparmor=1 security=apparmor missing from GRUB_CMDLINE_LINUX)"
}

service_violations contains msg if {
	input.apparmor.bootloader_enabled == true
	not contains(input.apparmor.grub_cmdline, "security=apparmor")
	msg := "CIS 1.6.1.2: AppArmor security= parameter not set to apparmor in bootloader"
}

# CIS 1.6.1.3: all AppArmor Profiles must be in enforce or complain mode
profile_violations contains "CIS 1.6.1.3: evidence missing - apparmor.unloaded_profiles (or apparmor.profiles) not collected" if {
	object.get(input_doc, ["apparmor", "unloaded_profiles"], null) == null
	not count(object.get(input_doc, ["apparmor", "profiles"], [])) > 0
}

profile_violations contains msg if {
	number_of(input.apparmor.unloaded_profiles) > 0
	msg := sprintf("CIS 1.6.1.3: %d AppArmor profiles are not loaded", [number_of(input.apparmor.unloaded_profiles)])
}

profile_violations contains msg if {
	not number_of(object.get(input_doc, ["apparmor", "unloaded_profiles"], 0))
	msg := "CIS 1.6.1.3: evidence missing — apparmor.unloaded_profiles is not a number"
}

profile_violations contains msg if {
	some profile in input.apparmor.profiles
	profile.mode == "unloaded"
	msg := sprintf("CIS 1.6.1.3: AppArmor profile '%s' is not loaded", [object.get(profile, "name", "not collected")])
}

# CIS 1.6.1.4: all AppArmor Profiles must be enforcing
profile_violations contains "CIS 1.6.1.4: evidence missing - apparmor.complain_profiles (or apparmor.profiles) not collected" if {
	object.get(input_doc, ["apparmor", "complain_profiles"], null) == null
	not count(object.get(input_doc, ["apparmor", "profiles"], [])) > 0
}

profile_violations contains msg if {
	number_of(input.apparmor.complain_profiles) > 0
	msg := sprintf("CIS 1.6.1.4: %d AppArmor profiles are in complain mode (should be enforce)", [number_of(input.apparmor.complain_profiles)])
}

profile_violations contains msg if {
	not number_of(object.get(input_doc, ["apparmor", "complain_profiles"], 0))
	msg := "CIS 1.6.1.4: evidence missing — apparmor.complain_profiles is not a number"
}

profile_violations contains msg if {
	some profile in input.apparmor.profiles
	profile.mode == "complain"
	msg := sprintf("CIS 1.6.1.4: AppArmor profile '%s' is in complain mode, should be enforce", [object.get(profile, "name", "not collected")])
}

# AppArmor service must be active
service_violations contains msg if {
	input.apparmor.service_active == false
	msg := "CIS 1.6.1.2: AppArmor service is not active"
}

service_violations contains msg if {
	input.apparmor.service_enabled == false
	msg := "CIS 1.6.1.2: AppArmor service is not enabled"
}

# AppArmor status
apparmor_status := {
	"installed": object.get(input_doc, ["apparmor", "installed"], null),
	"service_active": object.get(input_doc, ["apparmor", "service_active"], null),
	"enforce_profiles": object.get(input_doc, ["apparmor", "enforce_profiles"], null),
	"complain_profiles": object.get(input_doc, ["apparmor", "complain_profiles"], null),
	"unloaded_profiles": object.get(input_doc, ["apparmor", "unloaded_profiles"], null),
}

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

# yes/no facts read unconditionally: [finding prefix, input path]
required_flags_install_violations := [
	["CIS 1.6.1.1", ["apparmor", "installed"]],
	["CIS 1.6.1.1", ["apparmor", "utils_installed"]],
]

install_violations contains msg if {
	some [prefix, path] in required_flags_install_violations
	msg := flag_evidence(prefix, path)
}

# yes/no facts read unconditionally: [finding prefix, input path]
required_flags_service_violations := [
	["CIS 1.6.1.2", ["apparmor", "bootloader_enabled"]],
	["CIS 1.6.1.2", ["apparmor", "service_active"]],
	["CIS 1.6.1.2", ["apparmor", "service_enabled"]],
]

service_violations contains msg if {
	some [prefix, path] in required_flags_service_violations
	msg := flag_evidence(prefix, path)
}

# the kernel command line is what 1.6.1.2 reads once the bootloader flag says AppArmor is on
service_violations contains msg if {
	input.apparmor.bootloader_enabled == true
	not is_string(object.get(input_doc, ["apparmor", "grub_cmdline"], null))
	msg := "CIS 1.6.1.2: evidence missing — apparmor.grub_cmdline not collected"
}

# ---------------------------------------------------------------------------
# Text facts a rule selects or compares on. A row (or section) that lacks one used to drop out of the check:
# `row.x == "v"` and `row.x != "v"` are both undefined when x is missing. Each is now an evidence finding
# under the control that reads it.
# ---------------------------------------------------------------------------
text_problem(obj, key) := "not collected" if is_null(object.get(obj, key, null))

text_problem(obj, key) := sprintf("is not a string (got %s)", [type_name(v)]) if {
	v := object.get(obj, key, null)
	not is_null(v)
	not is_string(v)
}

text_problem(obj, key) := "is empty" if trim_space(object.get(obj, key, null)) == ""

profile_violations contains msg if {
	is_array(input.apparmor.profiles)
	some i, profile in input.apparmor.profiles
	msg := sprintf("CIS 1.6.1.3: evidence missing — apparmor.profiles[%d].mode %s", [i, text_problem(profile, "mode")])
}

# a mode is one of the states aa-status reports for a profile (enforce, complain, kill, unconfined, prompt) or
# "unloaded". Any other string is not an answer: it is neither "unloaded" (1.6.1.3) nor "complain" (1.6.1.4),
# so it would read as a loaded, enforcing profile.
known_profile_modes := {"enforce", "complain", "unloaded", "kill", "unconfined", "prompt"}

profile_violations contains msg if {
	is_array(input.apparmor.profiles)
	some i, profile in input.apparmor.profiles
	is_string(profile.mode)
	trim_space(profile.mode) != ""
	not profile.mode in known_profile_modes
	msg := sprintf("CIS 1.6.1.3: evidence invalid — apparmor.profiles[%d].mode is not a profile mode (got %q)", [i, profile.mode])
}

# ---------------------------------------------------------------------------
# Lists the checks above iterate. `some row in x` over something that is not a list, and a comparison on an entry
# of another kind than its rule reads, are undefined: they give no finding, and the control counted as passed. So each
# of these lists must be a list, and each entry readable. One line per list: [finding prefix, input path, kinds of
# entry, "sent" (must be there, may be empty) / "entries" (must hold at least one) / "optional" (another fact of the
# section answers without it; checked when it is there)].
# ---------------------------------------------------------------------------
list_facts := [
	["CIS 1.6.1.3", ["apparmor", "profiles"], {"object"}, "optional"],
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

profile_violations contains msg if {
	some msg in list_violations
	startswith(msg, "CIS 1.6.1.3: ")
}

report := {
	"compliant": compliant,
	"total_violations": count(violations),
	"violations": violations,
	"install_violations": count(install_violations),
	"service_violations": count(service_violations),
	"profile_violations": count(profile_violations),
	"apparmor_status": apparmor_status,
	"controls_checked": 4,
	"section": "1.6 Mandatory Access Controls (AppArmor)",
	"benchmark": "DERIVED from CIS Ubuntu Linux 20.04 LTS Benchmark v3.0.0 (applied to Debian 11)",
}

# Library entrypoint name; `report` stays for existing callers.
compliance_report := report
