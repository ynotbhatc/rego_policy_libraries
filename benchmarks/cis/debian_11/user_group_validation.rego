# METADATA
# title: "DERIVED from CIS Ubuntu Linux 20.04 LTS Benchmark v3.0.0 — applied to Debian 11 (provenance: see README) - Section 6.2: User and Group..."
# custom:
#   class: security
#   framework: cis_debian_11
#   source: cis
#   domains: [linux, debian]
#   coverage:
#     checks: 31
#     cited: 17
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package cis_debian_11.user_group

# DERIVED from CIS Ubuntu Linux 20.04 LTS Benchmark v3.0.0 — applied to Debian 11 (provenance: see README) - Section 6.2: User and Group Settings
# Numbering: the section and recommendation numbers in this file are those of benchmarks/cis/ubuntu_20_04,
# an earlier layout of the Ubuntu benchmark. They do not follow the numbering of the Ubuntu v3.0.0 text and
# are not CIS Debian Linux 11 Benchmark numbers (see cis_debian_11_complete.rego).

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

has_key(obj, k) if {
	_ = obj[k]
}

# Missing evidence must not pass: every check below judges a collected list/map/string,
# and an absent key would otherwise yield no violation. An empty list IS valid evidence
# ("no offenders") but the key must be present.
required_evidence := {
	"users_without_shadow": "6.2.1",
	"users_with_empty_password": "6.2.2",
	"passwd_groups_not_in_group_file": "6.2.3",
	"duplicate_uids": "6.2.4",
	"duplicate_gids": "6.2.5",
	"duplicate_usernames": "6.2.6",
	"duplicate_groupnames": "6.2.7",
	"root_path": "6.2.8",
	"root_path_dirs": "6.2.8",
	"root_path_writable_dirs": "6.2.8",
	"uid_zero_accounts": "6.2.9",
	"users_without_home_directory": "6.2.10",
	"users_not_owning_home": "6.2.11",
	"home_dirs_too_permissive": "6.2.12",
	"users_with_netrc": "6.2.13",
	"users_with_forward": "6.2.14",
	"users_with_rhosts": "6.2.15",
	"dotfiles_group_or_world_writable": "6.2.16",
	"passwd_content": "6.2",
	"shadow_content": "6.2",
	"group_content": "6.2",
}

violations contains msg if {
	some key, ctl in required_evidence
	_unusable(object.get(input_doc, ["user_group", key], null))
	msg := sprintf("CIS %s: evidence missing — user_group.%s not collected", [ctl, key])
}

# a fact that was not sent, is null, or holds a null (a list or object with an empty slot) is not evidence
_unusable(v) if is_null(v)

_unusable(v) if {
	[_, x] := walk(v)
	is_null(x)
}

# CIS 6.2.1: password hashes must be stored outside /etc/passwd
violations contains msg if {
	some user in input.user_group.users_without_shadow
	is_string(user)
	msg := sprintf("CIS 6.2.1: User %s in /etc/passwd does not use shadowed passwords", [user])
}

# CIS 6.2.2: password fields in /etc/shadow must be populated
violations contains msg if {
	some user in input.user_group.users_with_empty_password
	is_string(user)
	msg := sprintf("CIS 6.2.2: User %s has an empty password field in /etc/shadow", [user])
}

# CIS 6.2.3: every group named in /etc/passwd must also exist in /etc/group
violations contains msg if {
	some entry in input.user_group.passwd_groups_not_in_group_file
	is_string(entry)
	msg := sprintf("CIS 6.2.3: Group %s from /etc/passwd does not exist in /etc/group", [entry])
}

# CIS 6.2.4: the local account database must not contain duplicate UIDs
violations contains msg if {
	some uid, users in input.user_group.duplicate_uids
	count(users) > 1
	msg := sprintf("CIS 6.2.4: Duplicate UID %s found for users: %s", [uid, concat(", ", users)])
}

# CIS 6.2.5: the local account database must not contain duplicate GIDs
violations contains msg if {
	some gid, groups in input.user_group.duplicate_gids
	count(groups) > 1
	msg := sprintf("CIS 6.2.5: Duplicate GID %s found for groups: %s", [gid, concat(", ", groups)])
}

# CIS 6.2.6: the local account database must not contain duplicate user names
violations contains msg if {
	some username, cnt in input.user_group.duplicate_usernames
	number_of(cnt) > 1
	msg := sprintf("CIS 6.2.6: Duplicate username %s found %d times", [username, number_of(cnt)])
}

violations contains msg if {
	some username, cnt in input.user_group.duplicate_usernames
	not number_of(cnt)
	msg := sprintf("CIS 6.2.6: evidence missing — duplicate_usernames count for %s is not a number", [username])
}

# CIS 6.2.7: the local account database must not contain duplicate group names
violations contains msg if {
	some groupname, cnt in input.user_group.duplicate_groupnames
	number_of(cnt) > 1
	msg := sprintf("CIS 6.2.7: Duplicate group name %s found %d times", [groupname, number_of(cnt)])
}

violations contains msg if {
	some groupname, cnt in input.user_group.duplicate_groupnames
	not number_of(cnt)
	msg := sprintf("CIS 6.2.7: evidence missing — duplicate_groupnames count for %s is not a number", [groupname])
}

# CIS 6.2.8: checked condition — root PATH Integrity
violations contains msg if {
	contains(input.user_group.root_path, "::")
	msg := "CIS 6.2.8: Root PATH contains empty directory (::)"
}

violations contains msg if {
	startswith(input.user_group.root_path, ":")
	msg := "CIS 6.2.8: Root PATH starts with colon"
}

violations contains msg if {
	endswith(input.user_group.root_path, ":")
	msg := "CIS 6.2.8: Root PATH ends with colon"
}

violations contains msg if {
	some dir in input.user_group.root_path_dirs
	dir == "."
	msg := "CIS 6.2.8: Root PATH contains current directory (.)"
}

violations contains msg if {
	some dir in input.user_group.root_path_writable_dirs
	is_string(dir)
	msg := sprintf("CIS 6.2.8: Root PATH contains world-writable directory: %s", [dir])
}

# CIS 6.2.9: uid 0 must belong only to root
violations contains msg if {
	some user in input.user_group.uid_zero_accounts
	is_string(user)
	user != "root"
	msg := sprintf("CIS 6.2.9: Account %s has UID 0 - only root should have UID 0", [user])
}

# CIS 6.2.10: checked condition — local interactive user home directories exist
violations contains msg if {
	some user in input.user_group.users_without_home_directory
	is_string(user)
	msg := sprintf("CIS 6.2.10: User %s home directory does not exist", [user])
}

# CIS 6.2.11: checked condition — local interactive users own their home directories
violations contains msg if {
	some entry in input.user_group.users_not_owning_home
	msg := sprintf("CIS 6.2.11: User %s does not own their home directory %s", [object.get(entry, "user", "not collected"), object.get(entry, "home", "not collected")])
}

# CIS 6.2.12: local interactive user home directories must be mode 750 or more restrictive
violations contains msg if {
	some entry in input.user_group.home_dirs_too_permissive
	msg := sprintf("CIS 6.2.12: User %s home directory %s has permissions %s (should be 750 or more restrictive)", [object.get(entry, "user", "not collected"), object.get(entry, "home", "not collected"), object.get(entry, "mode", "not collected")])
}

# CIS 6.2.13: local interactive users must not have .netrc files
violations contains msg if {
	some entry in input.user_group.users_with_netrc
	msg := sprintf("CIS 6.2.13: User %s has .netrc file: %s", [object.get(entry, "user", "not collected"), object.get(entry, "path", "not collected")])
}

# CIS 6.2.14: local interactive users must not have .forward files
violations contains msg if {
	some entry in input.user_group.users_with_forward
	msg := sprintf("CIS 6.2.14: User %s has .forward file: %s", [object.get(entry, "user", "not collected"), object.get(entry, "path", "not collected")])
}

# CIS 6.2.15: local interactive users must not have .rhosts files
violations contains msg if {
	some entry in input.user_group.users_with_rhosts
	msg := sprintf("CIS 6.2.15: User %s has .rhosts file: %s", [object.get(entry, "user", "not collected"), object.get(entry, "path", "not collected")])
}

# CIS 6.2.16: local interactive user dot files must be not group or world writable
violations contains msg if {
	some entry in input.user_group.dotfiles_group_or_world_writable
	msg := sprintf("CIS 6.2.16: User %s has group/world writable dot file: %s (mode: %s)", [object.get(entry, "user", "not collected"), object.get(entry, "file", "not collected"), object.get(entry, "mode", "not collected")])
}

# Legacy entries
violations contains msg if {
	some line in split(input.user_group.passwd_content, "\n")
	startswith(trim_space(line), "+")
	msg := "CIS 6.2: Legacy '+' entry found in /etc/passwd"
}

violations contains msg if {
	some line in split(input.user_group.shadow_content, "\n")
	startswith(trim_space(line), "+")
	msg := "CIS 6.2: Legacy '+' entry found in /etc/shadow"
}

violations contains msg if {
	some line in split(input.user_group.group_content, "\n")
	startswith(trim_space(line), "+")
	msg := "CIS 6.2: Legacy '+' entry found in /etc/group"
}

# maps of duplicates: value -> the names that share it (6.2.4, 6.2.5) or name -> how often it occurs (6.2.6, 6.2.7)
violations contains msg if {
	some key in ["duplicate_uids", "duplicate_gids", "duplicate_usernames", "duplicate_groupnames"]
	v := object.get(input_doc, ["user_group", key], null)
	not is_null(v)
	not is_object(v)
	msg := sprintf("CIS %s: evidence missing — user_group.%s is not an object (got %s)", [required_evidence[key], key, type_name(v)])
}

violations contains msg if {
	some key in ["duplicate_uids", "duplicate_gids"]
	some id, names in input.user_group[key]
	not name_list(names)
	msg := sprintf("CIS %s: evidence missing — user_group.%s[%v] is not a list of names (got %s)", [required_evidence[key], key, id, type_name(names)])
}

name_list(v) if {
	is_array(v)
	every name in v { is_string(name) }
}

# texts the rules search
violations contains msg if {
	some key in ["root_path", "passwd_content", "shadow_content", "group_content"]
	v := object.get(input_doc, ["user_group", key], null)
	not is_null(v)
	not is_string(v)
	msg := sprintf("CIS %s: evidence missing — user_group.%s is not a string (got %s)", [required_evidence[key], key, type_name(v)])
}

violations contains msg if {
	some msg in list_violations
}

# ---------------------------------------------------------------------------
# Lists the checks above iterate. `some row in x` over something that is not a list, and a comparison on an entry
# of another kind than its rule reads, are undefined: they give no finding, and the control counted as passed. So each
# of these lists must be a list, and each entry readable. One line per list: [finding prefix, input path, kinds of
# entry, "sent" (must be there, may be empty) / "entries" (must hold at least one) / "optional" (another fact of the
# section answers without it; checked when it is there)].
# ---------------------------------------------------------------------------
list_facts := [
	["CIS 6.2.1", ["user_group", "users_without_shadow"], {"string"}, "sent"],
	["CIS 6.2.2", ["user_group", "users_with_empty_password"], {"string"}, "sent"],
	["CIS 6.2.3", ["user_group", "passwd_groups_not_in_group_file"], {"string"}, "sent"],
	["CIS 6.2.8", ["user_group", "root_path_dirs"], {"string"}, "entries"],
	["CIS 6.2.8", ["user_group", "root_path_writable_dirs"], {"string"}, "sent"],
	["CIS 6.2.10", ["user_group", "users_without_home_directory"], {"string"}, "sent"],
	["CIS 6.2.9", ["user_group", "uid_zero_accounts"], {"string"}, "entries"],
	["CIS 6.2.11", ["user_group", "users_not_owning_home"], {"object"}, "sent"],
	["CIS 6.2.12", ["user_group", "home_dirs_too_permissive"], {"object"}, "sent"],
	["CIS 6.2.13", ["user_group", "users_with_netrc"], {"object"}, "sent"],
	["CIS 6.2.14", ["user_group", "users_with_forward"], {"object"}, "sent"],
	["CIS 6.2.15", ["user_group", "users_with_rhosts"], {"object"}, "sent"],
	["CIS 6.2.16", ["user_group", "dotfiles_group_or_world_writable"], {"object"}, "sent"],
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

report := {
	"compliant": compliant,
	"total_violations": count(violations),
	"violations": violations,
	"controls_checked": 16,
	"section": "6.2 User and Group Settings",
	"benchmark": "DERIVED from CIS Ubuntu Linux 20.04 LTS Benchmark v3.0.0 (applied to Debian 11)",
}

# Library entrypoint name; `report` stays for existing callers.
compliance_report := report
