# METADATA
# title: "DERIVED from CIS Ubuntu Linux 20.04 LTS Benchmark v3.0.0 — applied to Debian 11 (provenance: see README) - Section 6.2: User and Group..."
# custom:
#   class: security
#   framework: cis_debian_11
#   source: cis
#   domains: [linux, debian]
#   coverage:
#     checks: 26
#     cited: 17
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: report
#     guard: self
#     as_of: v2.5.0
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
	fact_unknown(["user_group", key])
	msg := sprintf("CIS %s: evidence missing — user_group.%s not collected", [ctl, key])
}

# a fact that was not sent, is null, or holds a null (a list or object with an empty slot) is not evidence
fact_unknown(path) if is_null(object.get(input_doc, path, null))

fact_unknown(path) if {
	[_, x] := walk(object.get(input_doc, path, null))
	is_null(x)
}

# CIS 6.2.1: password hashes must be stored outside /etc/passwd
violations contains msg if {
	some user in input.user_group.users_without_shadow
	msg := sprintf("CIS 6.2.1: User %s in /etc/passwd does not use shadowed passwords", [user])
}

# CIS 6.2.2: password fields in /etc/shadow must be populated
violations contains msg if {
	some user in input.user_group.users_with_empty_password
	msg := sprintf("CIS 6.2.2: User %s has an empty password field in /etc/shadow", [user])
}

# CIS 6.2.3: every group named in /etc/passwd must also exist in /etc/group
violations contains msg if {
	some entry in input.user_group.passwd_groups_not_in_group_file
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
	is_number(cnt)
	cnt > 1
	msg := sprintf("CIS 6.2.6: Duplicate username %s found %d times", [username, cnt])
}

violations contains msg if {
	some username, cnt in input.user_group.duplicate_usernames
	not is_number(cnt)
	msg := sprintf("CIS 6.2.6: evidence missing — duplicate_usernames count for %s is not a number", [username])
}

# CIS 6.2.7: the local account database must not contain duplicate group names
violations contains msg if {
	some groupname, cnt in input.user_group.duplicate_groupnames
	is_number(cnt)
	cnt > 1
	msg := sprintf("CIS 6.2.7: Duplicate group name %s found %d times", [groupname, cnt])
}

violations contains msg if {
	some groupname, cnt in input.user_group.duplicate_groupnames
	not is_number(cnt)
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
	msg := sprintf("CIS 6.2.8: Root PATH contains world-writable directory: %s", [dir])
}

# CIS 6.2.9: uid 0 must belong only to root
violations contains msg if {
	some user in input.user_group.uid_zero_accounts
	user != "root"
	msg := sprintf("CIS 6.2.9: Account %s has UID 0 - only root should have UID 0", [user])
}

# CIS 6.2.10: checked condition — local interactive user home directories exist
violations contains msg if {
	some user in input.user_group.users_without_home_directory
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

report := {
	"compliant": compliant,
	"total_violations": count(violations),
	"violations": violations,
	"controls_checked": 16,
	"section": "6.2 User and Group Settings",
	"benchmark": "DERIVED from CIS Ubuntu Linux 20.04 LTS Benchmark v3.0.0 (applied to Debian 11)",
}
