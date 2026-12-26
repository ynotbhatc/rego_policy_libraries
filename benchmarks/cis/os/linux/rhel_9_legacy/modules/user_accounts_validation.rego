# METADATA
# title: "CIS RHEL 9 Benchmark v2.0.0 (legacy tree, label not verified) - Sections 5.3-5.4 & 6.2: User Accounts and Environment (deprecated: ids are not the benchmark's)"
# custom:
#   deprecated: true
#   superseded_by: cis_rhel9.main
#   oscal_export: false
#   class: security
#   framework: cis_os
#   source: cis
#   domains: [linux]
#   coverage:
#     checks: 23
#     cited: 23
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: none
#     guard: self
#     as_of: v2.4.2
package cis_rhel9.user_accounts_validation

# DEPRECATED (validation 2026-12-25, decision 3): the control ids in this module follow no verified edition of the
# benchmark (several are v3.0.0 numbers that name other recommendations), so they cannot be matched to it. Kept, unchanged in its ids, so that
# existing callers keep working. Replacement: benchmarks/cis/rhel_9/ (CIS Red Hat Enterprise Linux 9 Benchmark v3.0.0, generated from the workbook).
# No caller found in the compliance, Portal or demos repos, so it is left out of the OSCAL export (oscal_export: false).

import rego.v1

# CIS RHEL 9 Benchmark v2.0.0 - Sections 5.3-5.4 & 6.2: User Accounts and Environment
# Validates user account security and environment configuration
#
# Version label: this legacy module carries the label "CIS RHEL 9 Benchmark v2.0.0". No v2.0.0 workbook was
# available to check it against, so the label is not verified. The module for the current benchmark is
# benchmarks/cis/rhel_9 (v3.0.0).
# Its control numbers are 5.3.x, 5.4.x and 6.2.x. In v3.0.0 section 5.3 is PAM, user accounts and environment
# are 5.4, 6.2 is system auditing and local user and group settings are 7.2; none of the 23 numbers used here
# is a v3.0.0 recommendation number. They were not renumbered.
#
# Input (input.user_accounts): yes/no facts are booleans, "none found" facts are lists (empty when there are
# none), sudo_config.timestamp_timeout is a number of minutes (or a string holding one), interactive_users is
# a list of objects (empty when the host has none). A fact that is missing or of the wrong type (boolean for
# a list, null, text for a number) is a finding, never a pass: no finding reads a fact directly, so a missing
# fact cannot leave a finding undefined.

# input.user_accounts when it is an object, otherwise an empty object.
default ua_facts := {}

ua_facts := input.user_accounts if is_object(input.user_accounts)

# The fact at a path under input.user_accounts, for the finding text; a marker when it was not supplied.
shown(path) := object.get(ua_facts, path, "<not supplied>")

# A list fact that reports "none": only an empty list passes. A missing fact, null, text (count("") is 0) or
# an object is not an empty list.
empty_list_fact(path) if {
	v := object.get(ua_facts, path, null)
	is_array(v)
	count(v) == 0
}

# What a list control says: the entries when the fact is a list, the evidence problem when it is not one or
# is absent.
list_finding(label, path) := sprintf("%s: %v", [label, v]) if {
	v := object.get(ua_facts, path, null)
	is_array(v)
} else := msg if {
	v := object.get(ua_facts, path, null)
	v != null
	msg := sprintf("evidence invalid — user_accounts.%s is not a list (got %s %s): send a list, empty when there are none", [concat(".", path), type_name(v), json.marshal(v)])
} else := sprintf("evidence missing — user_accounts.%s not collected (a list is required, empty when there are none)", [concat(".", path)])

# A number given as a number or as a string holding one ("15", "2.5", "-1"); undefined for anything else, so
# a fact of the wrong type never satisfies a limit (to_number alone reads null as 0 and true as 1).
number_value(x) := x if is_number(x)

number_value(x) := to_number(trim_space(x)) if {
	is_string(x)
	regex.match(`^\s*-?[0-9]+(\.[0-9]+)?\s*$`, x)
}

# One field of an interactive_users entry for the finding text; an entry that is not an object has no fields.
user_field(user, field) := object.get(user, field, "not collected") if {
	is_object(user)
} else := "not collected"

# Parse a string of octal digits ("644", "0644", "0o644") to an integer; undefined for anything else.
# A file mode is read from a string only. A JSON number is not read: 644 prints as "644" and would be read as
# octal 644, while a collector that sends the stat mode as a number sends 420 for the same file.
octal(s) := n if {
	is_string(s)
	t := trim_prefix(lower(trim_space(s)), "0o")
	regex.match(`^[0-7]{1,4}$`, t)
	p := concat("", [substring("0000", 0, 4 - count(t)), t])
	ds := [to_number(substring(p, i, 1)) | some i in numbers.range(0, 3)]
	n := ((ds[0] * 512) + (ds[1] * 64)) + ((ds[2] * 8) + ds[3])
}

# true when mode grants nothing beyond max (both strings of octal digits)
mode_within(mode, max) if bits.and(octal(mode), bits.and(bits.negate(octal(max)), 4095)) == 0

# true for a value that is a file mode, within a limit or not: a string of octal digits
mode_readable(m) if octal(m) >= 0

# =============================================================================
# CIS 5.3.1 - sudo must be present
# =============================================================================

validate_sudo_installed if {
	input.user_accounts.packages.sudo.installed == true
}

violations contains {
	"control_id": "5.3.1",
	"title": "sudo must be present",
	"severity": "high",
	"description": "sudo package should be installed for privilege escalation",
	"status": "fail",
	"finding": "sudo package is not installed",
	"remediation": "Run: dnf install sudo",
} if {
	not validate_sudo_installed
}

# =============================================================================
# CIS 5.3.2 - sudo commands must allocate a pseudo-terminal
# =============================================================================

validate_sudo_use_pty if {
	input.user_accounts.sudo_config.use_pty == true
}

violations contains {
	"control_id": "5.3.2",
	"title": "sudo commands must allocate a pseudo-terminal",
	"severity": "medium",
	"description": "sudo should require use of a pseudo terminal",
	"status": "fail",
	"finding": "Defaults use_pty is not configured in /etc/sudoers",
	"remediation": "Edit /etc/sudoers or add file to /etc/sudoers.d/ with 'Defaults use_pty'",
} if {
	not validate_sudo_use_pty
}

# =============================================================================
# CIS 5.3.3 - a log file for sudo must exist
# =============================================================================

validate_sudo_logfile if {
	# a path: text that is not blank (true, a number or null is not a log file)
	is_string(input.user_accounts.sudo_config.logfile)
	trim_space(input.user_accounts.sudo_config.logfile) != ""
}

violations contains {
	"control_id": "5.3.3",
	"title": "a log file for sudo must exist",
	"severity": "medium",
	"description": "sudo commands should be logged to a dedicated log file",
	"status": "fail",
	"finding": "Defaults logfile is not configured in /etc/sudoers",
	"remediation": "Edit /etc/sudoers or add file to /etc/sudoers.d/ with 'Defaults logfile=\"/var/log/sudo.log\"'",
} if {
	not validate_sudo_logfile
}

# =============================================================================
# CIS 5.3.4 - checked condition — users must provide password for privilege escalation
# =============================================================================

validate_sudo_nopasswd if {
	empty_list_fact(["sudo_config", "nopasswd_entries"])
}

violations contains {
	"control_id": "5.3.4",
	"title": "checked condition — users must provide password for privilege escalation",
	"severity": "high",
	"description": "sudo should require password authentication (no NOPASSWD)",
	"status": "fail",
	"finding": list_finding("NOPASSWD entries found in sudoers", ["sudo_config", "nopasswd_entries"]),
	"remediation": "Remove NOPASSWD from /etc/sudoers and /etc/sudoers.d/* files",
} if {
	not validate_sudo_nopasswd
}

# =============================================================================
# CIS 5.3.5 - re-authentication for privilege escalation must stay in effect
# =============================================================================

validate_sudo_authenticate if {
	empty_list_fact(["sudo_config", "authenticate_disabled"])
}

violations contains {
	"control_id": "5.3.5",
	"title": "re-authentication for privilege escalation must stay in effect",
	"severity": "high",
	"description": "sudo should not have !authenticate flag set",
	"status": "fail",
	"finding": list_finding("!authenticate entries found in sudoers", ["sudo_config", "authenticate_disabled"]),
	"remediation": "Remove !authenticate from /etc/sudoers and /etc/sudoers.d/* files",
} if {
	not validate_sudo_authenticate
}

# =============================================================================
# CIS 5.3.6 - sudo authentication timeout must match the approved configuration
# =============================================================================

validate_sudo_timeout if {
	# -1 means the credential cache never expires
	minutes := number_value(input.user_accounts.sudo_config.timestamp_timeout)
	minutes >= 0
	minutes <= 15
}

violations contains {
	"control_id": "5.3.6",
	"title": "sudo authentication timeout must match the approved configuration",
	"severity": "medium",
	"description": "sudo timestamp timeout should be 15 minutes or less",
	"status": "fail",
	"finding": sprintf("sudo timestamp_timeout=%v (should be a number between 0 and 15)", [shown(["sudo_config", "timestamp_timeout"])]),
	"remediation": "Edit /etc/sudoers and set 'Defaults timestamp_timeout=15'",
} if {
	not validate_sudo_timeout
}

# =============================================================================
# CIS 5.3.7 - access to the su command must be restricted
# =============================================================================

validate_su_restricted if {
	input.user_accounts.su_restricted == true
}

violations contains {
	"control_id": "5.3.7",
	"title": "access to the su command must be restricted",
	"severity": "high",
	"description": "Access to su should be restricted to wheel group via pam_wheel",
	"status": "fail",
	"finding": "pam_wheel is not configured to restrict su access",
	"remediation": "Edit /etc/pam.d/su and uncomment: auth required pam_wheel.so use_uid",
} if {
	not validate_su_restricted
}

# =============================================================================
# CIS 6.2.1 - password hashes must be stored outside /etc/passwd
# =============================================================================

validate_shadowed_passwords if {
	empty_list_fact(["users_without_shadowed_passwords"])
}

violations contains {
	"control_id": "6.2.1",
	"title": "password hashes must be stored outside /etc/passwd",
	"severity": "critical",
	"description": "All accounts should use shadowed passwords (x in password field)",
	"status": "fail",
	"finding": list_finding("Users without shadowed passwords", ["users_without_shadowed_passwords"]),
	"remediation": "Run: pwconv to convert passwords to shadow format",
} if {
	not validate_shadowed_passwords
}

# =============================================================================
# CIS 6.2.2 - password fields must be populated
# =============================================================================

validate_no_empty_passwords if {
	empty_list_fact(["users_with_empty_passwords"])
}

violations contains {
	"control_id": "6.2.2",
	"title": "password fields must be populated",
	"severity": "critical",
	"description": "No user should have an empty password field",
	"status": "fail",
	"finding": list_finding("Users with empty passwords", ["users_with_empty_passwords"]),
	"remediation": "Run: passwd -l <username> to lock accounts with empty passwords",
} if {
	not validate_no_empty_passwords
}

# =============================================================================
# CIS 6.2.3 - every group named in /etc/passwd must also exist in /etc/group
# =============================================================================

validate_passwd_groups_exist if {
	empty_list_fact(["passwd_groups_not_in_group_file"])
}

violations contains {
	"control_id": "6.2.3",
	"title": "every group named in /etc/passwd must also exist in /etc/group",
	"severity": "medium",
	"description": "All group IDs in /etc/passwd should have corresponding entries in /etc/group",
	"status": "fail",
	"finding": list_finding("GIDs in /etc/passwd without /etc/group entry", ["passwd_groups_not_in_group_file"]),
	"remediation": "Create missing groups or correct user GIDs",
} if {
	not validate_passwd_groups_exist
}

# =============================================================================
# CIS 6.2.4 - shadow group must be blank
# =============================================================================

validate_shadow_group_empty if {
	empty_list_fact(["shadow_group_members"])
}

violations contains {
	"control_id": "6.2.4",
	"title": "shadow group must be blank",
	"severity": "medium",
	"description": "The shadow group should not contain any users",
	"status": "fail",
	"finding": list_finding("Users in shadow group", ["shadow_group_members"]),
	"remediation": "Remove all users from the shadow group in /etc/group",
} if {
	not validate_shadow_group_empty
}

# =============================================================================
# CIS 6.2.5 - the local account database must not contain duplicate UIDs
# =============================================================================

validate_no_duplicate_uids if {
	empty_list_fact(["duplicate_uids"])
}

violations contains {
	"control_id": "6.2.5",
	"title": "the local account database must not contain duplicate UIDs",
	"severity": "high",
	"description": "All user UIDs should be unique",
	"status": "fail",
	"finding": list_finding("Duplicate UIDs found", ["duplicate_uids"]),
	"remediation": "Change duplicate UIDs to unique values",
} if {
	not validate_no_duplicate_uids
}

# =============================================================================
# CIS 6.2.6 - the local account database must not contain duplicate GIDs
# =============================================================================

validate_no_duplicate_gids if {
	empty_list_fact(["duplicate_gids"])
}

violations contains {
	"control_id": "6.2.6",
	"title": "the local account database must not contain duplicate GIDs",
	"severity": "high",
	"description": "All group GIDs should be unique",
	"status": "fail",
	"finding": list_finding("Duplicate GIDs found", ["duplicate_gids"]),
	"remediation": "Change duplicate GIDs to unique values",
} if {
	not validate_no_duplicate_gids
}

# =============================================================================
# CIS 6.2.7 - the local account database must not contain duplicate user names
# =============================================================================

validate_no_duplicate_usernames if {
	empty_list_fact(["duplicate_usernames"])
}

violations contains {
	"control_id": "6.2.7",
	"title": "the local account database must not contain duplicate user names",
	"severity": "high",
	"description": "All usernames should be unique",
	"status": "fail",
	"finding": list_finding("Duplicate usernames found", ["duplicate_usernames"]),
	"remediation": "Remove or rename duplicate user accounts",
} if {
	not validate_no_duplicate_usernames
}

# =============================================================================
# CIS 6.2.8 - the local account database must not contain duplicate group names
# =============================================================================

validate_no_duplicate_groupnames if {
	empty_list_fact(["duplicate_groupnames"])
}

violations contains {
	"control_id": "6.2.8",
	"title": "the local account database must not contain duplicate group names",
	"severity": "high",
	"description": "All group names should be unique",
	"status": "fail",
	"finding": list_finding("Duplicate group names found", ["duplicate_groupnames"]),
	"remediation": "Remove or rename duplicate groups",
} if {
	not validate_no_duplicate_groupnames
}

# =============================================================================
# CIS 6.2.9 - checked condition — root PATH Integrity
# =============================================================================

validate_root_path if {
	input.user_accounts.root_path_issues.contains_empty == false
	input.user_accounts.root_path_issues.contains_dot == false
	input.user_accounts.root_path_issues.contains_group_writable == false
	input.user_accounts.root_path_issues.contains_world_writable == false
}

violations contains {
	"control_id": "6.2.9",
	"title": "checked condition — root PATH Integrity",
	"severity": "high",
	"description": "root's PATH should not contain empty entries, '.', or writable directories",
	"status": "fail",
	"finding": sprintf("root PATH issues: empty=%v dot=%v group_writable=%v world_writable=%v (each should be the boolean false)", [
		shown(["root_path_issues", "contains_empty"]),
		shown(["root_path_issues", "contains_dot"]),
		shown(["root_path_issues", "contains_group_writable"]),
		shown(["root_path_issues", "contains_world_writable"]),
	]),
	"remediation": "Correct root's PATH by removing ':', '.', and fixing directory permissions",
} if {
	not validate_root_path
}

# =============================================================================
# CIS 6.2.10 - uid 0 must belong only to root
# =============================================================================

validate_only_root_uid_0 if {
	is_array(input.user_accounts.uid_0_accounts)
	count(input.user_accounts.uid_0_accounts) == 1
	input.user_accounts.uid_0_accounts[0] == "root"
}

violations contains {
	"control_id": "6.2.10",
	"title": "uid 0 must belong only to root",
	"severity": "critical",
	"description": "Only the root account should have UID 0",
	"status": "fail",
	"finding": sprintf("Accounts with UID 0: %v (should be the list [\"root\"])", [shown(["uid_0_accounts"])]),
	"remediation": "Remove or change UID for non-root accounts with UID 0",
} if {
	not validate_only_root_uid_0
}

# =============================================================================
# CIS 6.2.11 - checked condition — local interactive user home directories exist
# =============================================================================

validate_home_directories_exist if {
	empty_list_fact(["users_without_home_directory"])
}

violations contains {
	"control_id": "6.2.11",
	"title": "checked condition — local interactive user home directories exist",
	"severity": "medium",
	"description": "All local interactive users should have a home directory that exists",
	"status": "fail",
	"finding": list_finding("Users with missing home directories", ["users_without_home_directory"]),
	"remediation": "Create missing home directories: mkdir /home/<username> && chown <username>:<group> /home/<username>",
} if {
	not validate_home_directories_exist
}

# =============================================================================
# CIS 6.2.12 - local interactive user home directories must be explicitly configured
# =============================================================================

validate_home_directory_permissions(user) if {
	mode_within(user.home_mode_octal, "0750")
	is_string(user.username)
	user.username != ""
	user.home_owner == user.username
}

# The mode for the finding text: home_mode when supplied, otherwise the home_mode_octal the check reads.
home_mode_shown(user) := user_field(user, "home_mode") if {
	user_field(user, "home_mode") != "not collected"
} else := user_field(user, "home_mode_octal")

# what the 6.2.12 finding says: the mode and owner when the mode can be read, the evidence problem when a mode was
# sent that is not a string of octal digits (a number, a boolean, a list, other text)
home_directory_finding(user) := msg if {
	is_object(user)
	v := object.get(user, "home_mode_octal", null)
	v != null
	not mode_readable(v)
	msg := sprintf("User %v home directory %v: evidence invalid — user_accounts.interactive_users[].home_mode_octal cannot be read as a file mode (got %s %s): send a string of octal digits such as \"0644\"; a JSON number is not read as octal", [user_field(user, "username"), user_field(user, "home"), type_name(v), json.marshal(v)])
} else := sprintf("User %v home directory %v: mode=%v owner=%v", [
	user_field(user, "username"),
	user_field(user, "home"),
	home_mode_shown(user),
	user_field(user, "home_owner"),
])

# 6.2.12 and 6.2.13 read input.user_accounts.interactive_users. Without the list neither control looked at
# any account, and both passed.
interactive_users_missing if not is_array(object.get(ua_facts, "interactive_users", null))

interactive_users_finding := "evidence missing — user_accounts.interactive_users not collected (a list is required, empty when the host has none)"

violations contains {
	"control_id": "6.2.12",
	"title": "local interactive user home directories must be explicitly configured",
	"severity": "medium",
	"description": "User home directories should be mode 750 or more restrictive and owned by the user",
	"status": "fail",
	"finding": interactive_users_finding,
	"remediation": "Collect the home directory, its mode and its owner for every local interactive user",
} if {
	interactive_users_missing
}

violations contains {
	"control_id": "6.2.12",
	"title": "local interactive user home directories must be explicitly configured",
	"severity": "medium",
	"description": "User home directories should be mode 750 or more restrictive and owned by the user",
	"status": "fail",
	"finding": home_directory_finding(user),
	"remediation": sprintf("Run: chmod 750 %v && chown %v:%v %v", [
		user_field(user, "home"),
		user_field(user, "username"),
		user_field(user, "primary_group"),
		user_field(user, "home"),
	]),
} if {
	some user in input.user_accounts.interactive_users
	not validate_home_directory_permissions(user)
}

# =============================================================================
# CIS 6.2.13 - local interactive user dot files access must be explicitly configured
# =============================================================================

validate_user_dot_files(user) if {
	is_array(user.group_writable_dot_files)
	count(user.group_writable_dot_files) == 0
	is_array(user.world_writable_dot_files)
	count(user.world_writable_dot_files) == 0
}

violations contains {
	"control_id": "6.2.13",
	"title": "local interactive user dot files access must be explicitly configured",
	"severity": "medium",
	"description": "User dot files should not be group or world writable",
	"status": "fail",
	"finding": interactive_users_finding,
	"remediation": "Collect the group-writable and world-writable dot files of every local interactive user",
} if {
	interactive_users_missing
}

violations contains {
	"control_id": "6.2.13",
	"title": "local interactive user dot files access must be explicitly configured",
	"severity": "medium",
	"description": "User dot files should not be group or world writable",
	"status": "fail",
	"finding": sprintf("User %v has writable dot files: group_writable=%v world_writable=%v (each should be a list, empty when there are none)", [
		user_field(user, "username"),
		user_field(user, "group_writable_dot_files"),
		user_field(user, "world_writable_dot_files"),
	]),
	"remediation": sprintf("Remove write permissions for group and other on dot files for user %v", [user_field(user, "username")]),
} if {
	some user in input.user_accounts.interactive_users
	not validate_user_dot_files(user)
}

# =============================================================================
# CIS 6.2.14 - local interactive users must not have .netrc files
# =============================================================================

validate_no_netrc_files if {
	empty_list_fact(["users_with_netrc"])
}

violations contains {
	"control_id": "6.2.14",
	"title": "local interactive users must not have .netrc files",
	"severity": "medium",
	"description": ".netrc files can contain passwords and should not be used",
	"status": "fail",
	"finding": list_finding("Users with .netrc files", ["users_with_netrc"]),
	"remediation": "Remove .netrc files from user home directories",
} if {
	not validate_no_netrc_files
}

# =============================================================================
# CIS 6.2.15 - local interactive users must not have .forward files
# =============================================================================

validate_no_forward_files if {
	empty_list_fact(["users_with_forward"])
}

violations contains {
	"control_id": "6.2.15",
	"title": "local interactive users must not have .forward files",
	"severity": "low",
	"description": ".forward files can be used to forward mail and should be removed",
	"status": "fail",
	"finding": list_finding("Users with .forward files", ["users_with_forward"]),
	"remediation": "Remove .forward files from user home directories",
} if {
	not validate_no_forward_files
}

# =============================================================================
# CIS 6.2.16 - local interactive users must not have .rhosts files
# =============================================================================

validate_no_rhosts_files if {
	empty_list_fact(["users_with_rhosts"])
}

violations contains {
	"control_id": "6.2.16",
	"title": "local interactive users must not have .rhosts files",
	"severity": "high",
	"description": ".rhosts files allow remote access without authentication and should be removed",
	"status": "fail",
	"finding": list_finding("Users with .rhosts files", ["users_with_rhosts"]),
	"remediation": "Remove .rhosts files from user home directories",
} if {
	not validate_no_rhosts_files
}

# =============================================================================
# Summary Functions
# =============================================================================

# Collect all user account violations
user_accounts_violations := violations

# The controls of this module: 5.3.1 to 5.3.7 and 6.2.1 to 6.2.16
user_accounts_control_ids := {sprintf("5.3.%d", [n]) | some n in numbers.range(1, 7)} | {sprintf("6.2.%d", [n]) | some n in numbers.range(1, 16)}

# Controls with at least one finding. A control is counted once however many findings it has (6.2.12 and
# 6.2.13 report one per account).
failed_user_accounts_controls := {v.control_id |
	some v in violations
	v.control_id in user_accounts_control_ids
}

# Count total user account controls
total_user_accounts_controls := count(user_accounts_control_ids)

# Count passed user account controls
passed_user_accounts_controls := total_user_accounts_controls - count(failed_user_accounts_controls)

# User accounts compliance percentage
user_accounts_compliance_percentage := (passed_user_accounts_controls / total_user_accounts_controls) * 100
