# METADATA
# title: "CIS RHEL 9 Benchmark v3.0.0 values, legacy 5.2.x control numbers - PAM (Pluggable Authentication Modules) (deprecated: ids are not the benchmark's)"
# custom:
#   deprecated: true
#   superseded_by: cis_rhel9.main
#   oscal_export: false
#   class: security
#   framework: cis_os
#   source: cis
#   domains: [linux]
#   coverage:
#     checks: 16
#     cited: 16
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: none
#     guard: self
#     as_of: v2.4.2
package cis_rhel9.pam_validation

# DEPRECATED (validation 2026-12-25, decision 3): the control ids in this module follow no verified edition of the
# benchmark (several are v3.0.0 numbers that name other recommendations), so they cannot be matched to it. Kept, unchanged in its ids, so that
# existing callers keep working. Replacement: benchmarks/cis/rhel_9/ (CIS Red Hat Enterprise Linux 9 Benchmark v3.0.0, generated from the workbook).
# No caller found in the compliance, Portal or demos repos, so it is left out of the OSCAL export (oscal_export: false).

import rego.v1

# fail-closed: no facts, no result
violations contains {
	"control": "5.2",
	"severity": "HIGH",
	"message": "FAIL-CLOSED - facts 'input.pam' were not supplied; PAM controls were not evaluated",
} if {
	not is_object(object.get(input, "pam", null))
}

# PAM (Pluggable Authentication Modules) - legacy module
# Validates PAM configuration for secure authentication
#
# Benchmark version: the values this module enforces follow CIS RHEL 9 Benchmark v3.0.0. Each was read against
# the v3.0.0 recommendation for the same setting:
#   5.2.2  faillock deny 1 to 5 (v3.0.0 5.3.3.1.1); unlock_time 0 (never unlock) or 900 or more (5.3.3.1.2)
#   5.2.3  pwhistory remember 24 or more (5.3.3.3.1)
#   5.2.9  default INACTIVE 0 to 45 days (5.4.1.5)
#   5.2.16 every account with a password: INACTIVE 0 to 45 days (5.4.1.5)
#   5.2.1 minlen 14 (5.3.3.2.2), 5.2.6 PASS_MIN_DAYS 1 (5.4.1.2), 5.2.7 PASS_MAX_DAYS 1 to 365 (5.4.1.1),
#   5.2.8 PASS_WARN_AGE 7 (5.4.1.3), 5.2.12 TMOUT 1 to 900 (5.4.3.2), 5.2.14 umask 027 (5.4.3.3)
# Control numbers: the 5.2.x numbers are this legacy module's own labels (it was first labelled "v2.0.0", which
# was never verified against a workbook). In v3.0.0 section 5.2 is privilege escalation and PAM is 5.3/5.4, so
# the numbers are NOT v3.0.0 recommendation numbers. They were not renumbered. The module that carries v3.0.0
# numbering is benchmarks/cis/rhel_9.
#
# Input (input.pam), for the controls listed above:
#   faillock.deny, faillock.unlock_time   whole numbers (or digit strings) from /etc/security/faillock.conf
#   pwhistory.remember                    whole number from /etc/security/pwhistory.conf
#   useradd_defaults.INACTIVE             whole number from `useradd -D`
#   users_without_inactivity_lock         list of accounts with a password whose shadow INACTIVE field is
#                                         empty, negative or above 45 (empty list when there are none)
# and for the other controls:
#   pwquality.minlen, .minclass, .dcredit, .ucredit, .lcredit, .ocredit   whole numbers (or digit strings)
#   password_hash_algorithm               "sha512" or "yescrypt"
#   users_with_weak_hashes, users_with_future_password_change, system_accounts_with_login_shell
#                                         lists (empty list when there are none)
#   login_defs.PASS_MIN_DAYS, .PASS_MAX_DAYS, .PASS_WARN_AGE   whole numbers (or digit strings)
#   shell_timeout.TMOUT                   whole number of seconds
#   root_user.gid                         whole number
#   default_umask                         string of octal digits
# A fact that is missing or of the wrong type (boolean, null, text) is a finding, never a pass. This holds for
# every control of the module: no finding reads a fact directly, so a missing fact cannot leave a finding
# undefined, and no limit is compared through to_number alone.

# A whole number given as a number or as a string of digits; undefined for anything else, so a fact of the
# wrong type never satisfies a limit (to_number alone reads null as 0 and true as 1).
whole_number(x) := x if {
	is_number(x)
	round(x) == x
}

whole_number(x) := to_number(trim_space(x)) if {
	is_string(x)
	regex.match(`^\s*-?[0-9]+\s*$`, x)
}

# input.pam when it is an object, otherwise an empty object: every control then reports its own missing fact
# next to the FAIL-CLOSED notice above.
default pam_facts := {}

pam_facts := input.pam if is_object(input.pam)

# The fact as supplied, for the finding text; a marker when it was not supplied.
shown(section, key) := object.get(pam_facts, [section, key], "<not supplied>")

# The same for a fact directly under input.pam.
shown_fact(key) := object.get(pam_facts, key, "<not supplied>")

# A list fact that reports "none": only an empty list passes. A missing fact, null, text (count("") is 0) or
# an object is not an empty list.
empty_list_fact(key) if {
	is_array(input.pam[key])
	count(input.pam[key]) == 0
}

# What a list control says: the entries when the fact is a list, the evidence problem when it is not one or
# is absent.
list_finding(label, key) := sprintf("%s: %v", [label, input.pam[key]]) if {
	is_array(input.pam[key])
} else := msg if {
	v := input.pam[key]
	v != null
	msg := sprintf("evidence invalid — pam.%s is not a list (got %s %s): send a list, empty when there are none", [key, type_name(v), json.marshal(v)])
} else := sprintf("evidence missing — pam.%s not collected (a list is required, empty when there are none)", [key])

pwquality_minlen_min := 14

faillock_deny_max := 5

faillock_unlock_time_min := 900

password_remember_min := 24

inactive_days_max := 45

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
# CIS 5.2.1 - password creation requirements must be explicitly configured
# =============================================================================

validate_pwquality_minlen if {
	whole_number(input.pam.pwquality.minlen) >= pwquality_minlen_min
}

validate_pwquality_complexity if {
	# minclass of 4, or (below) each of dcredit, ucredit, lcredit and ocredit negative
	whole_number(input.pam.pwquality.minclass) >= 4
}

validate_pwquality_complexity if {
	# Every one of the four classes is required: each credit is a negative whole number ("at least N
	# characters of this class"). A credit of 0 or more is a length bonus, not a requirement, and one class
	# required four times (dcredit = -4) is one class, not four.
	every key in ["dcredit", "ucredit", "lcredit", "ocredit"] {
		whole_number(input.pam.pwquality[key]) < 0
	}
}

violations contains {
	"control_id": "5.2.1",
	"title": "password creation requirements must be explicitly configured",
	"severity": "high",
	"description": "Password complexity requirements should be enforced",
	"status": "fail",
	"finding": sprintf("pwquality settings: minlen=%v minclass=%v dcredit=%v ucredit=%v lcredit=%v ocredit=%v (minlen should be a whole number >= %d)", [
		shown("pwquality", "minlen"),
		shown("pwquality", "minclass"),
		shown("pwquality", "dcredit"),
		shown("pwquality", "ucredit"),
		shown("pwquality", "lcredit"),
		shown("pwquality", "ocredit"),
		pwquality_minlen_min,
	]),
	"remediation": "Edit /etc/security/pwquality.conf and set minlen=14, minclass=4 (or dcredit=-1 ucredit=-1 lcredit=-1 ocredit=-1)",
} if {
	not validate_pwquality_minlen
}

violations contains {
	"control_id": "5.2.1",
	"title": "password creation requirements must be explicitly configured",
	"severity": "high",
	"description": "Password complexity requirements should be enforced",
	"status": "fail",
	"finding": sprintf("pwquality complexity settings insufficient: minclass=%v dcredit=%v ucredit=%v lcredit=%v ocredit=%v (minclass should be a whole number >= 4, or each of dcredit, ucredit, lcredit and ocredit should be a negative whole number)", [
		shown("pwquality", "minclass"),
		shown("pwquality", "dcredit"),
		shown("pwquality", "ucredit"),
		shown("pwquality", "lcredit"),
		shown("pwquality", "ocredit"),
	]),
	"remediation": "Edit /etc/security/pwquality.conf and set minclass=4 or dcredit=-1 ucredit=-1 lcredit=-1 ocredit=-1",
} if {
	validate_pwquality_minlen
	not validate_pwquality_complexity
}

# =============================================================================
# CIS 5.2.2 - lockout for failed password attempts must be explicitly configured
# =============================================================================

validate_faillock_deny if {
	deny := whole_number(input.pam.faillock.deny)
	deny >= 1
	deny <= faillock_deny_max
}

# 0 keeps the account locked until an administrator resets it, which the benchmark accepts
validate_faillock_unlock_time if whole_number(input.pam.faillock.unlock_time) == 0

validate_faillock_unlock_time if whole_number(input.pam.faillock.unlock_time) >= faillock_unlock_time_min

violations contains {
	"control_id": "5.2.2",
	"title": "lockout for failed password attempts must be explicitly configured",
	"severity": "high",
	"description": "Account lockout should be configured to prevent brute force attacks",
	"status": "fail",
	"finding": sprintf("faillock settings: deny=%v unlock_time=%v (deny should be a whole number from 1 to %d)", [
		shown("faillock", "deny"),
		shown("faillock", "unlock_time"),
		faillock_deny_max,
	]),
	"remediation": "Edit /etc/security/faillock.conf and set deny to 5 or less (not 0) and unlock_time to 0 or to 900 or more",
} if {
	not validate_faillock_deny
}

violations contains {
	"control_id": "5.2.2",
	"title": "lockout for failed password attempts must be explicitly configured",
	"severity": "high",
	"description": "Account lockout unlock time should be at least 15 minutes (900 seconds), or 0 (no automatic unlock)",
	"status": "fail",
	"finding": sprintf("faillock unlock_time=%v (should be 0, or a whole number >= %d)", [shown("faillock", "unlock_time"), faillock_unlock_time_min]),
	"remediation": "Edit /etc/security/faillock.conf and set unlock_time=900 (or more), or unlock_time=0",
} if {
	validate_faillock_deny
	not validate_faillock_unlock_time
}

# =============================================================================
# CIS 5.2.3 - password reuse must be limited to named principals
# =============================================================================

validate_password_remember if {
	whole_number(input.pam.pwhistory.remember) >= password_remember_min
}

violations contains {
	"control_id": "5.2.3",
	"title": "password reuse must be limited to named principals",
	"severity": "medium",
	"description": "Password history should prevent reuse of recent passwords",
	"status": "fail",
	"finding": sprintf("pam_pwhistory remember=%v (should be a whole number >= %d)", [shown("pwhistory", "remember"), password_remember_min]),
	"remediation": "Edit /etc/security/pwhistory.conf and set remember=24 (or more)",
} if {
	not validate_password_remember
}

# =============================================================================
# CIS 5.2.4 - password hashing algorithm must be SHA-512 or yescrypt
# =============================================================================

validate_password_hashing if {
	input.pam.password_hash_algorithm in ["sha512", "yescrypt"]
}

violations contains {
	"control_id": "5.2.4",
	"title": "password hashing algorithm must be SHA-512 or yescrypt",
	"severity": "high",
	"description": "Password hashing should use strong algorithms (SHA-512 or yescrypt)",
	"status": "fail",
	"finding": sprintf("Password hashing algorithm: %v (should be sha512 or yescrypt)", [shown_fact("password_hash_algorithm")]),
	"remediation": "Edit /etc/pam.d/password-auth and /etc/pam.d/system-auth to use pam_unix.so with sha512 or yescrypt",
} if {
	not validate_password_hashing
}

# =============================================================================
# CIS 5.2.5 - checked condition — all current passwords use the configured hashing algorithm
# =============================================================================

validate_all_passwords_hashed_correctly if {
	empty_list_fact("users_with_weak_hashes")
}

violations contains {
	"control_id": "5.2.5",
	"title": "checked condition — all current passwords use the configured hashing algorithm",
	"severity": "medium",
	"description": "All user passwords should use the configured strong hashing algorithm",
	"status": "fail",
	"finding": list_finding("Users with weak password hashes", "users_with_weak_hashes"),
	"remediation": "Force affected users to change passwords: passwd --expire <username>",
} if {
	not validate_all_passwords_hashed_correctly
}

# =============================================================================
# CIS 5.2.6 - password minimum age must be explicitly configured
# =============================================================================

validate_pass_min_days if {
	whole_number(input.pam.login_defs.PASS_MIN_DAYS) >= 1
}

violations contains {
	"control_id": "5.2.6",
	"title": "password minimum age must be explicitly configured",
	"severity": "medium",
	"description": "Minimum password age should be at least 1 day",
	"status": "fail",
	"finding": sprintf("PASS_MIN_DAYS=%v in /etc/login.defs (should be a whole number >= 1)", [shown("login_defs", "PASS_MIN_DAYS")]),
	"remediation": "Edit /etc/login.defs and set PASS_MIN_DAYS 1",
} if {
	not validate_pass_min_days
}

# =============================================================================
# CIS 5.2.7 - password maximum age must be explicitly configured
# =============================================================================

validate_pass_max_days if {
	days := whole_number(input.pam.login_defs.PASS_MAX_DAYS)
	days >= 1
	days <= 365
}

violations contains {
	"control_id": "5.2.7",
	"title": "password maximum age must be explicitly configured",
	"severity": "medium",
	"description": "Maximum password age should be 365 days or less",
	"status": "fail",
	"finding": sprintf("PASS_MAX_DAYS=%v in /etc/login.defs (should be a whole number from 1 to 365)", [shown("login_defs", "PASS_MAX_DAYS")]),
	"remediation": "Edit /etc/login.defs and set PASS_MAX_DAYS 365",
} if {
	not validate_pass_max_days
}

# =============================================================================
# CIS 5.2.8 - password expiration warning days must be explicitly configured
# =============================================================================

validate_pass_warn_age if {
	whole_number(input.pam.login_defs.PASS_WARN_AGE) >= 7
}

violations contains {
	"control_id": "5.2.8",
	"title": "password expiration warning days must be explicitly configured",
	"severity": "low",
	"description": "Users should receive warning at least 7 days before password expiration",
	"status": "fail",
	"finding": sprintf("PASS_WARN_AGE=%v in /etc/login.defs (should be a whole number >= 7)", [shown("login_defs", "PASS_WARN_AGE")]),
	"remediation": "Edit /etc/login.defs and set PASS_WARN_AGE 7",
} if {
	not validate_pass_warn_age
}

# =============================================================================
# CIS 5.2.9 - inactive password lock must be explicitly configured
# =============================================================================

validate_inactive_lock if {
	days := whole_number(input.pam.useradd_defaults.INACTIVE)
	days >= 0
	days <= inactive_days_max
}

violations contains {
	"control_id": "5.2.9",
	"title": "inactive password lock must be explicitly configured",
	"severity": "medium",
	"description": "Accounts should be locked no more than 45 days after the password expires",
	"status": "fail",
	"finding": sprintf("INACTIVE=%v in /etc/default/useradd (should be a whole number from 0 to %d; -1 turns the lock off)", [shown("useradd_defaults", "INACTIVE"), inactive_days_max]),
	"remediation": "Run: useradd -D -f 45 (or fewer days)",
} if {
	not validate_inactive_lock
}

# =============================================================================
# CIS 5.2.10 - all users last password change date must be in the past
# =============================================================================

validate_password_change_dates if {
	empty_list_fact("users_with_future_password_change")
}

violations contains {
	"control_id": "5.2.10",
	"title": "all users last password change date must be in the past",
	"severity": "medium",
	"description": "No user should have a future password change date",
	"status": "fail",
	"finding": list_finding("Users with future password change dates", "users_with_future_password_change"),
	"remediation": "Investigate and correct password change dates for affected users",
} if {
	not validate_password_change_dates
}

# =============================================================================
# CIS 5.2.11 - system accounts must be secured
# =============================================================================

validate_system_accounts_secured if {
	empty_list_fact("system_accounts_with_login_shell")
}

violations contains {
	"control_id": "5.2.11",
	"title": "system accounts must be secured",
	"severity": "high",
	"description": "System accounts should not have valid login shells",
	"status": "fail",
	"finding": list_finding("System accounts with valid login shells", "system_accounts_with_login_shell"),
	"remediation": "Run: usermod -s /usr/sbin/nologin <account>",
} if {
	not validate_system_accounts_secured
}

# =============================================================================
# CIS 5.2.12 - default user shell timeout must be explicitly configured
# =============================================================================

validate_shell_timeout if {
	seconds := whole_number(input.pam.shell_timeout.TMOUT)
	seconds >= 1
	seconds <= 900
}

violations contains {
	"control_id": "5.2.12",
	"title": "default user shell timeout must be explicitly configured",
	"severity": "medium",
	"description": "Shell timeout should be configured to automatically logout idle sessions",
	"status": "fail",
	"finding": sprintf("TMOUT=%v (should be a whole number from 1 to 900)", [shown("shell_timeout", "TMOUT")]),
	"remediation": "Edit /etc/profile.d/tmout.sh and set TMOUT=900 readonly TMOUT export TMOUT",
} if {
	not validate_shell_timeout
}

# =============================================================================
# CIS 5.2.13 - default group for the root account must be GID 0
# =============================================================================

validate_root_gid if {
	whole_number(input.pam.root_user.gid) == 0
}

violations contains {
	"control_id": "5.2.13",
	"title": "default group for the root account must be GID 0",
	"severity": "high",
	"description": "The root account should have GID 0",
	"status": "fail",
	"finding": sprintf("root account GID: %v (should be 0)", [shown("root_user", "gid")]),
	"remediation": "Run: usermod -g 0 root",
} if {
	not validate_root_gid
}

# =============================================================================
# CIS 5.2.14 - default user umask must be explicitly configured
# =============================================================================

# A umask is read from a string of octal digits only ("027", "0077"). A JSON number is not read: 27 prints as
# "27" and would pass as octal 027, although decimal 27 is octal 033.
validate_umask if {
	# 027 octal is 23: the umask must mask at least every bit 027 masks
	is_string(input.pam.default_umask)
	bits.and(octal(input.pam.default_umask), 23) == 23
}

# what the 5.2.14 finding says: the value when it is a umask, the evidence problem when it is not one or is absent
umask_finding := sprintf("Default umask: %v (should be 027 or more restrictive)", [input.pam.default_umask]) if {
	is_string(input.pam.default_umask)
	octal(input.pam.default_umask) >= 0
} else := msg if {
	v := input.pam.default_umask
	v != null
	msg := sprintf("evidence invalid — pam.default_umask cannot be read as a umask (got %s %s): send a string of octal digits such as \"027\"; a JSON number is not read as octal", [type_name(v), json.marshal(v)])
} else := "evidence missing — pam.default_umask not collected"

violations contains {
	"control_id": "5.2.14",
	"title": "default user umask must be explicitly configured",
	"severity": "medium",
	"description": "Default umask should be 027 or more restrictive",
	"status": "fail",
	"finding": umask_finding,
	"remediation": "Edit /etc/profile and /etc/bashrc to set umask 027",
} if {
	not validate_umask
}

# =============================================================================
# CIS 5.2.16 - every account with a password must lock no more than 45 days after the password expires
# (the id this control reports is 5.2.16; the module has no 5.2.15)
# =============================================================================

validate_users_inactivity_lock if {
	is_array(input.pam.users_without_inactivity_lock)
	count(input.pam.users_without_inactivity_lock) == 0
}

violations contains {
	"control_id": "5.2.16",
	"title": "user accounts must be locked no more than 45 days after password expiry",
	"severity": "medium",
	"description": "User accounts should be locked automatically no more than 45 days after the password expires",
	"status": "fail",
	"finding": sprintf("Users without an inactivity lock, or with one above %d days: %v", [inactive_days_max, shown_fact("users_without_inactivity_lock")]),
	"remediation": "Run: chage --inactive 45 <username> (or fewer days) for each affected user",
} if {
	not validate_users_inactivity_lock
}

# =============================================================================
# Summary Functions
# =============================================================================

# Collect all PAM violations
pam_violations := violations

# The controls of this module (it has no 5.2.15)
pam_control_ids := {
	"5.2.1", "5.2.2", "5.2.3", "5.2.4", "5.2.5", "5.2.6", "5.2.7", "5.2.8",
	"5.2.9", "5.2.10", "5.2.11", "5.2.12", "5.2.13", "5.2.14", "5.2.16",
}

# Controls with at least one finding. A control is counted once however many findings it has, and the
# FAIL-CLOSED notice (which has no control_id) is not a control.
failed_pam_controls := {v.control_id |
	some v in violations
	v.control_id in pam_control_ids
}

# Count total PAM controls
total_pam_controls := count(pam_control_ids)

# Count passed PAM controls
passed_pam_controls := total_pam_controls - count(failed_pam_controls)

# PAM compliance percentage
pam_compliance_percentage := (passed_pam_controls / total_pam_controls) * 100
