# METADATA
# title: "DISA STIG for RHEL 8 - Account and Authentication Module"
# custom:
#   class: security
#   framework: stig_rhel_8
#   source: disa
#   domains: [linux, rhel]
#   coverage:
#     checks: 13
#     cited: 12
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package stig.rhel_8.account_auth

# DISA STIG for RHEL 8 - Account and Authentication Module
# STIG Version: V2R9 | Released: 30 Sep 2026
# Rule ids, vuln ids, severities and titles stamped from the October 2026 SRG-STIG library XCCDF on 2026-11-10
# (tools/stig_generators/stamp_catalog.py); each finding is keyed on the fact its logic checks. Re-checked
# 2026-11-21 against DISA's standalone U_RHEL_8_V2R9_STIG.zip XCCDF and its revision history.

import rego.v1

default compliant := false

# =============================================================================
# CAT I
# =============================================================================

# =============================================================================
# CAT I - HIGH SEVERITY
# =============================================================================

# RHEL-08-010121 | V-251706 | CAT I - No empty passwords
default no_empty_passwords := false

no_empty_passwords if {
	is_array(input.local_accounts_with_empty_passwords)
	count(input.local_accounts_with_empty_passwords) == 0
}

status_rhel_08_010121 := "Not_a_Finding" if no_empty_passwords

else := "Open"

finding_rhel_08_010121 := {
	"vuln_id": "V-251706",
	"stig_id": "RHEL-08-010121",
	"severity": "CAT I",
	"rule_title": "The RHEL 8 operating system must not have accounts configured with blank or null passwords.",
	"status": status_rhel_08_010121,
	"fix_text": "Lock empty password accounts: passwd -l <username>",
}

# =============================================================================
# CAT II - MEDIUM SEVERITY
# =============================================================================

# RHEL-08-020250 | V-230372 | CAT II - MFA must be used
default mfa_enabled := false

mfa_enabled if input.pam_config.mfa_enabled == true
mfa_enabled if input.pam_config.sssd_mfa == true

status_rhel_08_020250 := "Not_a_Finding" if mfa_enabled

else := "Open"

finding_rhel_08_020250 := {
	"vuln_id": "V-230372",
	"stig_id": "RHEL-08-020250",
	"severity": "CAT II",
	"rule_title": "RHEL 8 must implement smart card logon for multifactor authentication for access to interactive accounts.",
	"status": status_rhel_08_020250,
	"fix_text": "Configure MFA via SSSD with PIV/CAC",
}

# RHEL-08-020010 | V-230332 | CAT II - Accounts must lock after 3 failed attempts
default account_lockout := false

account_lockout if {
	is_number(input.pam_config.lockout_attempts)
	input.pam_config.lockout_attempts <= 3
	input.pam_config.lockout_attempts > 0
}

status_rhel_08_020010 := "Not_a_Finding" if account_lockout

else := "Open"

finding_rhel_08_020010 := {
	"vuln_id": "V-230332",
	"stig_id": "RHEL-08-020010",
	"severity": "CAT II",
	"rule_title": "RHEL 8 must automatically lock an account when three unsuccessful logon attempts occur.",
	"status": status_rhel_08_020010,
	"fix_text": "Configure pam_faillock: deny=3 in /etc/security/faillock.conf",
}

# RHEL-08-010110 | V-230231 | CAT II - Passwords must be SHA-512
default password_sha512 := false

password_sha512 if input.password_policy.sha512 == true
password_sha512 if input.pam_config.password_hash == "sha512"

status_rhel_08_010110 := "Not_a_Finding" if password_sha512

else := "Open"

finding_rhel_08_010110 := {
	"vuln_id": "V-230231",
	"stig_id": "RHEL-08-010110",
	"severity": "CAT II",
	"rule_title": "RHEL 8 must encrypt all stored passwords with a FIPS 140-2 approved cryptographic hashing algorithm.",
	"status": status_rhel_08_010110,
	"fix_text": "Configure SHA-512 in PAM: pam_unix.so sha512",
}

# RHEL-08-020230 | V-230369 | CAT II - Password minimum length 15
default password_minlen := false

password_minlen if {
	is_number(input.password_policy.minlen)
	input.password_policy.minlen >= 15
}

status_rhel_08_020230 := "Not_a_Finding" if password_minlen

else := "Open"

finding_rhel_08_020230 := {
	"vuln_id": "V-230369",
	"stig_id": "RHEL-08-020230",
	"severity": "CAT II",
	"rule_title": "RHEL 8 passwords must have a minimum of 15 characters.",
	"status": status_rhel_08_020230,
	"fix_text": "Set minlen=15 in /etc/security/pwquality.conf",
}

# RHEL-08-020200 | V-230366 | CAT II - Password max age 180 days (V2R9 raised it from 60)
default password_maxage := false

password_maxage if {
	is_number(input.password_policy.maxdays)
	input.password_policy.maxdays <= 180
	input.password_policy.maxdays > 0
}

status_rhel_08_020200 := "Not_a_Finding" if password_maxage

else := "Open"

finding_rhel_08_020200 := {
	"vuln_id": "V-230366",
	"stig_id": "RHEL-08-020200",
	"severity": "CAT II",
	"rule_title": "RHEL 8 user account passwords must have a 180-day maximum password lifetime restriction.",
	"status": status_rhel_08_020200,
	"fix_text": "Set PASS_MAX_DAYS 180 in /etc/login.defs",
}

# The faillock counting window (fail_interval, seconds). DISA splits it by minor release, and the two check
# texts differ (U_RHEL_8_V2R9_STIG.zip, Manual XCCDF, benchmark date 30 Sep 2026,
# https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_RHEL_8_V2R9_STIG.zip):
#   RHEL-08-020012 (RHEL 8.0 and 8.1; "if the system is RHEL version 8.2 or newer, this check is not
#     applicable"): 'If the "fail_interval" option is not set to "900" or less (but not "0") on the "preauth"
#     lines with the "pam_faillock.so" module, or is missing from this line, this is a finding.'
#   RHEL-08-020013 (RHEL 8.2 or newer; "if the system is RHEL version 8.0 or 8.1, this check is not
#     applicable"): 'If the "fail_interval" option is not set to "900" or more, is missing or commented out,
#     this is a finding.'
# The release is input.os_release.version_id ("8.10"). When it is not collected neither rule can be set aside,
# so both are evaluated and only 900 satisfies both.
# Until 2026-12-16 RHEL-08-020012 read pam_config.lockout_time (the collector's name for unlock_time) and
# passed at 900 or more: the wrong option, and the opposite direction of this rule's own text.
rhel8_minor := to_number(m[0][1]) if {
	is_string(input.os_release.version_id)
	m := regex.find_all_string_submatch_n(`^8\.([0-9]+)$`, input.os_release.version_id, 1)
	count(m) == 1
}

# RHEL-08-020012 | V-230334 | CAT II - fail_interval 900 seconds or less, not 0 (RHEL 8.0 and 8.1)
default lockout_duration := false

lockout_duration if {
	is_number(input.pam_config.fail_interval)
	input.pam_config.fail_interval > 0
	input.pam_config.fail_interval <= 900
}

na_rhel_08_020012 if rhel8_minor >= 2

status_rhel_08_020012 := "Not_Applicable" if na_rhel_08_020012

else := "Not_a_Finding" if lockout_duration

else := "Open"

finding_rhel_08_020012 := {
	"vuln_id": "V-230334",
	"stig_id": "RHEL-08-020012",
	"severity": "CAT II",
	"rule_title": "RHEL 8 must automatically lock an account when three unsuccessful logon attempts occur during a 15-minute time period.",
	"status": status_rhel_08_020012,
	"fix_text": "RHEL 8.0 and 8.1: set fail_interval=900 (or less, not 0) on the pam_faillock.so preauth lines of /etc/pam.d/system-auth and /etc/pam.d/password-auth",
}

# RHEL-08-020013 | V-230335 | CAT II - fail_interval 900 seconds or more (RHEL 8.2 or newer)
default lockout_window_8_2 := false

lockout_window_8_2 if {
	is_number(input.pam_config.fail_interval)
	input.pam_config.fail_interval >= 900
}

na_rhel_08_020013 if rhel8_minor < 2

status_rhel_08_020013 := "Not_Applicable" if na_rhel_08_020013

else := "Not_a_Finding" if lockout_window_8_2

else := "Open"

finding_rhel_08_020013 := {
	"vuln_id": "V-230335",
	"stig_id": "RHEL-08-020013",
	"severity": "CAT II",
	"rule_title": "RHEL 8 must automatically lock an account when three unsuccessful logon attempts occur during a 15-minute time period.",
	"status": status_rhel_08_020013,
	"fix_text": "RHEL 8.2 or newer: set fail_interval = 900 in /etc/security/faillock.conf",
}

# The faillock lock duration (unlock_time, seconds; 0 = locked until an administrator releases the account).
# Same source as above (U_RHEL_8_V2R9_STIG.zip, Manual XCCDF, benchmark date 30 Sep 2026):
#   RHEL-08-020014 ("This check applies to RHEL versions 8.0 and 8.1, if the system is RHEL version 8.2 or
#     newer, this check is not applicable."): 'If the "unlock_time" option is not set to "0" on the "preauth"
#     and "authfail" lines with the "pam_faillock.so" module, or is missing from these lines, this is a
#     finding.'
#   RHEL-08-020015 (/etc/security/faillock.conf, the file RHEL 8.2 introduced): 'If the "unlock_time" option
#     is not set to "0", or is missing or commented out, this is a finding.'
# The V2R9 check text of RHEL-08-020015 carries no "not applicable" note for RHEL 8.0 and 8.1 (RHEL-08-020013
# has one, this rule does not), so it is never set aside here. The two rules read different sources: 020014
# the pam_faillock.so lines, 020015 /etc/security/faillock.conf. One fact cannot vouch for both, so on 8.0 and
# 8.1, where input.pam_config.lockout_time describes the PAM lines, RHEL-08-020015 needs the faillock.conf
# value named as such (input.faillock_conf.unlock_time) and is Open without it. When the release cannot be
# read, which source the fact describes is not known: neither rule passes on it (020014 is Open, and 020015
# passes only on input.faillock_conf.unlock_time). Missing evidence is not a pass. When input.faillock_conf
# is supplied it is the evidence for 020015 on every release, and a value other than 0 there is Open.
# The fact is input.pam_config.lockout_time, the name the collector gives the configured unlock_time (a JSON
# number; the key is left out when the option is missing or commented out). For RHEL-08-020014 the collector
# reports it only when every preauth and authfail line carries the same value. Only the number 0 passes: a
# missing key, null, "0", "never" or any other type or value is Open.
default unlock_time_zero := false

unlock_time_zero if {
	is_number(input.pam_config.lockout_time)
	input.pam_config.lockout_time == 0
}

# faillock.conf evidence named as such: input.faillock_conf.unlock_time, the unlock_time option read from
# /etc/security/faillock.conf (a JSON number; left out when the option is missing or commented out). It lets
# RHEL-08-020015 be answered on any release, whatever input.pam_config.lockout_time describes.
default faillock_conf_unlock_time_zero := false

faillock_conf_unlock_time_zero if {
	is_number(input.faillock_conf.unlock_time)
	input.faillock_conf.unlock_time == 0
}

# input.faillock_conf is present, whatever it holds (false, null and text included): evidence that was sent
# and cannot be read does not fall back to the other fact.
faillock_conf_supplied if "faillock_conf" in object.keys(input)

# The release is known to be 8.0 or 8.1, where input.pam_config.lockout_time describes the pam_faillock.so lines.
default rhel8_before_8_2 := false

rhel8_before_8_2 if {
	is_number(rhel8_minor)
	rhel8_minor < 2
}

# RHEL-08-020014 | V-230336 | CAT II - unlock_time 0, locked until an administrator releases it (RHEL 8.0 and 8.1)
na_rhel_08_020014 if rhel8_minor >= 2

status_rhel_08_020014 := "Not_Applicable" if na_rhel_08_020014

else := "Not_a_Finding" if {
	rhel8_before_8_2
	unlock_time_zero
}

else := "Open"

finding_rhel_08_020014 := {
	"vuln_id": "V-230336",
	"stig_id": "RHEL-08-020014",
	"severity": "CAT II",
	"rule_title": "RHEL 8 must automatically lock an account until the locked account is released by an administrator when three unsuccessful logon attempts occur during a 15-minute time period.",
	"status": status_rhel_08_020014,
	"fix_text": "RHEL 8.0 and 8.1: set unlock_time=0 on the pam_faillock.so preauth and authfail lines of /etc/pam.d/system-auth and /etc/pam.d/password-auth",
}

# RHEL-08-020015 | V-230337 | CAT II - unlock_time 0 in /etc/security/faillock.conf (RHEL 8.2 or newer)
status_rhel_08_020015 := "Not_a_Finding" if faillock_conf_unlock_time_zero

else := "Not_a_Finding" if {
	is_number(rhel8_minor)
	rhel8_minor >= 2
	unlock_time_zero
	not faillock_conf_supplied
}

else := "Open"

finding_rhel_08_020015 := {
	"vuln_id": "V-230337",
	"stig_id": "RHEL-08-020015",
	"severity": "CAT II",
	"rule_title": "RHEL 8 must automatically lock an account until the locked account is released by an administrator when three unsuccessful logon attempts occur during a 15-minute time period.",
	"status": status_rhel_08_020015,
	"fix_text": "Set unlock_time = 0 in /etc/security/faillock.conf",
}

# RHEL-08-020260 | V-230373 | CAT II - Inactive accounts lock after 35 days
default inactive_lock := false

inactive_lock if {
	is_number(input.password_policy.inactive_days)
	input.password_policy.inactive_days <= 35
	input.password_policy.inactive_days >= 0
}

status_rhel_08_020260 := "Not_a_Finding" if inactive_lock

else := "Open"

finding_rhel_08_020260 := {
	"vuln_id": "V-230373",
	"stig_id": "RHEL-08-020260",
	"severity": "CAT II",
	"rule_title": "RHEL 8 account identifiers (individuals, groups, roles, and devices) must be disabled after 35 days of inactivity.",
	"status": status_rhel_08_020260,
	"fix_text": "Set INACTIVE=35 in /etc/default/useradd",
}

# RHEL-08-020240 | V-230371 | CAT II - No duplicate UIDs
default no_dup_uids := false

no_dup_uids if {
	is_array(input.duplicate_uids)
	count(input.duplicate_uids) == 0
}

status_rhel_08_020240 := "Not_a_Finding" if no_dup_uids

else := "Open"

finding_rhel_08_020240 := {
	"vuln_id": "V-230371",
	"stig_id": "RHEL-08-020240",
	"severity": "CAT II",
	"rule_title": "RHEL 8 duplicate User IDs (UIDs) must not exist for interactive users.",
	"status": status_rhel_08_020240,
	"fix_text": "Resolve duplicate UIDs in /etc/passwd",
}

# =============================================================================
# COMPLIANCE AGGREGATION
# =============================================================================

cat_i_findings := [finding_rhel_08_010121]

# ── evidence that cannot be read (written by tools/stig_generators/evidence_guard.py) ──
# Every place below decides a rule, and a value of another kind there used to make the rule pass. A finding whose rule
# reads such a place is Open when the value cannot be read, whichever branch of the rule would have passed.

_unreadable contains "os_release" if {
	v := input.os_release
	not type_name(v) in {"object"}
}

_unreadable contains "os_release.version_id" if {
	v := input.os_release.version_id
	not type_name(v) in {"string"}
}

_unreadable contains "pam_config" if {
	v := input.pam_config
	not type_name(v) in {"object"}
}

_unreadable contains "pam_config.fail_interval" if {
	v := input.pam_config.fail_interval
	not type_name(v) in {"number"}
}

_unreadable contains "pam_config.lockout_time" if {
	v := input.pam_config.lockout_time
	not type_name(v) in {"number"}
}

# the rules that read each of those places
_readers := {
	"os_release": {"RHEL-08-020012", "RHEL-08-020013", "RHEL-08-020014", "RHEL-08-020015"},
	"os_release.version_id": {"RHEL-08-020012", "RHEL-08-020013", "RHEL-08-020014", "RHEL-08-020015"},
	"pam_config": {"RHEL-08-010110", "RHEL-08-020010", "RHEL-08-020012", "RHEL-08-020013", "RHEL-08-020014", "RHEL-08-020015", "RHEL-08-020250"},
	"pam_config.fail_interval": {"RHEL-08-020012", "RHEL-08-020013"},
	"pam_config.lockout_time": {"RHEL-08-020014", "RHEL-08-020015"},
}

_judged(f) := object.union(f, {
	"status": "Open",
	"detail": sprintf("%s: evidence invalid — %s cannot be read", [f.stig_id, concat(", ", facts)]),
}) if {
	f.status in {"Not_a_Finding", "Not_Applicable"}
	facts := [u | some u in _unreadable; f.stig_id in _readers[u]]
	count(facts) > 0
}

else := f

# ── end of the evidence guard ──

cat_ii_findings := [_judged(f) |
	some f in [
		finding_rhel_08_020250,
		finding_rhel_08_020010,
		finding_rhel_08_010110,
		finding_rhel_08_020230,
		finding_rhel_08_020200,
		finding_rhel_08_020012,
		finding_rhel_08_020013,
		finding_rhel_08_020014,
		finding_rhel_08_020015,
		finding_rhel_08_020260,
		finding_rhel_08_020240,
	]
]

# No CAT III rule in this module. array.concat rather than the literal `[]`: OPA >= 1.22 types a literal
# empty array as having no members and rejects iterating it (scripts/check_per_file_load.py).
cat_iii_findings := array.concat([], [])

findings := array.concat(cat_i_findings, array.concat(cat_ii_findings, cat_iii_findings))

violations contains finding.stig_id if {
	some finding in findings
	finding.status == "Open"
}

open_cat_i contains f if {
	some f in cat_i_findings
	f.status == "Open"
}

# `compliant`: no open finding at ANY category (CAT I, II or III).
# `cat_i_compliant`: the former CAT-I-only meaning, for gating on the critical subset.
default cat_i_compliant := false

open_all_findings := [f | some f in findings; f.status == "Open"]

compliant if {
	count(open_all_findings) == 0
}

cat_i_compliant if {
	count(open_cat_i) == 0
}

compliance_report := {
	"module": "account_auth",
	"total_findings": count(findings),
	"open_findings": count(violations),
	"cat_i_open": count(open_cat_i),
	"findings": findings,
	"compliant": compliant,
	"cat_i_compliant": cat_i_compliant,
}
