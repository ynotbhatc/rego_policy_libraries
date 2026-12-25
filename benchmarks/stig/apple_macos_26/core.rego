# METADATA
# title: "DISA STIG — Apple macOS 26 (Tahoe) Security Technical Implementation Guide"
# custom:
#   class: security
#   framework: stig_apple_macos_26
#   source: disa
#   domains: [endpoint]
#   coverage:
#     checks: 160
#     cited: 160
#     density: sized
#     basis: size
#     tested: false
#     entrypoint: none
#     guard: n/a
#     as_of: v2.5.0
package stig.apple_macos_26.core

# DISA STIG — Apple macOS 26 (Tahoe) Security Technical Implementation Guide
# V1R4 | Release: 4 Benchmark Date: 30 Sep 2026
# 160 rules — every rule in the catalog (13 CAT I): 158 machine-checked,
# 1 machine-checked plus an attestation, 1 attestation-only (DISA's check is a
# documentation review or human judgment); 5 carry DISA's Not Applicable clause.
# IDs/severities/titles verified against the DISA XCCDF on 2026-12-05
# (tools/stig_generators/gen_macos.py; regenerate, don't hand-edit).
# FAIL-CLOSED: a rule whose evidence is absent is Open with detail
# "<STIG-ID>: evidence missing — <field> not collected"; attestations are Open until
# input.attest.<key> is true; Not_Applicable only on an explicit collected fact.
# Input contract:
#   One evaluation per Mac. Collected with ansible.builtin.command / ansible.builtin.shell (macOS has no fact module for
#   these) or community.general.osx_defaults; DISA's command for each rule names the source.
#     macos.prefs[<domain>][<key>]         managed preference as NSUserDefaults(<domain>).objectForKey(<key>) returns it,
#                                          plist-typed (osascript -l JavaScript ... JSON.stringify); the domain object is
#                                          present (possibly {}) when it was read; com.apple.locationd read as _locationd
#     macos.loginwindow_adminhostinfo_integer  integerForKey('AdminHostInfo') of com.apple.loginwindow
#     macos.sshd_g {keyword: value}        `sshd -G`, lowercase keyword -> rest of the line
#     macos.users {name: {uid, shell, hint}}       dscl . -list /Users UniqueID / UserShell / hint
#     macos.ssh_g_by_user {user: {keyword: value}} `sudo -u <user> ssh -G .` for the users DISA's loops cover
#     macos.pwpolicy {<attribute>: [values]}       pwpolicy -getaccountpolicies: every integer following the key
#                                          (policyAttributeMaximumFailedAuthentications, autoEnableInSeconds,
#                                          policyAttributeExpiresEveryNDays, policyAttributeMinimumLifetimeHours,
#                                          policyAttributeInactiveDays), policy_identifiers [], password_patterns [] (the
#                                          policyContent strings)
#     macos.audit_control {exists, flags [tokens of the flags: line], expire_after, minfree}  /etc/security/audit_control
#     macos.audit_condition                `audit -c`
#     macos.files.{audit_log_files, home_dirs, asl_files, newsyslog_files} [{path, mode (octal string), owner, group,
#                                          owner_uid, group_gid, acl}]  ls -len / stat -f; collection_status.<key> == "ok"
#     macos.files.{audit_log_dir, var_audit_dir, audit_control_file} {path, mode, owner_uid, group_gid, acl}
#     macos.files.policy_banner_paths []; macos.policy_banner_text (textutil -convert txt of PolicyBanner.rtf)
#     macos.files_text.{etc_banner, audit_warn_lines []}
#     macos.launchd {print_disabled {label: "enabled"|"disabled"}, system_loaded [labels]}  launchctl print-disabled
#                                          system / launchctl print system
#     macos.nfsd {service, running}; macos.cupsctl {_share_printers}; macos.console_user_bluetooth.PrefKeyServicesEnabled
#     macos.authorizationdb {right: {rule [], shared, group, authenticate_user, session_owner}}  security authorizationdb read
#     macos.sudo_v [lines]                 sudo -V
#     macos.pam.{login, su, sudo} [lines]  /etc/pam.d/*
#     macos.security_info {RemoteDesktopEnabled, AuthenticatedRootVolumeEnabled, SecureBootLevel, IsRecoveryLockEnabled}
#                                          /usr/libexec/mdmclient QuerySecurityInfo
#     macos.asl_install_log {config_files, all_max, ttl_days}   aslmanager -dd for /var/log/install.log
#     macos.csrutil_status; macos.fdesetup_status; macos.mdm_enrollment; macos.system_keychain_cert_labels [];
#     macos.softwareupdate_last_full_successful_date; macos.product_version (sw_vers); collected_at_epoch
#     macos.hardware {apple_silicon, camera_present}   sysctl hw.optional.arm64 / system_profiler (N/A clauses)
#     site.{authorized_time_servers, approved_certificate_authorities, supported_macos_versions,
#          temporary_or_emergency_accounts_defined}   declared site knowledge, Open when absent
#     attest.<key>                         named attestations (see each rule)

import rego.v1

# ── shared helpers ─────────────────────────────────────────────────────────────────────────────
# evidence present: the value exists at the path (an explicit null counts as not collected)
_collected(path) if {
	v := object.get(input, path, null)
	v != null
	_entries_filled(v)
	_not_hollow(v)
}

# a non-empty object holds at least one value that is not null
_not_hollow(v) if not is_object(v)

_not_hollow(v) if count(v) == 0

_not_hollow(v) if {
	is_object(v)
	walk(v, [_, x])
	not is_object(x)
	not is_array(x)
	x != null
}

# a list holds no entry without a value: an entry whose every leaf is null (or that is empty) is a slot that was never filled
_entries_filled(v) if not _has_empty_entry(v)

_has_empty_entry(v) if {
	walk(v, [p, x])
	count(p) > 0
	is_number(p[count(p) - 1])
	not _has_leaf(x)
}

_has_leaf(x) if {
	walk(x, [_, y])
	not is_object(y)
	not is_array(y)
	y != null
}

_nonempty(s) if {
	is_string(s)
	trim_space(s) != ""
}

# a number, or a string that is exactly a decimal number; anything else is undefined (fails the check)
_num(x) := x if is_number(x)

_num(x) := to_number(trim_space(x)) if {
	is_string(x)
	regex.match(`^\s*-?[0-9]+(\.[0-9]+)?\s*$`, x)
}

# whitespace-normalised text (banner comparison: line breaks and runs of blanks are equivalent)
_ws(s) := concat(" ", regex.split(`\s+`, trim_space(s))) if is_string(s)

_names_or_none(xs) := "none named" if count(xs) == 0

_names_or_none(xs) := concat(", ", sort(xs)) if count(xs) > 0

# a named collection that must contain at least one object
_objmap(c) if {
	is_object(c)
	count(c) > 0
}

# the collector reports that the query behind <name> ran to completion (an empty result then means "none")
_ran(name) if input.collection_status[name] == "ok"

# version v is release s or a maintenance release of it ("17.1.1.3" is in "17.1")
_ver_in(v, s) if v == s

_ver_in(v, s) if startswith(v, concat("", [s, "."]))

# tmsh/REST flags arrive as booleans or as "true"/"enabled"/"on"/"yes" (and the opposites)
_on(x) if x == true

_on(x) if x in {"true", "enabled", "enable", "on", "yes"}

_off(x) if x == false

_off(x) if x in {"false", "disabled", "disable", "off", "no"}

# declared scope list: an array of names with at least one entry
_scope(l) if {
	is_array(l)
	count(l) > 0
}

# octal permission string without a leading 0 ("0700" -> "700"); special bits stay ("4700" stays "4700")
_mode(m) := substring(m, 1, 3) if {
	is_string(m)
	count(m) == 4
	startswith(m, "0")
}

_mode(m) := m if {
	is_string(m)
	count(m) == 3
}

# octal mode at most 700: owner any bits, group and other none, no special bits
_mode_le_700(m) if {
	x := _mode(m)
	count(x) == 3
	substring(x, 1, 2) == "00"
	substring(x, 0, 1) in {"0", "1", "2", "3", "4", "5", "6", "7"}
}

# launchd service is neither loaded in the system domain nor marked "=> enabled" in print-disabled
# (DISA: `launchctl print system/<label>` empty AND no '"<label>" => enabled' line)
_svc_off(label) if {
	is_object(input.macos.launchd.print_disabled)
	is_array(input.macos.launchd.system_loaded)
	not label in input.macos.launchd.system_loaded
	not input.macos.launchd.print_disabled[label] == "enabled"
}

# number of audit_control flags tokens (the flags: line, comma-split) matching DISA's grep -Ec pattern
_aflag_count(pattern) := count([t | some t in input.macos.audit_control.flags; regex.match(pattern, t)])

# number of lines of a collected text that match a pattern (grep -c)
_line_count(lines, pattern) := count([l | some l in lines; regex.match(pattern, l)])

# every pwpolicy value collected for an attribute (xmllint prints each match; awk tests each; uniq must leave one word)
_pw(attr) := vals if {
	raw := input.macos.pwpolicy[attr]
	is_array(raw)
	count(raw) > 0
	vals := [_num(v) | some v in raw]
	count(vals) == count(raw)
}

# users DISA's loops cover
# a uid that is not a number is kept (fail closed): only a uid read as 500 or less leaves the user out
_users_uid_gt_500 := [u | some u, o in input.macos.users; not _uid_le_500(o)]

_uid_le_500(o) if {
	n := _num(o.uid)
	is_number(n)
	n <= 500
}

_users_with_login_shell := [u |
	some u, o in input.macos.users
	not startswith(u, "_")
	not contains(u, "root")
	not contains(o.shell, "root")
	not contains(o.shell, "/usr/bin/false")
]

# APPL-26-000001 | V-277028 | CAT II | machine
missing_r_appl_26_000001 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.applicationaccess"]]; not _collected(p)]

default r_appl_26_000001 := false

r_appl_26_000001 if {
	count(missing_r_appl_26_000001) == 0
	input.macos.prefs["com.apple.applicationaccess"].allowAutoUnlock == false
}

default detail_r_appl_26_000001 := ""

detail_r_appl_26_000001 := "APPL-26-000001: Not_a_Finding" if r_appl_26_000001

detail_r_appl_26_000001 := msg if {
	not r_appl_26_000001
	count(missing_r_appl_26_000001) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-000001", concat(", ", missing_r_appl_26_000001)])
}

detail_r_appl_26_000001 := "APPL-26-000001: check failed — managed preference com.apple.applicationaccess allowAutoUnlock must be false" if {
	not r_appl_26_000001
	count(missing_r_appl_26_000001) == 0
}

finding_r_appl_26_000001 := {
	"vuln_id": "V-277028",
	"stig_id": "APPL-26-000001",
	"severity": "CAT II",
	"rule_title": "The macOS system must prevent Apple Watch from terminating a session lock.",
	"check_type": "machine",
	"status": status_r_appl_26_000001,
	"detail": detail_r_appl_26_000001,
}

default status_r_appl_26_000001 := "Open"

status_r_appl_26_000001 := "Not_a_Finding" if r_appl_26_000001

# APPL-26-000002 | V-277029 | CAT II | machine
missing_r_appl_26_000002 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.screensaver"]]; not _collected(p)]

default r_appl_26_000002 := false

r_appl_26_000002 if {
	count(missing_r_appl_26_000002) == 0
	input.macos.prefs["com.apple.screensaver"].askForPassword == true
}

default detail_r_appl_26_000002 := ""

detail_r_appl_26_000002 := "APPL-26-000002: Not_a_Finding" if r_appl_26_000002

detail_r_appl_26_000002 := msg if {
	not r_appl_26_000002
	count(missing_r_appl_26_000002) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-000002", concat(", ", missing_r_appl_26_000002)])
}

detail_r_appl_26_000002 := "APPL-26-000002: check failed — managed preference com.apple.screensaver askForPassword must be true" if {
	not r_appl_26_000002
	count(missing_r_appl_26_000002) == 0
}

finding_r_appl_26_000002 := {
	"vuln_id": "V-277029",
	"stig_id": "APPL-26-000002",
	"severity": "CAT II",
	"rule_title": "The macOS system must enforce screen saver password.",
	"check_type": "machine",
	"status": status_r_appl_26_000002,
	"detail": detail_r_appl_26_000002,
}

default status_r_appl_26_000002 := "Open"

status_r_appl_26_000002 := "Not_a_Finding" if r_appl_26_000002

# APPL-26-000003 | V-277030 | CAT II | machine
missing_r_appl_26_000003 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.screensaver"]]; not _collected(p)]

default r_appl_26_000003 := false

r_appl_26_000003 if {
	count(missing_r_appl_26_000003) == 0
	is_number(input.macos.prefs["com.apple.screensaver"].askForPasswordDelay)
	input.macos.prefs["com.apple.screensaver"].askForPasswordDelay >= 0
	input.macos.prefs["com.apple.screensaver"].askForPasswordDelay <= 5
}

default detail_r_appl_26_000003 := ""

detail_r_appl_26_000003 := "APPL-26-000003: Not_a_Finding" if r_appl_26_000003

detail_r_appl_26_000003 := msg if {
	not r_appl_26_000003
	count(missing_r_appl_26_000003) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-000003", concat(", ", missing_r_appl_26_000003)])
}

detail_r_appl_26_000003 := "APPL-26-000003: check failed — com.apple.screensaver askForPasswordDelay must be a number from 0 to 5 seconds" if {
	not r_appl_26_000003
	count(missing_r_appl_26_000003) == 0
}

finding_r_appl_26_000003 := {
	"vuln_id": "V-277030",
	"stig_id": "APPL-26-000003",
	"severity": "CAT II",
	"rule_title": "The macOS system must enforce session lock no more than five seconds after screen saver is started.",
	"check_type": "machine",
	"status": status_r_appl_26_000003,
	"detail": detail_r_appl_26_000003,
}

default status_r_appl_26_000003 := "Open"

status_r_appl_26_000003 := "Not_a_Finding" if r_appl_26_000003

# APPL-26-000005 | V-277031 | CAT II | machine
missing_r_appl_26_000005 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.security.smartcard"]]; not _collected(p)]

default r_appl_26_000005 := false

r_appl_26_000005 if {
	count(missing_r_appl_26_000005) == 0
	input.macos.prefs["com.apple.security.smartcard"].tokenRemovalAction == 1
}

default detail_r_appl_26_000005 := ""

detail_r_appl_26_000005 := "APPL-26-000005: Not_a_Finding" if r_appl_26_000005

detail_r_appl_26_000005 := msg if {
	not r_appl_26_000005
	count(missing_r_appl_26_000005) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-000005", concat(", ", missing_r_appl_26_000005)])
}

detail_r_appl_26_000005 := "APPL-26-000005: check failed — managed preference com.apple.security.smartcard tokenRemovalAction must be 1" if {
	not r_appl_26_000005
	count(missing_r_appl_26_000005) == 0
}

finding_r_appl_26_000005 := {
	"vuln_id": "V-277031",
	"stig_id": "APPL-26-000005",
	"severity": "CAT II",
	"rule_title": "The macOS system must configure user session lock when a smart token is removed.",
	"check_type": "machine",
	"status": status_r_appl_26_000005,
	"detail": detail_r_appl_26_000005,
}

default status_r_appl_26_000005 := "Open"

status_r_appl_26_000005 := "Not_a_Finding" if r_appl_26_000005

# APPL-26-000007 | V-277032 | CAT II | machine
missing_r_appl_26_000007 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.dock"]]; not _collected(p)]

default r_appl_26_000007 := false

r_appl_26_000007 if {
	count(missing_r_appl_26_000007) == 0
	input.macos.prefs["com.apple.dock"]["wvous-bl-corner"] == 0
	input.macos.prefs["com.apple.dock"]["wvous-br-corner"] == 0
	input.macos.prefs["com.apple.dock"]["wvous-tl-corner"] == 0
	input.macos.prefs["com.apple.dock"]["wvous-tr-corner"] == 0
}

default detail_r_appl_26_000007 := ""

detail_r_appl_26_000007 := "APPL-26-000007: Not_a_Finding" if r_appl_26_000007

detail_r_appl_26_000007 := msg if {
	not r_appl_26_000007
	count(missing_r_appl_26_000007) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-000007", concat(", ", missing_r_appl_26_000007)])
}

detail_r_appl_26_000007 := "APPL-26-000007: check failed — com.apple.dock wvous-bl/br/tl/tr-corner must all be 0 in the installed profiles" if {
	not r_appl_26_000007
	count(missing_r_appl_26_000007) == 0
}

finding_r_appl_26_000007 := {
	"vuln_id": "V-277032",
	"stig_id": "APPL-26-000007",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable hot corners.",
	"check_type": "machine",
	"status": status_r_appl_26_000007,
	"detail": detail_r_appl_26_000007,
}

default status_r_appl_26_000007 := "Open"

status_r_appl_26_000007 := "Not_a_Finding" if r_appl_26_000007

# APPL-26-000009 | V-277033 | CAT II | machine
missing_r_appl_26_000009 := [concat(".", p) | some p in [["macos", "loginwindow_adminhostinfo_integer"]]; not _collected(p)]

default r_appl_26_000009 := false

r_appl_26_000009 if {
	count(missing_r_appl_26_000009) == 0
	input.macos.loginwindow_adminhostinfo_integer == -1
}

default detail_r_appl_26_000009 := ""

detail_r_appl_26_000009 := "APPL-26-000009: Not_a_Finding" if r_appl_26_000009

detail_r_appl_26_000009 := msg if {
	not r_appl_26_000009
	count(missing_r_appl_26_000009) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-000009", concat(", ", missing_r_appl_26_000009)])
}

detail_r_appl_26_000009 := "APPL-26-000009: check failed — NSUserDefaults(com.apple.loginwindow).integerForKey('AdminHostInfo') must return -1" if {
	not r_appl_26_000009
	count(missing_r_appl_26_000009) == 0
}

finding_r_appl_26_000009 := {
	"vuln_id": "V-277033",
	"stig_id": "APPL-26-000009",
	"severity": "CAT II",
	"rule_title": "The macOS system must prevent AdminHostInfo from being available at LoginWindow.",
	"check_type": "machine",
	"status": status_r_appl_26_000009,
	"detail": detail_r_appl_26_000009,
}

default status_r_appl_26_000009 := "Open"

status_r_appl_26_000009 := "Not_a_Finding" if r_appl_26_000009

# APPL-26-000012 | V-277034 | CAT II | attestation
missing_r_appl_26_000012 := [concat(".", p) | some p in [["site", "temporary_or_emergency_accounts_defined"]]; not _collected(p)]

default r_appl_26_000012 := false

r_appl_26_000012 if {
	count(missing_r_appl_26_000012) == 0
	input.attest.temporary_accounts_disabled_within_72_hours == true
	input.site.temporary_or_emergency_accounts_defined == true
}

na_missing_r_appl_26_000012 := [concat(".", p) | some p in [["site", "temporary_or_emergency_accounts_defined"]]; not _collected(p)]

default na_r_appl_26_000012 := false

na_r_appl_26_000012 if {
	count(na_missing_r_appl_26_000012) == 0
	not r_appl_26_000012
	input.site.temporary_or_emergency_accounts_defined == false
}

default detail_r_appl_26_000012 := ""

detail_r_appl_26_000012 := "APPL-26-000012: Not_a_Finding" if r_appl_26_000012

detail_r_appl_26_000012 := "APPL-26-000012: Not_Applicable — no temporary or emergency accounts are defined on the system" if na_r_appl_26_000012

detail_r_appl_26_000012 := msg if {
	not r_appl_26_000012
	not na_r_appl_26_000012
	count(missing_r_appl_26_000012) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-000012", concat(", ", missing_r_appl_26_000012)])
}

detail_r_appl_26_000012 := "APPL-26-000012: not attested — input.attest.temporary_accounts_disabled_within_72_hours must be true (a directory-service or pwpolicy policy disables each temporary/emergency account no later than creation time + 72 hours)" if {
	not r_appl_26_000012
	not na_r_appl_26_000012
	count(missing_r_appl_26_000012) == 0
}

finding_r_appl_26_000012 := {
	"vuln_id": "V-277034",
	"stig_id": "APPL-26-000012",
	"severity": "CAT II",
	"rule_title": "The macOS system must automatically remove or disable temporary or emergency user accounts within 72 hours.",
	"check_type": "attestation",
	"status": status_r_appl_26_000012,
	"detail": detail_r_appl_26_000012,
}

default status_r_appl_26_000012 := "Open"

status_r_appl_26_000012 := "Not_a_Finding" if r_appl_26_000012

status_r_appl_26_000012 := "Not_Applicable" if na_r_appl_26_000012

# APPL-26-000014 | V-277035 | CAT II | machine
missing_r_appl_26_000014 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.timed"]]; not _collected(p)]

default r_appl_26_000014 := false

r_appl_26_000014 if {
	count(missing_r_appl_26_000014) == 0
	input.macos.prefs["com.apple.timed"].TMAutomaticTimeOnlyEnabled == true
}

default detail_r_appl_26_000014 := ""

detail_r_appl_26_000014 := "APPL-26-000014: Not_a_Finding" if r_appl_26_000014

detail_r_appl_26_000014 := msg if {
	not r_appl_26_000014
	count(missing_r_appl_26_000014) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-000014", concat(", ", missing_r_appl_26_000014)])
}

detail_r_appl_26_000014 := "APPL-26-000014: check failed — managed preference com.apple.timed TMAutomaticTimeOnlyEnabled must be true" if {
	not r_appl_26_000014
	count(missing_r_appl_26_000014) == 0
}

finding_r_appl_26_000014 := {
	"vuln_id": "V-277035",
	"stig_id": "APPL-26-000014",
	"severity": "CAT II",
	"rule_title": "The macOS system must enforce time synchronization.",
	"check_type": "machine",
	"status": status_r_appl_26_000014,
	"detail": detail_r_appl_26_000014,
}

default status_r_appl_26_000014 := "Open"

status_r_appl_26_000014 := "Not_a_Finding" if r_appl_26_000014

# APPL-26-000022 | V-277036 | CAT II | machine
missing_r_appl_26_000022 := [concat(".", p) | some p in [["macos", "pwpolicy", "policyAttributeMaximumFailedAuthentications"]]; not _collected(p)]

default r_appl_26_000022 := false

r_appl_26_000022 if {
	count(missing_r_appl_26_000022) == 0
	vals := _pw("policyAttributeMaximumFailedAuthentications")
	every v in vals {
		is_number(v)
		v >= 1
		v <= 3
	}
}

default detail_r_appl_26_000022 := ""

detail_r_appl_26_000022 := "APPL-26-000022: Not_a_Finding" if r_appl_26_000022

detail_r_appl_26_000022 := msg if {
	not r_appl_26_000022
	count(missing_r_appl_26_000022) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-000022", concat(", ", missing_r_appl_26_000022)])
}

detail_r_appl_26_000022 := "APPL-26-000022: check failed — every pwpolicy policyAttributeMaximumFailedAuthentications must be 1-3 (0 = no limit fails)" if {
	not r_appl_26_000022
	count(missing_r_appl_26_000022) == 0
}

finding_r_appl_26_000022 := {
	"vuln_id": "V-277036",
	"stig_id": "APPL-26-000022",
	"severity": "CAT II",
	"rule_title": "The macOS system must limit consecutive failed login attempts to three.",
	"check_type": "machine",
	"status": status_r_appl_26_000022,
	"detail": detail_r_appl_26_000022,
}

default status_r_appl_26_000022 := "Open"

status_r_appl_26_000022 := "Not_a_Finding" if r_appl_26_000022

# APPL-26-000023 | V-277037 | CAT II | machine
missing_r_appl_26_000023 := [concat(".", p) | some p in [["macos", "files_text", "etc_banner"]]; not _collected(p)]

default r_appl_26_000023 := false

r_appl_26_000023 if {
	count(missing_r_appl_26_000023) == 0
	trim_right(input.macos.files_text.etc_banner, "\n") == "You are accessing a U.S. Government (USG) Information System (IS) that is provided for USG-authorized use only.\n\nBy using this IS (which includes any device attached to this IS), you consent to the following conditions:\n\n-The USG routinely intercepts and monitors communications on this IS for purposes including, but not limited to, penetration testing, COMSEC monitoring, network operations and defense, personnel misconduct (PM), law enforcement (LE), and counterintelligence (CI) investigations.\n\n-At any time, the USG may inspect and seize data stored on this IS.\n\n-Communications using, or data stored on, this IS are not private, are subject to routine monitoring, interception, and search, and may be disclosed or used for any USG-authorized purpose.\n\n-This IS includes security measures (e.g., authentication and access controls) to protect USG interests--not for your personal benefit or privacy.\n\n-Notwithstanding the above, using this IS does not constitute consent to PM, LE or CI investigative searching or monitoring of the content of privileged communications, or work product, related to personal representation or services by attorneys, psychotherapists, or clergy, and their assistants. Such communications and work product are private and confidential. See User Agreement for details."
}

default detail_r_appl_26_000023 := ""

detail_r_appl_26_000023 := "APPL-26-000023: Not_a_Finding" if r_appl_26_000023

detail_r_appl_26_000023 := msg if {
	not r_appl_26_000023
	count(missing_r_appl_26_000023) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-000023", concat(", ", missing_r_appl_26_000023)])
}

detail_r_appl_26_000023 := "APPL-26-000023: check failed — /etc/banner must be exactly the Standard Mandatory DoW banner text of this rule" if {
	not r_appl_26_000023
	count(missing_r_appl_26_000023) == 0
}

finding_r_appl_26_000023 := {
	"vuln_id": "V-277037",
	"stig_id": "APPL-26-000023",
	"severity": "CAT II",
	"rule_title": "The macOS system must display a policy banner at remote login.",
	"check_type": "machine",
	"status": status_r_appl_26_000023,
	"detail": detail_r_appl_26_000023,
}

default status_r_appl_26_000023 := "Open"

status_r_appl_26_000023 := "Not_a_Finding" if r_appl_26_000023

# APPL-26-000024 | V-277038 | CAT II | machine
missing_r_appl_26_000024 := [concat(".", p) | some p in [["macos", "sshd_g"]]; not _collected(p)]

default r_appl_26_000024 := false

r_appl_26_000024 if {
	count(missing_r_appl_26_000024) == 0
	input.macos.sshd_g.banner == "/etc/banner"
}

default detail_r_appl_26_000024 := ""

detail_r_appl_26_000024 := "APPL-26-000024: Not_a_Finding" if r_appl_26_000024

detail_r_appl_26_000024 := msg if {
	not r_appl_26_000024
	count(missing_r_appl_26_000024) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-000024", concat(", ", missing_r_appl_26_000024)])
}

detail_r_appl_26_000024 := "APPL-26-000024: check failed — sshd -G banner must be /etc/banner" if {
	not r_appl_26_000024
	count(missing_r_appl_26_000024) == 0
}

finding_r_appl_26_000024 := {
	"vuln_id": "V-277038",
	"stig_id": "APPL-26-000024",
	"severity": "CAT II",
	"rule_title": "The macOS system must enforce SSH to display a policy banner.",
	"check_type": "machine",
	"status": status_r_appl_26_000024,
	"detail": detail_r_appl_26_000024,
}

default status_r_appl_26_000024 := "Open"

status_r_appl_26_000024 := "Not_a_Finding" if r_appl_26_000024

# APPL-26-000025 | V-277039 | CAT II | machine
missing_r_appl_26_000025 := [concat(".", p) | some p in [["macos", "files", "policy_banner_paths"], ["macos", "policy_banner_text"]]; not _collected(p)]

default r_appl_26_000025 := false

r_appl_26_000025 if {
	count(missing_r_appl_26_000025) == 0
	is_array(input.macos.files.policy_banner_paths)
	count(input.macos.files.policy_banner_paths) == 1
	_ws(input.macos.policy_banner_text) == "You are accessing a U.S. Government (USG) Information System (IS) that is provided for USG-authorized use only. By using this IS (which includes any device attached to this IS), you consent to the following conditions: -The USG routinely intercepts and monitors communications on this IS for purposes including, but not limited to, penetration testing, COMSEC monitoring, network operations and defense, personnel misconduct (PM), law enforcement (LE), and counterintelligence (CI) investigations. -At any time, the USG may inspect and seize data stored on this IS. -Communications using, or data stored on, this IS are not private, are subject to routine monitoring, interception, and search, and may be disclosed or used for any USG authorized purpose. -This IS includes security measures (e.g., authentication and access controls) to protect USG interests--not for your personal benefit or privacy. -Notwithstanding the above, using this IS does not constitute consent to PM, LE or CI investigative searching or monitoring of the content of privileged communications, or work product, related to personal representation or services by attorneys, psychotherapists, or clergy, and their assistants. Such communications and work product are private and confidential. See User Agreement for details."
}

default detail_r_appl_26_000025 := ""

detail_r_appl_26_000025 := "APPL-26-000025: Not_a_Finding" if r_appl_26_000025

detail_r_appl_26_000025 := msg if {
	not r_appl_26_000025
	count(missing_r_appl_26_000025) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-000025", concat(", ", missing_r_appl_26_000025)])
}

detail_r_appl_26_000025 := "APPL-26-000025: check failed — exactly one /Library/Security/PolicyBanner.rtf* and its text worded exactly as this rule's banner (whitespace-normalised)" if {
	not r_appl_26_000025
	count(missing_r_appl_26_000025) == 0
}

finding_r_appl_26_000025 := {
	"vuln_id": "V-277039",
	"stig_id": "APPL-26-000025",
	"severity": "CAT II",
	"rule_title": "The macOS system must display the Standard Mandatory DoW Notice and Consent Banner at the login window.",
	"check_type": "machine",
	"status": status_r_appl_26_000025,
	"detail": detail_r_appl_26_000025,
}

default status_r_appl_26_000025 := "Open"

status_r_appl_26_000025 := "Not_a_Finding" if r_appl_26_000025

# APPL-26-000030 | V-277040 | CAT II | machine
missing_r_appl_26_000030 := [concat(".", p) | some p in [["macos", "files", "audit_log_files"], ["collection_status", "audit_log_files"]]; not _collected(p)]

default r_appl_26_000030 := false

_ok_r_appl_26_000030(o) if {
	o.acl == false
}

r_appl_26_000030 if {
	count(missing_r_appl_26_000030) == 0
	is_array(input.macos.files.audit_log_files)
	_ran("audit_log_files")
	every f in input.macos.files.audit_log_files {
		_ok_r_appl_26_000030(f)
	}
}

default detail_r_appl_26_000030 := ""

detail_r_appl_26_000030 := "APPL-26-000030: Not_a_Finding" if r_appl_26_000030

detail_r_appl_26_000030 := msg if {
	not r_appl_26_000030
	count(missing_r_appl_26_000030) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-000030", concat(", ", missing_r_appl_26_000030)])
}

detail_r_appl_26_000030 := msg if {
	not r_appl_26_000030
	count(missing_r_appl_26_000030) == 0
	bad := [f.path | some f in input.macos.files.audit_log_files; not _ok_r_appl_26_000030(f)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["APPL-26-000030", "no audit log file carries an ACL", _names_or_none(bad)])
}

finding_r_appl_26_000030 := {
	"vuln_id": "V-277040",
	"stig_id": "APPL-26-000030",
	"severity": "CAT II",
	"rule_title": "The macOS system must configure audit log files to not contain access control lists (ACLs).",
	"check_type": "machine",
	"status": status_r_appl_26_000030,
	"detail": detail_r_appl_26_000030,
}

default status_r_appl_26_000030 := "Open"

status_r_appl_26_000030 := "Not_a_Finding" if r_appl_26_000030

# APPL-26-000031 | V-277041 | CAT II | machine
missing_r_appl_26_000031 := [concat(".", p) | some p in [["macos", "files", "var_audit_dir"]]; not _collected(p)]

default r_appl_26_000031 := false

r_appl_26_000031 if {
	count(missing_r_appl_26_000031) == 0
	input.macos.files.var_audit_dir.acl == false
}

default detail_r_appl_26_000031 := ""

detail_r_appl_26_000031 := "APPL-26-000031: Not_a_Finding" if r_appl_26_000031

detail_r_appl_26_000031 := msg if {
	not r_appl_26_000031
	count(missing_r_appl_26_000031) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-000031", concat(", ", missing_r_appl_26_000031)])
}

detail_r_appl_26_000031 := "APPL-26-000031: check failed — /var/audit carries no ACL" if {
	not r_appl_26_000031
	count(missing_r_appl_26_000031) == 0
}

finding_r_appl_26_000031 := {
	"vuln_id": "V-277041",
	"stig_id": "APPL-26-000031",
	"severity": "CAT II",
	"rule_title": "The macOS system must configure the audit log folder to not contain access control lists (ACLs).",
	"check_type": "machine",
	"status": status_r_appl_26_000031,
	"detail": detail_r_appl_26_000031,
}

default status_r_appl_26_000031 := "Open"

status_r_appl_26_000031 := "Not_a_Finding" if r_appl_26_000031

# APPL-26-000033 | V-277042 | CAT II | machine
missing_r_appl_26_000033 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.loginwindow"]]; not _collected(p)]

default r_appl_26_000033 := false

r_appl_26_000033 if {
	count(missing_r_appl_26_000033) == 0
	input.macos.prefs["com.apple.loginwindow"].DisableFDEAutoLogin == true
}

default detail_r_appl_26_000033 := ""

detail_r_appl_26_000033 := "APPL-26-000033: Not_a_Finding" if r_appl_26_000033

detail_r_appl_26_000033 := msg if {
	not r_appl_26_000033
	count(missing_r_appl_26_000033) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-000033", concat(", ", missing_r_appl_26_000033)])
}

detail_r_appl_26_000033 := "APPL-26-000033: check failed — managed preference com.apple.loginwindow DisableFDEAutoLogin must be true" if {
	not r_appl_26_000033
	count(missing_r_appl_26_000033) == 0
}

finding_r_appl_26_000033 := {
	"vuln_id": "V-277042",
	"stig_id": "APPL-26-000033",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable FileVault automatic login.",
	"check_type": "machine",
	"status": status_r_appl_26_000033,
	"detail": detail_r_appl_26_000033,
}

default status_r_appl_26_000033 := "Open"

status_r_appl_26_000033 := "Not_a_Finding" if r_appl_26_000033

# APPL-26-000051 | V-277043 | CAT II | machine
missing_r_appl_26_000051 := [concat(".", p) | some p in [["macos", "sshd_g"]]; not _collected(p)]

default r_appl_26_000051 := false

r_appl_26_000051 if {
	count(missing_r_appl_26_000051) == 0
	input.macos.sshd_g.clientaliveinterval == "900"
}

default detail_r_appl_26_000051 := ""

detail_r_appl_26_000051 := "APPL-26-000051: Not_a_Finding" if r_appl_26_000051

detail_r_appl_26_000051 := msg if {
	not r_appl_26_000051
	count(missing_r_appl_26_000051) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-000051", concat(", ", missing_r_appl_26_000051)])
}

detail_r_appl_26_000051 := "APPL-26-000051: check failed — sshd -G clientaliveinterval must be 900" if {
	not r_appl_26_000051
	count(missing_r_appl_26_000051) == 0
}

finding_r_appl_26_000051 := {
	"vuln_id": "V-277043",
	"stig_id": "APPL-26-000051",
	"severity": "CAT II",
	"rule_title": "The macOS system must configure SSHD ClientAliveInterval to 900.",
	"check_type": "machine",
	"status": status_r_appl_26_000051,
	"detail": detail_r_appl_26_000051,
}

default status_r_appl_26_000051 := "Open"

status_r_appl_26_000051 := "Not_a_Finding" if r_appl_26_000051

# APPL-26-000052 | V-277044 | CAT II | machine
missing_r_appl_26_000052 := [concat(".", p) | some p in [["macos", "sshd_g"]]; not _collected(p)]

default r_appl_26_000052 := false

r_appl_26_000052 if {
	count(missing_r_appl_26_000052) == 0
	input.macos.sshd_g.clientalivecountmax == "1"
}

default detail_r_appl_26_000052 := ""

detail_r_appl_26_000052 := "APPL-26-000052: Not_a_Finding" if r_appl_26_000052

detail_r_appl_26_000052 := msg if {
	not r_appl_26_000052
	count(missing_r_appl_26_000052) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-000052", concat(", ", missing_r_appl_26_000052)])
}

detail_r_appl_26_000052 := "APPL-26-000052: check failed — sshd -G clientalivecountmax must be 1" if {
	not r_appl_26_000052
	count(missing_r_appl_26_000052) == 0
}

finding_r_appl_26_000052 := {
	"vuln_id": "V-277044",
	"stig_id": "APPL-26-000052",
	"severity": "CAT II",
	"rule_title": "The macOS system must configure SSHD ClientAliveCountMax to 1.",
	"check_type": "machine",
	"status": status_r_appl_26_000052,
	"detail": detail_r_appl_26_000052,
}

default status_r_appl_26_000052 := "Open"

status_r_appl_26_000052 := "Not_a_Finding" if r_appl_26_000052

# APPL-26-000053 | V-277045 | CAT II | machine
missing_r_appl_26_000053 := [concat(".", p) | some p in [["macos", "sshd_g"]]; not _collected(p)]

default r_appl_26_000053 := false

r_appl_26_000053 if {
	count(missing_r_appl_26_000053) == 0
	input.macos.sshd_g.logingracetime == "30"
}

default detail_r_appl_26_000053 := ""

detail_r_appl_26_000053 := "APPL-26-000053: Not_a_Finding" if r_appl_26_000053

detail_r_appl_26_000053 := msg if {
	not r_appl_26_000053
	count(missing_r_appl_26_000053) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-000053", concat(", ", missing_r_appl_26_000053)])
}

detail_r_appl_26_000053 := "APPL-26-000053: check failed — sshd -G logingracetime must be 30" if {
	not r_appl_26_000053
	count(missing_r_appl_26_000053) == 0
}

finding_r_appl_26_000053 := {
	"vuln_id": "V-277045",
	"stig_id": "APPL-26-000053",
	"severity": "CAT II",
	"rule_title": "The macOS system must set login grace time to 30.",
	"check_type": "machine",
	"status": status_r_appl_26_000053,
	"detail": detail_r_appl_26_000053,
}

default status_r_appl_26_000053 := "Open"

status_r_appl_26_000053 := "Not_a_Finding" if r_appl_26_000053

# APPL-26-000054 | V-277046 | CAT I | machine
missing_r_appl_26_000054 := [concat(".", p) | some p in [["macos", "sshd_g"]]; not _collected(p)]

default r_appl_26_000054 := false

r_appl_26_000054 if {
	count(missing_r_appl_26_000054) == 0
	input.macos.sshd_g.ciphers == "aes128-gcm@openssh.com"
	input.macos.sshd_g.hostbasedacceptedalgorithms == "ecdsa-sha2-nistp256,ecdsa-sha2-nistp256-cert-v01@openssh.com"
	input.macos.sshd_g.hostkeyalgorithms == "ecdsa-sha2-nistp256-cert-v01@openssh.com,sk-ecdsa-sha2-nistp256-cert-v01@openssh.com,ecdsa-sha2-nistp256,sk-ecdsa-sha2-nistp256@openssh.com"
	input.macos.sshd_g.kexalgorithms == "ecdh-sha2-nistp256"
	input.macos.sshd_g.macs == "hmac-sha2-256-etm@openssh.com,hmac-sha2-256"
	input.macos.sshd_g.pubkeyacceptedalgorithms == "ecdsa-sha2-nistp256,ecdsa-sha2-nistp256-cert-v01@openssh.com,sk-ecdsa-sha2-nistp256-cert-v01@openssh.com"
	input.macos.sshd_g.casignaturealgorithms == "ecdsa-sha2-nistp256,sk-ecdsa-sha2-nistp256@openssh.com"
}

default detail_r_appl_26_000054 := ""

detail_r_appl_26_000054 := "APPL-26-000054: Not_a_Finding" if r_appl_26_000054

detail_r_appl_26_000054 := msg if {
	not r_appl_26_000054
	count(missing_r_appl_26_000054) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-000054", concat(", ", missing_r_appl_26_000054)])
}

detail_r_appl_26_000054 := "APPL-26-000054: check failed — sshd -G: Ciphers, HostbasedAcceptedAlgorithms, HostKeyAlgorithms, KexAlgorithms, MACs, PubkeyAcceptedAlgorithms and CASignatureAlgorithms each exactly the FIPS list DISA gives" if {
	not r_appl_26_000054
	count(missing_r_appl_26_000054) == 0
}

finding_r_appl_26_000054 := {
	"vuln_id": "V-277046",
	"stig_id": "APPL-26-000054",
	"severity": "CAT I",
	"rule_title": "The macOS system must limit SSHD to FIPS-compliant connections.",
	"check_type": "machine",
	"status": status_r_appl_26_000054,
	"detail": detail_r_appl_26_000054,
}

default status_r_appl_26_000054 := "Open"

status_r_appl_26_000054 := "Not_a_Finding" if r_appl_26_000054

# APPL-26-000057 | V-277047 | CAT I | machine
missing_r_appl_26_000057 := [concat(".", p) | some p in [["macos", "users"], ["macos", "ssh_g_by_user"]]; not _collected(p)]

default r_appl_26_000057 := false

r_appl_26_000057 if {
	count(missing_r_appl_26_000057) == 0
	_objmap(input.macos.users)
	every u in _users_with_login_shell {
		every k, v in {"ciphers": "aes128-gcm@openssh.com", "hostbasedacceptedalgorithms": "ecdsa-sha2-nistp256,ecdsa-sha2-nistp256-cert-v01@openssh.com", "hostkeyalgorithms": "ecdsa-sha2-nistp256-cert-v01@openssh.com,sk-ecdsa-sha2-nistp256-cert-v01@openssh.com,ecdsa-sha2-nistp256,sk-ecdsa-sha2-nistp256@openssh.com", "kexalgorithms": "ecdh-sha2-nistp256", "macs": "hmac-sha2-256-etm@openssh.com,hmac-sha2-256", "pubkeyacceptedalgorithms": "ecdsa-sha2-nistp256,ecdsa-sha2-nistp256-cert-v01@openssh.com,sk-ecdsa-sha2-nistp256-cert-v01@openssh.com", "casignaturealgorithms": "ecdsa-sha2-nistp256,sk-ecdsa-sha2-nistp256@openssh.com"} {
			input.macos.ssh_g_by_user[u][k] == v
		}
	}
}

default detail_r_appl_26_000057 := ""

detail_r_appl_26_000057 := "APPL-26-000057: Not_a_Finding" if r_appl_26_000057

detail_r_appl_26_000057 := msg if {
	not r_appl_26_000057
	count(missing_r_appl_26_000057) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-000057", concat(", ", missing_r_appl_26_000057)])
}

detail_r_appl_26_000057 := "APPL-26-000057: check failed — ssh -G for every user with a login shell (dscl shell list without _*, root and /usr/bin/false): the seven FIPS algorithm lists exactly as DISA gives them" if {
	not r_appl_26_000057
	count(missing_r_appl_26_000057) == 0
}

finding_r_appl_26_000057 := {
	"vuln_id": "V-277047",
	"stig_id": "APPL-26-000057",
	"severity": "CAT I",
	"rule_title": "The macOS system must limit SSH to FIPS-compliant connections.",
	"check_type": "machine",
	"status": status_r_appl_26_000057,
	"detail": detail_r_appl_26_000057,
}

default status_r_appl_26_000057 := "Open"

status_r_appl_26_000057 := "Not_a_Finding" if r_appl_26_000057

# APPL-26-000060 | V-277048 | CAT II | machine
missing_r_appl_26_000060 := [concat(".", p) | some p in [["macos", "pwpolicy", "autoEnableInSeconds"]]; not _collected(p)]

default r_appl_26_000060 := false

r_appl_26_000060 if {
	count(missing_r_appl_26_000060) == 0
	vals := _pw("autoEnableInSeconds")
	every v in vals {
		is_number(v)
		v >= 900
	}
}

default detail_r_appl_26_000060 := ""

detail_r_appl_26_000060 := "APPL-26-000060: Not_a_Finding" if r_appl_26_000060

detail_r_appl_26_000060 := msg if {
	not r_appl_26_000060
	count(missing_r_appl_26_000060) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-000060", concat(", ", missing_r_appl_26_000060)])
}

detail_r_appl_26_000060 := "APPL-26-000060: check failed — every pwpolicy autoEnableInSeconds must be at least 900 (15 minutes)" if {
	not r_appl_26_000060
	count(missing_r_appl_26_000060) == 0
}

finding_r_appl_26_000060 := {
	"vuln_id": "V-277048",
	"stig_id": "APPL-26-000060",
	"severity": "CAT II",
	"rule_title": "The macOS system must set account lockout time to 15 minutes.",
	"check_type": "machine",
	"status": status_r_appl_26_000060,
	"detail": detail_r_appl_26_000060,
}

default status_r_appl_26_000060 := "Open"

status_r_appl_26_000060 := "Not_a_Finding" if r_appl_26_000060

# APPL-26-000070 | V-277049 | CAT II | machine
missing_r_appl_26_000070 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.screensaver"]]; not _collected(p)]

default r_appl_26_000070 := false

r_appl_26_000070 if {
	count(missing_r_appl_26_000070) == 0
	is_number(input.macos.prefs["com.apple.screensaver"].idleTime)
	input.macos.prefs["com.apple.screensaver"].idleTime > 0
	input.macos.prefs["com.apple.screensaver"].idleTime <= 900
}

default detail_r_appl_26_000070 := ""

detail_r_appl_26_000070 := "APPL-26-000070: Not_a_Finding" if r_appl_26_000070

detail_r_appl_26_000070 := msg if {
	not r_appl_26_000070
	count(missing_r_appl_26_000070) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-000070", concat(", ", missing_r_appl_26_000070)])
}

detail_r_appl_26_000070 := "APPL-26-000070: check failed — com.apple.screensaver idleTime must be 1-900 seconds (0 = screen saver never starts fails)" if {
	not r_appl_26_000070
	count(missing_r_appl_26_000070) == 0
}

finding_r_appl_26_000070 := {
	"vuln_id": "V-277049",
	"stig_id": "APPL-26-000070",
	"severity": "CAT II",
	"rule_title": "The macOS system must enforce screen saver timeout.",
	"check_type": "machine",
	"status": status_r_appl_26_000070,
	"detail": detail_r_appl_26_000070,
}

default status_r_appl_26_000070 := "Open"

status_r_appl_26_000070 := "Not_a_Finding" if r_appl_26_000070

# APPL-26-000090 | V-277050 | CAT II | machine
missing_r_appl_26_000090 := [concat(".", p) | some p in [["macos", "authorizationdb", "system.login.screensaver"]]; not _collected(p)]

default r_appl_26_000090 := false

r_appl_26_000090 if {
	count(missing_r_appl_26_000090) == 0
	input.macos.authorizationdb["system.login.screensaver"].rule == ["authenticate-session-owner"]
}

r_appl_26_000090 if {
	count(missing_r_appl_26_000090) == 0
	r := input.macos.authorizationdb["system.login.screensaver"].rule
	count(r) == 1
	"authenticate-session-owner" in input.macos.authorizationdb[r[0]].rule
}

default detail_r_appl_26_000090 := ""

detail_r_appl_26_000090 := "APPL-26-000090: Not_a_Finding" if r_appl_26_000090

detail_r_appl_26_000090 := msg if {
	not r_appl_26_000090
	count(missing_r_appl_26_000090) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-000090", concat(", ", missing_r_appl_26_000090)])
}

detail_r_appl_26_000090 := "APPL-26-000090: check failed — authorizationdb system.login.screensaver rule must be authenticate-session-owner, or name a right whose rule includes authenticate-session-owner" if {
	not r_appl_26_000090
	count(missing_r_appl_26_000090) == 0
}

finding_r_appl_26_000090 := {
	"vuln_id": "V-277050",
	"stig_id": "APPL-26-000090",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable login to other users' active and locked sessions.",
	"check_type": "machine",
	"status": status_r_appl_26_000090,
	"detail": detail_r_appl_26_000090,
}

default status_r_appl_26_000090 := "Open"

status_r_appl_26_000090 := "Not_a_Finding" if r_appl_26_000090

# APPL-26-000100 | V-277051 | CAT II | machine
missing_r_appl_26_000100 := [concat(".", p) | some p in [["macos", "users", "root"]]; not _collected(p)]

default r_appl_26_000100 := false

r_appl_26_000100 if {
	count(missing_r_appl_26_000100) == 0
	contains(input.macos.users.root.shell, "/usr/bin/false")
}

default detail_r_appl_26_000100 := ""

detail_r_appl_26_000100 := "APPL-26-000100: Not_a_Finding" if r_appl_26_000100

detail_r_appl_26_000100 := msg if {
	not r_appl_26_000100
	count(missing_r_appl_26_000100) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-000100", concat(", ", missing_r_appl_26_000100)])
}

detail_r_appl_26_000100 := "APPL-26-000100: check failed — dscl /Users/root UserShell must be /usr/bin/false" if {
	not r_appl_26_000100
	count(missing_r_appl_26_000100) == 0
}

finding_r_appl_26_000100 := {
	"vuln_id": "V-277051",
	"stig_id": "APPL-26-000100",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable root login.",
	"check_type": "machine",
	"status": status_r_appl_26_000100,
	"detail": detail_r_appl_26_000100,
}

default status_r_appl_26_000100 := "Open"

status_r_appl_26_000100 := "Not_a_Finding" if r_appl_26_000100

# APPL-26-000110 | V-277052 | CAT II | machine
missing_r_appl_26_000110 := [concat(".", p) | some p in [["macos", "users"], ["macos", "ssh_g_by_user"]]; not _collected(p)]

default r_appl_26_000110 := false

r_appl_26_000110 if {
	count(missing_r_appl_26_000110) == 0
	_objmap(input.macos.users)
	every u in _users_uid_gt_500 {
		input.macos.ssh_g_by_user[u].serveraliveinterval == "900"
	}
}

default detail_r_appl_26_000110 := ""

detail_r_appl_26_000110 := "APPL-26-000110: Not_a_Finding" if r_appl_26_000110

detail_r_appl_26_000110 := msg if {
	not r_appl_26_000110
	count(missing_r_appl_26_000110) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-000110", concat(", ", missing_r_appl_26_000110)])
}

detail_r_appl_26_000110 := msg if {
	not r_appl_26_000110
	count(missing_r_appl_26_000110) == 0
	bad := [u | some u in _users_uid_gt_500; not input.macos.ssh_g_by_user[u].serveraliveinterval == "900"]
	msg := sprintf("%s: check failed — %s; failing: %s", ["APPL-26-000110", "ssh -G serveraliveinterval must be 900 for every user with UID > 500", _names_or_none(bad)])
}

finding_r_appl_26_000110 := {
	"vuln_id": "V-277052",
	"stig_id": "APPL-26-000110",
	"severity": "CAT II",
	"rule_title": "The macOS system must configure the SSH ServerAliveInterval to 900.",
	"check_type": "machine",
	"status": status_r_appl_26_000110,
	"detail": detail_r_appl_26_000110,
}

default status_r_appl_26_000110 := "Open"

status_r_appl_26_000110 := "Not_a_Finding" if r_appl_26_000110

# APPL-26-000120 | V-277053 | CAT II | machine
missing_r_appl_26_000120 := [concat(".", p) | some p in [["macos", "sshd_g"]]; not _collected(p)]

default r_appl_26_000120 := false

r_appl_26_000120 if {
	count(missing_r_appl_26_000120) == 0
	input.macos.sshd_g.channeltimeout == "900"
}

default detail_r_appl_26_000120 := ""

detail_r_appl_26_000120 := "APPL-26-000120: Not_a_Finding" if r_appl_26_000120

detail_r_appl_26_000120 := msg if {
	not r_appl_26_000120
	count(missing_r_appl_26_000120) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-000120", concat(", ", missing_r_appl_26_000120)])
}

detail_r_appl_26_000120 := "APPL-26-000120: check failed — sshd -G channeltimeout second field must be 900 (DISA: awk '{print $2}')" if {
	not r_appl_26_000120
	count(missing_r_appl_26_000120) == 0
}

finding_r_appl_26_000120 := {
	"vuln_id": "V-277053",
	"stig_id": "APPL-26-000120",
	"severity": "CAT II",
	"rule_title": "The macOS system must configure SSHD channel timeout to 900.",
	"check_type": "machine",
	"status": status_r_appl_26_000120,
	"detail": detail_r_appl_26_000120,
}

default status_r_appl_26_000120 := "Open"

status_r_appl_26_000120 := "Not_a_Finding" if r_appl_26_000120

# APPL-26-000130 | V-277054 | CAT II | machine
missing_r_appl_26_000130 := [concat(".", p) | some p in [["macos", "sshd_g"]]; not _collected(p)]

default r_appl_26_000130 := false

r_appl_26_000130 if {
	count(missing_r_appl_26_000130) == 0
	input.macos.sshd_g.unusedconnectiontimeout == "900"
}

default detail_r_appl_26_000130 := ""

detail_r_appl_26_000130 := "APPL-26-000130: Not_a_Finding" if r_appl_26_000130

detail_r_appl_26_000130 := msg if {
	not r_appl_26_000130
	count(missing_r_appl_26_000130) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-000130", concat(", ", missing_r_appl_26_000130)])
}

detail_r_appl_26_000130 := "APPL-26-000130: check failed — sshd -G unusedconnectiontimeout must be 900" if {
	not r_appl_26_000130
	count(missing_r_appl_26_000130) == 0
}

finding_r_appl_26_000130 := {
	"vuln_id": "V-277054",
	"stig_id": "APPL-26-000130",
	"severity": "CAT II",
	"rule_title": "The macOS system must configure SSHD unused connection timeout to 900.",
	"check_type": "machine",
	"status": status_r_appl_26_000130,
	"detail": detail_r_appl_26_000130,
}

default status_r_appl_26_000130 := "Open"

status_r_appl_26_000130 := "Not_a_Finding" if r_appl_26_000130

# APPL-26-000140 | V-277055 | CAT II | machine
missing_r_appl_26_000140 := [concat(".", p) | some p in [["macos", "users"], ["macos", "ssh_g_by_user"]]; not _collected(p)]

default r_appl_26_000140 := false

r_appl_26_000140 if {
	count(missing_r_appl_26_000140) == 0
	_objmap(input.macos.users)
	every u in _users_uid_gt_500 {
		input.macos.ssh_g_by_user[u].serveralivecountmax == "0"
	}
}

default detail_r_appl_26_000140 := ""

detail_r_appl_26_000140 := "APPL-26-000140: Not_a_Finding" if r_appl_26_000140

detail_r_appl_26_000140 := msg if {
	not r_appl_26_000140
	count(missing_r_appl_26_000140) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-000140", concat(", ", missing_r_appl_26_000140)])
}

detail_r_appl_26_000140 := msg if {
	not r_appl_26_000140
	count(missing_r_appl_26_000140) == 0
	bad := [u | some u in _users_uid_gt_500; not input.macos.ssh_g_by_user[u].serveralivecountmax == "0"]
	msg := sprintf("%s: check failed — %s; failing: %s", ["APPL-26-000140", "ssh -G serveralivecountmax must be 0 for every user with UID > 500", _names_or_none(bad)])
}

finding_r_appl_26_000140 := {
	"vuln_id": "V-277055",
	"stig_id": "APPL-26-000140",
	"severity": "CAT II",
	"rule_title": "The macOS system must set SSH Active Server Alive Maximum to 0.",
	"check_type": "machine",
	"status": status_r_appl_26_000140,
	"detail": detail_r_appl_26_000140,
}

default status_r_appl_26_000140 := "Open"

status_r_appl_26_000140 := "Not_a_Finding" if r_appl_26_000140

# APPL-26-000160 | V-277056 | CAT II | machine
missing_r_appl_26_000160 := [concat(".", p) | some p in [["macos", "prefs", ".GlobalPreferences"]]; not _collected(p)]

default r_appl_26_000160 := false

r_appl_26_000160 if {
	count(missing_r_appl_26_000160) == 0
	input.macos.prefs[".GlobalPreferences"]["com.apple.autologout.AutoLogOutDelay"] == 86400
}

default detail_r_appl_26_000160 := ""

detail_r_appl_26_000160 := "APPL-26-000160: Not_a_Finding" if r_appl_26_000160

detail_r_appl_26_000160 := msg if {
	not r_appl_26_000160
	count(missing_r_appl_26_000160) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-000160", concat(", ", missing_r_appl_26_000160)])
}

detail_r_appl_26_000160 := "APPL-26-000160: check failed — managed preference .GlobalPreferences com.apple.autologout.AutoLogOutDelay must be 86400" if {
	not r_appl_26_000160
	count(missing_r_appl_26_000160) == 0
}

finding_r_appl_26_000160 := {
	"vuln_id": "V-277056",
	"stig_id": "APPL-26-000160",
	"severity": "CAT II",
	"rule_title": "The macOS system must enforce auto logout after 86400 seconds of inactivity.",
	"check_type": "machine",
	"status": status_r_appl_26_000160,
	"detail": detail_r_appl_26_000160,
}

default status_r_appl_26_000160 := "Open"

status_r_appl_26_000160 := "Not_a_Finding" if r_appl_26_000160

# APPL-26-000170 | V-277057 | CAT II | machine
missing_r_appl_26_000170 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.MCX"], ["site", "authorized_time_servers"]]; not _collected(p)]

default r_appl_26_000170 := false

r_appl_26_000170 if {
	count(missing_r_appl_26_000170) == 0
	_nonempty(input.macos.prefs["com.apple.MCX"].timeServer)
	input.macos.prefs["com.apple.MCX"].timeServer in input.site.authorized_time_servers
}

default detail_r_appl_26_000170 := ""

detail_r_appl_26_000170 := "APPL-26-000170: Not_a_Finding" if r_appl_26_000170

detail_r_appl_26_000170 := msg if {
	not r_appl_26_000170
	count(missing_r_appl_26_000170) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-000170", concat(", ", missing_r_appl_26_000170)])
}

detail_r_appl_26_000170 := "APPL-26-000170: check failed — com.apple.MCX timeServer must be an authoritative DoW time server listed in input.site.authorized_time_servers" if {
	not r_appl_26_000170
	count(missing_r_appl_26_000170) == 0
}

finding_r_appl_26_000170 := {
	"vuln_id": "V-277057",
	"stig_id": "APPL-26-000170",
	"severity": "CAT II",
	"rule_title": "The macOS system must be configured to use an authorized time server.",
	"check_type": "machine",
	"status": status_r_appl_26_000170,
	"detail": detail_r_appl_26_000170,
}

default status_r_appl_26_000170 := "Open"

status_r_appl_26_000170 := "Not_a_Finding" if r_appl_26_000170

# APPL-26-000180 | V-277058 | CAT II | machine
missing_r_appl_26_000180 := [concat(".", p) | some p in [["macos", "launchd", "system_loaded"]]; not _collected(p)]

default r_appl_26_000180 := false

r_appl_26_000180 if {
	count(missing_r_appl_26_000180) == 0
	count([l | some l in input.macos.launchd.system_loaded; l == "com.apple.timed"]) == 1
}

default detail_r_appl_26_000180 := ""

detail_r_appl_26_000180 := "APPL-26-000180: Not_a_Finding" if r_appl_26_000180

detail_r_appl_26_000180 := msg if {
	not r_appl_26_000180
	count(missing_r_appl_26_000180) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-000180", concat(", ", missing_r_appl_26_000180)])
}

detail_r_appl_26_000180 := "APPL-26-000180: check failed — com.apple.timed must be loaded in the launchd system domain" if {
	not r_appl_26_000180
	count(missing_r_appl_26_000180) == 0
}

finding_r_appl_26_000180 := {
	"vuln_id": "V-277058",
	"stig_id": "APPL-26-000180",
	"severity": "CAT II",
	"rule_title": "The macOS system must enable the time synchronization daemon.",
	"check_type": "machine",
	"status": status_r_appl_26_000180,
	"detail": detail_r_appl_26_000180,
}

default status_r_appl_26_000180 := "Open"

status_r_appl_26_000180 := "Not_a_Finding" if r_appl_26_000180

# APPL-26-000190 | V-277059 | CAT II | machine
missing_r_appl_26_000190 := [concat(".", p) | some p in [["macos", "sudo_v"]]; not _collected(p)]

default r_appl_26_000190 := false

r_appl_26_000190 if {
	count(missing_r_appl_26_000190) == 0
	_line_count(input.macos.sudo_v, `Log when a command is allowed by sudoers`) == 1
}

default detail_r_appl_26_000190 := ""

detail_r_appl_26_000190 := "APPL-26-000190: Not_a_Finding" if r_appl_26_000190

detail_r_appl_26_000190 := msg if {
	not r_appl_26_000190
	count(missing_r_appl_26_000190) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-000190", concat(", ", missing_r_appl_26_000190)])
}

detail_r_appl_26_000190 := "APPL-26-000190: check failed — sudo -V must report \"Log when a command is allowed by sudoers\"" if {
	not r_appl_26_000190
	count(missing_r_appl_26_000190) == 0
}

finding_r_appl_26_000190 := {
	"vuln_id": "V-277059",
	"stig_id": "APPL-26-000190",
	"severity": "CAT II",
	"rule_title": "The macOS system must configure sudo to log events.",
	"check_type": "machine",
	"status": status_r_appl_26_000190,
	"detail": detail_r_appl_26_000190,
}

default status_r_appl_26_000190 := "Open"

status_r_appl_26_000190 := "Not_a_Finding" if r_appl_26_000190

# APPL-26-001001 | V-277060 | CAT II | machine
missing_r_appl_26_001001 := [concat(".", p) | some p in [["macos", "audit_control", "flags"]]; not _collected(p)]

default r_appl_26_001001 := false

r_appl_26_001001 if {
	count(missing_r_appl_26_001001) == 0
	_aflag_count(`ad`) == 1
}

default detail_r_appl_26_001001 := ""

detail_r_appl_26_001001 := "APPL-26-001001: Not_a_Finding" if r_appl_26_001001

detail_r_appl_26_001001 := msg if {
	not r_appl_26_001001
	count(missing_r_appl_26_001001) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-001001", concat(", ", missing_r_appl_26_001001)])
}

detail_r_appl_26_001001 := "APPL-26-001001: check failed — audit_control flags: exactly one token matching ad (administrative actions)" if {
	not r_appl_26_001001
	count(missing_r_appl_26_001001) == 0
}

finding_r_appl_26_001001 := {
	"vuln_id": "V-277060",
	"stig_id": "APPL-26-001001",
	"severity": "CAT II",
	"rule_title": "The macOS system must be configured to audit all administrative action events.",
	"check_type": "machine",
	"status": status_r_appl_26_001001,
	"detail": detail_r_appl_26_001001,
}

default status_r_appl_26_001001 := "Open"

status_r_appl_26_001001 := "Not_a_Finding" if r_appl_26_001001

# APPL-26-001002 | V-277061 | CAT II | machine
missing_r_appl_26_001002 := [concat(".", p) | some p in [["macos", "audit_control", "flags"]]; not _collected(p)]

default r_appl_26_001002 := false

r_appl_26_001002 if {
	count(missing_r_appl_26_001002) == 0
	_aflag_count(`^lo`) == 1
}

default detail_r_appl_26_001002 := ""

detail_r_appl_26_001002 := "APPL-26-001002: Not_a_Finding" if r_appl_26_001002

detail_r_appl_26_001002 := msg if {
	not r_appl_26_001002
	count(missing_r_appl_26_001002) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-001002", concat(", ", missing_r_appl_26_001002)])
}

detail_r_appl_26_001002 := "APPL-26-001002: check failed — audit_control flags: exactly one token matching ^lo (login and logout)" if {
	not r_appl_26_001002
	count(missing_r_appl_26_001002) == 0
}

finding_r_appl_26_001002 := {
	"vuln_id": "V-277061",
	"stig_id": "APPL-26-001002",
	"severity": "CAT II",
	"rule_title": "The macOS system must be configured to audit all login and logout events.",
	"check_type": "machine",
	"status": status_r_appl_26_001002,
	"detail": detail_r_appl_26_001002,
}

default status_r_appl_26_001002 := "Open"

status_r_appl_26_001002 := "Not_a_Finding" if r_appl_26_001002

# APPL-26-001003 | V-277062 | CAT II | machine
missing_r_appl_26_001003 := [concat(".", p) | some p in [["macos", "launchd", "system_loaded"], ["macos", "audit_control", "exists"], ["macos", "audit_condition"]]; not _collected(p)]

default r_appl_26_001003 := false

r_appl_26_001003 if {
	count(missing_r_appl_26_001003) == 0
	"com.apple.auditd" in input.macos.launchd.system_loaded
	input.macos.audit_control.exists == true
	contains(input.macos.audit_condition, "AUC_AUDITING")
}

default detail_r_appl_26_001003 := ""

detail_r_appl_26_001003 := "APPL-26-001003: Not_a_Finding" if r_appl_26_001003

detail_r_appl_26_001003 := msg if {
	not r_appl_26_001003
	count(missing_r_appl_26_001003) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-001003", concat(", ", missing_r_appl_26_001003)])
}

detail_r_appl_26_001003 := "APPL-26-001003: check failed — com.apple.auditd loaded, /etc/security/audit_control present and audit -c reports AUC_AUDITING" if {
	not r_appl_26_001003
	count(missing_r_appl_26_001003) == 0
}

finding_r_appl_26_001003 := {
	"vuln_id": "V-277062",
	"stig_id": "APPL-26-001003",
	"severity": "CAT II",
	"rule_title": "The macOS system must enable security auditing.",
	"check_type": "machine",
	"status": status_r_appl_26_001003,
	"detail": detail_r_appl_26_001003,
}

default status_r_appl_26_001003 := "Open"

status_r_appl_26_001003 := "Not_a_Finding" if r_appl_26_001003

# APPL-26-001012 | V-277063 | CAT II | machine
missing_r_appl_26_001012 := [concat(".", p) | some p in [["macos", "files", "audit_log_files"], ["collection_status", "audit_log_files"]]; not _collected(p)]

default r_appl_26_001012 := false

_ok_r_appl_26_001012(o) if {
	o.owner_uid == 0
}

r_appl_26_001012 if {
	count(missing_r_appl_26_001012) == 0
	is_array(input.macos.files.audit_log_files)
	_ran("audit_log_files")
	every f in input.macos.files.audit_log_files {
		_ok_r_appl_26_001012(f)
	}
}

default detail_r_appl_26_001012 := ""

detail_r_appl_26_001012 := "APPL-26-001012: Not_a_Finding" if r_appl_26_001012

detail_r_appl_26_001012 := msg if {
	not r_appl_26_001012
	count(missing_r_appl_26_001012) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-001012", concat(", ", missing_r_appl_26_001012)])
}

detail_r_appl_26_001012 := msg if {
	not r_appl_26_001012
	count(missing_r_appl_26_001012) == 0
	bad := [f.path | some f in input.macos.files.audit_log_files; not _ok_r_appl_26_001012(f)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["APPL-26-001012", "every audit log file owned by uid 0 (root)", _names_or_none(bad)])
}

finding_r_appl_26_001012 := {
	"vuln_id": "V-277063",
	"stig_id": "APPL-26-001012",
	"severity": "CAT II",
	"rule_title": "The macOS system must configure audit log files to be owned by root.",
	"check_type": "machine",
	"status": status_r_appl_26_001012,
	"detail": detail_r_appl_26_001012,
}

default status_r_appl_26_001012 := "Open"

status_r_appl_26_001012 := "Not_a_Finding" if r_appl_26_001012

# APPL-26-001013 | V-277064 | CAT II | machine
missing_r_appl_26_001013 := [concat(".", p) | some p in [["macos", "files", "audit_log_dir"]]; not _collected(p)]

default r_appl_26_001013 := false

r_appl_26_001013 if {
	count(missing_r_appl_26_001013) == 0
	input.macos.files.audit_log_dir.owner_uid == 0
}

default detail_r_appl_26_001013 := ""

detail_r_appl_26_001013 := "APPL-26-001013: Not_a_Finding" if r_appl_26_001013

detail_r_appl_26_001013 := msg if {
	not r_appl_26_001013
	count(missing_r_appl_26_001013) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-001013", concat(", ", missing_r_appl_26_001013)])
}

detail_r_appl_26_001013 := "APPL-26-001013: check failed — the audit log folder (audit_control dir:) owned by uid 0" if {
	not r_appl_26_001013
	count(missing_r_appl_26_001013) == 0
}

finding_r_appl_26_001013 := {
	"vuln_id": "V-277064",
	"stig_id": "APPL-26-001013",
	"severity": "CAT II",
	"rule_title": "The macOS system must configure audit log folders to be owned by root.",
	"check_type": "machine",
	"status": status_r_appl_26_001013,
	"detail": detail_r_appl_26_001013,
}

default status_r_appl_26_001013 := "Open"

status_r_appl_26_001013 := "Not_a_Finding" if r_appl_26_001013

# APPL-26-001014 | V-277065 | CAT II | machine
missing_r_appl_26_001014 := [concat(".", p) | some p in [["macos", "files", "audit_log_files"], ["collection_status", "audit_log_files"]]; not _collected(p)]

default r_appl_26_001014 := false

_ok_r_appl_26_001014(o) if {
	o.group_gid == 0
}

r_appl_26_001014 if {
	count(missing_r_appl_26_001014) == 0
	is_array(input.macos.files.audit_log_files)
	_ran("audit_log_files")
	every f in input.macos.files.audit_log_files {
		_ok_r_appl_26_001014(f)
	}
}

default detail_r_appl_26_001014 := ""

detail_r_appl_26_001014 := "APPL-26-001014: Not_a_Finding" if r_appl_26_001014

detail_r_appl_26_001014 := msg if {
	not r_appl_26_001014
	count(missing_r_appl_26_001014) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-001014", concat(", ", missing_r_appl_26_001014)])
}

detail_r_appl_26_001014 := msg if {
	not r_appl_26_001014
	count(missing_r_appl_26_001014) == 0
	bad := [f.path | some f in input.macos.files.audit_log_files; not _ok_r_appl_26_001014(f)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["APPL-26-001014", "every audit log file group gid 0 (wheel)", _names_or_none(bad)])
}

finding_r_appl_26_001014 := {
	"vuln_id": "V-277065",
	"stig_id": "APPL-26-001014",
	"severity": "CAT II",
	"rule_title": "The macOS system must configure the audit log files group to wheel.",
	"check_type": "machine",
	"status": status_r_appl_26_001014,
	"detail": detail_r_appl_26_001014,
}

default status_r_appl_26_001014 := "Open"

status_r_appl_26_001014 := "Not_a_Finding" if r_appl_26_001014

# APPL-26-001015 | V-277066 | CAT II | machine
missing_r_appl_26_001015 := [concat(".", p) | some p in [["macos", "files", "audit_log_dir"]]; not _collected(p)]

default r_appl_26_001015 := false

r_appl_26_001015 if {
	count(missing_r_appl_26_001015) == 0
	input.macos.files.audit_log_dir.group_gid == 0
}

default detail_r_appl_26_001015 := ""

detail_r_appl_26_001015 := "APPL-26-001015: Not_a_Finding" if r_appl_26_001015

detail_r_appl_26_001015 := msg if {
	not r_appl_26_001015
	count(missing_r_appl_26_001015) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-001015", concat(", ", missing_r_appl_26_001015)])
}

detail_r_appl_26_001015 := "APPL-26-001015: check failed — the audit log folder group gid 0 (wheel)" if {
	not r_appl_26_001015
	count(missing_r_appl_26_001015) == 0
}

finding_r_appl_26_001015 := {
	"vuln_id": "V-277066",
	"stig_id": "APPL-26-001015",
	"severity": "CAT II",
	"rule_title": "The macOS system must configure the audit log folders group to wheel.",
	"check_type": "machine",
	"status": status_r_appl_26_001015,
	"detail": detail_r_appl_26_001015,
}

default status_r_appl_26_001015 := "Open"

status_r_appl_26_001015 := "Not_a_Finding" if r_appl_26_001015

# APPL-26-001016 | V-277067 | CAT II | machine
missing_r_appl_26_001016 := [concat(".", p) | some p in [["macos", "files", "audit_log_files"], ["collection_status", "audit_log_files"]]; not _collected(p)]

default r_appl_26_001016 := false

_ok_r_appl_26_001016(o) if {
	contains(o.path, "current")
}

_ok_r_appl_26_001016(o) if {
	_mode(o.mode) == "440"
}

r_appl_26_001016 if {
	count(missing_r_appl_26_001016) == 0
	is_array(input.macos.files.audit_log_files)
	_ran("audit_log_files")
	every f in input.macos.files.audit_log_files {
		_ok_r_appl_26_001016(f)
	}
}

default detail_r_appl_26_001016 := ""

detail_r_appl_26_001016 := "APPL-26-001016: Not_a_Finding" if r_appl_26_001016

detail_r_appl_26_001016 := msg if {
	not r_appl_26_001016
	count(missing_r_appl_26_001016) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-001016", concat(", ", missing_r_appl_26_001016)])
}

detail_r_appl_26_001016 := msg if {
	not r_appl_26_001016
	count(missing_r_appl_26_001016) == 0
	bad := [f.path | some f in input.macos.files.audit_log_files; not _ok_r_appl_26_001016(f)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["APPL-26-001016", "every audit log file other than current is mode 440 exactly (DISA's command accepts only -r--r-----)", _names_or_none(bad)])
}

finding_r_appl_26_001016 := {
	"vuln_id": "V-277067",
	"stig_id": "APPL-26-001016",
	"severity": "CAT II",
	"rule_title": "The macOS system must configure audit log files to mode 440 or less permissive.",
	"check_type": "machine",
	"status": status_r_appl_26_001016,
	"detail": detail_r_appl_26_001016,
}

default status_r_appl_26_001016 := "Open"

status_r_appl_26_001016 := "Not_a_Finding" if r_appl_26_001016

# APPL-26-001017 | V-277068 | CAT II | machine
missing_r_appl_26_001017 := [concat(".", p) | some p in [["macos", "files", "audit_log_dir"]]; not _collected(p)]

default r_appl_26_001017 := false

r_appl_26_001017 if {
	count(missing_r_appl_26_001017) == 0
	_mode_le_700(input.macos.files.audit_log_dir.mode)
}

default detail_r_appl_26_001017 := ""

detail_r_appl_26_001017 := "APPL-26-001017: Not_a_Finding" if r_appl_26_001017

detail_r_appl_26_001017 := msg if {
	not r_appl_26_001017
	count(missing_r_appl_26_001017) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-001017", concat(", ", missing_r_appl_26_001017)])
}

detail_r_appl_26_001017 := "APPL-26-001017: check failed — the audit log folder mode 700 or less permissive" if {
	not r_appl_26_001017
	count(missing_r_appl_26_001017) == 0
}

finding_r_appl_26_001017 := {
	"vuln_id": "V-277068",
	"stig_id": "APPL-26-001017",
	"severity": "CAT II",
	"rule_title": "The macOS system must configure audit log folders to mode 700 or less permissive.",
	"check_type": "machine",
	"status": status_r_appl_26_001017,
	"detail": detail_r_appl_26_001017,
}

default status_r_appl_26_001017 := "Open"

status_r_appl_26_001017 := "Not_a_Finding" if r_appl_26_001017

# APPL-26-001020 | V-277069 | CAT II | machine
missing_r_appl_26_001020 := [concat(".", p) | some p in [["macos", "audit_control", "flags"]]; not _collected(p)]

default r_appl_26_001020 := false

r_appl_26_001020 if {
	count(missing_r_appl_26_001020) == 0
	_aflag_count(`\-fd`) == 1
}

default detail_r_appl_26_001020 := ""

detail_r_appl_26_001020 := "APPL-26-001020: Not_a_Finding" if r_appl_26_001020

detail_r_appl_26_001020 := msg if {
	not r_appl_26_001020
	count(missing_r_appl_26_001020) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-001020", concat(", ", missing_r_appl_26_001020)])
}

detail_r_appl_26_001020 := "APPL-26-001020: check failed — audit_control flags: exactly one token matching \\-fd (failed attribute deletions)" if {
	not r_appl_26_001020
	count(missing_r_appl_26_001020) == 0
}

finding_r_appl_26_001020 := {
	"vuln_id": "V-277069",
	"stig_id": "APPL-26-001020",
	"severity": "CAT II",
	"rule_title": "The macOS system must be configured to audit all deletions of object attributes.",
	"check_type": "machine",
	"status": status_r_appl_26_001020,
	"detail": detail_r_appl_26_001020,
}

default status_r_appl_26_001020 := "Open"

status_r_appl_26_001020 := "Not_a_Finding" if r_appl_26_001020

# APPL-26-001021 | V-277070 | CAT II | machine
missing_r_appl_26_001021 := [concat(".", p) | some p in [["macos", "audit_control", "flags"]]; not _collected(p)]

default r_appl_26_001021 := false

r_appl_26_001021 if {
	count(missing_r_appl_26_001021) == 0
	_aflag_count(`^fm`) == 1
}

default detail_r_appl_26_001021 := ""

detail_r_appl_26_001021 := "APPL-26-001021: Not_a_Finding" if r_appl_26_001021

detail_r_appl_26_001021 := msg if {
	not r_appl_26_001021
	count(missing_r_appl_26_001021) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-001021", concat(", ", missing_r_appl_26_001021)])
}

detail_r_appl_26_001021 := "APPL-26-001021: check failed — audit_control flags: exactly one token matching ^fm (attribute changes)" if {
	not r_appl_26_001021
	count(missing_r_appl_26_001021) == 0
}

finding_r_appl_26_001021 := {
	"vuln_id": "V-277070",
	"stig_id": "APPL-26-001021",
	"severity": "CAT II",
	"rule_title": "The macOS system must be configured to audit all changes of object attributes.",
	"check_type": "machine",
	"status": status_r_appl_26_001021,
	"detail": detail_r_appl_26_001021,
}

default status_r_appl_26_001021 := "Open"

status_r_appl_26_001021 := "Not_a_Finding" if r_appl_26_001021

# APPL-26-001022 | V-277071 | CAT II | machine
missing_r_appl_26_001022 := [concat(".", p) | some p in [["macos", "audit_control", "flags"]]; not _collected(p)]

default r_appl_26_001022 := false

r_appl_26_001022 if {
	count(missing_r_appl_26_001022) == 0
	_aflag_count(`\-fr`) == 1
}

default detail_r_appl_26_001022 := ""

detail_r_appl_26_001022 := "APPL-26-001022: Not_a_Finding" if r_appl_26_001022

detail_r_appl_26_001022 := msg if {
	not r_appl_26_001022
	count(missing_r_appl_26_001022) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-001022", concat(", ", missing_r_appl_26_001022)])
}

detail_r_appl_26_001022 := "APPL-26-001022: check failed — audit_control flags: exactly one token matching \\-fr (failed reads)" if {
	not r_appl_26_001022
	count(missing_r_appl_26_001022) == 0
}

finding_r_appl_26_001022 := {
	"vuln_id": "V-277071",
	"stig_id": "APPL-26-001022",
	"severity": "CAT II",
	"rule_title": "The macOS system must be configured to audit all failed read actions on the system.",
	"check_type": "machine",
	"status": status_r_appl_26_001022,
	"detail": detail_r_appl_26_001022,
}

default status_r_appl_26_001022 := "Open"

status_r_appl_26_001022 := "Not_a_Finding" if r_appl_26_001022

# APPL-26-001023 | V-277072 | CAT II | machine
missing_r_appl_26_001023 := [concat(".", p) | some p in [["macos", "audit_control", "flags"]]; not _collected(p)]

default r_appl_26_001023 := false

r_appl_26_001023 if {
	count(missing_r_appl_26_001023) == 0
	_aflag_count(`\-fw`) == 1
}

default detail_r_appl_26_001023 := ""

detail_r_appl_26_001023 := "APPL-26-001023: Not_a_Finding" if r_appl_26_001023

detail_r_appl_26_001023 := msg if {
	not r_appl_26_001023
	count(missing_r_appl_26_001023) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-001023", concat(", ", missing_r_appl_26_001023)])
}

detail_r_appl_26_001023 := "APPL-26-001023: check failed — audit_control flags: exactly one token matching \\-fw (failed writes)" if {
	not r_appl_26_001023
	count(missing_r_appl_26_001023) == 0
}

finding_r_appl_26_001023 := {
	"vuln_id": "V-277072",
	"stig_id": "APPL-26-001023",
	"severity": "CAT II",
	"rule_title": "The macOS system must be configured to audit all failed write actions on the system.",
	"check_type": "machine",
	"status": status_r_appl_26_001023,
	"detail": detail_r_appl_26_001023,
}

default status_r_appl_26_001023 := "Open"

status_r_appl_26_001023 := "Not_a_Finding" if r_appl_26_001023

# APPL-26-001024 | V-277073 | CAT II | machine
missing_r_appl_26_001024 := [concat(".", p) | some p in [["macos", "audit_control", "flags"]]; not _collected(p)]

default r_appl_26_001024 := false

r_appl_26_001024 if {
	count(missing_r_appl_26_001024) == 0
	_aflag_count(`\-ex`) == 1
}

default detail_r_appl_26_001024 := ""

detail_r_appl_26_001024 := "APPL-26-001024: Not_a_Finding" if r_appl_26_001024

detail_r_appl_26_001024 := msg if {
	not r_appl_26_001024
	count(missing_r_appl_26_001024) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-001024", concat(", ", missing_r_appl_26_001024)])
}

detail_r_appl_26_001024 := "APPL-26-001024: check failed — audit_control flags: exactly one token matching \\-ex (failed program execution)" if {
	not r_appl_26_001024
	count(missing_r_appl_26_001024) == 0
}

finding_r_appl_26_001024 := {
	"vuln_id": "V-277073",
	"stig_id": "APPL-26-001024",
	"severity": "CAT II",
	"rule_title": "The macOS system must be configured to audit all failed program execution on the system.",
	"check_type": "machine",
	"status": status_r_appl_26_001024,
	"detail": detail_r_appl_26_001024,
}

default status_r_appl_26_001024 := "Open"

status_r_appl_26_001024 := "Not_a_Finding" if r_appl_26_001024

# APPL-26-001029 | V-277074 | CAT III | machine
missing_r_appl_26_001029 := [concat(".", p) | some p in [["macos", "audit_control", "expire_after"]]; not _collected(p)]

default r_appl_26_001029 := false

r_appl_26_001029 if {
	count(missing_r_appl_26_001029) == 0
	input.macos.audit_control.expire_after == "7d"
}

default detail_r_appl_26_001029 := ""

detail_r_appl_26_001029 := "APPL-26-001029: Not_a_Finding" if r_appl_26_001029

detail_r_appl_26_001029 := msg if {
	not r_appl_26_001029
	count(missing_r_appl_26_001029) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-001029", concat(", ", missing_r_appl_26_001029)])
}

detail_r_appl_26_001029 := "APPL-26-001029: check failed — audit_control expire-after must be exactly 7d" if {
	not r_appl_26_001029
	count(missing_r_appl_26_001029) == 0
}

finding_r_appl_26_001029 := {
	"vuln_id": "V-277074",
	"stig_id": "APPL-26-001029",
	"severity": "CAT III",
	"rule_title": "The macOS system must configure audit retention to seven days.",
	"check_type": "machine",
	"status": status_r_appl_26_001029,
	"detail": detail_r_appl_26_001029,
}

default status_r_appl_26_001029 := "Open"

status_r_appl_26_001029 := "Not_a_Finding" if r_appl_26_001029

# APPL-26-001030 | V-277075 | CAT II | machine
missing_r_appl_26_001030 := [concat(".", p) | some p in [["macos", "audit_control", "minfree"]]; not _collected(p)]

default r_appl_26_001030 := false

r_appl_26_001030 if {
	count(missing_r_appl_26_001030) == 0
	input.macos.audit_control.minfree == "25"
}

default detail_r_appl_26_001030 := ""

detail_r_appl_26_001030 := "APPL-26-001030: Not_a_Finding" if r_appl_26_001030

detail_r_appl_26_001030 := msg if {
	not r_appl_26_001030
	count(missing_r_appl_26_001030) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-001030", concat(", ", missing_r_appl_26_001030)])
}

detail_r_appl_26_001030 := "APPL-26-001030: check failed — audit_control minfree must be exactly 25" if {
	not r_appl_26_001030
	count(missing_r_appl_26_001030) == 0
}

finding_r_appl_26_001030 := {
	"vuln_id": "V-277075",
	"stig_id": "APPL-26-001030",
	"severity": "CAT II",
	"rule_title": "The macOS system must configure audit capacity warning.",
	"check_type": "machine",
	"status": status_r_appl_26_001030,
	"detail": detail_r_appl_26_001030,
}

default status_r_appl_26_001030 := "Open"

status_r_appl_26_001030 := "Not_a_Finding" if r_appl_26_001030

# APPL-26-001031 | V-277076 | CAT II | machine
missing_r_appl_26_001031 := [concat(".", p) | some p in [["macos", "files_text", "audit_warn_lines"]]; not _collected(p)]

default r_appl_26_001031 := false

r_appl_26_001031 if {
	count(missing_r_appl_26_001031) == 0
	_line_count(input.macos.files_text.audit_warn_lines, `logger -s -p`) == 1
}

default detail_r_appl_26_001031 := ""

detail_r_appl_26_001031 := "APPL-26-001031: Not_a_Finding" if r_appl_26_001031

detail_r_appl_26_001031 := msg if {
	not r_appl_26_001031
	count(missing_r_appl_26_001031) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-001031", concat(", ", missing_r_appl_26_001031)])
}

detail_r_appl_26_001031 := "APPL-26-001031: check failed — /etc/security/audit_warn must contain exactly one line with \"logger -s -p\"" if {
	not r_appl_26_001031
	count(missing_r_appl_26_001031) == 0
}

finding_r_appl_26_001031 := {
	"vuln_id": "V-277076",
	"stig_id": "APPL-26-001031",
	"severity": "CAT II",
	"rule_title": "The macOS system must configure audit failure notification.",
	"check_type": "machine",
	"status": status_r_appl_26_001031,
	"detail": detail_r_appl_26_001031,
}

default status_r_appl_26_001031 := "Open"

status_r_appl_26_001031 := "Not_a_Finding" if r_appl_26_001031

# APPL-26-001044 | V-277077 | CAT II | machine
missing_r_appl_26_001044 := [concat(".", p) | some p in [["macos", "audit_control", "flags"]]; not _collected(p)]

default r_appl_26_001044 := false

r_appl_26_001044 if {
	count(missing_r_appl_26_001044) == 0
	_aflag_count(`aa`) == 1
}

default detail_r_appl_26_001044 := ""

detail_r_appl_26_001044 := "APPL-26-001044: Not_a_Finding" if r_appl_26_001044

detail_r_appl_26_001044 := msg if {
	not r_appl_26_001044
	count(missing_r_appl_26_001044) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-001044", concat(", ", missing_r_appl_26_001044)])
}

detail_r_appl_26_001044 := "APPL-26-001044: check failed — audit_control flags: exactly one token matching aa (authorization and authentication)" if {
	not r_appl_26_001044
	count(missing_r_appl_26_001044) == 0
}

finding_r_appl_26_001044 := {
	"vuln_id": "V-277077",
	"stig_id": "APPL-26-001044",
	"severity": "CAT II",
	"rule_title": "The macOS system must be configured to audit all authorization and authentication events.",
	"check_type": "machine",
	"status": status_r_appl_26_001044,
	"detail": detail_r_appl_26_001044,
}

default status_r_appl_26_001044 := "Open"

status_r_appl_26_001044 := "Not_a_Finding" if r_appl_26_001044

# APPL-26-001060 | V-277078 | CAT II | machine
missing_r_appl_26_001060 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.security.smartcard"]]; not _collected(p)]

default r_appl_26_001060 := false

r_appl_26_001060 if {
	count(missing_r_appl_26_001060) == 0
	input.macos.prefs["com.apple.security.smartcard"].checkCertificateTrust == 2
}

default detail_r_appl_26_001060 := ""

detail_r_appl_26_001060 := "APPL-26-001060: Not_a_Finding" if r_appl_26_001060

detail_r_appl_26_001060 := msg if {
	not r_appl_26_001060
	count(missing_r_appl_26_001060) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-001060", concat(", ", missing_r_appl_26_001060)])
}

detail_r_appl_26_001060 := "APPL-26-001060: check failed — managed preference com.apple.security.smartcard checkCertificateTrust must be 2" if {
	not r_appl_26_001060
	count(missing_r_appl_26_001060) == 0
}

finding_r_appl_26_001060 := {
	"vuln_id": "V-277078",
	"stig_id": "APPL-26-001060",
	"severity": "CAT II",
	"rule_title": "The macOS system must set smart card certificate trust to moderate.",
	"check_type": "machine",
	"status": status_r_appl_26_001060,
	"detail": detail_r_appl_26_001060,
}

default status_r_appl_26_001060 := "Open"

status_r_appl_26_001060 := "Not_a_Finding" if r_appl_26_001060

# APPL-26-001100 | V-277079 | CAT II | machine
missing_r_appl_26_001100 := [concat(".", p) | some p in [["macos", "sshd_g"]]; not _collected(p)]

default r_appl_26_001100 := false

r_appl_26_001100 if {
	count(missing_r_appl_26_001100) == 0
	input.macos.sshd_g.permitrootlogin == "no"
}

default detail_r_appl_26_001100 := ""

detail_r_appl_26_001100 := "APPL-26-001100: Not_a_Finding" if r_appl_26_001100

detail_r_appl_26_001100 := msg if {
	not r_appl_26_001100
	count(missing_r_appl_26_001100) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-001100", concat(", ", missing_r_appl_26_001100)])
}

detail_r_appl_26_001100 := "APPL-26-001100: check failed — sshd -G permitrootlogin must be no" if {
	not r_appl_26_001100
	count(missing_r_appl_26_001100) == 0
}

finding_r_appl_26_001100 := {
	"vuln_id": "V-277079",
	"stig_id": "APPL-26-001100",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable root login for SSH.",
	"check_type": "machine",
	"status": status_r_appl_26_001100,
	"detail": detail_r_appl_26_001100,
}

default status_r_appl_26_001100 := "Open"

status_r_appl_26_001100 := "Not_a_Finding" if r_appl_26_001100

# APPL-26-001110 | V-277080 | CAT II | machine
missing_r_appl_26_001110 := [concat(".", p) | some p in [["macos", "files", "audit_control_file"]]; not _collected(p)]

default r_appl_26_001110 := false

r_appl_26_001110 if {
	count(missing_r_appl_26_001110) == 0
	input.macos.files.audit_control_file.group_gid == 0
}

default detail_r_appl_26_001110 := ""

detail_r_appl_26_001110 := "APPL-26-001110: Not_a_Finding" if r_appl_26_001110

detail_r_appl_26_001110 := msg if {
	not r_appl_26_001110
	count(missing_r_appl_26_001110) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-001110", concat(", ", missing_r_appl_26_001110)])
}

detail_r_appl_26_001110 := "APPL-26-001110: check failed — /etc/security/audit_control group gid 0 (wheel)" if {
	not r_appl_26_001110
	count(missing_r_appl_26_001110) == 0
}

finding_r_appl_26_001110 := {
	"vuln_id": "V-277080",
	"stig_id": "APPL-26-001110",
	"severity": "CAT II",
	"rule_title": "The macOS system must configure audit_control group to wheel.",
	"check_type": "machine",
	"status": status_r_appl_26_001110,
	"detail": detail_r_appl_26_001110,
}

default status_r_appl_26_001110 := "Open"

status_r_appl_26_001110 := "Not_a_Finding" if r_appl_26_001110

# APPL-26-001120 | V-277081 | CAT II | machine
missing_r_appl_26_001120 := [concat(".", p) | some p in [["macos", "files", "audit_control_file"]]; not _collected(p)]

default r_appl_26_001120 := false

r_appl_26_001120 if {
	count(missing_r_appl_26_001120) == 0
	input.macos.files.audit_control_file.owner_uid == 0
}

default detail_r_appl_26_001120 := ""

detail_r_appl_26_001120 := "APPL-26-001120: Not_a_Finding" if r_appl_26_001120

detail_r_appl_26_001120 := msg if {
	not r_appl_26_001120
	count(missing_r_appl_26_001120) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-001120", concat(", ", missing_r_appl_26_001120)])
}

detail_r_appl_26_001120 := "APPL-26-001120: check failed — /etc/security/audit_control owned by uid 0 (root)" if {
	not r_appl_26_001120
	count(missing_r_appl_26_001120) == 0
}

finding_r_appl_26_001120 := {
	"vuln_id": "V-277081",
	"stig_id": "APPL-26-001120",
	"severity": "CAT II",
	"rule_title": "The macOS system must configure audit_control owner to root.",
	"check_type": "machine",
	"status": status_r_appl_26_001120,
	"detail": detail_r_appl_26_001120,
}

default status_r_appl_26_001120 := "Open"

status_r_appl_26_001120 := "Not_a_Finding" if r_appl_26_001120

# APPL-26-001130 | V-277082 | CAT II | machine
missing_r_appl_26_001130 := [concat(".", p) | some p in [["macos", "files", "audit_control_file"]]; not _collected(p)]

default r_appl_26_001130 := false

r_appl_26_001130 if {
	count(missing_r_appl_26_001130) == 0
	_mode(input.macos.files.audit_control_file.mode) in {"440", "400"}
}

default detail_r_appl_26_001130 := ""

detail_r_appl_26_001130 := "APPL-26-001130: Not_a_Finding" if r_appl_26_001130

detail_r_appl_26_001130 := msg if {
	not r_appl_26_001130
	count(missing_r_appl_26_001130) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-001130", concat(", ", missing_r_appl_26_001130)])
}

detail_r_appl_26_001130 := "APPL-26-001130: check failed — /etc/security/audit_control mode 440 or 400 (DISA: -r--[r-]-----)" if {
	not r_appl_26_001130
	count(missing_r_appl_26_001130) == 0
}

finding_r_appl_26_001130 := {
	"vuln_id": "V-277082",
	"stig_id": "APPL-26-001130",
	"severity": "CAT II",
	"rule_title": "The macOS system must configure audit_control owner to mode 440 or less permissive.",
	"check_type": "machine",
	"status": status_r_appl_26_001130,
	"detail": detail_r_appl_26_001130,
}

default status_r_appl_26_001130 := "Open"

status_r_appl_26_001130 := "Not_a_Finding" if r_appl_26_001130

# APPL-26-001140 | V-277083 | CAT II | machine
missing_r_appl_26_001140 := [concat(".", p) | some p in [["macos", "files", "audit_control_file"]]; not _collected(p)]

default r_appl_26_001140 := false

r_appl_26_001140 if {
	count(missing_r_appl_26_001140) == 0
	input.macos.files.audit_control_file.acl == false
}

default detail_r_appl_26_001140 := ""

detail_r_appl_26_001140 := "APPL-26-001140: Not_a_Finding" if r_appl_26_001140

detail_r_appl_26_001140 := msg if {
	not r_appl_26_001140
	count(missing_r_appl_26_001140) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-001140", concat(", ", missing_r_appl_26_001140)])
}

detail_r_appl_26_001140 := "APPL-26-001140: check failed — /etc/security/audit_control carries no ACL" if {
	not r_appl_26_001140
	count(missing_r_appl_26_001140) == 0
}

finding_r_appl_26_001140 := {
	"vuln_id": "V-277083",
	"stig_id": "APPL-26-001140",
	"severity": "CAT II",
	"rule_title": "The macOS system must configure audit_control to not contain access control lists (ACLs).",
	"check_type": "machine",
	"status": status_r_appl_26_001140,
	"detail": detail_r_appl_26_001140,
}

default status_r_appl_26_001140 := "Open"

status_r_appl_26_001140 := "Not_a_Finding" if r_appl_26_001140

# APPL-26-001150 | V-277084 | CAT I | machine
missing_r_appl_26_001150 := [concat(".", p) | some p in [["macos", "sshd_g"]]; not _collected(p)]

default r_appl_26_001150 := false

r_appl_26_001150 if {
	count(missing_r_appl_26_001150) == 0
	input.macos.sshd_g.passwordauthentication == "no"
	input.macos.sshd_g.kbdinteractiveauthentication == "no"
}

default detail_r_appl_26_001150 := ""

detail_r_appl_26_001150 := "APPL-26-001150: Not_a_Finding" if r_appl_26_001150

detail_r_appl_26_001150 := msg if {
	not r_appl_26_001150
	count(missing_r_appl_26_001150) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-001150", concat(", ", missing_r_appl_26_001150)])
}

detail_r_appl_26_001150 := "APPL-26-001150: check failed — sshd -G passwordauthentication no and kbdinteractiveauthentication no" if {
	not r_appl_26_001150
	count(missing_r_appl_26_001150) == 0
}

finding_r_appl_26_001150 := {
	"vuln_id": "V-277084",
	"stig_id": "APPL-26-001150",
	"severity": "CAT I",
	"rule_title": "The macOS system must disable password authentication for SSH.",
	"check_type": "machine",
	"status": status_r_appl_26_001150,
	"detail": detail_r_appl_26_001150,
}

default status_r_appl_26_001150 := "Open"

status_r_appl_26_001150 := "Not_a_Finding" if r_appl_26_001150

# APPL-26-002001 | V-277085 | CAT II | machine
missing_r_appl_26_002001 := [concat(".", p) | some p in [["macos", "launchd", "print_disabled"]]; not _collected(p)]

default r_appl_26_002001 := false

r_appl_26_002001 if {
	count(missing_r_appl_26_002001) == 0
	input.macos.launchd.print_disabled["com.apple.smbd"] == "disabled"
}

default detail_r_appl_26_002001 := ""

detail_r_appl_26_002001 := "APPL-26-002001: Not_a_Finding" if r_appl_26_002001

detail_r_appl_26_002001 := msg if {
	not r_appl_26_002001
	count(missing_r_appl_26_002001) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002001", concat(", ", missing_r_appl_26_002001)])
}

detail_r_appl_26_002001 := "APPL-26-002001: check failed — launchctl print-disabled system must show \"com.apple.smbd\" => disabled" if {
	not r_appl_26_002001
	count(missing_r_appl_26_002001) == 0
}

finding_r_appl_26_002001 := {
	"vuln_id": "V-277085",
	"stig_id": "APPL-26-002001",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable Server Message Block (SMB) sharing.",
	"check_type": "machine",
	"status": status_r_appl_26_002001,
	"detail": detail_r_appl_26_002001,
}

default status_r_appl_26_002001 := "Open"

status_r_appl_26_002001 := "Not_a_Finding" if r_appl_26_002001

# APPL-26-002003 | V-277086 | CAT II | machine
missing_r_appl_26_002003 := [concat(".", p) | some p in [["macos", "nfsd", "service"], ["macos", "nfsd", "running"]]; not _collected(p)]

default r_appl_26_002003 := false

r_appl_26_002003 if {
	count(missing_r_appl_26_002003) == 0
	input.macos.nfsd.service == "disabled"
	input.macos.nfsd.running == false
}

default detail_r_appl_26_002003 := ""

detail_r_appl_26_002003 := "APPL-26-002003: Not_a_Finding" if r_appl_26_002003

detail_r_appl_26_002003 := msg if {
	not r_appl_26_002003
	count(missing_r_appl_26_002003) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002003", concat(", ", missing_r_appl_26_002003)])
}

detail_r_appl_26_002003 := "APPL-26-002003: check failed — nfsd status reports the nfsd service disabled and no nfsd process runs (pgrep)" if {
	not r_appl_26_002003
	count(missing_r_appl_26_002003) == 0
}

finding_r_appl_26_002003 := {
	"vuln_id": "V-277086",
	"stig_id": "APPL-26-002003",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable Network File System (NFS) service.",
	"check_type": "machine",
	"status": status_r_appl_26_002003,
	"detail": detail_r_appl_26_002003,
}

default status_r_appl_26_002003 := "Open"

status_r_appl_26_002003 := "Not_a_Finding" if r_appl_26_002003

# APPL-26-002004 | V-277087 | CAT II | machine
missing_r_appl_26_002004 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.locationd"]]; not _collected(p)]

default r_appl_26_002004 := false

r_appl_26_002004 if {
	count(missing_r_appl_26_002004) == 0
	input.macos.prefs["com.apple.locationd"].LocationServicesEnabled == false
}

default detail_r_appl_26_002004 := ""

detail_r_appl_26_002004 := "APPL-26-002004: Not_a_Finding" if r_appl_26_002004

detail_r_appl_26_002004 := msg if {
	not r_appl_26_002004
	count(missing_r_appl_26_002004) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002004", concat(", ", missing_r_appl_26_002004)])
}

detail_r_appl_26_002004 := "APPL-26-002004: check failed — com.apple.locationd LocationServicesEnabled (read as _locationd) must be false" if {
	not r_appl_26_002004
	count(missing_r_appl_26_002004) == 0
}

finding_r_appl_26_002004 := {
	"vuln_id": "V-277087",
	"stig_id": "APPL-26-002004",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable Location Services.",
	"check_type": "machine",
	"status": status_r_appl_26_002004,
	"detail": detail_r_appl_26_002004,
}

default status_r_appl_26_002004 := "Open"

status_r_appl_26_002004 := "Not_a_Finding" if r_appl_26_002004

# APPL-26-002005 | V-277088 | CAT II | machine
missing_r_appl_26_002005 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.mDNSResponder"]]; not _collected(p)]

default r_appl_26_002005 := false

r_appl_26_002005 if {
	count(missing_r_appl_26_002005) == 0
	input.macos.prefs["com.apple.mDNSResponder"].NoMulticastAdvertisements == true
}

default detail_r_appl_26_002005 := ""

detail_r_appl_26_002005 := "APPL-26-002005: Not_a_Finding" if r_appl_26_002005

detail_r_appl_26_002005 := msg if {
	not r_appl_26_002005
	count(missing_r_appl_26_002005) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002005", concat(", ", missing_r_appl_26_002005)])
}

detail_r_appl_26_002005 := "APPL-26-002005: check failed — managed preference com.apple.mDNSResponder NoMulticastAdvertisements must be true" if {
	not r_appl_26_002005
	count(missing_r_appl_26_002005) == 0
}

finding_r_appl_26_002005 := {
	"vuln_id": "V-277088",
	"stig_id": "APPL-26-002005",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable Bonjour multicast.",
	"check_type": "machine",
	"status": status_r_appl_26_002005,
	"detail": detail_r_appl_26_002005,
}

default status_r_appl_26_002005 := "Open"

status_r_appl_26_002005 := "Not_a_Finding" if r_appl_26_002005

# APPL-26-002006 | V-277089 | CAT II | machine
missing_r_appl_26_002006 := [concat(".", p) | some p in [["macos", "launchd", "print_disabled"], ["macos", "launchd", "system_loaded"]]; not _collected(p)]

default r_appl_26_002006 := false

r_appl_26_002006 if {
	count(missing_r_appl_26_002006) == 0
	_svc_off("com.apple.uucp")
}

default detail_r_appl_26_002006 := ""

detail_r_appl_26_002006 := "APPL-26-002006: Not_a_Finding" if r_appl_26_002006

detail_r_appl_26_002006 := msg if {
	not r_appl_26_002006
	count(missing_r_appl_26_002006) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002006", concat(", ", missing_r_appl_26_002006)])
}

detail_r_appl_26_002006 := "APPL-26-002006: check failed — com.apple.uucp must not be loaded in the system domain nor marked enabled in launchctl print-disabled system" if {
	not r_appl_26_002006
	count(missing_r_appl_26_002006) == 0
}

finding_r_appl_26_002006 := {
	"vuln_id": "V-277089",
	"stig_id": "APPL-26-002006",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable Unix-to-Unix Copy Protocol (UUCP) service.",
	"check_type": "machine",
	"status": status_r_appl_26_002006,
	"detail": detail_r_appl_26_002006,
}

default status_r_appl_26_002006 := "Open"

status_r_appl_26_002006 := "Not_a_Finding" if r_appl_26_002006

# APPL-26-002007 | V-277090 | CAT II | machine
missing_r_appl_26_002007 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.MCX"]]; not _collected(p)]

default r_appl_26_002007 := false

r_appl_26_002007 if {
	count(missing_r_appl_26_002007) == 0
	input.macos.prefs["com.apple.MCX"].forceInternetSharingOff == true
}

default detail_r_appl_26_002007 := ""

detail_r_appl_26_002007 := "APPL-26-002007: Not_a_Finding" if r_appl_26_002007

detail_r_appl_26_002007 := msg if {
	not r_appl_26_002007
	count(missing_r_appl_26_002007) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002007", concat(", ", missing_r_appl_26_002007)])
}

detail_r_appl_26_002007 := "APPL-26-002007: check failed — managed preference com.apple.MCX forceInternetSharingOff must be true" if {
	not r_appl_26_002007
	count(missing_r_appl_26_002007) == 0
}

finding_r_appl_26_002007 := {
	"vuln_id": "V-277090",
	"stig_id": "APPL-26-002007",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable Internet Sharing.",
	"check_type": "machine",
	"status": status_r_appl_26_002007,
	"detail": detail_r_appl_26_002007,
}

default status_r_appl_26_002007 := "Open"

status_r_appl_26_002007 := "Not_a_Finding" if r_appl_26_002007

# APPL-26-002008 | V-277091 | CAT II | machine
missing_r_appl_26_002008 := [concat(".", p) | some p in [["macos", "launchd", "print_disabled"], ["macos", "launchd", "system_loaded"]]; not _collected(p)]

default r_appl_26_002008 := false

r_appl_26_002008 if {
	count(missing_r_appl_26_002008) == 0
	_svc_off("org.apache.httpd")
}

default detail_r_appl_26_002008 := ""

detail_r_appl_26_002008 := "APPL-26-002008: Not_a_Finding" if r_appl_26_002008

detail_r_appl_26_002008 := msg if {
	not r_appl_26_002008
	count(missing_r_appl_26_002008) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002008", concat(", ", missing_r_appl_26_002008)])
}

detail_r_appl_26_002008 := "APPL-26-002008: check failed — org.apache.httpd must not be loaded in the system domain nor marked enabled in launchctl print-disabled system" if {
	not r_appl_26_002008
	count(missing_r_appl_26_002008) == 0
}

finding_r_appl_26_002008 := {
	"vuln_id": "V-277091",
	"stig_id": "APPL-26-002008",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable the built-in web server.",
	"check_type": "machine",
	"status": status_r_appl_26_002008,
	"detail": detail_r_appl_26_002008,
}

default status_r_appl_26_002008 := "Open"

status_r_appl_26_002008 := "Not_a_Finding" if r_appl_26_002008

# APPL-26-002009 | V-277092 | CAT II | machine
missing_r_appl_26_002009 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.applicationaccess"]]; not _collected(p)]

default r_appl_26_002009 := false

r_appl_26_002009 if {
	count(missing_r_appl_26_002009) == 0
	input.macos.prefs["com.apple.applicationaccess"].allowAirDrop == false
}

default detail_r_appl_26_002009 := ""

detail_r_appl_26_002009 := "APPL-26-002009: Not_a_Finding" if r_appl_26_002009

detail_r_appl_26_002009 := msg if {
	not r_appl_26_002009
	count(missing_r_appl_26_002009) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002009", concat(", ", missing_r_appl_26_002009)])
}

detail_r_appl_26_002009 := "APPL-26-002009: check failed — managed preference com.apple.applicationaccess allowAirDrop must be false" if {
	not r_appl_26_002009
	count(missing_r_appl_26_002009) == 0
}

finding_r_appl_26_002009 := {
	"vuln_id": "V-277092",
	"stig_id": "APPL-26-002009",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable AirDrop.",
	"check_type": "machine",
	"status": status_r_appl_26_002009,
	"detail": detail_r_appl_26_002009,
}

default status_r_appl_26_002009 := "Open"

status_r_appl_26_002009 := "Not_a_Finding" if r_appl_26_002009

# APPL-26-002010 | V-277093 | CAT II | machine
missing_r_appl_26_002010 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.applicationaccess.new"]]; not _collected(p)]

default r_appl_26_002010 := false

r_appl_26_002010 if {
	count(missing_r_appl_26_002010) == 0
	input.macos.prefs["com.apple.applicationaccess.new"].familyControlsEnabled == true
	some p in input.macos.prefs["com.apple.applicationaccess.new"].pathBlackList
	p == "/Applications/FaceTime.app"
}

default detail_r_appl_26_002010 := ""

detail_r_appl_26_002010 := "APPL-26-002010: Not_a_Finding" if r_appl_26_002010

detail_r_appl_26_002010 := msg if {
	not r_appl_26_002010
	count(missing_r_appl_26_002010) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002010", concat(", ", missing_r_appl_26_002010)])
}

detail_r_appl_26_002010 := "APPL-26-002010: check failed — com.apple.applicationaccess.new familyControlsEnabled true and pathBlackList contains /Applications/FaceTime.app" if {
	not r_appl_26_002010
	count(missing_r_appl_26_002010) == 0
}

finding_r_appl_26_002010 := {
	"vuln_id": "V-277093",
	"stig_id": "APPL-26-002010",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable FaceTime.app.",
	"check_type": "machine",
	"status": status_r_appl_26_002010,
	"detail": detail_r_appl_26_002010,
}

default status_r_appl_26_002010 := "Open"

status_r_appl_26_002010 := "Not_a_Finding" if r_appl_26_002010

# APPL-26-002012 | V-277094 | CAT II | machine
missing_r_appl_26_002012 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.applicationaccess"]]; not _collected(p)]

default r_appl_26_002012 := false

r_appl_26_002012 if {
	count(missing_r_appl_26_002012) == 0
	input.macos.prefs["com.apple.applicationaccess"].allowCloudCalendar == false
}

default detail_r_appl_26_002012 := ""

detail_r_appl_26_002012 := "APPL-26-002012: Not_a_Finding" if r_appl_26_002012

detail_r_appl_26_002012 := msg if {
	not r_appl_26_002012
	count(missing_r_appl_26_002012) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002012", concat(", ", missing_r_appl_26_002012)])
}

detail_r_appl_26_002012 := "APPL-26-002012: check failed — managed preference com.apple.applicationaccess allowCloudCalendar must be false" if {
	not r_appl_26_002012
	count(missing_r_appl_26_002012) == 0
}

finding_r_appl_26_002012 := {
	"vuln_id": "V-277094",
	"stig_id": "APPL-26-002012",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable the iCloud Calendar services.",
	"check_type": "machine",
	"status": status_r_appl_26_002012,
	"detail": detail_r_appl_26_002012,
}

default status_r_appl_26_002012 := "Open"

status_r_appl_26_002012 := "Not_a_Finding" if r_appl_26_002012

# APPL-26-002013 | V-277095 | CAT II | machine
missing_r_appl_26_002013 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.applicationaccess"]]; not _collected(p)]

default r_appl_26_002013 := false

r_appl_26_002013 if {
	count(missing_r_appl_26_002013) == 0
	input.macos.prefs["com.apple.applicationaccess"].allowCloudReminders == false
}

default detail_r_appl_26_002013 := ""

detail_r_appl_26_002013 := "APPL-26-002013: Not_a_Finding" if r_appl_26_002013

detail_r_appl_26_002013 := msg if {
	not r_appl_26_002013
	count(missing_r_appl_26_002013) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002013", concat(", ", missing_r_appl_26_002013)])
}

detail_r_appl_26_002013 := "APPL-26-002013: check failed — managed preference com.apple.applicationaccess allowCloudReminders must be false" if {
	not r_appl_26_002013
	count(missing_r_appl_26_002013) == 0
}

finding_r_appl_26_002013 := {
	"vuln_id": "V-277095",
	"stig_id": "APPL-26-002013",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable iCloud Reminders.",
	"check_type": "machine",
	"status": status_r_appl_26_002013,
	"detail": detail_r_appl_26_002013,
}

default status_r_appl_26_002013 := "Open"

status_r_appl_26_002013 := "Not_a_Finding" if r_appl_26_002013

# APPL-26-002014 | V-277096 | CAT II | machine
missing_r_appl_26_002014 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.applicationaccess"]]; not _collected(p)]

default r_appl_26_002014 := false

r_appl_26_002014 if {
	count(missing_r_appl_26_002014) == 0
	input.macos.prefs["com.apple.applicationaccess"].allowCloudAddressBook == false
}

default detail_r_appl_26_002014 := ""

detail_r_appl_26_002014 := "APPL-26-002014: Not_a_Finding" if r_appl_26_002014

detail_r_appl_26_002014 := msg if {
	not r_appl_26_002014
	count(missing_r_appl_26_002014) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002014", concat(", ", missing_r_appl_26_002014)])
}

detail_r_appl_26_002014 := "APPL-26-002014: check failed — managed preference com.apple.applicationaccess allowCloudAddressBook must be false" if {
	not r_appl_26_002014
	count(missing_r_appl_26_002014) == 0
}

finding_r_appl_26_002014 := {
	"vuln_id": "V-277096",
	"stig_id": "APPL-26-002014",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable iCloud Address Book.",
	"check_type": "machine",
	"status": status_r_appl_26_002014,
	"detail": detail_r_appl_26_002014,
}

default status_r_appl_26_002014 := "Open"

status_r_appl_26_002014 := "Not_a_Finding" if r_appl_26_002014

# APPL-26-002015 | V-277097 | CAT II | machine
missing_r_appl_26_002015 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.applicationaccess"]]; not _collected(p)]

default r_appl_26_002015 := false

r_appl_26_002015 if {
	count(missing_r_appl_26_002015) == 0
	input.macos.prefs["com.apple.applicationaccess"].allowCloudMail == false
}

default detail_r_appl_26_002015 := ""

detail_r_appl_26_002015 := "APPL-26-002015: Not_a_Finding" if r_appl_26_002015

detail_r_appl_26_002015 := msg if {
	not r_appl_26_002015
	count(missing_r_appl_26_002015) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002015", concat(", ", missing_r_appl_26_002015)])
}

detail_r_appl_26_002015 := "APPL-26-002015: check failed — managed preference com.apple.applicationaccess allowCloudMail must be false" if {
	not r_appl_26_002015
	count(missing_r_appl_26_002015) == 0
}

finding_r_appl_26_002015 := {
	"vuln_id": "V-277097",
	"stig_id": "APPL-26-002015",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable iCloud Mail.",
	"check_type": "machine",
	"status": status_r_appl_26_002015,
	"detail": detail_r_appl_26_002015,
}

default status_r_appl_26_002015 := "Open"

status_r_appl_26_002015 := "Not_a_Finding" if r_appl_26_002015

# APPL-26-002016 | V-277098 | CAT II | machine
missing_r_appl_26_002016 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.applicationaccess"]]; not _collected(p)]

default r_appl_26_002016 := false

r_appl_26_002016 if {
	count(missing_r_appl_26_002016) == 0
	input.macos.prefs["com.apple.applicationaccess"].allowCloudNotes == false
}

default detail_r_appl_26_002016 := ""

detail_r_appl_26_002016 := "APPL-26-002016: Not_a_Finding" if r_appl_26_002016

detail_r_appl_26_002016 := msg if {
	not r_appl_26_002016
	count(missing_r_appl_26_002016) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002016", concat(", ", missing_r_appl_26_002016)])
}

detail_r_appl_26_002016 := "APPL-26-002016: check failed — managed preference com.apple.applicationaccess allowCloudNotes must be false" if {
	not r_appl_26_002016
	count(missing_r_appl_26_002016) == 0
}

finding_r_appl_26_002016 := {
	"vuln_id": "V-277098",
	"stig_id": "APPL-26-002016",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable iCloud Notes.",
	"check_type": "machine",
	"status": status_r_appl_26_002016,
	"detail": detail_r_appl_26_002016,
}

default status_r_appl_26_002016 := "Open"

status_r_appl_26_002016 := "Not_a_Finding" if r_appl_26_002016

# APPL-26-002017 | V-277099 | CAT II | machine+attestation
missing_r_appl_26_002017 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.applicationaccess"], ["macos", "hardware", "camera_present"]]; not _collected(p)]

default r_appl_26_002017 := false

r_appl_26_002017 if {
	count(missing_r_appl_26_002017) == 0
	input.macos.prefs["com.apple.applicationaccess"].allowCamera == false
	input.macos.hardware.camera_present == true
}

r_appl_26_002017 if {
	count(missing_r_appl_26_002017) == 0
	input.attest.camera_disconnected_covered_or_physically_disabled == true
	input.macos.hardware.camera_present == true
}

na_missing_r_appl_26_002017 := [concat(".", p) | some p in [["macos", "hardware", "camera_present"]]; not _collected(p)]

default na_r_appl_26_002017 := false

na_r_appl_26_002017 if {
	count(na_missing_r_appl_26_002017) == 0
	not r_appl_26_002017
	input.macos.hardware.camera_present == false
}

default detail_r_appl_26_002017 := ""

detail_r_appl_26_002017 := "APPL-26-002017: Not_a_Finding" if r_appl_26_002017

detail_r_appl_26_002017 := "APPL-26-002017: Not_Applicable — no camera is installed" if na_r_appl_26_002017

detail_r_appl_26_002017 := msg if {
	not r_appl_26_002017
	not na_r_appl_26_002017
	count(missing_r_appl_26_002017) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002017", concat(", ", missing_r_appl_26_002017)])
}

detail_r_appl_26_002017 := "APPL-26-002017: check failed — the camera is disconnected, covered or physically disabled (input.attest.camera_disconnected_covered_or_physically_disabled), or com.apple.applicationaccess allowCamera is false" if {
	not r_appl_26_002017
	not na_r_appl_26_002017
	count(missing_r_appl_26_002017) == 0
}

finding_r_appl_26_002017 := {
	"vuln_id": "V-277099",
	"stig_id": "APPL-26-002017",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable the camera.",
	"check_type": "machine+attestation",
	"status": status_r_appl_26_002017,
	"detail": detail_r_appl_26_002017,
}

default status_r_appl_26_002017 := "Open"

status_r_appl_26_002017 := "Not_a_Finding" if r_appl_26_002017

status_r_appl_26_002017 := "Not_Applicable" if na_r_appl_26_002017

# APPL-26-002020 | V-277100 | CAT II | machine
missing_r_appl_26_002020 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.applicationaccess"]]; not _collected(p)]

default r_appl_26_002020 := false

r_appl_26_002020 if {
	count(missing_r_appl_26_002020) == 0
	input.macos.prefs["com.apple.applicationaccess"].allowAssistant == false
}

default detail_r_appl_26_002020 := ""

detail_r_appl_26_002020 := "APPL-26-002020: Not_a_Finding" if r_appl_26_002020

detail_r_appl_26_002020 := msg if {
	not r_appl_26_002020
	count(missing_r_appl_26_002020) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002020", concat(", ", missing_r_appl_26_002020)])
}

detail_r_appl_26_002020 := "APPL-26-002020: check failed — managed preference com.apple.applicationaccess allowAssistant must be false" if {
	not r_appl_26_002020
	count(missing_r_appl_26_002020) == 0
}

finding_r_appl_26_002020 := {
	"vuln_id": "V-277100",
	"stig_id": "APPL-26-002020",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable Siri.",
	"check_type": "machine",
	"status": status_r_appl_26_002020,
	"detail": detail_r_appl_26_002020,
}

default status_r_appl_26_002020 := "Open"

status_r_appl_26_002020 := "Not_a_Finding" if r_appl_26_002020

# APPL-26-002021 | V-277101 | CAT II | machine
missing_r_appl_26_002021 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.SubmitDiagInfo"], ["macos", "prefs", "com.apple.applicationaccess"]]; not _collected(p)]

default r_appl_26_002021 := false

r_appl_26_002021 if {
	count(missing_r_appl_26_002021) == 0
	input.macos.prefs["com.apple.SubmitDiagInfo"].AutoSubmit == false
	input.macos.prefs["com.apple.applicationaccess"].allowDiagnosticSubmission == false
}

default detail_r_appl_26_002021 := ""

detail_r_appl_26_002021 := "APPL-26-002021: Not_a_Finding" if r_appl_26_002021

detail_r_appl_26_002021 := msg if {
	not r_appl_26_002021
	count(missing_r_appl_26_002021) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002021", concat(", ", missing_r_appl_26_002021)])
}

detail_r_appl_26_002021 := "APPL-26-002021: check failed — com.apple.SubmitDiagInfo AutoSubmit must be false; com.apple.applicationaccess allowDiagnosticSubmission must be false" if {
	not r_appl_26_002021
	count(missing_r_appl_26_002021) == 0
}

finding_r_appl_26_002021 := {
	"vuln_id": "V-277101",
	"stig_id": "APPL-26-002021",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable sending diagnostic and usage data to Apple.",
	"check_type": "machine",
	"status": status_r_appl_26_002021,
	"detail": detail_r_appl_26_002021,
}

default status_r_appl_26_002021 := "Open"

status_r_appl_26_002021 := "Not_a_Finding" if r_appl_26_002021

# APPL-26-002022 | V-277102 | CAT II | machine
missing_r_appl_26_002022 := [concat(".", p) | some p in [["macos", "launchd", "print_disabled"]]; not _collected(p)]

default r_appl_26_002022 := false

r_appl_26_002022 if {
	count(missing_r_appl_26_002022) == 0
	input.macos.launchd.print_disabled["com.apple.AEServer"] == "disabled"
}

default detail_r_appl_26_002022 := ""

detail_r_appl_26_002022 := "APPL-26-002022: Not_a_Finding" if r_appl_26_002022

detail_r_appl_26_002022 := msg if {
	not r_appl_26_002022
	count(missing_r_appl_26_002022) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002022", concat(", ", missing_r_appl_26_002022)])
}

detail_r_appl_26_002022 := "APPL-26-002022: check failed — launchctl print-disabled system must show \"com.apple.AEServer\" => disabled" if {
	not r_appl_26_002022
	count(missing_r_appl_26_002022) == 0
}

finding_r_appl_26_002022 := {
	"vuln_id": "V-277102",
	"stig_id": "APPL-26-002022",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable Remote Apple Events.",
	"check_type": "machine",
	"status": status_r_appl_26_002022,
	"detail": detail_r_appl_26_002022,
}

default status_r_appl_26_002022 := "Open"

status_r_appl_26_002022 := "Not_a_Finding" if r_appl_26_002022

# APPL-26-002023 | V-277103 | CAT II | machine
missing_r_appl_26_002023 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.Accessibility"]]; not _collected(p)]

default r_appl_26_002023 := false

r_appl_26_002023 if {
	count(missing_r_appl_26_002023) == 0
	input.macos.prefs["com.apple.Accessibility"].AXSAudioDonationSiriImprovementEnabled == false
}

default detail_r_appl_26_002023 := ""

detail_r_appl_26_002023 := "APPL-26-002023: Not_a_Finding" if r_appl_26_002023

detail_r_appl_26_002023 := msg if {
	not r_appl_26_002023
	count(missing_r_appl_26_002023) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002023", concat(", ", missing_r_appl_26_002023)])
}

detail_r_appl_26_002023 := "APPL-26-002023: check failed — managed preference com.apple.Accessibility AXSAudioDonationSiriImprovementEnabled must be false" if {
	not r_appl_26_002023
	count(missing_r_appl_26_002023) == 0
}

finding_r_appl_26_002023 := {
	"vuln_id": "V-277103",
	"stig_id": "APPL-26-002023",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable sending audio recordings and transcripts to Apple.",
	"check_type": "machine",
	"status": status_r_appl_26_002023,
	"detail": detail_r_appl_26_002023,
}

default status_r_appl_26_002023 := "Open"

status_r_appl_26_002023 := "Not_a_Finding" if r_appl_26_002023

# APPL-26-002024 | V-277104 | CAT II | machine
missing_r_appl_26_002024 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.assistant.support"]]; not _collected(p)]

default r_appl_26_002024 := false

r_appl_26_002024 if {
	count(missing_r_appl_26_002024) == 0
	input.macos.prefs["com.apple.assistant.support"]["Search Queries Data Sharing Status"] == 2
}

default detail_r_appl_26_002024 := ""

detail_r_appl_26_002024 := "APPL-26-002024: Not_a_Finding" if r_appl_26_002024

detail_r_appl_26_002024 := msg if {
	not r_appl_26_002024
	count(missing_r_appl_26_002024) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002024", concat(", ", missing_r_appl_26_002024)])
}

detail_r_appl_26_002024 := "APPL-26-002024: check failed — managed preference com.apple.assistant.support Search Queries Data Sharing Status must be 2" if {
	not r_appl_26_002024
	count(missing_r_appl_26_002024) == 0
}

finding_r_appl_26_002024 := {
	"vuln_id": "V-277104",
	"stig_id": "APPL-26-002024",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable sending search data from Spotlight to Apple.",
	"check_type": "machine",
	"status": status_r_appl_26_002024,
	"detail": detail_r_appl_26_002024,
}

default status_r_appl_26_002024 := "Open"

status_r_appl_26_002024 := "Not_a_Finding" if r_appl_26_002024

# APPL-26-002035 | V-277105 | CAT II | machine
missing_r_appl_26_002035 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.SetupAssistant.managed"]]; not _collected(p)]

default r_appl_26_002035 := false

r_appl_26_002035 if {
	count(missing_r_appl_26_002035) == 0
	some x in input.macos.prefs["com.apple.SetupAssistant.managed"].SkipSetupItems
	x == "AppleID"
}

default detail_r_appl_26_002035 := ""

detail_r_appl_26_002035 := "APPL-26-002035: Not_a_Finding" if r_appl_26_002035

detail_r_appl_26_002035 := msg if {
	not r_appl_26_002035
	count(missing_r_appl_26_002035) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002035", concat(", ", missing_r_appl_26_002035)])
}

detail_r_appl_26_002035 := "APPL-26-002035: check failed — com.apple.SetupAssistant.managed SkipSetupItems must contain \"AppleID\"" if {
	not r_appl_26_002035
	count(missing_r_appl_26_002035) == 0
}

finding_r_appl_26_002035 := {
	"vuln_id": "V-277105",
	"stig_id": "APPL-26-002035",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable Apple ID setup during Setup Assistant.",
	"check_type": "machine",
	"status": status_r_appl_26_002035,
	"detail": detail_r_appl_26_002035,
}

default status_r_appl_26_002035 := "Open"

status_r_appl_26_002035 := "Not_a_Finding" if r_appl_26_002035

# APPL-26-002036 | V-277106 | CAT II | machine
missing_r_appl_26_002036 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.SetupAssistant.managed"]]; not _collected(p)]

default r_appl_26_002036 := false

r_appl_26_002036 if {
	count(missing_r_appl_26_002036) == 0
	some x in input.macos.prefs["com.apple.SetupAssistant.managed"].SkipSetupItems
	x == "Privacy"
}

default detail_r_appl_26_002036 := ""

detail_r_appl_26_002036 := "APPL-26-002036: Not_a_Finding" if r_appl_26_002036

detail_r_appl_26_002036 := msg if {
	not r_appl_26_002036
	count(missing_r_appl_26_002036) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002036", concat(", ", missing_r_appl_26_002036)])
}

detail_r_appl_26_002036 := "APPL-26-002036: check failed — com.apple.SetupAssistant.managed SkipSetupItems must contain \"Privacy\"" if {
	not r_appl_26_002036
	count(missing_r_appl_26_002036) == 0
}

finding_r_appl_26_002036 := {
	"vuln_id": "V-277106",
	"stig_id": "APPL-26-002036",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable Privacy Setup services during Setup Assistant.",
	"check_type": "machine",
	"status": status_r_appl_26_002036,
	"detail": detail_r_appl_26_002036,
}

default status_r_appl_26_002036 := "Open"

status_r_appl_26_002036 := "Not_a_Finding" if r_appl_26_002036

# APPL-26-002037 | V-277107 | CAT II | machine
missing_r_appl_26_002037 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.SetupAssistant.managed"]]; not _collected(p)]

default r_appl_26_002037 := false

r_appl_26_002037 if {
	count(missing_r_appl_26_002037) == 0
	some x in input.macos.prefs["com.apple.SetupAssistant.managed"].SkipSetupItems
	x == "iCloudStorage"
}

r_appl_26_002037 if {
	count(missing_r_appl_26_002037) == 0
	some x in input.macos.prefs["com.apple.SetupAssistant.managed"].skipSetupItems
	x == "iCloudStorage"
}

default detail_r_appl_26_002037 := ""

detail_r_appl_26_002037 := "APPL-26-002037: Not_a_Finding" if r_appl_26_002037

detail_r_appl_26_002037 := msg if {
	not r_appl_26_002037
	count(missing_r_appl_26_002037) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002037", concat(", ", missing_r_appl_26_002037)])
}

detail_r_appl_26_002037 := "APPL-26-002037: check failed — com.apple.SetupAssistant.managed SkipSetupItems must contain \"iCloudStorage\" (DISA's command reads the key as skipSetupItems; either spelling is accepted)" if {
	not r_appl_26_002037
	count(missing_r_appl_26_002037) == 0
}

finding_r_appl_26_002037 := {
	"vuln_id": "V-277107",
	"stig_id": "APPL-26-002037",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable iCloud storage setup during Setup Assistant.",
	"check_type": "machine",
	"status": status_r_appl_26_002037,
	"detail": detail_r_appl_26_002037,
}

default status_r_appl_26_002037 := "Open"

status_r_appl_26_002037 := "Not_a_Finding" if r_appl_26_002037

# APPL-26-002038 | V-277108 | CAT I | machine
missing_r_appl_26_002038 := [concat(".", p) | some p in [["macos", "launchd", "print_disabled"], ["macos", "launchd", "system_loaded"]]; not _collected(p)]

default r_appl_26_002038 := false

r_appl_26_002038 if {
	count(missing_r_appl_26_002038) == 0
	_svc_off("com.apple.tftpd")
}

default detail_r_appl_26_002038 := ""

detail_r_appl_26_002038 := "APPL-26-002038: Not_a_Finding" if r_appl_26_002038

detail_r_appl_26_002038 := msg if {
	not r_appl_26_002038
	count(missing_r_appl_26_002038) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002038", concat(", ", missing_r_appl_26_002038)])
}

detail_r_appl_26_002038 := "APPL-26-002038: check failed — com.apple.tftpd must not be loaded in the system domain nor marked enabled in launchctl print-disabled system" if {
	not r_appl_26_002038
	count(missing_r_appl_26_002038) == 0
}

finding_r_appl_26_002038 := {
	"vuln_id": "V-277108",
	"stig_id": "APPL-26-002038",
	"severity": "CAT I",
	"rule_title": "The macOS system must disable Trivial File Transfer Protocol (TFTP) service.",
	"check_type": "machine",
	"status": status_r_appl_26_002038,
	"detail": detail_r_appl_26_002038,
}

default status_r_appl_26_002038 := "Open"

status_r_appl_26_002038 := "Not_a_Finding" if r_appl_26_002038

# APPL-26-002039 | V-277109 | CAT II | machine
missing_r_appl_26_002039 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.SetupAssistant.managed"]]; not _collected(p)]

default r_appl_26_002039 := false

r_appl_26_002039 if {
	count(missing_r_appl_26_002039) == 0
	some x in input.macos.prefs["com.apple.SetupAssistant.managed"].SkipSetupItems
	x == "Siri"
}

default detail_r_appl_26_002039 := ""

detail_r_appl_26_002039 := "APPL-26-002039: Not_a_Finding" if r_appl_26_002039

detail_r_appl_26_002039 := msg if {
	not r_appl_26_002039
	count(missing_r_appl_26_002039) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002039", concat(", ", missing_r_appl_26_002039)])
}

detail_r_appl_26_002039 := "APPL-26-002039: check failed — com.apple.SetupAssistant.managed SkipSetupItems must contain \"Siri\"" if {
	not r_appl_26_002039
	count(missing_r_appl_26_002039) == 0
}

finding_r_appl_26_002039 := {
	"vuln_id": "V-277109",
	"stig_id": "APPL-26-002039",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable Siri Setup during Setup Assistant.",
	"check_type": "machine",
	"status": status_r_appl_26_002039,
	"detail": detail_r_appl_26_002039,
}

default status_r_appl_26_002039 := "Open"

status_r_appl_26_002039 := "Not_a_Finding" if r_appl_26_002039

# APPL-26-002040 | V-277110 | CAT II | machine
missing_r_appl_26_002040 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.applicationaccess"]]; not _collected(p)]

default r_appl_26_002040 := false

r_appl_26_002040 if {
	count(missing_r_appl_26_002040) == 0
	input.macos.prefs["com.apple.applicationaccess"].allowCloudKeychainSync == false
}

default detail_r_appl_26_002040 := ""

detail_r_appl_26_002040 := "APPL-26-002040: Not_a_Finding" if r_appl_26_002040

detail_r_appl_26_002040 := msg if {
	not r_appl_26_002040
	count(missing_r_appl_26_002040) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002040", concat(", ", missing_r_appl_26_002040)])
}

detail_r_appl_26_002040 := "APPL-26-002040: check failed — managed preference com.apple.applicationaccess allowCloudKeychainSync must be false" if {
	not r_appl_26_002040
	count(missing_r_appl_26_002040) == 0
}

finding_r_appl_26_002040 := {
	"vuln_id": "V-277110",
	"stig_id": "APPL-26-002040",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable iCloud Keychain Sync.",
	"check_type": "machine",
	"status": status_r_appl_26_002040,
	"detail": detail_r_appl_26_002040,
}

default status_r_appl_26_002040 := "Open"

status_r_appl_26_002040 := "Not_a_Finding" if r_appl_26_002040

# APPL-26-002041 | V-277111 | CAT II | machine
missing_r_appl_26_002041 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.applicationaccess"]]; not _collected(p)]

default r_appl_26_002041 := false

r_appl_26_002041 if {
	count(missing_r_appl_26_002041) == 0
	input.macos.prefs["com.apple.applicationaccess"].allowCloudDocumentSync == false
}

default detail_r_appl_26_002041 := ""

detail_r_appl_26_002041 := "APPL-26-002041: Not_a_Finding" if r_appl_26_002041

detail_r_appl_26_002041 := msg if {
	not r_appl_26_002041
	count(missing_r_appl_26_002041) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002041", concat(", ", missing_r_appl_26_002041)])
}

detail_r_appl_26_002041 := "APPL-26-002041: check failed — managed preference com.apple.applicationaccess allowCloudDocumentSync must be false" if {
	not r_appl_26_002041
	count(missing_r_appl_26_002041) == 0
}

finding_r_appl_26_002041 := {
	"vuln_id": "V-277111",
	"stig_id": "APPL-26-002041",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable iCloud Document Sync.",
	"check_type": "machine",
	"status": status_r_appl_26_002041,
	"detail": detail_r_appl_26_002041,
}

default status_r_appl_26_002041 := "Open"

status_r_appl_26_002041 := "Not_a_Finding" if r_appl_26_002041

# APPL-26-002042 | V-277112 | CAT II | machine
missing_r_appl_26_002042 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.applicationaccess"]]; not _collected(p)]

default r_appl_26_002042 := false

r_appl_26_002042 if {
	count(missing_r_appl_26_002042) == 0
	input.macos.prefs["com.apple.applicationaccess"].allowCloudBookmarks == false
}

default detail_r_appl_26_002042 := ""

detail_r_appl_26_002042 := "APPL-26-002042: Not_a_Finding" if r_appl_26_002042

detail_r_appl_26_002042 := msg if {
	not r_appl_26_002042
	count(missing_r_appl_26_002042) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002042", concat(", ", missing_r_appl_26_002042)])
}

detail_r_appl_26_002042 := "APPL-26-002042: check failed — managed preference com.apple.applicationaccess allowCloudBookmarks must be false" if {
	not r_appl_26_002042
	count(missing_r_appl_26_002042) == 0
}

finding_r_appl_26_002042 := {
	"vuln_id": "V-277112",
	"stig_id": "APPL-26-002042",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable iCloud Bookmarks.",
	"check_type": "machine",
	"status": status_r_appl_26_002042,
	"detail": detail_r_appl_26_002042,
}

default status_r_appl_26_002042 := "Open"

status_r_appl_26_002042 := "Not_a_Finding" if r_appl_26_002042

# APPL-26-002043 | V-277113 | CAT II | machine
missing_r_appl_26_002043 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.applicationaccess"]]; not _collected(p)]

default r_appl_26_002043 := false

r_appl_26_002043 if {
	count(missing_r_appl_26_002043) == 0
	input.macos.prefs["com.apple.applicationaccess"].allowCloudPhotoLibrary == false
}

default detail_r_appl_26_002043 := ""

detail_r_appl_26_002043 := "APPL-26-002043: Not_a_Finding" if r_appl_26_002043

detail_r_appl_26_002043 := msg if {
	not r_appl_26_002043
	count(missing_r_appl_26_002043) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002043", concat(", ", missing_r_appl_26_002043)])
}

detail_r_appl_26_002043 := "APPL-26-002043: check failed — managed preference com.apple.applicationaccess allowCloudPhotoLibrary must be false" if {
	not r_appl_26_002043
	count(missing_r_appl_26_002043) == 0
}

finding_r_appl_26_002043 := {
	"vuln_id": "V-277113",
	"stig_id": "APPL-26-002043",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable iCloud Photo Library.",
	"check_type": "machine",
	"status": status_r_appl_26_002043,
	"detail": detail_r_appl_26_002043,
}

default status_r_appl_26_002043 := "Open"

status_r_appl_26_002043 := "Not_a_Finding" if r_appl_26_002043

# APPL-26-002050 | V-277114 | CAT II | machine
missing_r_appl_26_002050 := [concat(".", p) | some p in [["macos", "launchd", "print_disabled"], ["macos", "launchd", "system_loaded"]]; not _collected(p)]

default r_appl_26_002050 := false

r_appl_26_002050 if {
	count(missing_r_appl_26_002050) == 0
	_svc_off("com.apple.screensharing")
}

default detail_r_appl_26_002050 := ""

detail_r_appl_26_002050 := "APPL-26-002050: Not_a_Finding" if r_appl_26_002050

detail_r_appl_26_002050 := msg if {
	not r_appl_26_002050
	count(missing_r_appl_26_002050) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002050", concat(", ", missing_r_appl_26_002050)])
}

detail_r_appl_26_002050 := "APPL-26-002050: check failed — com.apple.screensharing must not be loaded in the system domain nor marked enabled in launchctl print-disabled system" if {
	not r_appl_26_002050
	count(missing_r_appl_26_002050) == 0
}

finding_r_appl_26_002050 := {
	"vuln_id": "V-277114",
	"stig_id": "APPL-26-002050",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable Screen Sharing and Apple Remote Desktop.",
	"check_type": "machine",
	"status": status_r_appl_26_002050,
	"detail": detail_r_appl_26_002050,
}

default status_r_appl_26_002050 := "Open"

status_r_appl_26_002050 := "Not_a_Finding" if r_appl_26_002050

# APPL-26-002052 | V-277115 | CAT II | machine
missing_r_appl_26_002052 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.systempreferences"]]; not _collected(p)]

default r_appl_26_002052 := false

r_appl_26_002052 if {
	count(missing_r_appl_26_002052) == 0
	is_array(input.macos.prefs["com.apple.systempreferences"].DisabledSystemSettings)
	count([x | some x in input.macos.prefs["com.apple.systempreferences"].DisabledSystemSettings; contains(x, "com.apple.WalletSettingsExtension")]) == 1
}

default detail_r_appl_26_002052 := ""

detail_r_appl_26_002052 := "APPL-26-002052: Not_a_Finding" if r_appl_26_002052

detail_r_appl_26_002052 := msg if {
	not r_appl_26_002052
	count(missing_r_appl_26_002052) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002052", concat(", ", missing_r_appl_26_002052)])
}

detail_r_appl_26_002052 := "APPL-26-002052: check failed — the DisabledSystemSettings payload (com.apple.systempreferences) must list com.apple.WalletSettingsExtension exactly once" if {
	not r_appl_26_002052
	count(missing_r_appl_26_002052) == 0
}

finding_r_appl_26_002052 := {
	"vuln_id": "V-277115",
	"stig_id": "APPL-26-002052",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable the System Settings pane for Wallet and Apple Pay.",
	"check_type": "machine",
	"status": status_r_appl_26_002052,
	"detail": detail_r_appl_26_002052,
}

default status_r_appl_26_002052 := "Open"

status_r_appl_26_002052 := "Not_a_Finding" if r_appl_26_002052

# APPL-26-002053 | V-277116 | CAT II | machine
missing_r_appl_26_002053 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.systempreferences"]]; not _collected(p)]

default r_appl_26_002053 := false

r_appl_26_002053 if {
	count(missing_r_appl_26_002053) == 0
	is_array(input.macos.prefs["com.apple.systempreferences"].DisabledSystemSettings)
	count([x | some x in input.macos.prefs["com.apple.systempreferences"].DisabledSystemSettings; contains(x, "com.apple.Siri-Settings.extension")]) == 1
}

default detail_r_appl_26_002053 := ""

detail_r_appl_26_002053 := "APPL-26-002053: Not_a_Finding" if r_appl_26_002053

detail_r_appl_26_002053 := msg if {
	not r_appl_26_002053
	count(missing_r_appl_26_002053) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002053", concat(", ", missing_r_appl_26_002053)])
}

detail_r_appl_26_002053 := "APPL-26-002053: check failed — the DisabledSystemSettings payload (com.apple.systempreferences) must list com.apple.Siri-Settings.extension exactly once" if {
	not r_appl_26_002053
	count(missing_r_appl_26_002053) == 0
}

finding_r_appl_26_002053 := {
	"vuln_id": "V-277116",
	"stig_id": "APPL-26-002053",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable the system settings pane for Siri.",
	"check_type": "machine",
	"status": status_r_appl_26_002053,
	"detail": detail_r_appl_26_002053,
}

default status_r_appl_26_002053 := "Open"

status_r_appl_26_002053 := "Not_a_Finding" if r_appl_26_002053

# APPL-26-002060 | V-277117 | CAT I | machine
missing_r_appl_26_002060 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.systempolicy.control"]]; not _collected(p)]

default r_appl_26_002060 := false

r_appl_26_002060 if {
	count(missing_r_appl_26_002060) == 0
	input.macos.prefs["com.apple.systempolicy.control"].AllowIdentifiedDevelopers == true
	input.macos.prefs["com.apple.systempolicy.control"].EnableAssessment == true
}

default detail_r_appl_26_002060 := ""

detail_r_appl_26_002060 := "APPL-26-002060: Not_a_Finding" if r_appl_26_002060

detail_r_appl_26_002060 := msg if {
	not r_appl_26_002060
	count(missing_r_appl_26_002060) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002060", concat(", ", missing_r_appl_26_002060)])
}

detail_r_appl_26_002060 := "APPL-26-002060: check failed — com.apple.systempolicy.control AllowIdentifiedDevelopers must be true; com.apple.systempolicy.control EnableAssessment must be true" if {
	not r_appl_26_002060
	count(missing_r_appl_26_002060) == 0
}

finding_r_appl_26_002060 := {
	"vuln_id": "V-277117",
	"stig_id": "APPL-26-002060",
	"severity": "CAT I",
	"rule_title": "The macOS system must apply gatekeeper settings to block applications from unidentified developers.",
	"check_type": "machine",
	"status": status_r_appl_26_002060,
	"detail": detail_r_appl_26_002060,
}

default status_r_appl_26_002060 := "Open"

status_r_appl_26_002060 := "Not_a_Finding" if r_appl_26_002060

# APPL-26-002062 | V-277118 | CAT I | machine
missing_r_appl_26_002062 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.MCXBluetooth"]]; not _collected(p)]

default r_appl_26_002062 := false

r_appl_26_002062 if {
	count(missing_r_appl_26_002062) == 0
	input.macos.prefs["com.apple.MCXBluetooth"].DisableBluetooth == true
}

default detail_r_appl_26_002062 := ""

detail_r_appl_26_002062 := "APPL-26-002062: Not_a_Finding" if r_appl_26_002062

detail_r_appl_26_002062 := msg if {
	not r_appl_26_002062
	count(missing_r_appl_26_002062) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002062", concat(", ", missing_r_appl_26_002062)])
}

detail_r_appl_26_002062 := "APPL-26-002062: check failed — managed preference com.apple.MCXBluetooth DisableBluetooth must be true" if {
	not r_appl_26_002062
	count(missing_r_appl_26_002062) == 0
}

finding_r_appl_26_002062 := {
	"vuln_id": "V-277118",
	"stig_id": "APPL-26-002062",
	"severity": "CAT I",
	"rule_title": "The macOS system must disable Bluetooth when no approved device is connected.",
	"check_type": "machine",
	"status": status_r_appl_26_002062,
	"detail": detail_r_appl_26_002062,
}

default status_r_appl_26_002062 := "Open"

status_r_appl_26_002062 := "Not_a_Finding" if r_appl_26_002062

# APPL-26-002063 | V-277119 | CAT II | machine
missing_r_appl_26_002063 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.MCX"]]; not _collected(p)]

default r_appl_26_002063 := false

r_appl_26_002063 if {
	count(missing_r_appl_26_002063) == 0
	input.macos.prefs["com.apple.MCX"].DisableGuestAccount == true
	input.macos.prefs["com.apple.MCX"].EnableGuestAccount == false
}

default detail_r_appl_26_002063 := ""

detail_r_appl_26_002063 := "APPL-26-002063: Not_a_Finding" if r_appl_26_002063

detail_r_appl_26_002063 := msg if {
	not r_appl_26_002063
	count(missing_r_appl_26_002063) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002063", concat(", ", missing_r_appl_26_002063)])
}

detail_r_appl_26_002063 := "APPL-26-002063: check failed — com.apple.MCX DisableGuestAccount must be true; com.apple.MCX EnableGuestAccount must be false" if {
	not r_appl_26_002063
	count(missing_r_appl_26_002063) == 0
}

finding_r_appl_26_002063 := {
	"vuln_id": "V-277119",
	"stig_id": "APPL-26-002063",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable the guest account.",
	"check_type": "machine",
	"status": status_r_appl_26_002063,
	"detail": detail_r_appl_26_002063,
}

default status_r_appl_26_002063 := "Open"

status_r_appl_26_002063 := "Not_a_Finding" if r_appl_26_002063

# APPL-26-002064 | V-277120 | CAT I | machine
missing_r_appl_26_002064 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.systempolicy.control"]]; not _collected(p)]

default r_appl_26_002064 := false

r_appl_26_002064 if {
	count(missing_r_appl_26_002064) == 0
	input.macos.prefs["com.apple.systempolicy.control"].EnableAssessment == true
}

default detail_r_appl_26_002064 := ""

detail_r_appl_26_002064 := "APPL-26-002064: Not_a_Finding" if r_appl_26_002064

detail_r_appl_26_002064 := msg if {
	not r_appl_26_002064
	count(missing_r_appl_26_002064) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002064", concat(", ", missing_r_appl_26_002064)])
}

detail_r_appl_26_002064 := "APPL-26-002064: check failed — managed preference com.apple.systempolicy.control EnableAssessment must be true" if {
	not r_appl_26_002064
	count(missing_r_appl_26_002064) == 0
}

finding_r_appl_26_002064 := {
	"vuln_id": "V-277120",
	"stig_id": "APPL-26-002064",
	"severity": "CAT I",
	"rule_title": "The macOS system must enable gatekeeper.",
	"check_type": "machine",
	"status": status_r_appl_26_002064,
	"detail": detail_r_appl_26_002064,
}

default status_r_appl_26_002064 := "Open"

status_r_appl_26_002064 := "Not_a_Finding" if r_appl_26_002064

# APPL-26-002066 | V-277121 | CAT I | machine
missing_r_appl_26_002066 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.loginwindow"]]; not _collected(p)]

default r_appl_26_002066 := false

r_appl_26_002066 if {
	count(missing_r_appl_26_002066) == 0
	input.macos.prefs["com.apple.loginwindow"]["com.apple.login.mcx.DisableAutoLoginClient"] == true
}

default detail_r_appl_26_002066 := ""

detail_r_appl_26_002066 := "APPL-26-002066: Not_a_Finding" if r_appl_26_002066

detail_r_appl_26_002066 := msg if {
	not r_appl_26_002066
	count(missing_r_appl_26_002066) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002066", concat(", ", missing_r_appl_26_002066)])
}

detail_r_appl_26_002066 := "APPL-26-002066: check failed — managed preference com.apple.loginwindow com.apple.login.mcx.DisableAutoLoginClient must be true" if {
	not r_appl_26_002066
	count(missing_r_appl_26_002066) == 0
}

finding_r_appl_26_002066 := {
	"vuln_id": "V-277121",
	"stig_id": "APPL-26-002066",
	"severity": "CAT I",
	"rule_title": "The macOS system must disable unattended or automatic login to the system.",
	"check_type": "machine",
	"status": status_r_appl_26_002066,
	"detail": detail_r_appl_26_002066,
}

default status_r_appl_26_002066 := "Open"

status_r_appl_26_002066 := "Not_a_Finding" if r_appl_26_002066

# APPL-26-002068 | V-277122 | CAT II | machine
missing_r_appl_26_002068 := [concat(".", p) | some p in [["macos", "files", "home_dirs"], ["collection_status", "home_dirs"]]; not _collected(p)]

default r_appl_26_002068 := false

_ok_r_appl_26_002068(o) if {
	contains(o.path, "Shared")
}

_ok_r_appl_26_002068(o) if {
	contains(o.path, "Guest")
}

_ok_r_appl_26_002068(o) if {
	_mode(o.mode) in {"700", "711"}
}

r_appl_26_002068 if {
	count(missing_r_appl_26_002068) == 0
	is_array(input.macos.files.home_dirs)
	_ran("home_dirs")
	every f in input.macos.files.home_dirs {
		_ok_r_appl_26_002068(f)
	}
}

default detail_r_appl_26_002068 := ""

detail_r_appl_26_002068 := "APPL-26-002068: Not_a_Finding" if r_appl_26_002068

detail_r_appl_26_002068 := msg if {
	not r_appl_26_002068
	count(missing_r_appl_26_002068) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002068", concat(", ", missing_r_appl_26_002068)])
}

detail_r_appl_26_002068 := msg if {
	not r_appl_26_002068
	count(missing_r_appl_26_002068) == 0
	bad := [f.path | some f in input.macos.files.home_dirs; not _ok_r_appl_26_002068(f)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["APPL-26-002068", "every directory directly under /System/Volumes/Data/Users other than Shared and Guest has mode exactly 700 or 711", _names_or_none(bad)])
}

finding_r_appl_26_002068 := {
	"vuln_id": "V-277122",
	"stig_id": "APPL-26-002068",
	"severity": "CAT II",
	"rule_title": "The macOS system must secure users' home folders.",
	"check_type": "machine",
	"status": status_r_appl_26_002068,
	"detail": detail_r_appl_26_002068,
}

default status_r_appl_26_002068 := "Open"

status_r_appl_26_002068 := "Not_a_Finding" if r_appl_26_002068

# APPL-26-002069 | V-277123 | CAT I | machine
missing_r_appl_26_002069 := [concat(".", p) | some p in [["macos", "authorizationdb"]]; not _collected(p)]

default r_appl_26_002069 := false

_ok_r_appl_26_002069(o) if {
	o.shared == false
	o.group == "admin"
	o.authenticate_user == true
	o.session_owner == false
}

r_appl_26_002069 if {
	count(missing_r_appl_26_002069) == 0
	every r in ["system.preferences", "system.preferences.energysaver", "system.preferences.network", "system.preferences.printing", "system.preferences.sharing", "system.preferences.softwareupdate", "system.preferences.startupdisk", "system.preferences.timemachine"] {
		_ok_r_appl_26_002069(input.macos.authorizationdb[r])
	}
}

default detail_r_appl_26_002069 := ""

detail_r_appl_26_002069 := "APPL-26-002069: Not_a_Finding" if r_appl_26_002069

detail_r_appl_26_002069 := msg if {
	not r_appl_26_002069
	count(missing_r_appl_26_002069) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002069", concat(", ", missing_r_appl_26_002069)])
}

detail_r_appl_26_002069 := msg if {
	not r_appl_26_002069
	count(missing_r_appl_26_002069) == 0
	bad := [r | some r in ["system.preferences", "system.preferences.energysaver", "system.preferences.network", "system.preferences.printing", "system.preferences.sharing", "system.preferences.softwareupdate", "system.preferences.startupdisk", "system.preferences.timemachine"]; not _ok_r_appl_26_002069(input.macos.authorizationdb[r])]
	msg := sprintf("%s: check failed — %s; failing: %s", ["APPL-26-002069", "authorizationdb rights system.preferences, system.preferences.energysaver, system.preferences.network, system.preferences.printing, system.preferences.sharing, system.preferences.softwareupdate, system.preferences.startupdisk, system.preferences.timemachine: shared false, group admin, authenticate-user true, session-owner false", _names_or_none(bad)])
}

finding_r_appl_26_002069 := {
	"vuln_id": "V-277123",
	"stig_id": "APPL-26-002069",
	"severity": "CAT I",
	"rule_title": "The macOS system must require an administrator password to modify systemwide preferences.",
	"check_type": "machine",
	"status": status_r_appl_26_002069,
	"detail": detail_r_appl_26_002069,
}

default status_r_appl_26_002069 := "Open"

status_r_appl_26_002069 := "Not_a_Finding" if r_appl_26_002069

# APPL-26-002080 | V-277124 | CAT II | machine
missing_r_appl_26_002080 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.applicationaccess"]]; not _collected(p)]

default r_appl_26_002080 := false

r_appl_26_002080 if {
	count(missing_r_appl_26_002080) == 0
	input.macos.prefs["com.apple.applicationaccess"].allowAirPlayIncomingRequests == false
}

default detail_r_appl_26_002080 := ""

detail_r_appl_26_002080 := "APPL-26-002080: Not_a_Finding" if r_appl_26_002080

detail_r_appl_26_002080 := msg if {
	not r_appl_26_002080
	count(missing_r_appl_26_002080) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002080", concat(", ", missing_r_appl_26_002080)])
}

detail_r_appl_26_002080 := "APPL-26-002080: check failed — managed preference com.apple.applicationaccess allowAirPlayIncomingRequests must be false" if {
	not r_appl_26_002080
	count(missing_r_appl_26_002080) == 0
}

finding_r_appl_26_002080 := {
	"vuln_id": "V-277124",
	"stig_id": "APPL-26-002080",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable Airplay Receiver.",
	"check_type": "machine",
	"status": status_r_appl_26_002080,
	"detail": detail_r_appl_26_002080,
}

default status_r_appl_26_002080 := "Open"

status_r_appl_26_002080 := "Not_a_Finding" if r_appl_26_002080

# APPL-26-002090 | V-277125 | CAT II | machine
missing_r_appl_26_002090 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.applicationaccess"]]; not _collected(p)]

default r_appl_26_002090 := false

r_appl_26_002090 if {
	count(missing_r_appl_26_002090) == 0
	input.macos.prefs["com.apple.applicationaccess"].allowFingerprintForUnlock == false
}

default detail_r_appl_26_002090 := ""

detail_r_appl_26_002090 := "APPL-26-002090: Not_a_Finding" if r_appl_26_002090

detail_r_appl_26_002090 := msg if {
	not r_appl_26_002090
	count(missing_r_appl_26_002090) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002090", concat(", ", missing_r_appl_26_002090)])
}

detail_r_appl_26_002090 := "APPL-26-002090: check failed — managed preference com.apple.applicationaccess allowFingerprintForUnlock must be false" if {
	not r_appl_26_002090
	count(missing_r_appl_26_002090) == 0
}

finding_r_appl_26_002090 := {
	"vuln_id": "V-277125",
	"stig_id": "APPL-26-002090",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable TouchID for unlocking the device.",
	"check_type": "machine",
	"status": status_r_appl_26_002090,
	"detail": detail_r_appl_26_002090,
}

default status_r_appl_26_002090 := "Open"

status_r_appl_26_002090 := "Not_a_Finding" if r_appl_26_002090

# APPL-26-002100 | V-277126 | CAT II | machine
missing_r_appl_26_002100 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.applicationaccess"]]; not _collected(p)]

default r_appl_26_002100 := false

r_appl_26_002100 if {
	count(missing_r_appl_26_002100) == 0
	input.macos.prefs["com.apple.applicationaccess"].allowMediaSharing == false
	input.macos.prefs["com.apple.applicationaccess"].allowMediaSharingModification == false
}

default detail_r_appl_26_002100 := ""

detail_r_appl_26_002100 := "APPL-26-002100: Not_a_Finding" if r_appl_26_002100

detail_r_appl_26_002100 := msg if {
	not r_appl_26_002100
	count(missing_r_appl_26_002100) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002100", concat(", ", missing_r_appl_26_002100)])
}

detail_r_appl_26_002100 := "APPL-26-002100: check failed — com.apple.applicationaccess allowMediaSharing must be false; com.apple.applicationaccess allowMediaSharingModification must be false" if {
	not r_appl_26_002100
	count(missing_r_appl_26_002100) == 0
}

finding_r_appl_26_002100 := {
	"vuln_id": "V-277126",
	"stig_id": "APPL-26-002100",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable Media Sharing.",
	"check_type": "machine",
	"status": status_r_appl_26_002100,
	"detail": detail_r_appl_26_002100,
}

default status_r_appl_26_002100 := "Open"

status_r_appl_26_002100 := "Not_a_Finding" if r_appl_26_002100

# APPL-26-002110 | V-277127 | CAT II | machine
missing_r_appl_26_002110 := [concat(".", p) | some p in [["macos", "console_user_bluetooth", "PrefKeyServicesEnabled"]]; not _collected(p)]

default r_appl_26_002110 := false

r_appl_26_002110 if {
	count(missing_r_appl_26_002110) == 0
	input.macos.console_user_bluetooth.PrefKeyServicesEnabled in {0, false}
}

default detail_r_appl_26_002110 := ""

detail_r_appl_26_002110 := "APPL-26-002110: Not_a_Finding" if r_appl_26_002110

detail_r_appl_26_002110 := msg if {
	not r_appl_26_002110
	count(missing_r_appl_26_002110) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002110", concat(", ", missing_r_appl_26_002110)])
}

detail_r_appl_26_002110 := "APPL-26-002110: check failed — defaults -currentHost read com.apple.Bluetooth PrefKeyServicesEnabled (console user) must read 0" if {
	not r_appl_26_002110
	count(missing_r_appl_26_002110) == 0
}

finding_r_appl_26_002110 := {
	"vuln_id": "V-277127",
	"stig_id": "APPL-26-002110",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable Bluetooth Sharing.",
	"check_type": "machine",
	"status": status_r_appl_26_002110,
	"detail": detail_r_appl_26_002110,
}

default status_r_appl_26_002110 := "Open"

status_r_appl_26_002110 := "Not_a_Finding" if r_appl_26_002110

# APPL-26-002120 | V-277128 | CAT II | machine
missing_r_appl_26_002120 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.applicationaccess"]]; not _collected(p)]

default r_appl_26_002120 := false

r_appl_26_002120 if {
	count(missing_r_appl_26_002120) == 0
	input.macos.prefs["com.apple.applicationaccess"].allowAccountModification == false
}

default detail_r_appl_26_002120 := ""

detail_r_appl_26_002120 := "APPL-26-002120: Not_a_Finding" if r_appl_26_002120

detail_r_appl_26_002120 := msg if {
	not r_appl_26_002120
	count(missing_r_appl_26_002120) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002120", concat(", ", missing_r_appl_26_002120)])
}

detail_r_appl_26_002120 := "APPL-26-002120: check failed — managed preference com.apple.applicationaccess allowAccountModification must be false" if {
	not r_appl_26_002120
	count(missing_r_appl_26_002120) == 0
}

finding_r_appl_26_002120 := {
	"vuln_id": "V-277128",
	"stig_id": "APPL-26-002120",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable AppleID and internet Account Modification.",
	"check_type": "machine",
	"status": status_r_appl_26_002120,
	"detail": detail_r_appl_26_002120,
}

default status_r_appl_26_002120 := "Open"

status_r_appl_26_002120 := "Not_a_Finding" if r_appl_26_002120

# APPL-26-002140 | V-277129 | CAT II | machine
missing_r_appl_26_002140 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.applicationaccess"]]; not _collected(p)]

default r_appl_26_002140 := false

r_appl_26_002140 if {
	count(missing_r_appl_26_002140) == 0
	input.macos.prefs["com.apple.applicationaccess"].allowContentCaching == false
}

default detail_r_appl_26_002140 := ""

detail_r_appl_26_002140 := "APPL-26-002140: Not_a_Finding" if r_appl_26_002140

detail_r_appl_26_002140 := msg if {
	not r_appl_26_002140
	count(missing_r_appl_26_002140) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002140", concat(", ", missing_r_appl_26_002140)])
}

detail_r_appl_26_002140 := "APPL-26-002140: check failed — managed preference com.apple.applicationaccess allowContentCaching must be false" if {
	not r_appl_26_002140
	count(missing_r_appl_26_002140) == 0
}

finding_r_appl_26_002140 := {
	"vuln_id": "V-277129",
	"stig_id": "APPL-26-002140",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable Content Caching service.",
	"check_type": "machine",
	"status": status_r_appl_26_002140,
	"detail": detail_r_appl_26_002140,
}

default status_r_appl_26_002140 := "Open"

status_r_appl_26_002140 := "Not_a_Finding" if r_appl_26_002140

# APPL-26-002150 | V-277130 | CAT II | machine
missing_r_appl_26_002150 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.applicationaccess"]]; not _collected(p)]

default r_appl_26_002150 := false

r_appl_26_002150 if {
	count(missing_r_appl_26_002150) == 0
	input.macos.prefs["com.apple.applicationaccess"].allowCloudDesktopAndDocuments == false
}

default detail_r_appl_26_002150 := ""

detail_r_appl_26_002150 := "APPL-26-002150: Not_a_Finding" if r_appl_26_002150

detail_r_appl_26_002150 := msg if {
	not r_appl_26_002150
	count(missing_r_appl_26_002150) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002150", concat(", ", missing_r_appl_26_002150)])
}

detail_r_appl_26_002150 := "APPL-26-002150: check failed — managed preference com.apple.applicationaccess allowCloudDesktopAndDocuments must be false" if {
	not r_appl_26_002150
	count(missing_r_appl_26_002150) == 0
}

finding_r_appl_26_002150 := {
	"vuln_id": "V-277130",
	"stig_id": "APPL-26-002150",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable iCloud Desktop and Document folder sync.",
	"check_type": "machine",
	"status": status_r_appl_26_002150,
	"detail": detail_r_appl_26_002150,
}

default status_r_appl_26_002150 := "Open"

status_r_appl_26_002150 := "Not_a_Finding" if r_appl_26_002150

# APPL-26-002160 | V-277131 | CAT II | machine
missing_r_appl_26_002160 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.applicationaccess"]]; not _collected(p)]

default r_appl_26_002160 := false

r_appl_26_002160 if {
	count(missing_r_appl_26_002160) == 0
	input.macos.prefs["com.apple.applicationaccess"].allowGameCenter == false
}

default detail_r_appl_26_002160 := ""

detail_r_appl_26_002160 := "APPL-26-002160: Not_a_Finding" if r_appl_26_002160

detail_r_appl_26_002160 := msg if {
	not r_appl_26_002160
	count(missing_r_appl_26_002160) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002160", concat(", ", missing_r_appl_26_002160)])
}

detail_r_appl_26_002160 := "APPL-26-002160: check failed — managed preference com.apple.applicationaccess allowGameCenter must be false" if {
	not r_appl_26_002160
	count(missing_r_appl_26_002160) == 0
}

finding_r_appl_26_002160 := {
	"vuln_id": "V-277131",
	"stig_id": "APPL-26-002160",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable iCloud Game Center.",
	"check_type": "machine",
	"status": status_r_appl_26_002160,
	"detail": detail_r_appl_26_002160,
}

default status_r_appl_26_002160 := "Open"

status_r_appl_26_002160 := "Not_a_Finding" if r_appl_26_002160

# APPL-26-002170 | V-277132 | CAT II | machine
missing_r_appl_26_002170 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.applicationaccess"]]; not _collected(p)]

default r_appl_26_002170 := false

r_appl_26_002170 if {
	count(missing_r_appl_26_002170) == 0
	input.macos.prefs["com.apple.applicationaccess"].allowCloudPrivateRelay == false
}

default detail_r_appl_26_002170 := ""

detail_r_appl_26_002170 := "APPL-26-002170: Not_a_Finding" if r_appl_26_002170

detail_r_appl_26_002170 := msg if {
	not r_appl_26_002170
	count(missing_r_appl_26_002170) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002170", concat(", ", missing_r_appl_26_002170)])
}

detail_r_appl_26_002170 := "APPL-26-002170: check failed — managed preference com.apple.applicationaccess allowCloudPrivateRelay must be false" if {
	not r_appl_26_002170
	count(missing_r_appl_26_002170) == 0
}

finding_r_appl_26_002170 := {
	"vuln_id": "V-277132",
	"stig_id": "APPL-26-002170",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable iCloud Private Relay.",
	"check_type": "machine",
	"status": status_r_appl_26_002170,
	"detail": detail_r_appl_26_002170,
}

default status_r_appl_26_002170 := "Open"

status_r_appl_26_002170 := "Not_a_Finding" if r_appl_26_002170

# APPL-26-002180 | V-277133 | CAT II | machine
missing_r_appl_26_002180 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.applicationaccess"], ["macos", "prefs", "com.apple.icloud.managed"]]; not _collected(p)]

default r_appl_26_002180 := false

r_appl_26_002180 if {
	count(missing_r_appl_26_002180) == 0
	input.macos.prefs["com.apple.applicationaccess"].allowFindMyDevice == false
	input.macos.prefs["com.apple.applicationaccess"].allowFindMyFriends == false
	input.macos.prefs["com.apple.icloud.managed"].DisableFMMiCloudSetting == true
}

default detail_r_appl_26_002180 := ""

detail_r_appl_26_002180 := "APPL-26-002180: Not_a_Finding" if r_appl_26_002180

detail_r_appl_26_002180 := msg if {
	not r_appl_26_002180
	count(missing_r_appl_26_002180) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002180", concat(", ", missing_r_appl_26_002180)])
}

detail_r_appl_26_002180 := "APPL-26-002180: check failed — com.apple.applicationaccess allowFindMyDevice must be false; com.apple.applicationaccess allowFindMyFriends must be false; com.apple.icloud.managed DisableFMMiCloudSetting must be true" if {
	not r_appl_26_002180
	count(missing_r_appl_26_002180) == 0
}

finding_r_appl_26_002180 := {
	"vuln_id": "V-277133",
	"stig_id": "APPL-26-002180",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable Find My service.",
	"check_type": "machine",
	"status": status_r_appl_26_002180,
	"detail": detail_r_appl_26_002180,
}

default status_r_appl_26_002180 := "Open"

status_r_appl_26_002180 := "Not_a_Finding" if r_appl_26_002180

# APPL-26-002200 | V-277134 | CAT II | machine
missing_r_appl_26_002200 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.applicationaccess"]]; not _collected(p)]

default r_appl_26_002200 := false

r_appl_26_002200 if {
	count(missing_r_appl_26_002200) == 0
	input.macos.prefs["com.apple.applicationaccess"].allowApplePersonalizedAdvertising == false
}

default detail_r_appl_26_002200 := ""

detail_r_appl_26_002200 := "APPL-26-002200: Not_a_Finding" if r_appl_26_002200

detail_r_appl_26_002200 := msg if {
	not r_appl_26_002200
	count(missing_r_appl_26_002200) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002200", concat(", ", missing_r_appl_26_002200)])
}

detail_r_appl_26_002200 := "APPL-26-002200: check failed — managed preference com.apple.applicationaccess allowApplePersonalizedAdvertising must be false" if {
	not r_appl_26_002200
	count(missing_r_appl_26_002200) == 0
}

finding_r_appl_26_002200 := {
	"vuln_id": "V-277134",
	"stig_id": "APPL-26-002200",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable Personalized Advertising.",
	"check_type": "machine",
	"status": status_r_appl_26_002200,
	"detail": detail_r_appl_26_002200,
}

default status_r_appl_26_002200 := "Open"

status_r_appl_26_002200 := "Not_a_Finding" if r_appl_26_002200

# APPL-26-002210 | V-277135 | CAT II | machine
missing_r_appl_26_002210 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.assistant.support"]]; not _collected(p)]

default r_appl_26_002210 := false

r_appl_26_002210 if {
	count(missing_r_appl_26_002210) == 0
	input.macos.prefs["com.apple.assistant.support"]["Siri Data Sharing Opt-In Status"] == 2
}

default detail_r_appl_26_002210 := ""

detail_r_appl_26_002210 := "APPL-26-002210: Not_a_Finding" if r_appl_26_002210

detail_r_appl_26_002210 := msg if {
	not r_appl_26_002210
	count(missing_r_appl_26_002210) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002210", concat(", ", missing_r_appl_26_002210)])
}

detail_r_appl_26_002210 := "APPL-26-002210: check failed — managed preference com.apple.assistant.support Siri Data Sharing Opt-In Status must be 2" if {
	not r_appl_26_002210
	count(missing_r_appl_26_002210) == 0
}

finding_r_appl_26_002210 := {
	"vuln_id": "V-277135",
	"stig_id": "APPL-26-002210",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable sending Siri and Dictation information to Apple.",
	"check_type": "machine",
	"status": status_r_appl_26_002210,
	"detail": detail_r_appl_26_002210,
}

default status_r_appl_26_002210 := "Open"

status_r_appl_26_002210 := "Not_a_Finding" if r_appl_26_002210

# APPL-26-002220 | V-277136 | CAT II | machine
missing_r_appl_26_002220 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.applicationaccess"], ["macos", "hardware", "apple_silicon"]]; not _collected(p)]

default r_appl_26_002220 := false

r_appl_26_002220 if {
	count(missing_r_appl_26_002220) == 0
	input.macos.prefs["com.apple.applicationaccess"].forceOnDeviceOnlyDictation == true
	input.macos.hardware.apple_silicon == true
}

na_missing_r_appl_26_002220 := [concat(".", p) | some p in [["macos", "hardware", "apple_silicon"]]; not _collected(p)]

default na_r_appl_26_002220 := false

na_r_appl_26_002220 if {
	count(na_missing_r_appl_26_002220) == 0
	not r_appl_26_002220
	input.macos.hardware.apple_silicon == false
}

default detail_r_appl_26_002220 := ""

detail_r_appl_26_002220 := "APPL-26-002220: Not_a_Finding" if r_appl_26_002220

detail_r_appl_26_002220 := "APPL-26-002220: Not_Applicable — not applicable on Intel (non-Apple silicon) systems" if na_r_appl_26_002220

detail_r_appl_26_002220 := msg if {
	not r_appl_26_002220
	not na_r_appl_26_002220
	count(missing_r_appl_26_002220) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002220", concat(", ", missing_r_appl_26_002220)])
}

detail_r_appl_26_002220 := "APPL-26-002220: check failed — managed preference com.apple.applicationaccess forceOnDeviceOnlyDictation must be true" if {
	not r_appl_26_002220
	not na_r_appl_26_002220
	count(missing_r_appl_26_002220) == 0
}

finding_r_appl_26_002220 := {
	"vuln_id": "V-277136",
	"stig_id": "APPL-26-002220",
	"severity": "CAT II",
	"rule_title": "The macOS system must enforce On Device Dictation.",
	"check_type": "machine",
	"status": status_r_appl_26_002220,
	"detail": detail_r_appl_26_002220,
}

default status_r_appl_26_002220 := "Open"

status_r_appl_26_002220 := "Not_a_Finding" if r_appl_26_002220

status_r_appl_26_002220 := "Not_Applicable" if na_r_appl_26_002220

# APPL-26-002230 | V-277137 | CAT II | machine
missing_r_appl_26_002230 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.applicationaccess"], ["macos", "hardware", "apple_silicon"]]; not _collected(p)]

default r_appl_26_002230 := false

r_appl_26_002230 if {
	count(missing_r_appl_26_002230) == 0
	input.macos.prefs["com.apple.applicationaccess"].allowDictation == false
	input.macos.hardware.apple_silicon == false
}

na_missing_r_appl_26_002230 := [concat(".", p) | some p in [["macos", "hardware", "apple_silicon"]]; not _collected(p)]

default na_r_appl_26_002230 := false

na_r_appl_26_002230 if {
	count(na_missing_r_appl_26_002230) == 0
	not r_appl_26_002230
	input.macos.hardware.apple_silicon == true
}

default detail_r_appl_26_002230 := ""

detail_r_appl_26_002230 := "APPL-26-002230: Not_a_Finding" if r_appl_26_002230

detail_r_appl_26_002230 := "APPL-26-002230: Not_Applicable — not applicable on Apple silicon systems" if na_r_appl_26_002230

detail_r_appl_26_002230 := msg if {
	not r_appl_26_002230
	not na_r_appl_26_002230
	count(missing_r_appl_26_002230) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002230", concat(", ", missing_r_appl_26_002230)])
}

detail_r_appl_26_002230 := "APPL-26-002230: check failed — managed preference com.apple.applicationaccess allowDictation must be false" if {
	not r_appl_26_002230
	not na_r_appl_26_002230
	count(missing_r_appl_26_002230) == 0
}

finding_r_appl_26_002230 := {
	"vuln_id": "V-277137",
	"stig_id": "APPL-26-002230",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable Dictation.",
	"check_type": "machine",
	"status": status_r_appl_26_002230,
	"detail": detail_r_appl_26_002230,
}

default status_r_appl_26_002230 := "Open"

status_r_appl_26_002230 := "Not_a_Finding" if r_appl_26_002230

status_r_appl_26_002230 := "Not_Applicable" if na_r_appl_26_002230

# APPL-26-002240 | V-277138 | CAT II | machine
missing_r_appl_26_002240 := [concat(".", p) | some p in [["macos", "cupsctl", "_share_printers"]]; not _collected(p)]

default r_appl_26_002240 := false

r_appl_26_002240 if {
	count(missing_r_appl_26_002240) == 0
	input.macos.cupsctl._share_printers == "0"
}

default detail_r_appl_26_002240 := ""

detail_r_appl_26_002240 := "APPL-26-002240: Not_a_Finding" if r_appl_26_002240

detail_r_appl_26_002240 := msg if {
	not r_appl_26_002240
	count(missing_r_appl_26_002240) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002240", concat(", ", missing_r_appl_26_002240)])
}

detail_r_appl_26_002240 := "APPL-26-002240: check failed — cupsctl must report _share_printers=0" if {
	not r_appl_26_002240
	count(missing_r_appl_26_002240) == 0
}

finding_r_appl_26_002240 := {
	"vuln_id": "V-277138",
	"stig_id": "APPL-26-002240",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable Printer Sharing.",
	"check_type": "machine",
	"status": status_r_appl_26_002240,
	"detail": detail_r_appl_26_002240,
}

default status_r_appl_26_002240 := "Open"

status_r_appl_26_002240 := "Not_a_Finding" if r_appl_26_002240

# APPL-26-002250 | V-277139 | CAT II | machine
missing_r_appl_26_002250 := [concat(".", p) | some p in [["macos", "security_info", "RemoteDesktopEnabled"]]; not _collected(p)]

default r_appl_26_002250 := false

r_appl_26_002250 if {
	count(missing_r_appl_26_002250) == 0
	input.macos.security_info.RemoteDesktopEnabled == 0
}

default detail_r_appl_26_002250 := ""

detail_r_appl_26_002250 := "APPL-26-002250: Not_a_Finding" if r_appl_26_002250

detail_r_appl_26_002250 := msg if {
	not r_appl_26_002250
	count(missing_r_appl_26_002250) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002250", concat(", ", missing_r_appl_26_002250)])
}

detail_r_appl_26_002250 := "APPL-26-002250: check failed — mdmclient QuerySecurityInfo RemoteDesktopEnabled must be 0" if {
	not r_appl_26_002250
	count(missing_r_appl_26_002250) == 0
}

finding_r_appl_26_002250 := {
	"vuln_id": "V-277139",
	"stig_id": "APPL-26-002250",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable Remote Management.",
	"check_type": "machine",
	"status": status_r_appl_26_002250,
	"detail": detail_r_appl_26_002250,
}

default status_r_appl_26_002250 := "Open"

status_r_appl_26_002250 := "Not_a_Finding" if r_appl_26_002250

# APPL-26-002260 | V-277140 | CAT II | machine
missing_r_appl_26_002260 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.systempreferences"]]; not _collected(p)]

default r_appl_26_002260 := false

r_appl_26_002260 if {
	count(missing_r_appl_26_002260) == 0
	is_array(input.macos.prefs["com.apple.systempreferences"].DisabledSystemSettings)
	count([x | some x in input.macos.prefs["com.apple.systempreferences"].DisabledSystemSettings; contains(x, "com.apple.BluetoothSettings")]) == 1
}

default detail_r_appl_26_002260 := ""

detail_r_appl_26_002260 := "APPL-26-002260: Not_a_Finding" if r_appl_26_002260

detail_r_appl_26_002260 := msg if {
	not r_appl_26_002260
	count(missing_r_appl_26_002260) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002260", concat(", ", missing_r_appl_26_002260)])
}

detail_r_appl_26_002260 := "APPL-26-002260: check failed — the DisabledSystemSettings payload (com.apple.systempreferences) must list com.apple.BluetoothSettings exactly once" if {
	not r_appl_26_002260
	count(missing_r_appl_26_002260) == 0
}

finding_r_appl_26_002260 := {
	"vuln_id": "V-277140",
	"stig_id": "APPL-26-002260",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable the Bluetooth System Settings pane.",
	"check_type": "machine",
	"status": status_r_appl_26_002260,
	"detail": detail_r_appl_26_002260,
}

default status_r_appl_26_002260 := "Open"

status_r_appl_26_002260 := "Not_a_Finding" if r_appl_26_002260

# APPL-26-002270 | V-277141 | CAT II | machine
missing_r_appl_26_002270 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.applicationaccess"]]; not _collected(p)]

default r_appl_26_002270 := false

r_appl_26_002270 if {
	count(missing_r_appl_26_002270) == 0
	input.macos.prefs["com.apple.applicationaccess"].allowCloudFreeform == false
}

default detail_r_appl_26_002270 := ""

detail_r_appl_26_002270 := "APPL-26-002270: Not_a_Finding" if r_appl_26_002270

detail_r_appl_26_002270 := msg if {
	not r_appl_26_002270
	count(missing_r_appl_26_002270) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002270", concat(", ", missing_r_appl_26_002270)])
}

detail_r_appl_26_002270 := "APPL-26-002270: check failed — managed preference com.apple.applicationaccess allowCloudFreeform must be false" if {
	not r_appl_26_002270
	count(missing_r_appl_26_002270) == 0
}

finding_r_appl_26_002270 := {
	"vuln_id": "V-277141",
	"stig_id": "APPL-26-002270",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable the iCloud Freeform services.",
	"check_type": "machine",
	"status": status_r_appl_26_002270,
	"detail": detail_r_appl_26_002270,
}

default status_r_appl_26_002270 := "Open"

status_r_appl_26_002270 := "Not_a_Finding" if r_appl_26_002270

# APPL-26-002271 | V-277142 | CAT II | machine
missing_r_appl_26_002271 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.applicationaccess"]]; not _collected(p)]

default r_appl_26_002271 := false

r_appl_26_002271 if {
	count(missing_r_appl_26_002271) == 0
	input.macos.prefs["com.apple.applicationaccess"].allowiPhoneMirroring == false
}

default detail_r_appl_26_002271 := ""

detail_r_appl_26_002271 := "APPL-26-002271: Not_a_Finding" if r_appl_26_002271

detail_r_appl_26_002271 := msg if {
	not r_appl_26_002271
	count(missing_r_appl_26_002271) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-002271", concat(", ", missing_r_appl_26_002271)])
}

detail_r_appl_26_002271 := "APPL-26-002271: check failed — managed preference com.apple.applicationaccess allowiPhoneMirroring must be false" if {
	not r_appl_26_002271
	count(missing_r_appl_26_002271) == 0
}

finding_r_appl_26_002271 := {
	"vuln_id": "V-277142",
	"stig_id": "APPL-26-002271",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable iPhone Mirroring.",
	"check_type": "machine",
	"status": status_r_appl_26_002271,
	"detail": detail_r_appl_26_002271,
}

default status_r_appl_26_002271 := "Open"

status_r_appl_26_002271 := "Not_a_Finding" if r_appl_26_002271

# APPL-26-003001 | V-277143 | CAT II | machine
missing_r_appl_26_003001 := [concat(".", p) | some p in [["macos", "system_keychain_cert_labels"], ["site", "approved_certificate_authorities"]]; not _collected(p)]

default r_appl_26_003001 := false

r_appl_26_003001 if {
	count(missing_r_appl_26_003001) == 0
	_scope(input.site.approved_certificate_authorities)
	is_array(input.macos.system_keychain_cert_labels)
	every ca in input.site.approved_certificate_authorities {
		ca in input.macos.system_keychain_cert_labels
	}
}

default detail_r_appl_26_003001 := ""

detail_r_appl_26_003001 := "APPL-26-003001: Not_a_Finding" if r_appl_26_003001

detail_r_appl_26_003001 := msg if {
	not r_appl_26_003001
	count(missing_r_appl_26_003001) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-003001", concat(", ", missing_r_appl_26_003001)])
}

detail_r_appl_26_003001 := "APPL-26-003001: check failed — the System keychain certificate labels must contain every approved certificate authority in input.site.approved_certificate_authorities" if {
	not r_appl_26_003001
	count(missing_r_appl_26_003001) == 0
}

finding_r_appl_26_003001 := {
	"vuln_id": "V-277143",
	"stig_id": "APPL-26-003001",
	"severity": "CAT II",
	"rule_title": "The macOS system must issue or obtain public key certificates from an approved service provider.",
	"check_type": "machine",
	"status": status_r_appl_26_003001,
	"detail": detail_r_appl_26_003001,
}

default status_r_appl_26_003001 := "Open"

status_r_appl_26_003001 := "Not_a_Finding" if r_appl_26_003001

# APPL-26-003007 | V-277144 | CAT II | machine
missing_r_appl_26_003007 := [concat(".", p) | some p in [["macos", "pwpolicy", "policy_identifiers"]]; not _collected(p)]

default r_appl_26_003007 := false

r_appl_26_003007 if {
	count(missing_r_appl_26_003007) == 0
	count([p | some p in input.macos.pwpolicy.policy_identifiers; contains(p, "requireAlphanumeric")]) == 1
}

default detail_r_appl_26_003007 := ""

detail_r_appl_26_003007 := "APPL-26-003007: Not_a_Finding" if r_appl_26_003007

detail_r_appl_26_003007 := msg if {
	not r_appl_26_003007
	count(missing_r_appl_26_003007) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-003007", concat(", ", missing_r_appl_26_003007)])
}

detail_r_appl_26_003007 := "APPL-26-003007: check failed — pwpolicy must carry exactly one policyIdentifier containing requireAlphanumeric" if {
	not r_appl_26_003007
	count(missing_r_appl_26_003007) == 0
}

finding_r_appl_26_003007 := {
	"vuln_id": "V-277144",
	"stig_id": "APPL-26-003007",
	"severity": "CAT II",
	"rule_title": "The macOS system must require that passwords contain a minimum of one numeric character.",
	"check_type": "machine",
	"status": status_r_appl_26_003007,
	"detail": detail_r_appl_26_003007,
}

default status_r_appl_26_003007 := "Open"

status_r_appl_26_003007 := "Not_a_Finding" if r_appl_26_003007

# APPL-26-003008 | V-277145 | CAT II | machine
missing_r_appl_26_003008 := [concat(".", p) | some p in [["macos", "pwpolicy", "policyAttributeExpiresEveryNDays"]]; not _collected(p)]

default r_appl_26_003008 := false

r_appl_26_003008 if {
	count(missing_r_appl_26_003008) == 0
	vals := _pw("policyAttributeExpiresEveryNDays")
	every v in vals {
		is_number(v)
		v >= 1
		v <= 180
	}
}

default detail_r_appl_26_003008 := ""

detail_r_appl_26_003008 := "APPL-26-003008: Not_a_Finding" if r_appl_26_003008

detail_r_appl_26_003008 := msg if {
	not r_appl_26_003008
	count(missing_r_appl_26_003008) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-003008", concat(", ", missing_r_appl_26_003008)])
}

detail_r_appl_26_003008 := "APPL-26-003008: check failed — every pwpolicy policyAttributeExpiresEveryNDays must be 1-180 (0 = never expires fails)" if {
	not r_appl_26_003008
	count(missing_r_appl_26_003008) == 0
}

finding_r_appl_26_003008 := {
	"vuln_id": "V-277145",
	"stig_id": "APPL-26-003008",
	"severity": "CAT II",
	"rule_title": "The macOS system must restrict maximum password lifetime to 180 days.",
	"check_type": "machine",
	"status": status_r_appl_26_003008,
	"detail": detail_r_appl_26_003008,
}

default status_r_appl_26_003008 := "Open"

status_r_appl_26_003008 := "Not_a_Finding" if r_appl_26_003008

# APPL-26-003010 | V-277146 | CAT II | machine
missing_r_appl_26_003010 := [concat(".", p) | some p in [["macos", "pwpolicy", "password_patterns"]]; not _collected(p)]

default r_appl_26_003010 := false

r_appl_26_003010 if {
	count(missing_r_appl_26_003010) == 0
	ns := [to_number(m[1]) | some p in input.macos.pwpolicy.password_patterns; some m in regex.find_all_string_submatch_n(`policyAttributePassword matches '\.\{([0-9]+),`, p, -1)]
	count(ns) > 0
	max(ns) >= 14
}

default detail_r_appl_26_003010 := ""

detail_r_appl_26_003010 := "APPL-26-003010: Not_a_Finding" if r_appl_26_003010

detail_r_appl_26_003010 := msg if {
	not r_appl_26_003010
	count(missing_r_appl_26_003010) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-003010", concat(", ", missing_r_appl_26_003010)])
}

detail_r_appl_26_003010 := "APPL-26-003010: check failed — the largest minimum length in pwpolicy \"policyAttributePassword matches '.{N,\" must be at least 14" if {
	not r_appl_26_003010
	count(missing_r_appl_26_003010) == 0
}

finding_r_appl_26_003010 := {
	"vuln_id": "V-277146",
	"stig_id": "APPL-26-003010",
	"severity": "CAT II",
	"rule_title": "The macOS system must require a minimum password length of 14 characters.",
	"check_type": "machine",
	"status": status_r_appl_26_003010,
	"detail": detail_r_appl_26_003010,
}

default status_r_appl_26_003010 := "Open"

status_r_appl_26_003010 := "Not_a_Finding" if r_appl_26_003010

# APPL-26-003011 | V-277147 | CAT II | machine
missing_r_appl_26_003011 := [concat(".", p) | some p in [["macos", "pwpolicy", "password_patterns"]]; not _collected(p)]

default r_appl_26_003011 := false

r_appl_26_003011 if {
	count(missing_r_appl_26_003011) == 0
	ns := [to_number(m[1]) | some p in input.macos.pwpolicy.password_patterns; some m in regex.find_all_string_submatch_n(`policyAttributePassword matches '\(\.\*\[\^a-zA-Z0-9\]\.\*\)\{([0-9]+)`, p, -1)]
	count(ns) > 0
	every n in ns {
		n >= 1
	}
}

default detail_r_appl_26_003011 := ""

detail_r_appl_26_003011 := "APPL-26-003011: Not_a_Finding" if r_appl_26_003011

detail_r_appl_26_003011 := msg if {
	not r_appl_26_003011
	count(missing_r_appl_26_003011) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-003011", concat(", ", missing_r_appl_26_003011)])
}

detail_r_appl_26_003011 := "APPL-26-003011: check failed — a pwpolicy rule \"policyAttributePassword matches '(.*[^a-zA-Z0-9].*){N\" with N >= 1" if {
	not r_appl_26_003011
	count(missing_r_appl_26_003011) == 0
}

finding_r_appl_26_003011 := {
	"vuln_id": "V-277147",
	"stig_id": "APPL-26-003011",
	"severity": "CAT II",
	"rule_title": "The macOS system must require that passwords contain a minimum of one special character.",
	"check_type": "machine",
	"status": status_r_appl_26_003011,
	"detail": detail_r_appl_26_003011,
}

default status_r_appl_26_003011 := "Open"

status_r_appl_26_003011 := "Not_a_Finding" if r_appl_26_003011

# APPL-26-003012 | V-277148 | CAT II | machine
missing_r_appl_26_003012 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.loginwindow"]]; not _collected(p)]

default r_appl_26_003012 := false

r_appl_26_003012 if {
	count(missing_r_appl_26_003012) == 0
	input.macos.prefs["com.apple.loginwindow"].RetriesUntilHint == 0
}

default detail_r_appl_26_003012 := ""

detail_r_appl_26_003012 := "APPL-26-003012: Not_a_Finding" if r_appl_26_003012

detail_r_appl_26_003012 := msg if {
	not r_appl_26_003012
	count(missing_r_appl_26_003012) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-003012", concat(", ", missing_r_appl_26_003012)])
}

detail_r_appl_26_003012 := "APPL-26-003012: check failed — managed preference com.apple.loginwindow RetriesUntilHint must be 0" if {
	not r_appl_26_003012
	count(missing_r_appl_26_003012) == 0
}

finding_r_appl_26_003012 := {
	"vuln_id": "V-277148",
	"stig_id": "APPL-26-003012",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable password hints.",
	"check_type": "machine",
	"status": status_r_appl_26_003012,
	"detail": detail_r_appl_26_003012,
}

default status_r_appl_26_003012 := "Open"

status_r_appl_26_003012 := "Not_a_Finding" if r_appl_26_003012

# APPL-26-003014 | V-277149 | CAT II | machine
missing_r_appl_26_003014 := [concat(".", p) | some p in [["macos", "users"]]; not _collected(p)]

default r_appl_26_003014 := false

r_appl_26_003014 if {
	count(missing_r_appl_26_003014) == 0
	_objmap(input.macos.users)
	every u in input.macos.users {
		not _nonempty(u.hint)
	}
}

default detail_r_appl_26_003014 := ""

detail_r_appl_26_003014 := "APPL-26-003014: Not_a_Finding" if r_appl_26_003014

detail_r_appl_26_003014 := msg if {
	not r_appl_26_003014
	count(missing_r_appl_26_003014) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-003014", concat(", ", missing_r_appl_26_003014)])
}

detail_r_appl_26_003014 := "APPL-26-003014: check failed — no user account carries a password hint (dscl . -list /Users hint)" if {
	not r_appl_26_003014
	count(missing_r_appl_26_003014) == 0
}

finding_r_appl_26_003014 := {
	"vuln_id": "V-277149",
	"stig_id": "APPL-26-003014",
	"severity": "CAT II",
	"rule_title": "The macOS system must remove password hints from user accounts.",
	"check_type": "machine",
	"status": status_r_appl_26_003014,
	"detail": detail_r_appl_26_003014,
}

default status_r_appl_26_003014 := "Open"

status_r_appl_26_003014 := "Not_a_Finding" if r_appl_26_003014

# APPL-26-003020 | V-277150 | CAT II | machine
missing_r_appl_26_003020 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.security.smartcard"]]; not _collected(p)]

default r_appl_26_003020 := false

r_appl_26_003020 if {
	count(missing_r_appl_26_003020) == 0
	input.macos.prefs["com.apple.security.smartcard"].enforceSmartCard == true
}

default detail_r_appl_26_003020 := ""

detail_r_appl_26_003020 := "APPL-26-003020: Not_a_Finding" if r_appl_26_003020

detail_r_appl_26_003020 := msg if {
	not r_appl_26_003020
	count(missing_r_appl_26_003020) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-003020", concat(", ", missing_r_appl_26_003020)])
}

detail_r_appl_26_003020 := "APPL-26-003020: check failed — managed preference com.apple.security.smartcard enforceSmartCard must be true" if {
	not r_appl_26_003020
	count(missing_r_appl_26_003020) == 0
}

finding_r_appl_26_003020 := {
	"vuln_id": "V-277150",
	"stig_id": "APPL-26-003020",
	"severity": "CAT II",
	"rule_title": "The macOS system must enforce smart card authentication.",
	"check_type": "machine",
	"status": status_r_appl_26_003020,
	"detail": detail_r_appl_26_003020,
}

default status_r_appl_26_003020 := "Open"

status_r_appl_26_003020 := "Not_a_Finding" if r_appl_26_003020

# APPL-26-003030 | V-277151 | CAT II | machine
missing_r_appl_26_003030 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.security.smartcard"]]; not _collected(p)]

default r_appl_26_003030 := false

r_appl_26_003030 if {
	count(missing_r_appl_26_003030) == 0
	input.macos.prefs["com.apple.security.smartcard"].allowSmartCard == true
}

default detail_r_appl_26_003030 := ""

detail_r_appl_26_003030 := "APPL-26-003030: Not_a_Finding" if r_appl_26_003030

detail_r_appl_26_003030 := msg if {
	not r_appl_26_003030
	count(missing_r_appl_26_003030) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-003030", concat(", ", missing_r_appl_26_003030)])
}

detail_r_appl_26_003030 := "APPL-26-003030: check failed — managed preference com.apple.security.smartcard allowSmartCard must be true" if {
	not r_appl_26_003030
	count(missing_r_appl_26_003030) == 0
}

finding_r_appl_26_003030 := {
	"vuln_id": "V-277151",
	"stig_id": "APPL-26-003030",
	"severity": "CAT II",
	"rule_title": "The macOS system must allow smart card authentication.",
	"check_type": "machine",
	"status": status_r_appl_26_003030,
	"detail": detail_r_appl_26_003030,
}

default status_r_appl_26_003030 := "Open"

status_r_appl_26_003030 := "Not_a_Finding" if r_appl_26_003030

# APPL-26-003050 | V-277152 | CAT II | machine
missing_r_appl_26_003050 := [concat(".", p) | some p in [["macos", "pam", "login"]]; not _collected(p)]

default r_appl_26_003050 := false

r_appl_26_003050 if {
	count(missing_r_appl_26_003050) == 0
	_line_count(input.macos.pam.login, `^(auth\s+sufficient\s+pam_smartcard.so|auth\s+required\s+pam_deny.so)`) == 2
}

default detail_r_appl_26_003050 := ""

detail_r_appl_26_003050 := "APPL-26-003050: Not_a_Finding" if r_appl_26_003050

detail_r_appl_26_003050 := msg if {
	not r_appl_26_003050
	count(missing_r_appl_26_003050) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-003050", concat(", ", missing_r_appl_26_003050)])
}

detail_r_appl_26_003050 := "APPL-26-003050: check failed — /etc/pam.d/login: exactly two lines matching auth sufficient pam_smartcard.so | auth required pam_deny.so" if {
	not r_appl_26_003050
	count(missing_r_appl_26_003050) == 0
}

finding_r_appl_26_003050 := {
	"vuln_id": "V-277152",
	"stig_id": "APPL-26-003050",
	"severity": "CAT II",
	"rule_title": "The macOS system must enforce multifactor authentication for login.",
	"check_type": "machine",
	"status": status_r_appl_26_003050,
	"detail": detail_r_appl_26_003050,
}

default status_r_appl_26_003050 := "Open"

status_r_appl_26_003050 := "Not_a_Finding" if r_appl_26_003050

# APPL-26-003051 | V-277153 | CAT II | machine
missing_r_appl_26_003051 := [concat(".", p) | some p in [["macos", "pam", "su"]]; not _collected(p)]

default r_appl_26_003051 := false

r_appl_26_003051 if {
	count(missing_r_appl_26_003051) == 0
	_line_count(input.macos.pam.su, `^(auth\s+sufficient\s+pam_smartcard.so|auth\s+required\s+pam_rootok.so)`) == 2
}

default detail_r_appl_26_003051 := ""

detail_r_appl_26_003051 := "APPL-26-003051: Not_a_Finding" if r_appl_26_003051

detail_r_appl_26_003051 := msg if {
	not r_appl_26_003051
	count(missing_r_appl_26_003051) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-003051", concat(", ", missing_r_appl_26_003051)])
}

detail_r_appl_26_003051 := "APPL-26-003051: check failed — /etc/pam.d/su: exactly two lines matching auth sufficient pam_smartcard.so | auth required pam_rootok.so" if {
	not r_appl_26_003051
	count(missing_r_appl_26_003051) == 0
}

finding_r_appl_26_003051 := {
	"vuln_id": "V-277153",
	"stig_id": "APPL-26-003051",
	"severity": "CAT II",
	"rule_title": "The macOS system must enforce multifactor authentication for the su command.",
	"check_type": "machine",
	"status": status_r_appl_26_003051,
	"detail": detail_r_appl_26_003051,
}

default status_r_appl_26_003051 := "Open"

status_r_appl_26_003051 := "Not_a_Finding" if r_appl_26_003051

# APPL-26-003052 | V-277154 | CAT II | machine
missing_r_appl_26_003052 := [concat(".", p) | some p in [["macos", "pam", "sudo"]]; not _collected(p)]

default r_appl_26_003052 := false

r_appl_26_003052 if {
	count(missing_r_appl_26_003052) == 0
	_line_count(input.macos.pam.sudo, `^(auth\s+sufficient\s+pam_smartcard.so|auth\s+required\s+pam_deny.so)`) == 2
}

default detail_r_appl_26_003052 := ""

detail_r_appl_26_003052 := "APPL-26-003052: Not_a_Finding" if r_appl_26_003052

detail_r_appl_26_003052 := msg if {
	not r_appl_26_003052
	count(missing_r_appl_26_003052) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-003052", concat(", ", missing_r_appl_26_003052)])
}

detail_r_appl_26_003052 := "APPL-26-003052: check failed — /etc/pam.d/sudo: exactly two lines matching auth sufficient pam_smartcard.so | auth required pam_deny.so" if {
	not r_appl_26_003052
	count(missing_r_appl_26_003052) == 0
}

finding_r_appl_26_003052 := {
	"vuln_id": "V-277154",
	"stig_id": "APPL-26-003052",
	"severity": "CAT II",
	"rule_title": "The macOS system must enforce multifactor authentication for privilege escalation through the sudo command.",
	"check_type": "machine",
	"status": status_r_appl_26_003052,
	"detail": detail_r_appl_26_003052,
}

default status_r_appl_26_003052 := "Open"

status_r_appl_26_003052 := "Not_a_Finding" if r_appl_26_003052

# APPL-26-003060 | V-277155 | CAT II | machine
missing_r_appl_26_003060 := [concat(".", p) | some p in [["macos", "pwpolicy", "password_patterns"]]; not _collected(p)]

default r_appl_26_003060 := false

r_appl_26_003060 if {
	count(missing_r_appl_26_003060) == 0
	some p in input.macos.pwpolicy.password_patterns
	contains(p, "policyAttributePassword matches '^(?=.*[A-Z])(?=.*[a-z])(?=.*[0-9]).*$'")
}

default detail_r_appl_26_003060 := ""

detail_r_appl_26_003060 := "APPL-26-003060: Not_a_Finding" if r_appl_26_003060

detail_r_appl_26_003060 := msg if {
	not r_appl_26_003060
	count(missing_r_appl_26_003060) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-003060", concat(", ", missing_r_appl_26_003060)])
}

detail_r_appl_26_003060 := "APPL-26-003060: check failed — a pwpolicy rule \"policyAttributePassword matches '^(?=.*[A-Z])(?=.*[a-z])(?=.*[0-9]).*$'\"" if {
	not r_appl_26_003060
	count(missing_r_appl_26_003060) == 0
}

finding_r_appl_26_003060 := {
	"vuln_id": "V-277155",
	"stig_id": "APPL-26-003060",
	"severity": "CAT II",
	"rule_title": "The macOS system must require that passwords contain a minimum of one lowercase character and one uppercase character.",
	"check_type": "machine",
	"status": status_r_appl_26_003060,
	"detail": detail_r_appl_26_003060,
}

default status_r_appl_26_003060 := "Open"

status_r_appl_26_003060 := "Not_a_Finding" if r_appl_26_003060

# APPL-26-003070 | V-277156 | CAT II | machine
missing_r_appl_26_003070 := [concat(".", p) | some p in [["macos", "pwpolicy", "policyAttributeMinimumLifetimeHours"]]; not _collected(p)]

default r_appl_26_003070 := false

r_appl_26_003070 if {
	count(missing_r_appl_26_003070) == 0
	vals := _pw("policyAttributeMinimumLifetimeHours")
	every v in vals {
		is_number(v)
		v >= 24
	}
}

default detail_r_appl_26_003070 := ""

detail_r_appl_26_003070 := "APPL-26-003070: Not_a_Finding" if r_appl_26_003070

detail_r_appl_26_003070 := msg if {
	not r_appl_26_003070
	count(missing_r_appl_26_003070) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-003070", concat(", ", missing_r_appl_26_003070)])
}

detail_r_appl_26_003070 := "APPL-26-003070: check failed — every pwpolicy policyAttributeMinimumLifetimeHours must be at least 24" if {
	not r_appl_26_003070
	count(missing_r_appl_26_003070) == 0
}

finding_r_appl_26_003070 := {
	"vuln_id": "V-277156",
	"stig_id": "APPL-26-003070",
	"severity": "CAT II",
	"rule_title": "The macOS system must set minimum password lifetime to 24 hours.",
	"check_type": "machine",
	"status": status_r_appl_26_003070,
	"detail": detail_r_appl_26_003070,
}

default status_r_appl_26_003070 := "Open"

status_r_appl_26_003070 := "Not_a_Finding" if r_appl_26_003070

# APPL-26-003080 | V-277157 | CAT II | machine
missing_r_appl_26_003080 := [concat(".", p) | some p in [["macos", "pwpolicy", "policyAttributeInactiveDays"]]; not _collected(p)]

default r_appl_26_003080 := false

r_appl_26_003080 if {
	count(missing_r_appl_26_003080) == 0
	vals := _pw("policyAttributeInactiveDays")
	every v in vals {
		v == 35
	}
}

default detail_r_appl_26_003080 := ""

detail_r_appl_26_003080 := "APPL-26-003080: Not_a_Finding" if r_appl_26_003080

detail_r_appl_26_003080 := msg if {
	not r_appl_26_003080
	count(missing_r_appl_26_003080) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-003080", concat(", ", missing_r_appl_26_003080)])
}

detail_r_appl_26_003080 := "APPL-26-003080: check failed — pwpolicy policyAttributeInactiveDays must be exactly 35" if {
	not r_appl_26_003080
	count(missing_r_appl_26_003080) == 0
}

finding_r_appl_26_003080 := {
	"vuln_id": "V-277157",
	"stig_id": "APPL-26-003080",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable accounts after 35 days of inactivity.",
	"check_type": "machine",
	"status": status_r_appl_26_003080,
	"detail": detail_r_appl_26_003080,
}

default status_r_appl_26_003080 := "Open"

status_r_appl_26_003080 := "Not_a_Finding" if r_appl_26_003080

# APPL-26-004001 | V-277158 | CAT II | machine
missing_r_appl_26_004001 := [concat(".", p) | some p in [["macos", "files", "asl_files"], ["collection_status", "asl_files"]]; not _collected(p)]

default r_appl_26_004001 := false

_ok_r_appl_26_004001(o) if {
	o.owner == "root"
	o.group == "wheel"
}

r_appl_26_004001 if {
	count(missing_r_appl_26_004001) == 0
	is_array(input.macos.files.asl_files)
	_ran("asl_files")
	every f in input.macos.files.asl_files {
		_ok_r_appl_26_004001(f)
	}
}

default detail_r_appl_26_004001 := ""

detail_r_appl_26_004001 := "APPL-26-004001: Not_a_Finding" if r_appl_26_004001

detail_r_appl_26_004001 := msg if {
	not r_appl_26_004001
	count(missing_r_appl_26_004001) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-004001", concat(", ", missing_r_appl_26_004001)])
}

detail_r_appl_26_004001 := msg if {
	not r_appl_26_004001
	count(missing_r_appl_26_004001) == 0
	bad := [f.path | some f in input.macos.files.asl_files; not _ok_r_appl_26_004001(f)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["APPL-26-004001", "every file named by a '>' line in /etc/asl.conf and /etc/asl/* is owned root:wheel", _names_or_none(bad)])
}

finding_r_appl_26_004001 := {
	"vuln_id": "V-277158",
	"stig_id": "APPL-26-004001",
	"severity": "CAT II",
	"rule_title": "The macOS system must configure Apple System Log (ASL) files owned by root and group to wheel.",
	"check_type": "machine",
	"status": status_r_appl_26_004001,
	"detail": detail_r_appl_26_004001,
}

default status_r_appl_26_004001 := "Open"

status_r_appl_26_004001 := "Not_a_Finding" if r_appl_26_004001

# APPL-26-004002 | V-277159 | CAT II | machine
missing_r_appl_26_004002 := [concat(".", p) | some p in [["macos", "files", "asl_files"], ["collection_status", "asl_files"]]; not _collected(p)]

default r_appl_26_004002 := false

_ok_r_appl_26_004002(o) if {
	_mode(o.mode) == "640"
}

r_appl_26_004002 if {
	count(missing_r_appl_26_004002) == 0
	is_array(input.macos.files.asl_files)
	_ran("asl_files")
	every f in input.macos.files.asl_files {
		_ok_r_appl_26_004002(f)
	}
}

default detail_r_appl_26_004002 := ""

detail_r_appl_26_004002 := "APPL-26-004002: Not_a_Finding" if r_appl_26_004002

detail_r_appl_26_004002 := msg if {
	not r_appl_26_004002
	count(missing_r_appl_26_004002) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-004002", concat(", ", missing_r_appl_26_004002)])
}

detail_r_appl_26_004002 := msg if {
	not r_appl_26_004002
	count(missing_r_appl_26_004002) == 0
	bad := [f.path | some f in input.macos.files.asl_files; not _ok_r_appl_26_004002(f)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["APPL-26-004002", "every ASL file is mode 640 exactly (DISA's command flags any mode other than 640)", _names_or_none(bad)])
}

finding_r_appl_26_004002 := {
	"vuln_id": "V-277159",
	"stig_id": "APPL-26-004002",
	"severity": "CAT II",
	"rule_title": "The macOS system must configure Apple System Log (ASL) files to mode 640 or less permissive.",
	"check_type": "machine",
	"status": status_r_appl_26_004002,
	"detail": detail_r_appl_26_004002,
}

default status_r_appl_26_004002 := "Open"

status_r_appl_26_004002 := "Not_a_Finding" if r_appl_26_004002

# APPL-26-004022 | V-277160 | CAT II | machine
missing_r_appl_26_004022 := [concat(".", p) | some p in [["macos", "sudo_v"]]; not _collected(p)]

default r_appl_26_004022 := false

r_appl_26_004022 if {
	count(missing_r_appl_26_004022) == 0
	_line_count(input.macos.sudo_v, `Authentication timestamp timeout: 0\.0 minutes`) == 1
}

default detail_r_appl_26_004022 := ""

detail_r_appl_26_004022 := "APPL-26-004022: Not_a_Finding" if r_appl_26_004022

detail_r_appl_26_004022 := msg if {
	not r_appl_26_004022
	count(missing_r_appl_26_004022) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-004022", concat(", ", missing_r_appl_26_004022)])
}

detail_r_appl_26_004022 := "APPL-26-004022: check failed — sudo -V must report \"Authentication timestamp timeout: 0.0 minutes\"" if {
	not r_appl_26_004022
	count(missing_r_appl_26_004022) == 0
}

finding_r_appl_26_004022 := {
	"vuln_id": "V-277160",
	"stig_id": "APPL-26-004022",
	"severity": "CAT II",
	"rule_title": "The macOS system must require users to reauthenticate for privilege escalation when using the \"sudo\" command.",
	"check_type": "machine",
	"status": status_r_appl_26_004022,
	"detail": detail_r_appl_26_004022,
}

default status_r_appl_26_004022 := "Open"

status_r_appl_26_004022 := "Not_a_Finding" if r_appl_26_004022

# APPL-26-004030 | V-277161 | CAT II | machine
missing_r_appl_26_004030 := [concat(".", p) | some p in [["macos", "files", "newsyslog_files"], ["collection_status", "newsyslog_files"]]; not _collected(p)]

default r_appl_26_004030 := false

_ok_r_appl_26_004030(o) if {
	o.owner == "root"
	o.group == "wheel"
}

r_appl_26_004030 if {
	count(missing_r_appl_26_004030) == 0
	is_array(input.macos.files.newsyslog_files)
	_ran("newsyslog_files")
	every f in input.macos.files.newsyslog_files {
		_ok_r_appl_26_004030(f)
	}
}

default detail_r_appl_26_004030 := ""

detail_r_appl_26_004030 := "APPL-26-004030: Not_a_Finding" if r_appl_26_004030

detail_r_appl_26_004030 := msg if {
	not r_appl_26_004030
	count(missing_r_appl_26_004030) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-004030", concat(", ", missing_r_appl_26_004030)])
}

detail_r_appl_26_004030 := msg if {
	not r_appl_26_004030
	count(missing_r_appl_26_004030) == 0
	bad := [f.path | some f in input.macos.files.newsyslog_files; not _ok_r_appl_26_004030(f)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["APPL-26-004030", "every file listed in /etc/newsyslog.conf is owned root:wheel", _names_or_none(bad)])
}

finding_r_appl_26_004030 := {
	"vuln_id": "V-277161",
	"stig_id": "APPL-26-004030",
	"severity": "CAT II",
	"rule_title": "The macOS system must configure system log files owned by root and group to wheel.",
	"check_type": "machine",
	"status": status_r_appl_26_004030,
	"detail": detail_r_appl_26_004030,
}

default status_r_appl_26_004030 := "Open"

status_r_appl_26_004030 := "Not_a_Finding" if r_appl_26_004030

# APPL-26-004040 | V-277162 | CAT II | machine
missing_r_appl_26_004040 := [concat(".", p) | some p in [["macos", "files", "newsyslog_files"], ["collection_status", "newsyslog_files"]]; not _collected(p)]

default r_appl_26_004040 := false

_ok_r_appl_26_004040(o) if {
	_mode(o.mode) == "640"
}

r_appl_26_004040 if {
	count(missing_r_appl_26_004040) == 0
	is_array(input.macos.files.newsyslog_files)
	_ran("newsyslog_files")
	every f in input.macos.files.newsyslog_files {
		_ok_r_appl_26_004040(f)
	}
}

default detail_r_appl_26_004040 := ""

detail_r_appl_26_004040 := "APPL-26-004040: Not_a_Finding" if r_appl_26_004040

detail_r_appl_26_004040 := msg if {
	not r_appl_26_004040
	count(missing_r_appl_26_004040) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-004040", concat(", ", missing_r_appl_26_004040)])
}

detail_r_appl_26_004040 := msg if {
	not r_appl_26_004040
	count(missing_r_appl_26_004040) == 0
	bad := [f.path | some f in input.macos.files.newsyslog_files; not _ok_r_appl_26_004040(f)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["APPL-26-004040", "every file listed in /etc/newsyslog.conf is mode 640 exactly (DISA's command flags any mode other than 640)", _names_or_none(bad)])
}

finding_r_appl_26_004040 := {
	"vuln_id": "V-277162",
	"stig_id": "APPL-26-004040",
	"severity": "CAT II",
	"rule_title": "The macOS system must configure system log files to mode 640 or less permissive.",
	"check_type": "machine",
	"status": status_r_appl_26_004040,
	"detail": detail_r_appl_26_004040,
}

default status_r_appl_26_004040 := "Open"

status_r_appl_26_004040 := "Not_a_Finding" if r_appl_26_004040

# APPL-26-004050 | V-277163 | CAT III | machine
missing_r_appl_26_004050 := [concat(".", p) | some p in [["macos", "asl_install_log"]]; not _collected(p)]

default r_appl_26_004050 := false

r_appl_26_004050 if {
	count(missing_r_appl_26_004050) == 0
	is_number(input.macos.asl_install_log.config_files)
	input.macos.asl_install_log.config_files <= 1
	input.macos.asl_install_log.all_max == false
	_num(input.macos.asl_install_log.ttl_days) >= 365
}

default detail_r_appl_26_004050 := ""

detail_r_appl_26_004050 := "APPL-26-004050: Not_a_Finding" if r_appl_26_004050

detail_r_appl_26_004050 := msg if {
	not r_appl_26_004050
	count(missing_r_appl_26_004050) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-004050", concat(", ", missing_r_appl_26_004050)])
}

detail_r_appl_26_004050 := "APPL-26-004050: check failed — aslmanager -dd for /var/log/install.log: one config file, no all_max setting, TTL at least 365 days" if {
	not r_appl_26_004050
	count(missing_r_appl_26_004050) == 0
}

finding_r_appl_26_004050 := {
	"vuln_id": "V-277163",
	"stig_id": "APPL-26-004050",
	"severity": "CAT III",
	"rule_title": "The macOS system must configure install.log retention to 365.",
	"check_type": "machine",
	"status": status_r_appl_26_004050,
	"detail": detail_r_appl_26_004050,
}

default status_r_appl_26_004050 := "Open"

status_r_appl_26_004050 := "Not_a_Finding" if r_appl_26_004050

# APPL-26-004060 | V-277164 | CAT II | machine
missing_r_appl_26_004060 := [concat(".", p) | some p in [["macos", "sudo_v"]]; not _collected(p)]

default r_appl_26_004060 := false

r_appl_26_004060 if {
	count(missing_r_appl_26_004060) == 0
	some l in input.macos.sudo_v
	startswith(l, "Type of authentication timestamp record: ")
	trim_prefix(l, "Type of authentication timestamp record: ") == "tty"
}

default detail_r_appl_26_004060 := ""

detail_r_appl_26_004060 := "APPL-26-004060: Not_a_Finding" if r_appl_26_004060

detail_r_appl_26_004060 := msg if {
	not r_appl_26_004060
	count(missing_r_appl_26_004060) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-004060", concat(", ", missing_r_appl_26_004060)])
}

detail_r_appl_26_004060 := "APPL-26-004060: check failed — sudo -V \"Type of authentication timestamp record\" must be tty" if {
	not r_appl_26_004060
	count(missing_r_appl_26_004060) == 0
}

finding_r_appl_26_004060 := {
	"vuln_id": "V-277164",
	"stig_id": "APPL-26-004060",
	"severity": "CAT II",
	"rule_title": "The macOS system must configure sudoers timestamp type.",
	"check_type": "machine",
	"status": status_r_appl_26_004060,
	"detail": detail_r_appl_26_004060,
}

default status_r_appl_26_004060 := "Open"

status_r_appl_26_004060 := "Not_a_Finding" if r_appl_26_004060

# APPL-26-005001 | V-277165 | CAT I | machine
missing_r_appl_26_005001 := [concat(".", p) | some p in [["macos", "csrutil_status"]]; not _collected(p)]

default r_appl_26_005001 := false

r_appl_26_005001 if {
	count(missing_r_appl_26_005001) == 0
	contains(input.macos.csrutil_status, "System Integrity Protection status: enabled.")
}

default detail_r_appl_26_005001 := ""

detail_r_appl_26_005001 := "APPL-26-005001: Not_a_Finding" if r_appl_26_005001

detail_r_appl_26_005001 := msg if {
	not r_appl_26_005001
	count(missing_r_appl_26_005001) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-005001", concat(", ", missing_r_appl_26_005001)])
}

detail_r_appl_26_005001 := "APPL-26-005001: check failed — csrutil status must report \"System Integrity Protection status: enabled.\"" if {
	not r_appl_26_005001
	count(missing_r_appl_26_005001) == 0
}

finding_r_appl_26_005001 := {
	"vuln_id": "V-277165",
	"stig_id": "APPL-26-005001",
	"severity": "CAT I",
	"rule_title": "The macOS system must ensure System Integrity Protection (SIP) is enabled.",
	"check_type": "machine",
	"status": status_r_appl_26_005001,
	"detail": detail_r_appl_26_005001,
}

default status_r_appl_26_005001 := "Open"

status_r_appl_26_005001 := "Not_a_Finding" if r_appl_26_005001

# APPL-26-005020 | V-277166 | CAT I | machine
missing_r_appl_26_005020 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.MCX"], ["macos", "fdesetup_status"]]; not _collected(p)]

default r_appl_26_005020 := false

r_appl_26_005020 if {
	count(missing_r_appl_26_005020) == 0
	input.macos.prefs["com.apple.MCX"].dontAllowFDEDisable == true
	contains(input.macos.fdesetup_status, "FileVault is On.")
}

default detail_r_appl_26_005020 := ""

detail_r_appl_26_005020 := "APPL-26-005020: Not_a_Finding" if r_appl_26_005020

detail_r_appl_26_005020 := msg if {
	not r_appl_26_005020
	count(missing_r_appl_26_005020) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-005020", concat(", ", missing_r_appl_26_005020)])
}

detail_r_appl_26_005020 := "APPL-26-005020: check failed — com.apple.MCX dontAllowFDEDisable true and fdesetup status \"FileVault is On.\"" if {
	not r_appl_26_005020
	count(missing_r_appl_26_005020) == 0
}

finding_r_appl_26_005020 := {
	"vuln_id": "V-277166",
	"stig_id": "APPL-26-005020",
	"severity": "CAT I",
	"rule_title": "The macOS system must enforce FileVault.",
	"check_type": "machine",
	"status": status_r_appl_26_005020,
	"detail": detail_r_appl_26_005020,
}

default status_r_appl_26_005020 := "Open"

status_r_appl_26_005020 := "Not_a_Finding" if r_appl_26_005020

# APPL-26-005050 | V-277167 | CAT II | machine
missing_r_appl_26_005050 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.security.firewall"]]; not _collected(p)]

default r_appl_26_005050 := false

r_appl_26_005050 if {
	count(missing_r_appl_26_005050) == 0
	input.macos.prefs["com.apple.security.firewall"].EnableFirewall == true
}

default detail_r_appl_26_005050 := ""

detail_r_appl_26_005050 := "APPL-26-005050: Not_a_Finding" if r_appl_26_005050

detail_r_appl_26_005050 := msg if {
	not r_appl_26_005050
	count(missing_r_appl_26_005050) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-005050", concat(", ", missing_r_appl_26_005050)])
}

detail_r_appl_26_005050 := "APPL-26-005050: check failed — managed preference com.apple.security.firewall EnableFirewall must be true" if {
	not r_appl_26_005050
	count(missing_r_appl_26_005050) == 0
}

finding_r_appl_26_005050 := {
	"vuln_id": "V-277167",
	"stig_id": "APPL-26-005050",
	"severity": "CAT II",
	"rule_title": "The macOS system must enable macOS Application Firewall.",
	"check_type": "machine",
	"status": status_r_appl_26_005050,
	"detail": detail_r_appl_26_005050,
}

default status_r_appl_26_005050 := "Open"

status_r_appl_26_005050 := "Not_a_Finding" if r_appl_26_005050

# APPL-26-005052 | V-277168 | CAT II | machine
missing_r_appl_26_005052 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.loginwindow"]]; not _collected(p)]

default r_appl_26_005052 := false

r_appl_26_005052 if {
	count(missing_r_appl_26_005052) == 0
	input.macos.prefs["com.apple.loginwindow"].SHOWFULLNAME == true
}

default detail_r_appl_26_005052 := ""

detail_r_appl_26_005052 := "APPL-26-005052: Not_a_Finding" if r_appl_26_005052

detail_r_appl_26_005052 := msg if {
	not r_appl_26_005052
	count(missing_r_appl_26_005052) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-005052", concat(", ", missing_r_appl_26_005052)])
}

detail_r_appl_26_005052 := "APPL-26-005052: check failed — managed preference com.apple.loginwindow SHOWFULLNAME must be true" if {
	not r_appl_26_005052
	count(missing_r_appl_26_005052) == 0
}

finding_r_appl_26_005052 := {
	"vuln_id": "V-277168",
	"stig_id": "APPL-26-005052",
	"severity": "CAT II",
	"rule_title": "The macOS system must configure the login window to prompt for username and password.",
	"check_type": "machine",
	"status": status_r_appl_26_005052,
	"detail": detail_r_appl_26_005052,
}

default status_r_appl_26_005052 := "Open"

status_r_appl_26_005052 := "Not_a_Finding" if r_appl_26_005052

# APPL-26-005054 | V-277169 | CAT II | machine
missing_r_appl_26_005054 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.SetupAssistant.managed"]]; not _collected(p)]

default r_appl_26_005054 := false

r_appl_26_005054 if {
	count(missing_r_appl_26_005054) == 0
	some x in input.macos.prefs["com.apple.SetupAssistant.managed"].SkipSetupItems
	x == "Biometric"
}

default detail_r_appl_26_005054 := ""

detail_r_appl_26_005054 := "APPL-26-005054: Not_a_Finding" if r_appl_26_005054

detail_r_appl_26_005054 := msg if {
	not r_appl_26_005054
	count(missing_r_appl_26_005054) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-005054", concat(", ", missing_r_appl_26_005054)])
}

detail_r_appl_26_005054 := "APPL-26-005054: check failed — com.apple.SetupAssistant.managed SkipSetupItems must contain \"Biometric\"" if {
	not r_appl_26_005054
	count(missing_r_appl_26_005054) == 0
}

finding_r_appl_26_005054 := {
	"vuln_id": "V-277169",
	"stig_id": "APPL-26-005054",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable the TouchID prompt during Setup Assistant.",
	"check_type": "machine",
	"status": status_r_appl_26_005054,
	"detail": detail_r_appl_26_005054,
}

default status_r_appl_26_005054 := "Open"

status_r_appl_26_005054 := "Not_a_Finding" if r_appl_26_005054

# APPL-26-005055 | V-277170 | CAT II | machine
missing_r_appl_26_005055 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.SetupAssistant.managed"]]; not _collected(p)]

default r_appl_26_005055 := false

r_appl_26_005055 if {
	count(missing_r_appl_26_005055) == 0
	some x in input.macos.prefs["com.apple.SetupAssistant.managed"].SkipSetupItems
	x == "ScreenTime"
}

default detail_r_appl_26_005055 := ""

detail_r_appl_26_005055 := "APPL-26-005055: Not_a_Finding" if r_appl_26_005055

detail_r_appl_26_005055 := msg if {
	not r_appl_26_005055
	count(missing_r_appl_26_005055) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-005055", concat(", ", missing_r_appl_26_005055)])
}

detail_r_appl_26_005055 := "APPL-26-005055: check failed — com.apple.SetupAssistant.managed SkipSetupItems must contain \"ScreenTime\"" if {
	not r_appl_26_005055
	count(missing_r_appl_26_005055) == 0
}

finding_r_appl_26_005055 := {
	"vuln_id": "V-277170",
	"stig_id": "APPL-26-005055",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable the Screen Time prompt during Setup Assistant.",
	"check_type": "machine",
	"status": status_r_appl_26_005055,
	"detail": detail_r_appl_26_005055,
}

default status_r_appl_26_005055 := "Open"

status_r_appl_26_005055 := "Not_a_Finding" if r_appl_26_005055

# APPL-26-005056 | V-277171 | CAT II | machine
missing_r_appl_26_005056 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.SetupAssistant.managed"]]; not _collected(p)]

default r_appl_26_005056 := false

r_appl_26_005056 if {
	count(missing_r_appl_26_005056) == 0
	some x in input.macos.prefs["com.apple.SetupAssistant.managed"].SkipSetupItems
	x == "WatchMigration"
}

default detail_r_appl_26_005056 := ""

detail_r_appl_26_005056 := "APPL-26-005056: Not_a_Finding" if r_appl_26_005056

detail_r_appl_26_005056 := msg if {
	not r_appl_26_005056
	count(missing_r_appl_26_005056) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-005056", concat(", ", missing_r_appl_26_005056)])
}

detail_r_appl_26_005056 := "APPL-26-005056: check failed — com.apple.SetupAssistant.managed SkipSetupItems must contain \"WatchMigration\"" if {
	not r_appl_26_005056
	count(missing_r_appl_26_005056) == 0
}

finding_r_appl_26_005056 := {
	"vuln_id": "V-277171",
	"stig_id": "APPL-26-005056",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable Unlock with Apple Watch during Setup Assistant.",
	"check_type": "machine",
	"status": status_r_appl_26_005056,
	"detail": detail_r_appl_26_005056,
}

default status_r_appl_26_005056 := "Open"

status_r_appl_26_005056 := "Not_a_Finding" if r_appl_26_005056

# APPL-26-005058 | V-277172 | CAT II | machine
missing_r_appl_26_005058 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.applicationaccess"]]; not _collected(p)]

default r_appl_26_005058 := false

r_appl_26_005058 if {
	count(missing_r_appl_26_005058) == 0
	input.macos.prefs["com.apple.applicationaccess"].allowActivityContinuation == false
}

default detail_r_appl_26_005058 := ""

detail_r_appl_26_005058 := "APPL-26-005058: Not_a_Finding" if r_appl_26_005058

detail_r_appl_26_005058 := msg if {
	not r_appl_26_005058
	count(missing_r_appl_26_005058) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-005058", concat(", ", missing_r_appl_26_005058)])
}

detail_r_appl_26_005058 := "APPL-26-005058: check failed — managed preference com.apple.applicationaccess allowActivityContinuation must be false" if {
	not r_appl_26_005058
	count(missing_r_appl_26_005058) == 0
}

finding_r_appl_26_005058 := {
	"vuln_id": "V-277172",
	"stig_id": "APPL-26-005058",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable Handoff.",
	"check_type": "machine",
	"status": status_r_appl_26_005058,
	"detail": detail_r_appl_26_005058,
}

default status_r_appl_26_005058 := "Open"

status_r_appl_26_005058 := "Not_a_Finding" if r_appl_26_005058

# APPL-26-005060 | V-277173 | CAT II | machine
missing_r_appl_26_005060 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.applicationaccess"]]; not _collected(p)]

default r_appl_26_005060 := false

r_appl_26_005060 if {
	count(missing_r_appl_26_005060) == 0
	input.macos.prefs["com.apple.applicationaccess"].allowPasswordProximityRequests == false
}

default detail_r_appl_26_005060 := ""

detail_r_appl_26_005060 := "APPL-26-005060: Not_a_Finding" if r_appl_26_005060

detail_r_appl_26_005060 := msg if {
	not r_appl_26_005060
	count(missing_r_appl_26_005060) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-005060", concat(", ", missing_r_appl_26_005060)])
}

detail_r_appl_26_005060 := "APPL-26-005060: check failed — managed preference com.apple.applicationaccess allowPasswordProximityRequests must be false" if {
	not r_appl_26_005060
	count(missing_r_appl_26_005060) == 0
}

finding_r_appl_26_005060 := {
	"vuln_id": "V-277173",
	"stig_id": "APPL-26-005060",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable proximity-based password sharing requests.",
	"check_type": "machine",
	"status": status_r_appl_26_005060,
	"detail": detail_r_appl_26_005060,
}

default status_r_appl_26_005060 := "Open"

status_r_appl_26_005060 := "Not_a_Finding" if r_appl_26_005060

# APPL-26-005061 | V-277174 | CAT II | machine
missing_r_appl_26_005061 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.applicationaccess"]]; not _collected(p)]

default r_appl_26_005061 := false

r_appl_26_005061 if {
	count(missing_r_appl_26_005061) == 0
	input.macos.prefs["com.apple.applicationaccess"].allowEraseContentAndSettings == false
}

default detail_r_appl_26_005061 := ""

detail_r_appl_26_005061 := "APPL-26-005061: Not_a_Finding" if r_appl_26_005061

detail_r_appl_26_005061 := msg if {
	not r_appl_26_005061
	count(missing_r_appl_26_005061) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-005061", concat(", ", missing_r_appl_26_005061)])
}

detail_r_appl_26_005061 := "APPL-26-005061: check failed — managed preference com.apple.applicationaccess allowEraseContentAndSettings must be false" if {
	not r_appl_26_005061
	count(missing_r_appl_26_005061) == 0
}

finding_r_appl_26_005061 := {
	"vuln_id": "V-277174",
	"stig_id": "APPL-26-005061",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable Erase Content and Settings.",
	"check_type": "machine",
	"status": status_r_appl_26_005061,
	"detail": detail_r_appl_26_005061,
}

default status_r_appl_26_005061 := "Open"

status_r_appl_26_005061 := "Not_a_Finding" if r_appl_26_005061

# APPL-26-005070 | V-277175 | CAT II | machine
missing_r_appl_26_005070 := [concat(".", p) | some p in [["macos", "security_info", "AuthenticatedRootVolumeEnabled"]]; not _collected(p)]

default r_appl_26_005070 := false

r_appl_26_005070 if {
	count(missing_r_appl_26_005070) == 0
	input.macos.security_info.AuthenticatedRootVolumeEnabled == 1
}

default detail_r_appl_26_005070 := ""

detail_r_appl_26_005070 := "APPL-26-005070: Not_a_Finding" if r_appl_26_005070

detail_r_appl_26_005070 := msg if {
	not r_appl_26_005070
	count(missing_r_appl_26_005070) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-005070", concat(", ", missing_r_appl_26_005070)])
}

detail_r_appl_26_005070 := "APPL-26-005070: check failed — mdmclient QuerySecurityInfo AuthenticatedRootVolumeEnabled must be 1" if {
	not r_appl_26_005070
	count(missing_r_appl_26_005070) == 0
}

finding_r_appl_26_005070 := {
	"vuln_id": "V-277175",
	"stig_id": "APPL-26-005070",
	"severity": "CAT II",
	"rule_title": "The macOS system must enable Authenticated Root.",
	"check_type": "machine",
	"status": status_r_appl_26_005070,
	"detail": detail_r_appl_26_005070,
}

default status_r_appl_26_005070 := "Open"

status_r_appl_26_005070 := "Not_a_Finding" if r_appl_26_005070

# APPL-26-005080 | V-277176 | CAT II | machine
missing_r_appl_26_005080 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.applicationaccess.new"]]; not _collected(p)]

default r_appl_26_005080 := false

r_appl_26_005080 if {
	count(missing_r_appl_26_005080) == 0
	input.macos.prefs["com.apple.applicationaccess.new"].familyControlsEnabled == true
	some p in input.macos.prefs["com.apple.applicationaccess.new"].pathBlackList
	p == "/Users/"
}

default detail_r_appl_26_005080 := ""

detail_r_appl_26_005080 := "APPL-26-005080: Not_a_Finding" if r_appl_26_005080

detail_r_appl_26_005080 := msg if {
	not r_appl_26_005080
	count(missing_r_appl_26_005080) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-005080", concat(", ", missing_r_appl_26_005080)])
}

detail_r_appl_26_005080 := "APPL-26-005080: check failed — com.apple.applicationaccess.new familyControlsEnabled true and pathBlackList contains /Users/" if {
	not r_appl_26_005080
	count(missing_r_appl_26_005080) == 0
}

finding_r_appl_26_005080 := {
	"vuln_id": "V-277176",
	"stig_id": "APPL-26-005080",
	"severity": "CAT II",
	"rule_title": "The macOS system must prohibit user installation of software into /users/.",
	"check_type": "machine",
	"status": status_r_appl_26_005080,
	"detail": detail_r_appl_26_005080,
}

default status_r_appl_26_005080 := "Open"

status_r_appl_26_005080 := "Not_a_Finding" if r_appl_26_005080

# APPL-26-005090 | V-277177 | CAT II | machine
missing_r_appl_26_005090 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.applicationaccess"]]; not _collected(p)]

default r_appl_26_005090 := false

r_appl_26_005090 if {
	count(missing_r_appl_26_005090) == 0
	is_object(input.macos.prefs["com.apple.applicationaccess"])
	object.get(input.macos.prefs["com.apple.applicationaccess"], "allowUSBRestrictedMode", null) in {null, true}
}

default detail_r_appl_26_005090 := ""

detail_r_appl_26_005090 := "APPL-26-005090: Not_a_Finding" if r_appl_26_005090

detail_r_appl_26_005090 := msg if {
	not r_appl_26_005090
	count(missing_r_appl_26_005090) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-005090", concat(", ", missing_r_appl_26_005090)])
}

detail_r_appl_26_005090 := "APPL-26-005090: check failed — com.apple.applicationaccess allowUSBRestrictedMode must be true or unset (DISA's script passes when it is true or unset; the domain must have been read; any other type is Open)" if {
	not r_appl_26_005090
	count(missing_r_appl_26_005090) == 0
}

finding_r_appl_26_005090 := {
	"vuln_id": "V-277177",
	"stig_id": "APPL-26-005090",
	"severity": "CAT II",
	"rule_title": "The macOS system must authorize USB devices before allowing connection.",
	"check_type": "machine",
	"status": status_r_appl_26_005090,
	"detail": detail_r_appl_26_005090,
}

default status_r_appl_26_005090 := "Open"

status_r_appl_26_005090 := "Not_a_Finding" if r_appl_26_005090

# APPL-26-005100 | V-277178 | CAT II | machine
missing_r_appl_26_005100 := [concat(".", p) | some p in [["macos", "security_info", "SecureBootLevel"]]; not _collected(p)]

default r_appl_26_005100 := false

r_appl_26_005100 if {
	count(missing_r_appl_26_005100) == 0
	input.macos.security_info.SecureBootLevel == "full"
}

default detail_r_appl_26_005100 := ""

detail_r_appl_26_005100 := "APPL-26-005100: Not_a_Finding" if r_appl_26_005100

detail_r_appl_26_005100 := msg if {
	not r_appl_26_005100
	count(missing_r_appl_26_005100) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-005100", concat(", ", missing_r_appl_26_005100)])
}

detail_r_appl_26_005100 := "APPL-26-005100: check failed — mdmclient QuerySecurityInfo SecureBootLevel must be \"full\"" if {
	not r_appl_26_005100
	count(missing_r_appl_26_005100) == 0
}

finding_r_appl_26_005100 := {
	"vuln_id": "V-277178",
	"stig_id": "APPL-26-005100",
	"severity": "CAT II",
	"rule_title": "The macOS system must ensure Secure Boot level is set to \"full\".",
	"check_type": "machine",
	"status": status_r_appl_26_005100,
	"detail": detail_r_appl_26_005100,
}

default status_r_appl_26_005100 := "Open"

status_r_appl_26_005100 := "Not_a_Finding" if r_appl_26_005100

# APPL-26-005110 | V-277179 | CAT II | machine
missing_r_appl_26_005110 := [concat(".", p) | some p in [["macos", "mdm_enrollment"]]; not _collected(p)]

default r_appl_26_005110 := false

r_appl_26_005110 if {
	count(missing_r_appl_26_005110) == 0
	contains(input.macos.mdm_enrollment, "Yes (User Approved)")
}

default detail_r_appl_26_005110 := ""

detail_r_appl_26_005110 := "APPL-26-005110: Not_a_Finding" if r_appl_26_005110

detail_r_appl_26_005110 := msg if {
	not r_appl_26_005110
	count(missing_r_appl_26_005110) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-005110", concat(", ", missing_r_appl_26_005110)])
}

detail_r_appl_26_005110 := "APPL-26-005110: check failed — profiles status -type enrollment: MDM enrollment \"Yes (User Approved)\"" if {
	not r_appl_26_005110
	count(missing_r_appl_26_005110) == 0
}

finding_r_appl_26_005110 := {
	"vuln_id": "V-277179",
	"stig_id": "APPL-26-005110",
	"severity": "CAT II",
	"rule_title": "The macOS system must enforce enrollment in Mobile Device Management (MDM).",
	"check_type": "machine",
	"status": status_r_appl_26_005110,
	"detail": detail_r_appl_26_005110,
}

default status_r_appl_26_005110 := "Open"

status_r_appl_26_005110 := "Not_a_Finding" if r_appl_26_005110

# APPL-26-005120 | V-277180 | CAT II | machine
missing_r_appl_26_005120 := [concat(".", p) | some p in [["macos", "security_info", "IsRecoveryLockEnabled"], ["macos", "hardware", "apple_silicon"]]; not _collected(p)]

default r_appl_26_005120 := false

r_appl_26_005120 if {
	count(missing_r_appl_26_005120) == 0
	input.macos.security_info.IsRecoveryLockEnabled == 1
	input.macos.hardware.apple_silicon == true
}

na_missing_r_appl_26_005120 := [concat(".", p) | some p in [["macos", "hardware", "apple_silicon"]]; not _collected(p)]

default na_r_appl_26_005120 := false

na_r_appl_26_005120 if {
	count(na_missing_r_appl_26_005120) == 0
	not r_appl_26_005120
	input.macos.hardware.apple_silicon == false
}

default detail_r_appl_26_005120 := ""

detail_r_appl_26_005120 := "APPL-26-005120: Not_a_Finding" if r_appl_26_005120

detail_r_appl_26_005120 := "APPL-26-005120: Not_Applicable — not applicable on Intel (non-Apple silicon) systems" if na_r_appl_26_005120

detail_r_appl_26_005120 := msg if {
	not r_appl_26_005120
	not na_r_appl_26_005120
	count(missing_r_appl_26_005120) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-005120", concat(", ", missing_r_appl_26_005120)])
}

detail_r_appl_26_005120 := "APPL-26-005120: check failed — mdmclient QuerySecurityInfo IsRecoveryLockEnabled must be 1" if {
	not r_appl_26_005120
	not na_r_appl_26_005120
	count(missing_r_appl_26_005120) == 0
}

finding_r_appl_26_005120 := {
	"vuln_id": "V-277180",
	"stig_id": "APPL-26-005120",
	"severity": "CAT II",
	"rule_title": "The macOS system must enable Recovery Lock.",
	"check_type": "machine",
	"status": status_r_appl_26_005120,
	"detail": detail_r_appl_26_005120,
}

default status_r_appl_26_005120 := "Open"

status_r_appl_26_005120 := "Not_a_Finding" if r_appl_26_005120

status_r_appl_26_005120 := "Not_Applicable" if na_r_appl_26_005120

# APPL-26-005130 | V-277181 | CAT II | machine
missing_r_appl_26_005130 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.SoftwareUpdate"]]; not _collected(p)]

default r_appl_26_005130 := false

r_appl_26_005130 if {
	count(missing_r_appl_26_005130) == 0
	input.macos.prefs["com.apple.SoftwareUpdate"].ConfigDataInstall == true
}

default detail_r_appl_26_005130 := ""

detail_r_appl_26_005130 := "APPL-26-005130: Not_a_Finding" if r_appl_26_005130

detail_r_appl_26_005130 := msg if {
	not r_appl_26_005130
	count(missing_r_appl_26_005130) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-005130", concat(", ", missing_r_appl_26_005130)])
}

detail_r_appl_26_005130 := "APPL-26-005130: check failed — managed preference com.apple.SoftwareUpdate ConfigDataInstall must be true" if {
	not r_appl_26_005130
	count(missing_r_appl_26_005130) == 0
}

finding_r_appl_26_005130 := {
	"vuln_id": "V-277181",
	"stig_id": "APPL-26-005130",
	"severity": "CAT II",
	"rule_title": "The macOS system must enforce installation of XProtect Remediator and Gatekeeper updates automatically.",
	"check_type": "machine",
	"status": status_r_appl_26_005130,
	"detail": detail_r_appl_26_005130,
}

default status_r_appl_26_005130 := "Open"

status_r_appl_26_005130 := "Not_a_Finding" if r_appl_26_005130

# APPL-26-005140 | V-277182 | CAT II | machine
missing_r_appl_26_005140 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.applicationaccess"]]; not _collected(p)]

default r_appl_26_005140 := false

r_appl_26_005140 if {
	count(missing_r_appl_26_005140) == 0
	input.macos.prefs["com.apple.applicationaccess"].allowGenmoji == false
}

default detail_r_appl_26_005140 := ""

detail_r_appl_26_005140 := "APPL-26-005140: Not_a_Finding" if r_appl_26_005140

detail_r_appl_26_005140 := msg if {
	not r_appl_26_005140
	count(missing_r_appl_26_005140) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-005140", concat(", ", missing_r_appl_26_005140)])
}

detail_r_appl_26_005140 := "APPL-26-005140: check failed — managed preference com.apple.applicationaccess allowGenmoji must be false" if {
	not r_appl_26_005140
	count(missing_r_appl_26_005140) == 0
}

finding_r_appl_26_005140 := {
	"vuln_id": "V-277182",
	"stig_id": "APPL-26-005140",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable Genmoji AI Creation.",
	"check_type": "machine",
	"status": status_r_appl_26_005140,
	"detail": detail_r_appl_26_005140,
}

default status_r_appl_26_005140 := "Open"

status_r_appl_26_005140 := "Not_a_Finding" if r_appl_26_005140

# APPL-26-005150 | V-277183 | CAT II | machine
missing_r_appl_26_005150 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.applicationaccess"]]; not _collected(p)]

default r_appl_26_005150 := false

r_appl_26_005150 if {
	count(missing_r_appl_26_005150) == 0
	input.macos.prefs["com.apple.applicationaccess"].allowImagePlayground == false
}

default detail_r_appl_26_005150 := ""

detail_r_appl_26_005150 := "APPL-26-005150: Not_a_Finding" if r_appl_26_005150

detail_r_appl_26_005150 := msg if {
	not r_appl_26_005150
	count(missing_r_appl_26_005150) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-005150", concat(", ", missing_r_appl_26_005150)])
}

detail_r_appl_26_005150 := "APPL-26-005150: check failed — managed preference com.apple.applicationaccess allowImagePlayground must be false" if {
	not r_appl_26_005150
	count(missing_r_appl_26_005150) == 0
}

finding_r_appl_26_005150 := {
	"vuln_id": "V-277183",
	"stig_id": "APPL-26-005150",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable Apple Intelligence Image Playground.",
	"check_type": "machine",
	"status": status_r_appl_26_005150,
	"detail": detail_r_appl_26_005150,
}

default status_r_appl_26_005150 := "Open"

status_r_appl_26_005150 := "Not_a_Finding" if r_appl_26_005150

# APPL-26-005160 | V-277184 | CAT II | machine
missing_r_appl_26_005160 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.applicationaccess"]]; not _collected(p)]

default r_appl_26_005160 := false

r_appl_26_005160 if {
	count(missing_r_appl_26_005160) == 0
	input.macos.prefs["com.apple.applicationaccess"].allowWritingTools == false
}

default detail_r_appl_26_005160 := ""

detail_r_appl_26_005160 := "APPL-26-005160: Not_a_Finding" if r_appl_26_005160

detail_r_appl_26_005160 := msg if {
	not r_appl_26_005160
	count(missing_r_appl_26_005160) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-005160", concat(", ", missing_r_appl_26_005160)])
}

detail_r_appl_26_005160 := "APPL-26-005160: check failed — managed preference com.apple.applicationaccess allowWritingTools must be false" if {
	not r_appl_26_005160
	count(missing_r_appl_26_005160) == 0
}

finding_r_appl_26_005160 := {
	"vuln_id": "V-277184",
	"stig_id": "APPL-26-005160",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable Apple Intelligence Writing Tools.",
	"check_type": "machine",
	"status": status_r_appl_26_005160,
	"detail": detail_r_appl_26_005160,
}

default status_r_appl_26_005160 := "Open"

status_r_appl_26_005160 := "Not_a_Finding" if r_appl_26_005160

# APPL-26-005170 | V-279329 | CAT II | machine
missing_r_appl_26_005170 := [concat(".", p) | some p in [["macos", "prefs", "com.apple.SetupAssistant.managed"]]; not _collected(p)]

default r_appl_26_005170 := false

r_appl_26_005170 if {
	count(missing_r_appl_26_005170) == 0
	some x in input.macos.prefs["com.apple.SetupAssistant.managed"].SkipSetupItems
	x == "Intelligence"
}

default detail_r_appl_26_005170 := ""

detail_r_appl_26_005170 := "APPL-26-005170: Not_a_Finding" if r_appl_26_005170

detail_r_appl_26_005170 := msg if {
	not r_appl_26_005170
	count(missing_r_appl_26_005170) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-005170", concat(", ", missing_r_appl_26_005170)])
}

detail_r_appl_26_005170 := "APPL-26-005170: check failed — com.apple.SetupAssistant.managed SkipSetupItems must contain \"Intelligence\"" if {
	not r_appl_26_005170
	count(missing_r_appl_26_005170) == 0
}

finding_r_appl_26_005170 := {
	"vuln_id": "V-279329",
	"stig_id": "APPL-26-005170",
	"severity": "CAT II",
	"rule_title": "The macOS system must disable Apple Intelligence during Setup Assistant.",
	"check_type": "machine",
	"status": status_r_appl_26_005170,
	"detail": detail_r_appl_26_005170,
}

default status_r_appl_26_005170 := "Open"

status_r_appl_26_005170 := "Not_a_Finding" if r_appl_26_005170

# APPL-26-006000 | V-282964 | CAT I | machine
missing_r_appl_26_006000 := [concat(".", p) | some p in [["macos", "product_version"], ["site", "supported_macos_versions"]]; not _collected(p)]

default r_appl_26_006000 := false

r_appl_26_006000 if {
	count(missing_r_appl_26_006000) == 0
	v := input.macos.product_version
	_nonempty(v)
	some s in input.site.supported_macos_versions
	_nonempty(s)
	_ver_in(v, s)
}

default detail_r_appl_26_006000 := ""

detail_r_appl_26_006000 := "APPL-26-006000: Not_a_Finding" if r_appl_26_006000

detail_r_appl_26_006000 := msg if {
	not r_appl_26_006000
	count(missing_r_appl_26_006000) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-006000", concat(", ", missing_r_appl_26_006000)])
}

detail_r_appl_26_006000 := "APPL-26-006000: check failed — sw_vers ProductVersion must be in the declared list of vendor-supported releases input.site.supported_macos_versions" if {
	not r_appl_26_006000
	count(missing_r_appl_26_006000) == 0
}

finding_r_appl_26_006000 := {
	"vuln_id": "V-282964",
	"stig_id": "APPL-26-006000",
	"severity": "CAT I",
	"rule_title": "The macOS system must be a version supported by the vendor.",
	"check_type": "machine",
	"status": status_r_appl_26_006000,
	"detail": detail_r_appl_26_006000,
}

default status_r_appl_26_006000 := "Open"

status_r_appl_26_006000 := "Not_a_Finding" if r_appl_26_006000

# APPL-26-999999 | V-277185 | CAT I | machine
missing_r_appl_26_999999 := [concat(".", p) | some p in [["macos", "softwareupdate_last_full_successful_date"], ["collected_at_epoch"]]; not _collected(p)]

default r_appl_26_999999 := false

r_appl_26_999999 if {
	count(missing_r_appl_26_999999) == 0
	d := split(trim_space(input.macos.softwareupdate_last_full_successful_date), " ")[0]
	last_day := floor(time.parse_ns("2006-01-02", d) / (86400 * 1000000000))
	now_day := floor(_num(input.collected_at_epoch) / 86400)
	now_day - last_day <= 30
}

default detail_r_appl_26_999999 := ""

detail_r_appl_26_999999 := "APPL-26-999999: Not_a_Finding" if r_appl_26_999999

detail_r_appl_26_999999 := msg if {
	not r_appl_26_999999
	count(missing_r_appl_26_999999) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["APPL-26-999999", concat(", ", missing_r_appl_26_999999)])
}

detail_r_appl_26_999999 := "APPL-26-999999: check failed — com.apple.SoftwareUpdate LastFullSuccessfulDate must be within 30 days of collection" if {
	not r_appl_26_999999
	count(missing_r_appl_26_999999) == 0
}

finding_r_appl_26_999999 := {
	"vuln_id": "V-277185",
	"stig_id": "APPL-26-999999",
	"severity": "CAT I",
	"rule_title": "The macOS system must install security-relevant software updates within 30 days unless the time period is directed by an authoritative source (e.g., IAVM, CTOs, DTMs, STIGs).",
	"check_type": "machine",
	"status": status_r_appl_26_999999,
	"detail": detail_r_appl_26_999999,
}

default status_r_appl_26_999999 := "Open"

status_r_appl_26_999999 := "Not_a_Finding" if r_appl_26_999999

# ── evidence that cannot be read (written by tools/stig_generators/evidence_guard.py) ──
# Every place below decides a rule, and a value of another kind there used to make the rule pass. A finding whose rule
# reads such a place is Open when the value cannot be read, whichever branch of the rule would have passed.

_unreadable contains "macos.audit_control.flags" if {
	v := input.macos.audit_control.flags
	not type_name(v) in {"array"}
}

_unreadable contains "macos.audit_control.flags[]" if {
	some v1 in input.macos.audit_control.flags
	not type_name(v1) in {"string"}
}

_unreadable contains "macos.audit_control.flags[]" if {
	some v1 in input.macos.audit_control.flags
	trim_space(v1) == ""
}

_unreadable contains "macos.authorizationdb[]" if {
	some v1 in input.macos.authorizationdb
	not type_name(v1) in {"object"}
}

_unreadable contains "macos.authorizationdb[]" if {
	some v1 in input.macos.authorizationdb
	count(v1) == 0
}

_unreadable contains "macos.files.asl_files[].path" if {
	some v1 in input.macos.files.asl_files
	v := v1.path
	not type_name(v) in {"string"}
}

_unreadable contains "macos.files.asl_files[].path" if {
	some v1 in input.macos.files.asl_files
	not "path" in object.keys(v1)
}

_unreadable contains "macos.files.audit_log_files[].path" if {
	some v1 in input.macos.files.audit_log_files
	v := v1.path
	not type_name(v) in {"string"}
}

_unreadable contains "macos.files.audit_log_files[].path" if {
	some v1 in input.macos.files.audit_log_files
	not "path" in object.keys(v1)
}

_unreadable contains "macos.files.home_dirs[].path" if {
	some v1 in input.macos.files.home_dirs
	v := v1.path
	not type_name(v) in {"string"}
}

_unreadable contains "macos.files.home_dirs[].path" if {
	some v1 in input.macos.files.home_dirs
	not "path" in object.keys(v1)
}

_unreadable contains "macos.files.newsyslog_files[].path" if {
	some v1 in input.macos.files.newsyslog_files
	v := v1.path
	not type_name(v) in {"string"}
}

_unreadable contains "macos.files.newsyslog_files[].path" if {
	some v1 in input.macos.files.newsyslog_files
	not "path" in object.keys(v1)
}

_unreadable contains "macos.files.policy_banner_paths[]" if {
	some v1 in input.macos.files.policy_banner_paths
	not type_name(v1) in {"string"}
}

_unreadable contains "macos.files.policy_banner_paths[]" if {
	count(input.macos.files.policy_banner_paths) > 0
	every x in input.macos.files.policy_banner_paths {
		is_string(x)
		trim_space(x) == ""
	}
}

_unreadable contains "macos.files_text.audit_warn_lines[]" if {
	some v1 in input.macos.files_text.audit_warn_lines
	not type_name(v1) in {"string"}
}

_unreadable contains "macos.launchd.print_disabled" if {
	count(input.macos.launchd.print_disabled) == 0
}

_unreadable contains "macos.launchd.print_disabled[\"com.apple.AEServer\"]" if {
	v := input.macos.launchd.print_disabled["com.apple.AEServer"]
	is_string(v)
	not v in {"disabled", "enabled"}
}

_unreadable contains "macos.launchd.print_disabled[\"com.apple.screensharing\"]" if {
	v := input.macos.launchd.print_disabled["com.apple.screensharing"]
	not type_name(v) in {"string"}
}

_unreadable contains "macos.launchd.print_disabled[\"com.apple.screensharing\"]" if {
	trim_space(input.macos.launchd.print_disabled["com.apple.screensharing"]) == ""
}

_unreadable contains "macos.launchd.print_disabled[\"com.apple.screensharing\"]" if {
	v := input.macos.launchd.print_disabled["com.apple.screensharing"]
	is_string(v)
	not v in {"disabled", "enabled"}
}

_unreadable contains "macos.launchd.print_disabled[\"com.apple.screensharing\"]" if {
	not "com.apple.screensharing" in object.keys(input.macos.launchd.print_disabled)
}

_unreadable contains "macos.launchd.print_disabled[\"com.apple.smbd\"]" if {
	v := input.macos.launchd.print_disabled["com.apple.smbd"]
	is_string(v)
	not v in {"disabled", "enabled"}
}

_unreadable contains "macos.launchd.print_disabled[\"com.apple.tftpd\"]" if {
	v := input.macos.launchd.print_disabled["com.apple.tftpd"]
	not type_name(v) in {"string"}
}

_unreadable contains "macos.launchd.print_disabled[\"com.apple.tftpd\"]" if {
	v := input.macos.launchd.print_disabled["com.apple.tftpd"]
	is_string(v)
	not v in {"disabled", "enabled"}
}

_unreadable contains "macos.launchd.print_disabled[\"com.apple.uucp\"]" if {
	v := input.macos.launchd.print_disabled["com.apple.uucp"]
	not type_name(v) in {"string"}
}

_unreadable contains "macos.launchd.print_disabled[\"com.apple.uucp\"]" if {
	trim_space(input.macos.launchd.print_disabled["com.apple.uucp"]) == ""
}

_unreadable contains "macos.launchd.print_disabled[\"com.apple.uucp\"]" if {
	v := input.macos.launchd.print_disabled["com.apple.uucp"]
	is_string(v)
	not v in {"disabled", "enabled"}
}

_unreadable contains "macos.launchd.print_disabled[\"org.apache.httpd\"]" if {
	v := input.macos.launchd.print_disabled["org.apache.httpd"]
	not type_name(v) in {"string"}
}

_unreadable contains "macos.launchd.print_disabled[\"org.apache.httpd\"]" if {
	v := input.macos.launchd.print_disabled["org.apache.httpd"]
	is_string(v)
	not v in {"disabled", "enabled"}
}

_unreadable contains "macos.launchd.system_loaded" if {
	v := input.macos.launchd.system_loaded
	not type_name(v) in {"array"}
}

_unreadable contains "macos.launchd.system_loaded[]" if {
	some v1 in input.macos.launchd.system_loaded
	not type_name(v1) in {"string"}
}

_unreadable contains "macos.launchd.system_loaded[]" if {
	some v1 in input.macos.launchd.system_loaded
	trim_space(v1) == ""
}

_unreadable contains "macos.pam.login[]" if {
	some v1 in input.macos.pam.login
	not type_name(v1) in {"string"}
}

_unreadable contains "macos.pam.su[]" if {
	some v1 in input.macos.pam.su
	not type_name(v1) in {"string"}
}

_unreadable contains "macos.pam.sudo[]" if {
	some v1 in input.macos.pam.sudo
	not type_name(v1) in {"string"}
}

_unreadable contains "macos.prefs" if {
	v := input.macos.prefs
	not type_name(v) in {"object"}
}

_unreadable contains "macos.prefs[\"com.apple.SetupAssistant.managed\"].SkipSetupItems" if {
	v := input.macos.prefs["com.apple.SetupAssistant.managed"].SkipSetupItems
	not type_name(v) in {"array"}
}

_unreadable contains "macos.prefs[\"com.apple.SetupAssistant.managed\"].SkipSetupItems[]" if {
	some v1 in input.macos.prefs["com.apple.SetupAssistant.managed"].SkipSetupItems
	not type_name(v1) in {"string"}
}

_unreadable contains "macos.prefs[\"com.apple.SetupAssistant.managed\"].SkipSetupItems[]" if {
	some v1 in input.macos.prefs["com.apple.SetupAssistant.managed"].SkipSetupItems
	trim_space(v1) == ""
}

_unreadable contains "macos.prefs[\"com.apple.SetupAssistant.managed\"].skipSetupItems" if {
	v := input.macos.prefs["com.apple.SetupAssistant.managed"].skipSetupItems
	not type_name(v) in {"array"}
}

_unreadable contains "macos.prefs[\"com.apple.SetupAssistant.managed\"].skipSetupItems[]" if {
	some v1 in input.macos.prefs["com.apple.SetupAssistant.managed"].skipSetupItems
	not type_name(v1) in {"string"}
}

_unreadable contains "macos.prefs[\"com.apple.SetupAssistant.managed\"].skipSetupItems[]" if {
	some v1 in input.macos.prefs["com.apple.SetupAssistant.managed"].skipSetupItems
	trim_space(v1) == ""
}

_unreadable contains "macos.prefs[\"com.apple.applicationaccess\"]" if {
	v := input.macos.prefs["com.apple.applicationaccess"]
	not type_name(v) in {"object"}
}

_unreadable contains "macos.prefs[\"com.apple.applicationaccess\"]" if {
	count(input.macos.prefs["com.apple.applicationaccess"]) == 0
}

_unreadable contains "macos.prefs[\"com.apple.applicationaccess\"].allowDictation" if {
	v := input.macos.prefs["com.apple.applicationaccess"].allowDictation
	not type_name(v) in {"boolean"}
}

_unreadable contains "macos.prefs[\"com.apple.applicationaccess.new\"].pathBlackList" if {
	v := input.macos.prefs["com.apple.applicationaccess.new"].pathBlackList
	not type_name(v) in {"array"}
}

_unreadable contains "macos.prefs[\"com.apple.applicationaccess.new\"].pathBlackList[]" if {
	some v1 in input.macos.prefs["com.apple.applicationaccess.new"].pathBlackList
	not type_name(v1) in {"string"}
}

_unreadable contains "macos.prefs[\"com.apple.applicationaccess.new\"].pathBlackList[]" if {
	some v1 in input.macos.prefs["com.apple.applicationaccess.new"].pathBlackList
	trim_space(v1) == ""
}

_unreadable contains "macos.prefs[\"com.apple.systempreferences\"].DisabledSystemSettings[]" if {
	some v1 in input.macos.prefs["com.apple.systempreferences"].DisabledSystemSettings
	not type_name(v1) in {"string"}
}

_unreadable contains "macos.prefs[\"com.apple.systempreferences\"].DisabledSystemSettings[]" if {
	some v1 in input.macos.prefs["com.apple.systempreferences"].DisabledSystemSettings
	trim_space(v1) == ""
}

_unreadable contains "macos.pwpolicy.password_patterns" if {
	v := input.macos.pwpolicy.password_patterns
	not type_name(v) in {"array"}
}

_unreadable contains "macos.pwpolicy.password_patterns[]" if {
	some v1 in input.macos.pwpolicy.password_patterns
	not type_name(v1) in {"string"}
}

_unreadable contains "macos.pwpolicy.password_patterns[]" if {
	some v1 in input.macos.pwpolicy.password_patterns
	trim_space(v1) == ""
}

_unreadable contains "macos.pwpolicy.policy_identifiers[]" if {
	some v1 in input.macos.pwpolicy.policy_identifiers
	not type_name(v1) in {"string"}
}

_unreadable contains "macos.pwpolicy.policy_identifiers[]" if {
	some v1 in input.macos.pwpolicy.policy_identifiers
	trim_space(v1) == ""
}

_unreadable contains "macos.ssh_g_by_user[]" if {
	some v1 in input.macos.ssh_g_by_user
	not type_name(v1) in {"object"}
}

_unreadable contains "macos.ssh_g_by_user[].casignaturealgorithms" if {
	some v1 in input.macos.ssh_g_by_user
	not "casignaturealgorithms" in object.keys(v1)
}

_unreadable contains "macos.ssh_g_by_user[].ciphers" if {
	some v1 in input.macos.ssh_g_by_user
	not "ciphers" in object.keys(v1)
}

_unreadable contains "macos.ssh_g_by_user[].hostbasedacceptedalgorithms" if {
	some v1 in input.macos.ssh_g_by_user
	not "hostbasedacceptedalgorithms" in object.keys(v1)
}

_unreadable contains "macos.ssh_g_by_user[].hostkeyalgorithms" if {
	some v1 in input.macos.ssh_g_by_user
	not "hostkeyalgorithms" in object.keys(v1)
}

_unreadable contains "macos.ssh_g_by_user[].kexalgorithms" if {
	some v1 in input.macos.ssh_g_by_user
	not "kexalgorithms" in object.keys(v1)
}

_unreadable contains "macos.ssh_g_by_user[].macs" if {
	some v1 in input.macos.ssh_g_by_user
	not "macs" in object.keys(v1)
}

_unreadable contains "macos.ssh_g_by_user[].pubkeyacceptedalgorithms" if {
	some v1 in input.macos.ssh_g_by_user
	not "pubkeyacceptedalgorithms" in object.keys(v1)
}

_unreadable contains "macos.ssh_g_by_user[].serveralivecountmax" if {
	some v1 in input.macos.ssh_g_by_user
	not "serveralivecountmax" in object.keys(v1)
}

_unreadable contains "macos.ssh_g_by_user[].serveraliveinterval" if {
	some v1 in input.macos.ssh_g_by_user
	not "serveraliveinterval" in object.keys(v1)
}

_unreadable contains "macos.sudo_v[]" if {
	some v1 in input.macos.sudo_v
	not type_name(v1) in {"string"}
}

_unreadable contains "macos.system_keychain_cert_labels[]" if {
	some v1 in input.macos.system_keychain_cert_labels
	not type_name(v1) in {"string"}
}

_unreadable contains "macos.system_keychain_cert_labels[]" if {
	some v1 in input.macos.system_keychain_cert_labels
	trim_space(v1) == ""
}

_unreadable contains "macos.users[]" if {
	some v1 in input.macos.users
	not type_name(v1) in {"object"}
}

_unreadable contains "macos.users[].hint" if {
	some v1 in input.macos.users
	v := v1.hint
	not type_name(v) in {"string"}
}

_unreadable contains "macos.users[].shell" if {
	some v1 in input.macos.users
	v := v1.shell
	not type_name(v) in {"string"}
}

_unreadable contains "macos.users[].shell" if {
	some v1 in input.macos.users
	not "shell" in object.keys(v1)
}

_unreadable contains "site.authorized_time_servers" if {
	v := input.site.authorized_time_servers
	not type_name(v) in {"array"}
}

_unreadable contains "site.authorized_time_servers[]" if {
	some v1 in input.site.authorized_time_servers
	not type_name(v1) in {"string"}
}

_unreadable contains "site.authorized_time_servers[]" if {
	some v1 in input.site.authorized_time_servers
	trim_space(v1) == ""
}

_unreadable contains "site.supported_macos_versions" if {
	v := input.site.supported_macos_versions
	not type_name(v) in {"array"}
}

_unreadable contains "site.supported_macos_versions[]" if {
	some v1 in input.site.supported_macos_versions
	not type_name(v1) in {"string"}
}

_unreadable contains "site.supported_macos_versions[]" if {
	some v1 in input.site.supported_macos_versions
	trim_space(v1) == ""
}

# the rules that read each of those places
_readers := {
	"macos.audit_control.flags": {"APPL-26-001001", "APPL-26-001002", "APPL-26-001020", "APPL-26-001021", "APPL-26-001022", "APPL-26-001023", "APPL-26-001024", "APPL-26-001044"},
	"macos.audit_control.flags[]": {"APPL-26-001001", "APPL-26-001002", "APPL-26-001020", "APPL-26-001021", "APPL-26-001022", "APPL-26-001023", "APPL-26-001024", "APPL-26-001044"},
	"macos.authorizationdb[]": {"APPL-26-000090"},
	"macos.files.asl_files[].path": {"APPL-26-004001", "APPL-26-004002"},
	"macos.files.audit_log_files[].path": {"APPL-26-000030", "APPL-26-001012", "APPL-26-001014", "APPL-26-001016"},
	"macos.files.home_dirs[].path": {"APPL-26-002068"},
	"macos.files.newsyslog_files[].path": {"APPL-26-004030", "APPL-26-004040"},
	"macos.files.policy_banner_paths": {"APPL-26-000025"},
	"macos.files.policy_banner_paths[]": {"APPL-26-000025"},
	"macos.files_text.audit_warn_lines[]": {"APPL-26-001031"},
	"macos.launchd.print_disabled": {"APPL-26-002001", "APPL-26-002006", "APPL-26-002008", "APPL-26-002022", "APPL-26-002038", "APPL-26-002050"},
	"macos.launchd.print_disabled[\"com.apple.AEServer\"]": {"APPL-26-002022"},
	"macos.launchd.print_disabled[\"com.apple.screensharing\"]": {"APPL-26-002050"},
	"macos.launchd.print_disabled[\"com.apple.smbd\"]": {"APPL-26-002001"},
	"macos.launchd.print_disabled[\"com.apple.tftpd\"]": {"APPL-26-002038"},
	"macos.launchd.print_disabled[\"com.apple.uucp\"]": {"APPL-26-002006"},
	"macos.launchd.print_disabled[\"org.apache.httpd\"]": {"APPL-26-002008"},
	"macos.launchd.system_loaded": {"APPL-26-000180", "APPL-26-001003", "APPL-26-002006", "APPL-26-002008", "APPL-26-002038", "APPL-26-002050"},
	"macos.launchd.system_loaded[]": {"APPL-26-000180", "APPL-26-001003", "APPL-26-002006", "APPL-26-002008", "APPL-26-002038", "APPL-26-002050"},
	"macos.pam.login[]": {"APPL-26-003050"},
	"macos.pam.su[]": {"APPL-26-003051"},
	"macos.pam.sudo[]": {"APPL-26-003052"},
	"macos.prefs": {"APPL-26-000001", "APPL-26-000002", "APPL-26-000003", "APPL-26-000005", "APPL-26-000007", "APPL-26-000014", "APPL-26-000033", "APPL-26-000070", "APPL-26-000160", "APPL-26-000170", "APPL-26-001060", "APPL-26-002004", "APPL-26-002005", "APPL-26-002007", "APPL-26-002009", "APPL-26-002010", "APPL-26-002012", "APPL-26-002013", "APPL-26-002014", "APPL-26-002015", "APPL-26-002016", "APPL-26-002017", "APPL-26-002020", "APPL-26-002021", "APPL-26-002023", "APPL-26-002024", "APPL-26-002035", "APPL-26-002036", "APPL-26-002037", "APPL-26-002039", "APPL-26-002040", "APPL-26-002041", "APPL-26-002042", "APPL-26-002043", "APPL-26-002052", "APPL-26-002053", "APPL-26-002060", "APPL-26-002062", "APPL-26-002063", "APPL-26-002064", "APPL-26-002066", "APPL-26-002080", "APPL-26-002090", "APPL-26-002100", "APPL-26-002120", "APPL-26-002140", "APPL-26-002150", "APPL-26-002160", "APPL-26-002170", "APPL-26-002180", "APPL-26-002200", "APPL-26-002210", "APPL-26-002220", "APPL-26-002230", "APPL-26-002260", "APPL-26-002270", "APPL-26-002271", "APPL-26-003012", "APPL-26-003020", "APPL-26-003030", "APPL-26-005020", "APPL-26-005050", "APPL-26-005052", "APPL-26-005054", "APPL-26-005055", "APPL-26-005056", "APPL-26-005058", "APPL-26-005060", "APPL-26-005061", "APPL-26-005080", "APPL-26-005090", "APPL-26-005130", "APPL-26-005140", "APPL-26-005150", "APPL-26-005160", "APPL-26-005170"},
	"macos.prefs[\"com.apple.SetupAssistant.managed\"].SkipSetupItems": {"APPL-26-002035", "APPL-26-002036", "APPL-26-002037", "APPL-26-002039", "APPL-26-005054", "APPL-26-005055", "APPL-26-005056", "APPL-26-005170"},
	"macos.prefs[\"com.apple.SetupAssistant.managed\"].SkipSetupItems[]": {"APPL-26-002035", "APPL-26-002036", "APPL-26-002037", "APPL-26-002039", "APPL-26-005054", "APPL-26-005055", "APPL-26-005056", "APPL-26-005170"},
	"macos.prefs[\"com.apple.SetupAssistant.managed\"].skipSetupItems": {"APPL-26-002037"},
	"macos.prefs[\"com.apple.SetupAssistant.managed\"].skipSetupItems[]": {"APPL-26-002037"},
	"macos.prefs[\"com.apple.applicationaccess\"]": {"APPL-26-000001", "APPL-26-002009", "APPL-26-002012", "APPL-26-002013", "APPL-26-002014", "APPL-26-002015", "APPL-26-002016", "APPL-26-002017", "APPL-26-002020", "APPL-26-002021", "APPL-26-002040", "APPL-26-002041", "APPL-26-002042", "APPL-26-002043", "APPL-26-002080", "APPL-26-002090", "APPL-26-002100", "APPL-26-002120", "APPL-26-002140", "APPL-26-002150", "APPL-26-002160", "APPL-26-002170", "APPL-26-002180", "APPL-26-002200", "APPL-26-002220", "APPL-26-002230", "APPL-26-002270", "APPL-26-002271", "APPL-26-005058", "APPL-26-005060", "APPL-26-005061", "APPL-26-005090", "APPL-26-005140", "APPL-26-005150", "APPL-26-005160"},
	"macos.prefs[\"com.apple.applicationaccess\"].allowDictation": {"APPL-26-002230"},
	"macos.prefs[\"com.apple.applicationaccess.new\"].pathBlackList": {"APPL-26-002010", "APPL-26-005080"},
	"macos.prefs[\"com.apple.applicationaccess.new\"].pathBlackList[]": {"APPL-26-002010", "APPL-26-005080"},
	"macos.prefs[\"com.apple.systempreferences\"].DisabledSystemSettings[]": {"APPL-26-002052", "APPL-26-002053", "APPL-26-002260"},
	"macos.pwpolicy.password_patterns": {"APPL-26-003010", "APPL-26-003011", "APPL-26-003060"},
	"macos.pwpolicy.password_patterns[]": {"APPL-26-003010", "APPL-26-003011", "APPL-26-003060"},
	"macos.pwpolicy.policy_identifiers[]": {"APPL-26-003007"},
	"macos.ssh_g_by_user[]": {"APPL-26-000057", "APPL-26-000110", "APPL-26-000140"},
	"macos.ssh_g_by_user[].casignaturealgorithms": {"APPL-26-000057"},
	"macos.ssh_g_by_user[].ciphers": {"APPL-26-000057"},
	"macos.ssh_g_by_user[].hostbasedacceptedalgorithms": {"APPL-26-000057"},
	"macos.ssh_g_by_user[].hostkeyalgorithms": {"APPL-26-000057"},
	"macos.ssh_g_by_user[].kexalgorithms": {"APPL-26-000057"},
	"macos.ssh_g_by_user[].macs": {"APPL-26-000057"},
	"macos.ssh_g_by_user[].pubkeyacceptedalgorithms": {"APPL-26-000057"},
	"macos.ssh_g_by_user[].serveralivecountmax": {"APPL-26-000140"},
	"macos.ssh_g_by_user[].serveraliveinterval": {"APPL-26-000110"},
	"macos.sudo_v[]": {"APPL-26-000190", "APPL-26-004022", "APPL-26-004060"},
	"macos.system_keychain_cert_labels[]": {"APPL-26-003001"},
	"macos.users[]": {"APPL-26-000057", "APPL-26-000110", "APPL-26-000140", "APPL-26-003014"},
	"macos.users[].hint": {"APPL-26-003014"},
	"macos.users[].shell": {"APPL-26-000057"},
	"site.authorized_time_servers": {"APPL-26-000170"},
	"site.authorized_time_servers[]": {"APPL-26-000170"},
	"site.supported_macos_versions": {"APPL-26-006000"},
	"site.supported_macos_versions[]": {"APPL-26-006000"},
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

findings := [_judged(f) |
	some f in [
		finding_r_appl_26_000001,
		finding_r_appl_26_000002,
		finding_r_appl_26_000003,
		finding_r_appl_26_000005,
		finding_r_appl_26_000007,
		finding_r_appl_26_000009,
		finding_r_appl_26_000012,
		finding_r_appl_26_000014,
		finding_r_appl_26_000022,
		finding_r_appl_26_000023,
		finding_r_appl_26_000024,
		finding_r_appl_26_000025,
		finding_r_appl_26_000030,
		finding_r_appl_26_000031,
		finding_r_appl_26_000033,
		finding_r_appl_26_000051,
		finding_r_appl_26_000052,
		finding_r_appl_26_000053,
		finding_r_appl_26_000054,
		finding_r_appl_26_000057,
		finding_r_appl_26_000060,
		finding_r_appl_26_000070,
		finding_r_appl_26_000090,
		finding_r_appl_26_000100,
		finding_r_appl_26_000110,
		finding_r_appl_26_000120,
		finding_r_appl_26_000130,
		finding_r_appl_26_000140,
		finding_r_appl_26_000160,
		finding_r_appl_26_000170,
		finding_r_appl_26_000180,
		finding_r_appl_26_000190,
		finding_r_appl_26_001001,
		finding_r_appl_26_001002,
		finding_r_appl_26_001003,
		finding_r_appl_26_001012,
		finding_r_appl_26_001013,
		finding_r_appl_26_001014,
		finding_r_appl_26_001015,
		finding_r_appl_26_001016,
		finding_r_appl_26_001017,
		finding_r_appl_26_001020,
		finding_r_appl_26_001021,
		finding_r_appl_26_001022,
		finding_r_appl_26_001023,
		finding_r_appl_26_001024,
		finding_r_appl_26_001029,
		finding_r_appl_26_001030,
		finding_r_appl_26_001031,
		finding_r_appl_26_001044,
		finding_r_appl_26_001060,
		finding_r_appl_26_001100,
		finding_r_appl_26_001110,
		finding_r_appl_26_001120,
		finding_r_appl_26_001130,
		finding_r_appl_26_001140,
		finding_r_appl_26_001150,
		finding_r_appl_26_002001,
		finding_r_appl_26_002003,
		finding_r_appl_26_002004,
		finding_r_appl_26_002005,
		finding_r_appl_26_002006,
		finding_r_appl_26_002007,
		finding_r_appl_26_002008,
		finding_r_appl_26_002009,
		finding_r_appl_26_002010,
		finding_r_appl_26_002012,
		finding_r_appl_26_002013,
		finding_r_appl_26_002014,
		finding_r_appl_26_002015,
		finding_r_appl_26_002016,
		finding_r_appl_26_002017,
		finding_r_appl_26_002020,
		finding_r_appl_26_002021,
		finding_r_appl_26_002022,
		finding_r_appl_26_002023,
		finding_r_appl_26_002024,
		finding_r_appl_26_002035,
		finding_r_appl_26_002036,
		finding_r_appl_26_002037,
		finding_r_appl_26_002038,
		finding_r_appl_26_002039,
		finding_r_appl_26_002040,
		finding_r_appl_26_002041,
		finding_r_appl_26_002042,
		finding_r_appl_26_002043,
		finding_r_appl_26_002050,
		finding_r_appl_26_002052,
		finding_r_appl_26_002053,
		finding_r_appl_26_002060,
		finding_r_appl_26_002062,
		finding_r_appl_26_002063,
		finding_r_appl_26_002064,
		finding_r_appl_26_002066,
		finding_r_appl_26_002068,
		finding_r_appl_26_002069,
		finding_r_appl_26_002080,
		finding_r_appl_26_002090,
		finding_r_appl_26_002100,
		finding_r_appl_26_002110,
		finding_r_appl_26_002120,
		finding_r_appl_26_002140,
		finding_r_appl_26_002150,
		finding_r_appl_26_002160,
		finding_r_appl_26_002170,
		finding_r_appl_26_002180,
		finding_r_appl_26_002200,
		finding_r_appl_26_002210,
		finding_r_appl_26_002220,
		finding_r_appl_26_002230,
		finding_r_appl_26_002240,
		finding_r_appl_26_002250,
		finding_r_appl_26_002260,
		finding_r_appl_26_002270,
		finding_r_appl_26_002271,
		finding_r_appl_26_003001,
		finding_r_appl_26_003007,
		finding_r_appl_26_003008,
		finding_r_appl_26_003010,
		finding_r_appl_26_003011,
		finding_r_appl_26_003012,
		finding_r_appl_26_003014,
		finding_r_appl_26_003020,
		finding_r_appl_26_003030,
		finding_r_appl_26_003050,
		finding_r_appl_26_003051,
		finding_r_appl_26_003052,
		finding_r_appl_26_003060,
		finding_r_appl_26_003070,
		finding_r_appl_26_003080,
		finding_r_appl_26_004001,
		finding_r_appl_26_004002,
		finding_r_appl_26_004022,
		finding_r_appl_26_004030,
		finding_r_appl_26_004040,
		finding_r_appl_26_004050,
		finding_r_appl_26_004060,
		finding_r_appl_26_005001,
		finding_r_appl_26_005020,
		finding_r_appl_26_005050,
		finding_r_appl_26_005052,
		finding_r_appl_26_005054,
		finding_r_appl_26_005055,
		finding_r_appl_26_005056,
		finding_r_appl_26_005058,
		finding_r_appl_26_005060,
		finding_r_appl_26_005061,
		finding_r_appl_26_005070,
		finding_r_appl_26_005080,
		finding_r_appl_26_005090,
		finding_r_appl_26_005100,
		finding_r_appl_26_005110,
		finding_r_appl_26_005120,
		finding_r_appl_26_005130,
		finding_r_appl_26_005140,
		finding_r_appl_26_005150,
		finding_r_appl_26_005160,
		finding_r_appl_26_005170,
		finding_r_appl_26_006000,
		finding_r_appl_26_999999,
	]
]

default compliant := false

compliant if count([f | some f in findings; f.status == "Open"]) == 0
