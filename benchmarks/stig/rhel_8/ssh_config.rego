# METADATA
# title: "DISA STIG for RHEL 8 - SSH Configuration Module"
# custom:
#   class: security
#   framework: stig_rhel_8
#   source: disa
#   domains: [linux, rhel]
#   coverage:
#     checks: 8
#     cited: 7
#     density: section
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.5.0
package stig.rhel_8.ssh_config

# DISA STIG for RHEL 8 - SSH Configuration Module
# STIG Version: V2R9 | Released: 30 Sep 2026
# Rule ids, vuln ids, severities and titles stamped from the October 2026 SRG-STIG library XCCDF on 2026-11-10
# (tools/stig_generators/stamp_catalog.py); each finding is keyed on the fact its logic checks. Re-checked
# 2026-11-21 against DISA's standalone U_RHEL_8_V2R9_STIG.zip XCCDF and its revision history.

import data.stig.rhel_8.configuration_management as cm
import rego.v1

default compliant := false

# a fact the collector supplied (any non-null value)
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

# the value at path as a trimmed string; undefined unless it is a string
_str(path) := trim_space(v) if {
	v := object.get(input, path, null)
	is_string(v)
}

# the value at path as a number: a number, or a string holding a decimal integer; undefined otherwise
_num(path) := v if {
	v := object.get(input, path, null)
	is_number(v)
}

_num(path) := n if {
	v := object.get(input, path, null)
	is_string(v)
	regex.match(`^\s*-?[0-9]+\s*$`, v)
	n := to_number(trim_space(v))
}

# =============================================================================
# CAT I
# =============================================================================

# =============================================================================
# CAT I - HIGH SEVERITY
# =============================================================================

# RHEL-08-010291 | V-230252 | CAT I - SSH must use FIPS ciphers
default ssh_fips_ciphers := false

# DISA's list for the Ciphers line of /etc/crypto-policies/back-ends/opensshserver.config (V2R9 check text);
# every listed cipher must be in it. aes192-ctr is not on DISA's list.
approved_ciphers := {"aes256-gcm@openssh.com", "aes256-ctr", "aes128-gcm@openssh.com", "aes128-ctr"}

ssh_fips_ciphers if {
	is_string(input.opensshserver_config.Ciphers)
	ciphers := split(input.opensshserver_config.Ciphers, ",")
	count(ciphers) > 0
	count([c | some c in ciphers; not trim_space(c) in approved_ciphers]) == 0
}

status_rhel_08_010291 := "Not_a_Finding" if ssh_fips_ciphers

else := "Open"

finding_rhel_08_010291 := {
	"vuln_id": "V-230252",
	"stig_id": "RHEL-08-010291",
	"severity": "CAT I",
	"rule_title": "The RHEL 8 SSH server must be configured to use only DoW-approved encryption ciphers employing FIPS 140-3-validated cryptographic hash algorithms to protect the confidentiality of SSH server connections.",
	"status": status_rhel_08_010291,
	"fix_text": "Apply the FIPS crypto policy (dnf -y reinstall crypto-policies; update-crypto-policies --set FIPS) so /etc/crypto-policies/back-ends/opensshserver.config lists only aes256-gcm@openssh.com,aes256-ctr,aes128-gcm@openssh.com,aes128-ctr",
}

# RHEL-08-020330 | V-230380 | CAT I - SSH must not allow empty passwords
default no_empty_passwords := false

no_empty_passwords if lower(input.ssh_config.PermitEmptyPasswords) == "no"

status_rhel_08_020330 := "Not_a_Finding" if no_empty_passwords

else := "Open"

finding_rhel_08_020330 := {
	"vuln_id": "V-230380",
	"stig_id": "RHEL-08-020330",
	"severity": "CAT I",
	"rule_title": "RHEL 8 must not allow accounts configured with blank or null passwords.",
	"status": status_rhel_08_020330,
	"fix_text": "Set PermitEmptyPasswords no in /etc/ssh/sshd_config",
}

# RHEL-08-010290 | V-230251 | CAT I - SSH must use FIPS MACs
default ssh_fips_macs := false

approved_macs := {"hmac-sha2-512", "hmac-sha2-256", "hmac-sha2-512-etm@openssh.com", "hmac-sha2-256-etm@openssh.com"}

# MACs line of /etc/crypto-policies/back-ends/opensshserver.config, the file the V2R9 check greps
ssh_fips_macs if {
	is_string(input.opensshserver_config.MACs)
	macs := split(input.opensshserver_config.MACs, ",")
	count(macs) > 0
	count([m | some m in macs; not trim_space(m) in approved_macs]) == 0
}

status_rhel_08_010290 := "Not_a_Finding" if ssh_fips_macs

else := "Open"

finding_rhel_08_010290 := {
	"vuln_id": "V-230251",
	"stig_id": "RHEL-08-010290",
	"severity": "CAT I",
	"rule_title": "The RHEL 8 SSH server must be configured to use only Message Authentication Codes (MACs) employing FIPS 140-3-validated cryptographic hash algorithms to protect the confidentiality of SSH server connections.",
	"status": status_rhel_08_010290,
	"fix_text": "Apply the FIPS crypto policy (update-crypto-policies --set FIPS) so /etc/crypto-policies/back-ends/opensshserver.config lists only hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256",
}

# the value at path is a list (a function, so that a missing input document reads as not collected)
_list_collected(path) if is_array(object.get(input, path, null))

# RHEL-08-010287 | V-288830 | CAT I - sshd uses the systemwide crypto policy (added in V2R9)
# the lines of /etc/sysconfig/sshd: a finding only if a CRYPTO_POLICY= line is uncommented
missing_rhel_08_010287 := [concat(".", p) | some p in [["sshd_sysconfig", "lines"]]; not _list_collected(p)]

default sshd_uses_system_crypto_policy := false

sshd_uses_system_crypto_policy if {
	count(missing_rhel_08_010287) == 0
	count([l | some l in input.sshd_sysconfig.lines; _crypto_policy_line(l)]) == 0
}

# an uncommented CRYPTO_POLICY assignment (a line that is not a string cannot be read, so it counts as one)
_crypto_policy_line(l) if not is_string(l)

_crypto_policy_line(l) if {
	is_string(l)
	regex.match(`^\s*CRYPTO_POLICY\s*=`, l)
}

status_rhel_08_010287 := "Not_a_Finding" if sshd_uses_system_crypto_policy

else := "Open"

detail_rhel_08_010287 := "RHEL-08-010287: Not_a_Finding" if sshd_uses_system_crypto_policy

else := sprintf("%s: evidence missing — %s not collected", ["RHEL-08-010287", concat(", ", missing_rhel_08_010287)]) if count(missing_rhel_08_010287) > 0

else := "RHEL-08-010287: check failed — CRYPTO_POLICY is uncommented in /etc/sysconfig/sshd"

finding_rhel_08_010287 := {
	"vuln_id": "V-288830",
	"stig_id": "RHEL-08-010287",
	"severity": "CAT I",
	"rule_title": "The RHEL 8 SSH daemon must be configured to use systemwide crypto policies.",
	"status": status_rhel_08_010287,
	"detail": detail_rhel_08_010287,
	"fix_text": "Comment out the CRYPTO_POLICY line in /etc/sysconfig/sshd and restart sshd",
}

# =============================================================================
# CAT II - MEDIUM SEVERITY
# =============================================================================

# RHEL-08-010550 | V-230296 | CAT II - SSH must not allow root login
default no_root_login := false

no_root_login if lower(input.ssh_config.PermitRootLogin) == "no"

status_rhel_08_010550 := "Not_a_Finding" if no_root_login

else := "Open"

finding_rhel_08_010550 := {
	"vuln_id": "V-230296",
	"stig_id": "RHEL-08-010550",
	"severity": "CAT II",
	"rule_title": "RHEL 8 must not permit direct logons to the root account using remote access via SSH.",
	"status": status_rhel_08_010550,
	"fix_text": "Set PermitRootLogin no in /etc/ssh/sshd_config",
}

# RHEL-08-010201 | V-244525 | CAT II - ClientAliveInterval must be 600 or less
default client_alive := false

client_alive if {
	_interval_readable(input.ssh_config.ClientAliveInterval)
	to_number(input.ssh_config.ClientAliveInterval) <= 600
	to_number(input.ssh_config.ClientAliveInterval) > 0
}

# a JSON number, or the text of a decimal number as sshd -T prints it; to_number(true) is 1 and to_number(null) is 0
_interval_readable(v) if is_number(v)

_interval_readable(v) if {
	is_string(v)
	regex.match(`^[0-9]+$`, v)
}

status_rhel_08_010201 := "Not_a_Finding" if client_alive

else := "Open"

finding_rhel_08_010201 := {
	"vuln_id": "V-244525",
	"stig_id": "RHEL-08-010201",
	"severity": "CAT II",
	"rule_title": "RHEL 8 must be configured so that all network connections associated with SSH traffic are terminated after 10 minutes of becoming unresponsive.",
	"status": status_rhel_08_010201,
	"fix_text": "Set ClientAliveInterval 600 in /etc/ssh/sshd_config",
}

# text with every run of whitespace collapsed to one space and the ends trimmed
_squash(s) := regex.replace(trim_space(s), `\s+`, " ")

# RHEL-08-010040 | V-230225 | CAT II - sshd Banner names a file with the DoW banner
# (until 2026-11-21 this block carried RHEL-08-010060, the /etc/issue rule; the two ids were crossed)
# ssh_config.Banner: the effective, uncommented sshd Banner keyword; ssh_config.banner_text: the content of the
# file it names. The check text requires both: the keyword set and the file matching the banner text.
missing_rhel_08_010040 := [concat(".", p) | some p in [["ssh_config", "Banner"], ["ssh_config", "banner_text"]]; not _collected(p)]

default ssh_banner := false

ssh_banner if {
	count(missing_rhel_08_010040) == 0
	b := lower(_str(["ssh_config", "Banner"]))
	b != ""
	b != "none"
	_squash(_str(["ssh_config", "banner_text"])) == cm.dod_banner
}

status_rhel_08_010040 := "Not_a_Finding" if ssh_banner

else := "Open"

detail_rhel_08_010040 := "RHEL-08-010040: Not_a_Finding" if ssh_banner

else := sprintf("%s: evidence missing — %s not collected", ["RHEL-08-010040", concat(", ", missing_rhel_08_010040)]) if count(missing_rhel_08_010040) > 0

else := "RHEL-08-010040: check failed — sshd must have an uncommented Banner keyword naming a file that contains exactly the Standard Mandatory DoW Notice and Consent Banner"

finding_rhel_08_010040 := {
	"vuln_id": "V-230225",
	"stig_id": "RHEL-08-010040",
	"severity": "CAT II",
	"rule_title": "RHEL 8 must display the Standard Mandatory DoW Notice and Consent Banner before granting local or remote access to the system via a ssh logon.",
	"status": status_rhel_08_010040,
	"detail": detail_rhel_08_010040,
	"fix_text": "Set Banner /etc/issue in /etc/ssh/sshd_config and put the DoW banner text in that file",
}

# =============================================================================
# COMPLIANCE AGGREGATION
# =============================================================================

cat_i_findings := [
	finding_rhel_08_010291,
	finding_rhel_08_020330,
	finding_rhel_08_010290,
	finding_rhel_08_010287,
]

cat_ii_findings := [
	finding_rhel_08_010550,
	finding_rhel_08_010201,
	finding_rhel_08_010040,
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
	"module": "ssh_config",
	"total_findings": count(findings),
	"open_findings": count(violations),
	"cat_i_open": count(open_cat_i),
	"findings": findings,
	"compliant": compliant,
	"cat_i_compliant": cat_i_compliant,
}
