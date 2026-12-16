# METADATA
# title: "SSH Authorized Keys Validation"
# custom:
#   class: security
#   framework: cis_rhel_9
#   source: cis
#   domains: [linux, rhel]
#   coverage:
#     checks: 18
#     cited: 6
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.5.0
package cis_rhel9.authorized_keys

import rego.v1

# SSH Authorized Keys Validation
# Standards: a library extension beside CIS RHEL 9 v3.0.0 section 5.1 (Configure SSH Server). No
#            recommendation of that benchmark names authorized_keys (workbook v3.0.0 searched 2026-12-16; 7.2.9
#            covers dot files in the home directory itself), so findings carry "CIS 5.1 (extension)" and not a
#            recommendation number. Section 5.2 of v3.0.0 is sudo; the earlier "CIS 5.2" label was the SSH
#            section of an older edition.
#            The DISA RHEL 9 STIG (V2R10, 30 Sep 2026) has no rule that names authorized_keys either. The ids
#            these findings carried until 2026-12-16 were wrong and were removed: RHEL-09-255045 is "RHEL 9
#            must not permit direct logons to the root account using remote access via SSH" (V-257985,
#            PermitRootLogin), RHEL-09-255050 is "RHEL 9 must enable the Pluggable Authentication Module (PAM)
#            interface for SSHD" (V-257986), and RHEL-09-255060 is not in the STIG
#            (https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_RHEL_9_V2R10_STIG.zip).
#            NIST SP 800-53 IA-3  (Device Identification and Authentication)
#            NIST SP 800-53 SC-13 (Cryptographic Protection)
# Use case: EDA real-time drift detection — inotifywait on /root/.ssh and
#           /home/*/.ssh triggers this policy when authorized_keys changes.
#           Also used in batch assessment for SSH key hygiene audits.
#
# Expected input.authorized_keys keys:
#   files                      array  — per-user authorized_keys files:
#     path                     string — absolute path to authorized_keys file
#     user                     string — username who owns this file
#     expected_owner           string — user the file should be owned by
#     owner                    string — actual current owner
#     mode                     string — file permissions as octal string ("644", "0644")
#     keys                     array  — parsed keys in this file:
#       type                   string — "ssh-rsa", "ssh-ed25519", "ecdsa-sha2-nistp256", etc.
#       bits                   number — key size in bits (RSA/EC only)
#       fingerprint            string — SHA-256 fingerprint (ssh-keygen -lf format)
#       comment                string — key comment/identifier
#       age_minutes            number — minutes since key was added (from file mtime or audit log)
#   ssh_dirs                   array  — [{path, mode}] .ssh directories
#   approved_fingerprints      array  — authorized fingerprints (empty = no baseline enforcement)
#   recent_key_threshold_minutes number — alert threshold for newly-added keys (default 60)

default compliant := false

# The input document, or an empty object when OPA is queried with no input document at all: object.get(input, ...)
# is undefined then, and the report with it.
default input_doc := {}

input_doc := input

# the collected section when it is an object; anything else (absent, null, a string, a list) is reported below
# and read as an empty section, so the report stays defined
default section := {}

section := input.authorized_keys if is_object(input.authorized_keys)

# the file rows when they are a list (a missing or wrongly typed list is reported below)
default key_files := []

key_files := section.files if is_array(section.files)

# the approved-fingerprint baseline when it is a list; empty or absent means no baseline is enforced
default approved_list := []

approved_list := section.approved_fingerprints if is_array(section.approved_fingerprints)

# ── Helpers ───────────────────────────────────────────────────────────────────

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

# group (020) or world (002) write bit set
group_or_world_writable(mode) if bits.and(octal(mode), 18) != 0

deprecated_key_type(t) if {
	deprecated := {"ssh-dss", "ssh-dsa", "ecdsa-sha2-nistp192"}
	deprecated[t]
}

approved_fingerprint(fp) if {
	some approved in input.authorized_keys.approved_fingerprints
	approved == fp
}

# ── File and Directory Permissions ───────────────────────────────────────────

# CIS 5.1 (extension): authorized_keys must not be group or world writable
violations contains msg if {
	some entry in input.authorized_keys.files
	group_or_world_writable(entry.mode)
	msg := sprintf(
		"CIS 5.1 (extension): %v has permissions %v — group/world writable allows unauthorized key injection",
		[entry.path, entry.mode],
	)
}

# An unparsable or missing mode is unverifiable evidence: fail closed. (`not f(entry.mode)` is undefined, not
# true, when the field is missing, so the field is read with object.get here and in the rules below.)
violations contains msg if {
	some entry in input.authorized_keys.files
	not octal(object.get(entry, "mode", null))
	msg := sprintf("CIS 5.1 (extension): %v has unparsable mode %v — cannot verify it is not group/world writable", [entry.path, object.get(entry, "mode", "<not collected>")])
}

# authorized_keys must be owned by the corresponding user
violations contains msg if {
	some entry in input.authorized_keys.files
	entry.owner != entry.expected_owner
	msg := sprintf(
		"CIS 5.1 (extension): %v owned by '%v', expected '%v' — ownership mismatch allows key substitution",
		[entry.path, entry.owner, entry.expected_owner],
	)
}

# .ssh directory must be 700 (only owner can access)
violations contains msg if {
	some dir in input.authorized_keys.ssh_dirs
	not mode_within(object.get(dir, "mode", null), "0700")
	msg := sprintf(
		"CIS 5.1 (extension): .ssh directory %v has mode %v — must be 700 (owner read/write/execute only)",
		[dir.path, object.get(dir, "mode", "<not collected>")],
	)
}

# ── Key Type and Strength ─────────────────────────────────────────────────────

# DSA and ECDSA P-192 are cryptographically broken or below NIST minimums
violations contains msg if {
	some entry in input.authorized_keys.files
	some key in entry.keys
	deprecated_key_type(key.type)
	msg := sprintf(
		"NIST SC-13: %v contains deprecated key type '%v' (user: %v) — replace with ed25519 or RSA-4096",
		[entry.path, key.type, entry.user],
	)
}

# RSA keys below 2048 bits do not meet NIST SP 800-131A minimum
violations contains msg if {
	some entry in input.authorized_keys.files
	some key in entry.keys
	key.type == "ssh-rsa"
	is_number(key.bits)
	key.bits < 2048
	msg := sprintf(
		"NIST SC-13: RSA key in %v is %v bits (user: %v) — NIST SP 800-131A minimum is 2048 bits",
		[entry.path, key.bits, entry.user],
	)
}

violations contains msg if {
	some entry in input.authorized_keys.files
	some key in entry.keys
	key.type == "ssh-rsa"
	not is_number(object.get(key, "bits", 0))
	msg := sprintf("NIST SC-13: evidence missing — RSA key bits in %v is not a number (user: %v)", [entry.path, entry.user])
}

# ── Key Attribution ───────────────────────────────────────────────────────────

# Keys with no comment cannot be attributed during an incident or audit
violations contains msg if {
	some entry in input.authorized_keys.files
	some key in entry.keys
	trim_space(key.comment) == ""
	msg := sprintf(
		"NIST IA-3: Key %v in %v has no comment — key ownership cannot be determined during audit (user: %v)",
		[key.fingerprint, entry.path, entry.user],
	)
}

# ── Unauthorized and Root Keys ────────────────────────────────────────────────

# Key not in approved fingerprint baseline (enforced only when baseline is populated)
violations contains msg if {
	count(input.authorized_keys.approved_fingerprints) > 0
	some entry in input.authorized_keys.files
	some key in entry.keys
	not approved_fingerprint(object.get(key, "fingerprint", null))
	msg := sprintf(
		"CIS 5.1 (extension): Key %v in %v (user: %v) is not in the approved fingerprint list",
		[object.get(key, "fingerprint", "<not collected>"), entry.path, entry.user],
	)
}

# Direct root SSH key login is not recommended (principle of least privilege)
violations contains msg if {
	some entry in input.authorized_keys.files
	entry.user == "root"
	count(entry.keys) > 0
	msg := sprintf(
		"CIS 5.1 (extension): root authorized_keys at %v has %v key(s) — disable direct root SSH key authentication",
		[entry.path, count(entry.keys)],
	)
}

# ── Freshly-Added Key Detection (primary EDA trigger) ────────────────────────

# Key added recently and not in the approved list — active injection scenario
violations contains msg if {
	threshold := object.get(input.authorized_keys, "recent_key_threshold_minutes", 60)
	count(input.authorized_keys.approved_fingerprints) > 0
	some entry in input.authorized_keys.files
	some key in entry.keys
	key.age_minutes < threshold
	not approved_fingerprint(object.get(key, "fingerprint", null))
	msg := sprintf(
		"NIST IA-3: Key %v added to %v within last %v minutes and is not in the approved list (user: %v) — INVESTIGATE IMMEDIATELY",
		[object.get(key, "fingerprint", "<not collected>"), entry.path, threshold, entry.user],
	)
}

# ── Compliance ────────────────────────────────────────────────────────────────

# Fail-closed: without the facts this module keys on, it reports a violation rather than silence.
# (absent and null are both "not supplied"; the boolean false keeps the same finding it always had)
violations contains "CIS: FAIL-CLOSED - facts 'input.authorized_keys' were not supplied; this module cannot be evaluated and is reported non-compliant" if {
	object.get(input_doc, "authorized_keys", null) in {null, false}
}

# the section is an object: a string, a number, true or a list is not the collected section
violations contains msg if {
	v := object.get(input_doc, "authorized_keys", null)
	not v in {null, false}
	not is_object(v)
	msg := sprintf("CIS 5.1 (extension): evidence missing — authorized_keys is not an object (got %s)", [type_name(v)])
}

# An empty object is not evidence: require the collected sections themselves.
violations contains "CIS 5.1 (extension): evidence missing — authorized_keys.files not collected" if {
	is_object(input.authorized_keys)
	not is_array(object.get(section, "files", null))
}

violations contains "CIS 5.1 (extension): evidence missing — authorized_keys.ssh_dirs not collected" if {
	is_object(input.authorized_keys)
	not is_array(object.get(section, "ssh_dirs", null))
}

# the baseline is a list of fingerprints when it is sent (count() of a string is its length, and null would
# switch the baseline off)
violations contains msg if {
	v := input.authorized_keys.approved_fingerprints
	not is_array(v)
	msg := sprintf("CIS 5.1 (extension): evidence missing — authorized_keys.approved_fingerprints is not a list (got %s)", [type_name(v)])
}

# a key's age is a number of minutes when it is sent: a string never compares below the threshold
violations contains msg if {
	some entry in input.authorized_keys.files
	some key in entry.keys
	v := key.age_minutes
	not is_number(v)
	msg := sprintf("NIST IA-3: evidence missing — key age_minutes in %v is not a number (got %s) (user: %v)", [entry.path, type_name(v), entry.user])
}

# the alert threshold is a number of minutes when it is sent
violations contains msg if {
	v := input.authorized_keys.recent_key_threshold_minutes
	not is_number(v)
	msg := sprintf("NIST IA-3: evidence missing — authorized_keys.recent_key_threshold_minutes is not a number (got %s)", [type_name(v)])
}

compliant if {
	count(violations) == 0
}

compliance_report := {
	"section": "authorized_keys",
	"standards": ["CIS RHEL 9 5.1 (extension)", "NIST SP 800-53 IA-3", "NIST SP 800-53 SC-13"],
	"violations": violations,
	"compliant": compliant,
	"files_checked": count(key_files),
	"total_keys": count([k | some e in key_files; some k in e.keys]),
	"unapproved_keys": count([k |
		count(approved_list) > 0
		some e in key_files
		some k in e.keys
		not approved_fingerprint(object.get(k, "fingerprint", null))
	]),
}
