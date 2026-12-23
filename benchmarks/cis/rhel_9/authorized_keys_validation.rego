# METADATA
# title: "SSH Authorized Keys Validation"
# custom:
#   class: security
#   framework: cis_rhel_9
#   source: cis
#   domains: [linux, rhel]
#   coverage:
#     checks: 26
#     cited: 3
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package cis_rhel9.authorized_keys

import rego.v1

# SSH Authorized Keys Validation
# Standards: a library extension beside CIS RHEL 9 v3.0.0 section 5.1 (Configure SSH Server). No
#            recommendation of that benchmark names authorized_keys (7.2.9 covers dot files in the home
#            directory itself), so findings carry "CIS 5.1 (extension)" and not a recommendation number.
#            Section 5.2 of v3.0.0 is privilege escalation (sudo), not SSH.
#            The DISA RHEL 9 STIG (V2R10, 30 Sep 2026,
#            https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_RHEL_9_V2R10_STIG.zip) has no rule that
#            names authorized_keys either, so findings carry no STIG id. RHEL-09-255045 (no direct root logon
#            over SSH) and RHEL-09-255050 (PAM interface for sshd) are other rules, and there is no
#            RHEL-09-255060 in that release.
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

# true for a value that was sent and is not a file mode (a number, a boolean, a list, other text): evidence a
# check cannot read, never a pass. Undefined for a fact that was not sent or is null: the rules above and below
# report those as before.
mode_unreadable(m) if {
	m != null
	not mode_readable(m)
}

# group (020) or world (002) write bit set
group_or_world_writable(mode) if bits.and(octal(mode), 18) != 0

# a number sent as its own field: a JSON number, or the plain decimal text of a whole one, because an Ansible template
# gives "365" where 365 was meant. Nothing else is read: not null, a boolean, an empty or padded text, or digits with a
# leading zero. File modes are not numbers and have their own rule.
number_of(v) := v if is_number(v)

number_of(v) := to_number(v) if {
	is_string(v)
	regex.match(`^-?(0|[1-9][0-9]*)$`, v)
}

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
	not mode_unreadable(object.get(entry, "mode", null))
	not octal(object.get(entry, "mode", null))
	msg := sprintf("CIS 5.1 (extension): %v has unparsable mode %v — cannot verify it is not group/world writable", [entry.path, object.get(entry, "mode", "<not collected>")])
}

# sent, and not a file mode this check can read: the finding names the fact and replaces the one above
violations contains msg if {
	some entry in input.authorized_keys.files
	v := entry.mode
	mode_unreadable(v)
	msg := sprintf("CIS 5.1 (extension): evidence invalid — authorized_keys.files[].mode of %v cannot be read as a file mode (got %s %s): send a string of octal digits such as \"0644\"; a JSON number is not read as octal", [entry.path, type_name(v), json.marshal(v)])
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
# sent, and not a file mode this check can read: the finding names the fact and replaces the one below
violations contains msg if {
	some dir in input.authorized_keys.ssh_dirs
	v := dir.mode
	mode_unreadable(v)
	msg := sprintf("CIS 5.1 (extension): evidence invalid — authorized_keys.ssh_dirs[].mode of %v cannot be read as a file mode (got %s %s): send a string of octal digits such as \"0644\"; a JSON number is not read as octal", [dir.path, type_name(v), json.marshal(v)])
}

violations contains msg if {
	some dir in input.authorized_keys.ssh_dirs
	not mode_unreadable(object.get(dir, "mode", null))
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

# The key type decides which strength rule applies (RSA bits, deprecated DSA / P-192). A type that is not an
# OpenSSH public key type cannot be judged, so it is a finding rather than a key that no strength rule reads.
_ssh_key_types := {
	"ssh-rsa", "ssh-ed25519", "ssh-dss", "ssh-dsa", "ecdsa-sha2-nistp192", "ecdsa-sha2-nistp256",
	"ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com",
}

known_ssh_key_type(t) if t in _ssh_key_types

# an OpenSSH certificate of a known key type: ssh-rsa-cert-v01@openssh.com, sk-ssh-ed25519-cert-v01@openssh.com
known_ssh_key_type(t) if {
	endswith(t, "-cert-v01@openssh.com")
	base := trim_suffix(t, "-cert-v01@openssh.com")
	some k in {base, concat("", [base, "@openssh.com"])}
	k in _ssh_key_types
}

violations contains msg if {
	some entry in input.authorized_keys.files
	some key in entry.keys
	t := key.type
	is_string(t)
	trim_space(t) != ""
	not known_ssh_key_type(t)
	msg := sprintf(
		"NIST SC-13: evidence invalid — %v holds a key of type %s, which is not an OpenSSH key type (user: %v): its strength cannot be judged",
		[object.get(entry, "path", "unknown"), json.marshal(t), object.get(entry, "user", "unknown")],
	)
}

# RSA keys below 2048 bits do not meet NIST SP 800-131A minimum
violations contains msg if {
	some entry in input.authorized_keys.files
	some key in entry.keys
	key.type == "ssh-rsa"
	number_of(key.bits) < 2048
	msg := sprintf(
		"NIST SC-13: RSA key in %v is %v bits (user: %v) — NIST SP 800-131A minimum is 2048 bits",
		[entry.path, key.bits, entry.user],
	)
}

violations contains msg if {
	some entry in input.authorized_keys.files
	some key in entry.keys
	key.type == "ssh-rsa"
	not number_of(object.get(key, "bits", null))
	msg := sprintf("NIST SC-13: evidence missing — RSA key bits in %v is not a number (user: %v)", [entry.path, entry.user])
}

# ── Key Attribution ───────────────────────────────────────────────────────────

# Keys with no comment cannot be attributed during an incident or audit
violations contains msg if {
	some entry in input.authorized_keys.files
	some key in entry.keys
	not comment_given(key)
	msg := sprintf(
		"NIST IA-3: Key %v in %v has no comment — key ownership cannot be determined during audit (user: %v)",
		[object.get(key, "fingerprint", "<not collected>"), entry.path, entry.user],
	)
}

# a comment that was not collected (absent, null, not a text) attributes the key to nobody either
comment_given(key) if {
	is_string(key.comment)
	trim_space(key.comment) != ""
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
	number_of(key.age_minutes) < number_of(threshold)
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

# Rows and fields the checks read. An entry that is not an object, or lacks a field, drops out of every rule above, so
# it is reported here.
violations contains msg if {
	some key in ["files", "ssh_dirs"]
	some i, row in section[key]
	not is_object(row)
	msg := sprintf("CIS 5.1 (extension): evidence missing — authorized_keys.%s[%d] is not an object (got %s)", [key, i, type_name(row)])
}

violations contains msg if {
	some i, entry in section.files
	is_object(entry)
	some key in ["path", "user", "owner", "expected_owner"]
	msg := sprintf("CIS 5.1 (extension): evidence missing — authorized_keys.files[%d].%s %s", [i, key, text_problem(entry, key)])
}

violations contains msg if {
	some i, dir in section.ssh_dirs
	is_object(dir)
	msg := sprintf("CIS 5.1 (extension): evidence missing — authorized_keys.ssh_dirs[%d].path %s", [i, text_problem(dir, "path")])
}

# a file without keys sends an empty list
violations contains msg if {
	some i, entry in section.files
	is_object(entry)
	not is_array(object.get(entry, "keys", null))
	msg := sprintf("NIST SC-13: evidence missing — authorized_keys.files[%d].keys is not a list (got %s)", [i, type_name(object.get(entry, "keys", null))])
}

violations contains msg if {
	some i, entry in section.files
	is_array(entry.keys)
	some j, key in entry.keys
	not is_object(key)
	msg := sprintf("NIST SC-13: evidence missing — authorized_keys.files[%d].keys[%d] is not an object (got %s)", [i, j, type_name(key)])
}

violations contains msg if {
	some i, entry in section.files
	is_array(entry.keys)
	some j, key in entry.keys
	is_object(key)
	msg := sprintf("NIST SC-13: evidence missing — authorized_keys.files[%d].keys[%d].type %s", [i, j, text_problem(key, "type")])
}

# what is wrong with a text field of a collected row; undefined when it is a text that is not blank
text_problem(row, key) := "not collected" if object.get(row, key, null) == null

text_problem(row, key) := sprintf("is not a string (got %s)", [type_name(v)]) if {
	v := object.get(row, key, null)
	v != null
	not is_string(v)
}

text_problem(row, key) := "is empty" if trim_space(object.get(row, key, null)) == ""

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
	not number_of(v)
	msg := sprintf("NIST IA-3: evidence missing — key age_minutes in %v is not a number (got %s) (user: %v)", [entry.path, type_name(v), entry.user])
}

# the alert threshold is a number of minutes when it is sent
violations contains msg if {
	v := input.authorized_keys.recent_key_threshold_minutes
	not number_of(v)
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
