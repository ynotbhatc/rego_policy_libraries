# METADATA
# title: "Storage Encryption and FIPS Validation"
# custom:
#   class: security
#   framework: cis_rhel_9
#   source: cis
#   domains: [linux, rhel]
#   coverage:
#     checks: 26
#     cited: 5
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package cis_rhel9.storage_encryption

import rego.v1

# Storage Encryption and FIPS Validation
# Standards: DISA STIG RHEL 9 V2R10 (30 Sep 2026), the three rules these checks correspond to:
#              RHEL-09-231190 "RHEL 9 local disk partitions must implement cryptographic mechanisms to prevent
#                unauthorized disclosure or modification of all information that requires at rest protection."
#              RHEL-09-671010 "RHEL 9 must enable FIPS mode."
#              RHEL-09-215105 "RHEL 9 must implement a FIPS 140-3-compliant systemwide cryptographic policy."
#            RHEL-09-215105 passes only when `update-crypto-policies --show` returns FIPS, alone or with
#            subpolicies (FIPS:OSPP). Until 2026-12-16 this module also accepted FUTURE under that id;
#            FUTURE is stricter than DEFAULT and is not the FIPS policy, so it no longer passes when FIPS
#            is required (fips_compliant_policy below).
#            Source: the XCCDF of that release
#            (https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_RHEL_9_V2R10_STIG.zip).
#            The crypttab and swap checks have no rule of their own in the STIG (RHEL-09-231190 reads
#            persistent filesystems) and are labelled NIST SC-28. RHEL-09-231010 to 231040 (separate file
#            systems, automounter) and RHEL-09-672020 (cryptographic policy must not be overridden) are other
#            rules and are not what this module tests; there is no RHEL-09-672010 in that release.
#            NIST SP 800-53 SC-28 (Protection of Information at Rest)
#            NIST SP 800-53 SC-13 (Cryptographic Protection)
# Use case: Batch compliance assessment + EDA real-time drift detection
#           on /etc/crypttab, /etc/fstab, and LUKS volume changes.
#
# Expected input.storage_encryption keys:
#   fips_enabled              bool or 0/1 — /proc/sys/crypto/fips_enabled. Contract: FIPS is on only
#                             for the boolean true or the number 1 (the raw /proc value); it is off
#                             for the boolean false or the number 0. Anything else ("1", "true",
#                             "false", null, 2) is invalid evidence and a finding, never a pass.
#   fips_mode_required        bool   — true for FISMA/FIPS environments
#   crypto_policy             string — update-crypto-policies --show (DEFAULT/FUTURE/FIPS/LEGACY). With
#                             fips_mode_required only FIPS or FIPS:<subpolicy> has no finding.
#   luks_volumes              array  — [{device, version ("1" or "2"), cipher, active_key_slots: [slot]}]; every
#                             field of a volume is required
#   unencrypted_data_partitions array — ["/dev/sdX", ...] data partitions without LUKS
#   crypttab_entries          array  — [{name, device, options: [string]}]
#   crypttab_missing_devices  array  — [{name, device}] entries whose devices don't exist
#   fstab_entries             array  — [{device, mountpoint, encrypted: bool}]; a mount counts as
#                             encrypted only when encrypted is the boolean true
#   fstab_unencrypted_data_mounts array — [{device, mountpoint}]
#   data_encryption_required  bool   — enforce encryption on sensitive mountpoints
#   swap_present              bool   — swapon --show has output
#   swap_encrypted            bool   — swap is on a LUKS device or encrypted zram; required when
#                             swap_present is true, and only the boolean true passes

default compliant := false

# ── Helpers ───────────────────────────────────────────────────────────────────

sensitive_mountpoint(mp) if {
	sensitive := {"/var", "/var/log", "/var/log/audit", "/home", "/tmp"}
	sensitive[trim_right(mp, "/")]
}

weak_luks_cipher(cipher) if {
	weak := {"des-", "3des-", "rc4", "blowfish", "twofish", "serpent"}
	some w in weak
	contains(lower(cipher), w)
}

# The policy RHEL-09-215105 accepts: FIPS, alone or followed by subpolicies (FIPS:OSPP, FIPS:OSPP:NO-SHA1).
# The name is matched as update-crypto-policies prints it, in upper case; FUTURE passed until 2026-12-16.
fips_compliant_policy(policy) if policy == "FIPS"

fips_compliant_policy(policy) if {
	is_string(policy)
	regex.match(`^FIPS(:[A-Za-z0-9_-]+)+$`, policy)
}

# Yes/no facts pass only as the boolean true (library rule since #358 / #361). Boolean false keeps the
# plain finding; a missing or non-boolean value says why it did not count (audit 2026-11-29 sweep:
# `not x` reads the string "false" as true, so it suppressed the finding).
_bool_problem(obj, field) := "" if {
	obj[field] == false
} else := sprintf(" [evidence missing: %s not collected]", [field]) if {
	object.get(obj, field, null) == null
} else := sprintf(" [evidence invalid: %s is not a boolean (got %s)]", [field, type_name(obj[field])])

# fips_enabled: the boolean or the raw /proc/sys/crypto/fips_enabled number (see the header).
_fips_on(v) if v == true

_fips_on(v) if {
	is_number(v)
	v == 1
}

_fips_off(v) if v == false

_fips_off(v) if {
	is_number(v)
	v == 0
}

_fips_value := object.get(input, ["storage_encryption", "fips_enabled"], null)

_fips_reported if _fips_on(_fips_value)

else := false

# ── FIPS Mode ─────────────────────────────────────────────────────────────────

# STIG RHEL-09-671010: FIPS mode must be enabled when required
violations contains msg if {
	input.storage_encryption.fips_mode_required
	_fips_off(_fips_value)
	msg := "STIG RHEL-09-671010: FIPS 140-2/140-3 mode is not enabled (/proc/sys/crypto/fips_enabled != 1)"
}

# STIG RHEL-09-215105: the systemwide crypto policy must be FIPS when FIPS is required
violations contains msg if {
	input.storage_encryption.fips_mode_required
	not fips_compliant_policy(object.get(input.storage_encryption, "crypto_policy", ""))
	msg := sprintf(
		"STIG RHEL-09-215105: Crypto policy '%v' does not meet FIPS requirements: the policy must be FIPS (subpolicies such as FIPS:OSPP are accepted; FUTURE is not the FIPS policy)",
		[object.get(input.storage_encryption, "crypto_policy", "not collected")],
	)
}

# NIST SC-13: LEGACY crypto policy allows weak algorithms (MD5, RC4, DES)
violations contains msg if {
	input.storage_encryption.crypto_policy == "LEGACY"
	msg := "NIST SC-13: System crypto policy is LEGACY — permits MD5, RC4, DES. Upgrade to DEFAULT or FUTURE."
}

# ── LUKS Disk Encryption ──────────────────────────────────────────────────────

# STIG RHEL-09-231190: Data partitions must be encrypted with LUKS
violations contains msg if {
	some partition in input.storage_encryption.unencrypted_data_partitions
	msg := sprintf("STIG RHEL-09-231190: Data partition %v is not LUKS-encrypted", [partition])
}

# LUKS v1 is deprecated — LUKS v2 required for FIPS 140-3
violations contains msg if {
	some volume in input.storage_encryption.luks_volumes
	sprintf("%v", [volume.version]) == "1"
	msg := sprintf(
		"NIST SC-28: LUKS volume %v uses LUKS v1 (deprecated) — upgrade to LUKS v2 for FIPS 140-3 compliance",
		[row_name(volume, "device")],
	)
}

# Weak encryption cipher on LUKS volume
violations contains msg if {
	some volume in input.storage_encryption.luks_volumes
	weak_luks_cipher(volume.cipher)
	msg := sprintf(
		"NIST SC-13: LUKS volume %v uses weak cipher '%v' — use aes-xts-plain64 with SHA-256 or stronger",
		[row_name(volume, "device"), volume.cipher],
	)
}

# Excessive key slots — possible unauthorized key injection
violations contains msg if {
	some volume in input.storage_encryption.luks_volumes
	is_array(volume.active_key_slots)
	count(volume.active_key_slots) > 2
	msg := sprintf(
		"NIST SC-28: LUKS volume %v has %v active key slots — review for unauthorized keys (expected ≤ 2)",
		[row_name(volume, "device"), count(volume.active_key_slots)],
	)
}

# ── /etc/crypttab ─────────────────────────────────────────────────────────────

# crypttab entry references a device that doesn't exist
violations contains msg if {
	some entry in input.storage_encryption.crypttab_missing_devices
	msg := sprintf(
		"NIST SC-28: /etc/crypttab entry '%v' references missing device %v",
		[row_name(entry, "name"), row_name(entry, "device")],
	)
}

# crypttab plain mode = no encryption
violations contains msg if {
	some entry in input.storage_encryption.crypttab_entries
	"plain" in entry.options
	msg := sprintf(
		"NIST SC-28: /etc/crypttab entry '%v' uses 'plain' mode (unencrypted dm device) — use LUKS",
		[row_name(entry, "name")],
	)
}

# ── /etc/fstab Encryption Consistency ────────────────────────────────────────

# Data mount in fstab with no LUKS backing
violations contains msg if {
	some mount in input.storage_encryption.fstab_unencrypted_data_mounts
	msg := sprintf(
		"STIG RHEL-09-231190: fstab mount %v at %v holds data but is not backed by a LUKS device",
		[row_name(mount, "device"), row_name(mount, "mountpoint")],
	)
}

# Sensitive mountpoints on unencrypted partitions (when data encryption is required)
violations contains msg if {
	input.storage_encryption.data_encryption_required
	some mount in input.storage_encryption.fstab_entries
	sensitive_mountpoint(mount.mountpoint)
	not mount.encrypted == true
	msg := sprintf(
		"NIST SC-28: Sensitive mountpoint %v is on an unencrypted partition%s",
		[mount.mountpoint, _bool_problem(mount, "encrypted")],
	)
}

# ── Swap Encryption ───────────────────────────────────────────────────────────

# Swap must be encrypted to protect in-memory data at rest
violations contains msg if {
	input.storage_encryption.swap_present
	not input.storage_encryption.swap_encrypted == true
	msg := sprintf(
		"NIST SC-28: Swap is not encrypted — sensitive in-memory data may persist at rest%s",
		[_bool_problem(input.storage_encryption, "swap_encrypted")],
	)
}

# ── Compliance ────────────────────────────────────────────────────────────────

# Fail-closed: without the facts this module keys on, it reports a violation rather than silence.
violations contains "NIST SC-28: FAIL-CLOSED - facts 'input.storage_encryption' were not supplied; this module cannot be evaluated and is reported non-compliant" if {
	not input.storage_encryption
}

# An empty object is not evidence: each collected fact must be present with the right type.
# (fips_mode_required, data_encryption_required are policy switches, absent = not required.)
required_arrays := [
	"unencrypted_data_partitions",
	"luks_volumes",
	"crypttab_entries",
	"crypttab_missing_devices",
	"fstab_unencrypted_data_mounts",
]

required_bools := ["swap_present"]

violations contains msg if {
	input.storage_encryption
	some key in required_arrays
	not is_array(object.get(input.storage_encryption, key, null))
	msg := sprintf("STIG RHEL-09-231190: evidence missing — storage_encryption.%s not collected", [key])
}

violations contains msg if {
	input.storage_encryption
	some key in required_bools
	not is_boolean(object.get(input.storage_encryption, key, null))
	msg := sprintf("NIST SC-28: evidence missing — storage_encryption.%s not collected", [key])
}

violations contains "STIG RHEL-09-671010: evidence missing — storage_encryption.fips_enabled not collected" if {
	input.storage_encryption
	_fips_value == null
}

violations contains msg if {
	input.storage_encryption
	_fips_value != null
	not _fips_on(_fips_value)
	not _fips_off(_fips_value)
	msg := sprintf(
		"STIG RHEL-09-671010: evidence invalid — storage_encryption.fips_enabled must be a boolean or the number 0 or 1 (got %s %v); FIPS mode is not shown to be enabled",
		[type_name(_fips_value), _fips_value],
	)
}

violations contains "STIG RHEL-09-215105: evidence missing — storage_encryption.crypto_policy not collected" if {
	input.storage_encryption
	not is_string(object.get(input.storage_encryption, "crypto_policy", null))
}

violations contains "STIG RHEL-09-231190: evidence missing — storage_encryption.fstab_entries not collected" if {
	input.storage_encryption.data_encryption_required
	not is_array(object.get(input.storage_encryption, "fstab_entries", null))
}

# Rows and fields the checks read. An entry that is not an object, or lacks a field, drops out of every rule above, so
# it is reported here. (Every entry of crypttab_missing_devices, unencrypted_data_partitions and
# fstab_unencrypted_data_mounts is a finding by itself.)
violations contains msg if {
	some key in ["luks_volumes", "crypttab_entries"]
	some i, row in _se[key]
	not is_object(row)
	msg := sprintf("NIST SC-28: evidence missing — storage_encryption.%s[%d] is not an object (got %s)", [key, i, type_name(row)])
}

violations contains msg if {
	some i, volume in _se.luks_volumes
	is_object(volume)
	not sprintf("%v", [object.get(volume, "version", null)]) in {"1", "2"}
	msg := sprintf("NIST SC-28: evidence missing — storage_encryption.luks_volumes[%d].version is not 1 or 2 (got %v)", [i, object.get(volume, "version", "nothing")])
}

violations contains msg if {
	some i, volume in _se.luks_volumes
	is_object(volume)
	not _text(object.get(volume, "cipher", null))
	msg := sprintf("NIST SC-13: evidence missing — storage_encryption.luks_volumes[%d].cipher not collected", [i])
}

violations contains msg if {
	some i, volume in _se.luks_volumes
	is_object(volume)
	not is_array(object.get(volume, "active_key_slots", null))
	msg := sprintf("NIST SC-28: evidence missing — storage_encryption.luks_volumes[%d].active_key_slots is not a list (got %s)", [i, type_name(object.get(volume, "active_key_slots", null))])
}

violations contains msg if {
	some i, entry in _se.crypttab_entries
	is_object(entry)
	not is_array(object.get(entry, "options", null))
	msg := sprintf("NIST SC-28: evidence missing — storage_encryption.crypttab_entries[%d].options is not a list (got %s)", [i, type_name(object.get(entry, "options", null))])
}

# the mount point selects the sensitive file systems when data encryption is required
violations contains msg if {
	_se.data_encryption_required
	some i, mount in _se.fstab_entries
	not _text(object.get(mount, "mountpoint", null))
	msg := sprintf("NIST SC-28: evidence missing — storage_encryption.fstab_entries[%d].mountpoint not collected", [i])
}

# fstab(5): the second field is the mount point, an absolute path, or "none" / "swap" for swap areas. Any other text
# cannot be told from a sensitive file system, so it is a finding rather than a mount the check passes over.
violations contains msg if {
	_se.data_encryption_required
	some i, mount in _se.fstab_entries
	mp := object.get(mount, "mountpoint", null)
	_text(mp)
	not startswith(mp, "/")
	not mp in {"none", "swap"}
	msg := sprintf("NIST SC-28: evidence invalid — storage_encryption.fstab_entries[%d].mountpoint %s is not a mount point (an absolute path, none or swap)", [i, json.marshal(mp)])
}

violations contains msg if {
	_se.data_encryption_required
	some i, mount in _se.fstab_entries
	not is_object(mount)
	msg := sprintf("NIST SC-28: evidence missing — storage_encryption.fstab_entries[%d] is not an object (got %s)", [i, type_name(mount)])
}

_text(v) if {
	is_string(v)
	trim_space(v) != ""
}

# the name of a row for a finding: its field, or the row itself when a collector lists names only
row_name(row, key) := object.get(row, key, "(not collected)") if is_object(row)

row_name(row, _) := row if not is_object(row)

compliant if {
	count(violations) == 0
}

# The report is defined on any input, none at all included: an undefined report drops the row.
default _se := {}

_se := input.storage_encryption if is_object(input.storage_encryption)

_luks_volume_count := count(_se.luks_volumes) if is_array(_se.luks_volumes)

else := 0

compliance_report := {
	"section": "storage_encryption",
	"standards": ["STIG RHEL-09-231190", "STIG RHEL-09-671010", "STIG RHEL-09-215105", "NIST SP 800-53 SC-28", "NIST SP 800-53 SC-13"],
	"violations": violations,
	"compliant": compliant,
	"fips_enabled": _fips_reported,
	"crypto_policy": object.get(_se, "crypto_policy", "unknown"),
	"luks_volume_count": _luks_volume_count,
}
