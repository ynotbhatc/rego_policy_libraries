# METADATA
# title: "AMI 2.0 Device Compliance Policy"
# custom:
#   class: ot
#   framework: ami
#   source: nist
#   domains: [ot, energy, smart-grid]
#   coverage:
#     checks: 2
#     cited: 0
#     density: section
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package ami.device.compliance

import rego.v1

# AMI 2.0 Device Compliance Policy
# Covers: firmware version/integrity, certificate expiry, key rotation,
#         communications encryption, mutual authentication, tamper detection
# OPA endpoint: /v1/data/ami/device/compliance

# Weak encryption algorithms prohibited on AMI devices
prohibited_algorithms := {"DES", "3DES", "RC4", "RC2", "MD5", "SHA1"}

# =============================================================================
# FIRMWARE COMPLIANCE HELPERS
# =============================================================================

# Leading digits of a version segment ("1-rc1" -> 1); 0 when the segment is
# missing or has no leading digits. A non-numeric suffix must not make the
# whole comparison undefined (that reported newer firmware as below minimum).
version_segment(parts, i) := n if {
	m := regex.find_n(`^[0-9]+`, parts[i], 1)
	n := to_number(m[0])
} else := 0

version_tuple(v) := [version_segment(parts, 0), version_segment(parts, 1), version_segment(parts, 2)] if {
	parts := split(trim_prefix(lower(trim_space(sprintf("%v", [v]))), "v"), ".")
}

firmware_meets_minimum(current_version, minimum_version) if {
	version_tuple(current_version) >= version_tuple(minimum_version)
}

# =============================================================================
# TIME CONSTANTS
# =============================================================================

thirty_days_ns := (((30 * 24) * 60) * 60) * 1000000000

ninety_days_ns := (((90 * 24) * 60) * 60) * 1000000000

# =============================================================================
# PER-DEVICE COMPLIANCE CHECKS (return true = compliant)
# =============================================================================

# The minimum version the site requires. Without it the check cannot pass: firmware_current is undefined, and the
# finding must still be written (a message that reads input.device_standards.minimum_firmware_version directly
# was dropped when the standard was absent, so a fleet without device_standards reported compliant).
_standards := input.device_standards if is_object(input.device_standards)

default _standards := {}

_minimum_firmware_label := sprintf("%v", [_standards.minimum_firmware_version]) if {
	_standards.minimum_firmware_version != null
} else := "<not configured>"

_minimum_firmware_problem := "" if {
	_standards.minimum_firmware_version != null
} else := " (evidence missing: device_standards.minimum_firmware_version is not supplied)"

# a firmware version is text or a number: null, a boolean or a list is no version, and so is not "0.0.0"
_version_value(v) if {
	is_string(v)
	regex.match(`^[vV]?[0-9]+(\.[0-9A-Za-z-]+)*`, trim_space(v))
}

_version_value(v) if is_number(v)

firmware_current(device) if {
	_version_value(device.firmware.version)
	_version_value(input.device_standards.minimum_firmware_version)
	firmware_meets_minimum(device.firmware.version, input.device_standards.minimum_firmware_version)
}

firmware_signed(device) if {
	device.firmware.signature_valid == true
	device.firmware.signature_algorithm in {"RSA-2048", "RSA-4096", "ECDSA-P256", "ECDSA-P384"}
}

ota_updates_signed(device) if {
	device.firmware.ota_update_signing_required == true
	device.firmware.unsigned_updates_blocked == true
}

rollback_protection_enabled(device) if {
	device.firmware.rollback_protection == true
}

cert_not_expired(device) if {
	expiry_ns := time.parse_rfc3339_ns(device.certificate.expiry_date)
	expiry_ns > time.now_ns()
}

cert_not_expiring_soon(device) if {
	expiry_ns := time.parse_rfc3339_ns(device.certificate.expiry_date)
	expiry_ns - time.now_ns() > thirty_days_ns
}

cert_algorithm_strong(device) if {
	device.certificate.algorithm in {"RSA-2048", "RSA-4096", "ECDSA-P256", "ECDSA-P384"}
}

key_rotation_current(device) if {
	last_rotation_ns := time.parse_rfc3339_ns(device.key_management.last_rotation_date)

	# a date later than the evaluation time is not evidence that it was done: it gave a negative age and passed until 2026-12-16
	now_ns := time.now_ns()
	last_rotation_ns <= now_ns
	now_ns - last_rotation_ns <= ninety_days_ns
}

keys_in_secure_storage(device) if {
	device.key_management.secure_storage in {"TPM", "secure_element", "HSM"}
}

strong_encryption_only(device) if {
	# Missing evidence is not a pass: the device must report its algorithms.
	is_array(device.communications.encryption_algorithms)
	count(device.communications.encryption_algorithms) > 0
	every alg in device.communications.encryption_algorithms {
		is_string(alg)
		not lower(trim_space(alg)) in {"", "true", "false", "yes", "no", "null", "none"} # a yes/no word is not an algorithm name
	}
	every alg in device.communications.encryption_algorithms {
		not prohibited_algorithm(alg)
	}
}

# An algorithm is prohibited when its name, or one part of it, is a weak algorithm: "SHA-1", "RSA-SHA1", "3DES-CBC"
# and "RC4-128" were not in the exact-match set and passed (validation 2026-12-25). "SHA-1" and "SHA_1" are read as SHA1.
_algorithm_parts(name) := {p | some p in regex.split(`[_\-\s/]+`, regex.replace(upper(trim_space(name)), `SHA[-_ ]1\b`, "SHA1")); p != ""}

prohibited_algorithm(name) if {
	is_string(name)
	some p in _algorithm_parts(name)
	p in prohibited_algorithms
}

prohibited_algorithm(name) if not is_string(name)

mutual_auth_enabled(device) if {
	device.communications.mutual_authentication == true
}

comms_encrypted(device) if {
	device.communications.encrypted == true
	device.communications.encryption_mode in {"AES-128-CCM", "AES-256-CCM", "AES-128-GCM", "AES-256-GCM"}
}

# tamper_status is a status word from the meter with a closed vocabulary: "ok" (no tamper) and
# "tamper_detected" (the two words this module's fixtures and findings use; no collector contract names
# others). The comparison ignores letter case and surrounding spaces. Only a recognised word counts as reported:
# an unknown word ("tampered", "alarm", "false", "no") must not read as "no tamper", so it is an evidence
# invalid finding. Null, a boolean, a number or an empty string is likewise not a reported status.
tamper_status_words := {"ok", "tamper_detected"}

tamper_status_word(device) := lower(trim_space(device.security.tamper_status)) if {
	is_string(device.security.tamper_status)
}

tamper_status_reported(device) if {
	tamper_status_word(device) in tamper_status_words
}

no_tamper_detected(device) if {
	tamper_status_word(device) == "ok"
}

tamper_detection_operational(device) if {
	device.security.tamper_detection_enabled == true
	device.security.tamper_detection_status == "operational"
}

secure_boot_enabled(device) if {
	device.security.secure_boot == true
}

# =============================================================================
# PER-DEVICE VIOLATION LISTS (using comprehensions, not partial rules)
# =============================================================================

firmware_violation_msgs(device) := msgs if {
	msgs := array.concat(
		[sprintf(
			"Device %v: Firmware %v is below minimum required version %v%s",
			[object.get(device, "device_id", "<no device_id>"), object.get(object.get(device, "firmware", {}), "version", "<not reported>"), _minimum_firmware_label, _minimum_firmware_problem],
		) |
			not firmware_current(device)
		],
		array.concat(
			[sprintf("Device %v: Firmware signature invalid or uses weak algorithm", [_device_id(device)]) |
				not firmware_signed(device)
			],
			array.concat(
				[sprintf("Device %v: OTA firmware updates not enforced to be signed", [_device_id(device)]) |
					not ota_updates_signed(device)
				],
				[sprintf("Device %v: Firmware rollback protection not enabled", [_device_id(device)]) |
					not rollback_protection_enabled(device)
				],
			),
		),
	)
}

cert_violation_msgs(device) := msgs if {
	expired_msgs := [sprintf("Device %v: CRITICAL — Device certificate has expired", [_device_id(device)]) |
		not cert_not_expired(device)
	]
	expiring_msgs := [sprintf(
		"Device %v: WARNING — Device certificate expires within 30 days (%v)",
		[_device_id(device), _reported(device, "certificate", "expiry_date")],
	) |
		cert_not_expired(device)
		not cert_not_expiring_soon(device)
	]
	weak_algo_msgs := [sprintf(
		"Device %v: Certificate uses weak algorithm: %v",
		[_device_id(device), _reported(device, "certificate", "algorithm")],
	) |
		not cert_algorithm_strong(device)
	]
	msgs := array.concat(array.concat(expired_msgs, expiring_msgs), weak_algo_msgs)
}

key_violation_msgs(device) := msgs if {
	rotation_msgs := [sprintf(
		"Device %v: Key rotation overdue — last rotation: %v (>90 days ago)",
		[_device_id(device), _reported(device, "key_management", "last_rotation_date")],
	) |
		not key_rotation_current(device)
	]
	storage_msgs := [sprintf(
		"Device %v: Keys not stored in secure hardware (TPM/secure element/HSM)",
		[_device_id(device)],
	) |
		not keys_in_secure_storage(device)
	]
	msgs := array.concat(rotation_msgs, storage_msgs)
}

comms_violation_msgs(device) := msgs if {
	weak_cipher_msgs := [sprintf(
		"Device %v: Prohibited encryption algorithms in use",
		[_device_id(device)],
	) |
		not strong_encryption_only(device)
	]
	no_mutual_auth_msgs := [sprintf(
		"Device %v: Mutual authentication with head-end not enabled",
		[_device_id(device)],
	) |
		not mutual_auth_enabled(device)
	]
	not_encrypted_msgs := [sprintf(
		"Device %v: Communications not encrypted with approved AES mode",
		[_device_id(device)],
	) |
		not comms_encrypted(device)
	]
	msgs := array.concat(array.concat(weak_cipher_msgs, no_mutual_auth_msgs), not_encrypted_msgs)
}

tamper_violation_msgs(device) := msgs if {
	tamper_msgs := [sprintf(
		"Device %v: CRITICAL — Physical tamper detected! Immediate investigation required",
		[_device_id(device)],
	) |
		tamper_status_word(device) == "tamper_detected"
	]
	status_missing_msgs := [sprintf("Device %v: Tamper status not reported%s", [_device_id(device), _tamper_status_problem(device)]) |
		not tamper_status_reported(device)
	]
	detection_msgs := [sprintf(
		"Device %v: Tamper detection hardware not enabled or not operational",
		[_device_id(device)],
	) |
		not tamper_detection_operational(device)
	]
	boot_msgs := [sprintf("Device %v: Secure boot not enabled", [_device_id(device)]) |
		not secure_boot_enabled(device)
	]
	msgs := array.concat(array.concat(array.concat(tamper_msgs, status_missing_msgs), detection_msgs), boot_msgs)
}

# Why the status does not count. Missing or boolean false keeps the plain finding text.
_tamper_status_problem(device) := "" if {
	object.get(device, ["security", "tamper_status"], false) == false
} else := " (evidence missing: security.tamper_status is null)" if {
	device.security.tamper_status == null
} else := sprintf(" (evidence invalid: security.tamper_status %q is not a recognised status, expected ok or tamper_detected (got string))", [device.security.tamper_status]) if {
	is_string(device.security.tamper_status)
} else := sprintf(" (evidence invalid: security.tamper_status is not a non-empty string (got %s))", [type_name(device.security.tamper_status)])

device_all_violations(device) := msgs if {
	specific := _specific_violations(device)
	unmet := [n | some n in _check_names; not _check_ok(device, n)]
	explained := array.concat(specific, [sprintf("Device %v: check %v is not met (the evidence it reads is missing or unusable)", [_device_id(device), n]) |
		some n in unmet
		not _explained(specific, n)
	])
	msgs := explained
}

# The text by which a finding names each check. A check that is not met and has no such finding gets a line of its own.
_finding_text := {
	"firmware_current": ["is below minimum required version"], "firmware_signed": ["Firmware signature invalid"],
	"ota_updates_signed": ["OTA firmware updates"], "rollback_protection": ["rollback protection"],
	"cert_not_expired": ["certificate has expired"], "cert_not_expiring_soon": ["certificate has expired", "certificate expires within"],
	"cert_algorithm_strong": ["Certificate uses weak algorithm"], "key_rotation_current": ["Key rotation overdue"],
	"keys_in_secure_storage": ["Keys not stored in secure hardware"], "strong_encryption_only": ["Prohibited encryption algorithms"],
	"mutual_auth_enabled": ["Mutual authentication"], "comms_encrypted": ["Communications not encrypted"],
	"no_tamper_detected": ["Physical tamper detected", "Tamper status not reported"],
	"tamper_status_reported": ["Tamper status not reported"], "tamper_detection_operational": ["Tamper detection hardware"],
	"secure_boot_enabled": ["Secure boot not enabled"],
}

_explained(findings, check) if {
	some text in _finding_text[check]
	some finding in findings
	contains(finding, text)
}

_specific_violations(device) := msgs if {
	fw_cm := array.concat(firmware_violation_msgs(device), cert_violation_msgs(device))
	kv_cv := array.concat(key_violation_msgs(device), comms_violation_msgs(device))
	first_half := array.concat(fw_cm, kv_cv)
	msgs := array.concat(first_half, tamper_violation_msgs(device))
}

# =============================================================================
# AGGREGATE VIOLATIONS ACROSS ALL DEVICES
# =============================================================================

# One entry per device id. Rows without an id are told apart by their place in the list, and two rows with the same id
# share an entry: one key with two values is an error that leaves no report at all.
_device_key(i, device) := sprintf("<no device_id> (entry %d)", [i]) if {
	object.get(device, "device_id", null) == null
} else := sprintf("%v", [device.device_id])

_device_findings[key] contains msg if {
	some i, device in _device_list
	key := _device_key(i, device)
	some msg in device_all_violations(device)
}

device_violations[key] := sort(object.get(_device_findings, key, set())) if {
	some i, device in _device_list
	key := _device_key(i, device)
}

# A list entry that is not a device (null, a string) has no findings of its own, so it would pass unseen.
_malformed_entries := [sprintf("Device list entry %d is not an object (got %s): evidence invalid", [i, type_name(d)]) |
	some i, d in _device_list
	not is_object(d)
]

_no_device_list := ["No device list was supplied (input.devices is missing, null or empty): no device was assessed, so no check is met"] if count(_device_list) == 0

default _no_device_list := []

all_violations := array.concat(
	array.concat(
		[msg |
			device := _device_list[_]
			msg := device_all_violations(device)[_]
		],
		_malformed_entries,
	),
	_no_device_list,
)

critical_violations := [msg |
	msg := all_violations[_]
	contains(msg, "CRITICAL")
]

# =============================================================================
# AGGREGATE COMPLIANCE
# =============================================================================

# The device id and the facts a finding quotes, as the device reported them: a field that was not sent reads
# "<not reported>", never undefined (an undefined argument made the whole finding vanish).
_device_id(device) := object.get(device, "device_id", "<no device_id>") if is_object(device)

_reported(device, section, key) := object.get(object.get(device, section, {}), key, "<not reported>")

# The 16 checks of a device. A check is passed only when its positive condition holds on the evidence the device
# reported; a check that has no evidence to read (no device list, a field null or missing) is not passed.
checks_per_device := 16

_check_names := [
	"firmware_current", "firmware_signed", "ota_updates_signed", "rollback_protection", "cert_not_expired",
	"cert_not_expiring_soon", "cert_algorithm_strong", "key_rotation_current", "keys_in_secure_storage",
	"strong_encryption_only", "mutual_auth_enabled", "comms_encrypted", "no_tamper_detected",
	"tamper_status_reported", "tamper_detection_operational", "secure_boot_enabled",
]

_check_ok(device, "firmware_current") if firmware_current(device)

_check_ok(device, "firmware_signed") if firmware_signed(device)

_check_ok(device, "ota_updates_signed") if ota_updates_signed(device)

_check_ok(device, "rollback_protection") if rollback_protection_enabled(device)

_check_ok(device, "cert_not_expired") if cert_not_expired(device)

_check_ok(device, "cert_not_expiring_soon") if {
	cert_not_expired(device)
	cert_not_expiring_soon(device)
}

_check_ok(device, "cert_algorithm_strong") if cert_algorithm_strong(device)

_check_ok(device, "key_rotation_current") if key_rotation_current(device)

_check_ok(device, "keys_in_secure_storage") if keys_in_secure_storage(device)

_check_ok(device, "strong_encryption_only") if strong_encryption_only(device)

_check_ok(device, "mutual_auth_enabled") if mutual_auth_enabled(device)

_check_ok(device, "comms_encrypted") if comms_encrypted(device)

_check_ok(device, "no_tamper_detected") if no_tamper_detected(device)

_check_ok(device, "tamper_status_reported") if tamper_status_reported(device)

_check_ok(device, "tamper_detection_operational") if tamper_detection_operational(device)

_check_ok(device, "secure_boot_enabled") if secure_boot_enabled(device)

device_passed_checks(device) := count([n | some n in _check_names; _check_ok(device, n)])

passed_checks := sum(array.concat([0], [device_passed_checks(device) | some device in _device_list]))

default compliant := false

compliant if {
	# fail-closed: no facts, no compliance
	count(_device_list) > 0
	count(all_violations) == 0
}

# The device list as a list, or [] when it is absent or not a list (null, a string) or there is no input document:
# count() of null is an error and `input` is undefined without a document, either of which left the whole report
# undefined instead of not compliant.
default _device_list := []

_device_list := input.devices if is_array(input.devices)

total_devices := count(_device_list)

compliant_devices := count([1 |
	device := _device_list[_]
	count(device_all_violations(device)) == 0
])

compliance_report := {
	"framework": "AMI 2.0 Device Compliance",
	"standards_applied": ["NIST IR 7628", "ANSI C12.22", "IEC 62351"],
	"total_devices": total_devices,
	"checks_per_device": checks_per_device,
	"passed_checks": passed_checks,
	"compliant_devices": compliant_devices,
	"non_compliant_devices": total_devices - compliant_devices,
	"total_violations": count(all_violations),
	"critical_violations": count(critical_violations),
	"compliant": compliant,
	"per_device_violations": device_violations,
	"all_violations": all_violations,
}
