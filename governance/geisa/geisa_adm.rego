# METADATA
# title: "GEISA ADM Pillar — Application/Device Management via LwM2M"
# custom:
#   class: governance
#   framework: geisa
#   source: geisa
#   domains: [ot, energy, smart-grid]
#   coverage:
#     checks: 14
#     cited: 0
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.5.0
package governance.geisa.adm

import rego.v1

# The input document, or {} when there is none: with no input document at all `input` is undefined, and an
# object.get(input, ...) inside the report would leave the whole report undefined instead of not compliant.
default _input := {}

_input := input if is_object(input)

# ─── GEISA ADM Pillar — Application/Device Management via LwM2M ───────────────
# Validates that a GEISA application was properly deployed and managed via
# OMA LwM2M (Object 9 — Software Management). Checks registration, version,
# and post-install object state.
#
# Input schema:
#   input.manifest.applicationId               — app identity (must match pkg_name)
#   input.lwm2m.registered                     — boolean
#   input.lwm2m.version                        — string "1.1" or higher
#   input.lwm2m.registered_objects             — array of URI strings (e.g. "/9/0")
#   input.lwm2m.object9.pkg_name               — installed package name
#   input.lwm2m.object9.update_state           — 4 = Installed
#   input.lwm2m.object9.update_result          — 1 = Success
#   input.lwm2m.object9.activation_state       — 1 = Active
#
# Authors: Tim Coulter, Claude (Anthropic)
# ─────────────────────────────────────────────────────────────────────────────

default compliant := false

_lwm2m := input.lwm2m

_obj9 := input.lwm2m.object9

# LwM2M version comparison: "1.1" >= "1.1" and "1.2" >= "1.1"
# The version may arrive as a string ("1.1") or a number (1.1); both are normalised to text.
_lwm2m_version_text := _lwm2m.version if is_string(_lwm2m.version)

_lwm2m_version_text := sprintf("%v", [_lwm2m.version]) if is_number(_lwm2m.version)

_lwm2m_version_ok if {
	parts := split(_lwm2m_version_text, ".")
	to_number(parts[0]) > 1
}

_lwm2m_version_ok if {
	parts := split(_lwm2m_version_text, ".")
	to_number(parts[0]) == 1
	to_number(parts[1]) >= 1
}

# ─── Violations ──────────────────────────────────────────────────────────────

violations contains "ADM: lwm2m input missing or not an object" if {
	not is_object(object.get(_input, "lwm2m", null))
}

violations contains "ADM: device is not registered with LwM2M server" if {
	is_object(_lwm2m)
	not _lwm2m.registered == true
}

violations contains "ADM: lwm2m.version missing or not a string/number" if {
	is_object(_lwm2m)
	not _lwm2m_version_text
}

violations contains sprintf("ADM: LwM2M version must be >= 1.1, got '%s'", [_lwm2m_version_text]) if {
	is_object(_lwm2m)
	_lwm2m_version_text
	not _lwm2m_version_ok
}

violations contains "ADM: lwm2m.registered_objects missing or not an array" if {
	is_object(_lwm2m)
	not is_array(object.get(_input, ["lwm2m", "registered_objects"], null))
}

violations contains "ADM: Object /9 (Software Management) must be registered" if {
	is_object(_lwm2m)
	is_array(_lwm2m.registered_objects)
	not "/9/0" in _lwm2m.registered_objects
}

violations contains "ADM: lwm2m.object9 missing or not an object" if {
	is_object(_lwm2m)
	not is_object(object.get(_input, ["lwm2m", "object9"], null))
}

violations contains sprintf("ADM: update_result must be 1 (Success), got %v", [object.get(_obj9, "update_result", "missing")]) if {
	is_object(_obj9)
	not _obj9.update_result == 1
}

violations contains sprintf("ADM: update_state must be 4 (Installed), got %v", [object.get(_obj9, "update_state", "missing")]) if {
	is_object(_obj9)
	not _obj9.update_state == 4
}

violations contains "ADM: activation_state must be 1 (Active)" if {
	is_object(_obj9)
	not _obj9.activation_state == 1
}

violations contains sprintf("ADM: Object9 pkg_name '%s' does not match manifest applicationId '%s'", [object.get(_obj9, "pkg_name", ""), input.manifest.applicationId]) if {
	is_object(_obj9)
	is_string(input.manifest.applicationId)
	not _obj9.pkg_name == input.manifest.applicationId
}

# The package-name check above needs the manifest's applicationId. Without it (manifest absent, null, or the id
# not a string) the comparison cannot be made, which is a finding and not a pass.
violations contains "ADM: evidence missing - manifest.applicationId not collected; Object9 pkg_name cannot be matched to the manifest" if {
	object.get(_input, ["manifest", "applicationId"], null) == null
}

violations contains sprintf("ADM: evidence invalid - manifest.applicationId is not a string (got %s)", [type_name(v)]) if {
	v := object.get(_input, ["manifest", "applicationId"], null)
	v != null
	not is_string(v)
}

# ─── Output ──────────────────────────────────────────────────────────────────

# Fail-closed: without the facts this module keys on, it reports a violation rather than silence.
violations contains "GEISA: FAIL-CLOSED - facts 'input.lwm2m' were not supplied; this module cannot be evaluated and is reported non-compliant" if {
	not input.lwm2m
}

compliant if count(violations) == 0

compliance_report := {
	"pillar": "ADM",
	"compliant": compliant,
	"violation_count": count(violations),
	"violations": violations,
	"lwm2m_version": object.get(_input, ["lwm2m", "version"], "unknown"),
	"registered": object.get(_input, ["lwm2m", "registered"], false),
	"registered_objects": object.get(_input, ["lwm2m", "registered_objects"], []),
	"object9": object.get(_input, ["lwm2m", "object9"], {}),
}
