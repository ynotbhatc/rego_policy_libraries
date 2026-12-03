# METADATA
# title: "GEISA API Pillar — Platform Discovery Compliance"
# custom:
#   class: governance
#   framework: geisa
#   source: geisa
#   domains: [ot, energy, smart-grid]
#   coverage:
#     checks: 16
#     cited: 0
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.5.0
package governance.geisa.api

import rego.v1

# The input document, or {} when there is none: with no input document at all `input` is undefined, and an
# object.get(input, ...) inside the report would leave the whole report undefined instead of not compliant.
default _input := {}

_input := input if is_object(input)

# ─── GEISA API Pillar — Platform Discovery Compliance ─────────────────────────
# Validates that a deployed GEISA application successfully completed Platform
# Discovery and that its MQTT topic naming follows the GEISA spec invariant:
#
#   Publish topic:   geisa/api/platform/discovery/req/<applicationId>
#   Subscribe topic: geisa/api/platform/discovery/rsp/<applicationId>
#
# Input schema:
#   input.manifest.applicationId   — reverse-DNS app identifier
#   input.manifest.geisa.uses      — array of GEISA service names used
#   input.manifest.permissions.mqtt.publish   — declared MQTT publish topics
#   input.manifest.permissions.mqtt.subscribe — declared MQTT subscribe topics
#   input.discovery_response.status_code      — 1 = OK
#   input.discovery_response.geisa_version    — {major, minor, patch}
#   input.discovery_response.pillars.api      — boolean
#
# Authors: Tim Coulter, Claude (Anthropic)
# ─────────────────────────────────────────────────────────────────────────────

default compliant := false

_app_id := input.manifest.applicationId

_discovery := input.discovery_response

_uses := input.manifest.geisa.uses

_mqtt_pub := input.manifest.permissions.mqtt.publish

_mqtt_sub := input.manifest.permissions.mqtt.subscribe

# ─── Helpers ─────────────────────────────────────────────────────────────────

_expected_pub_topic := sprintf("geisa/api/platform/discovery/req/%s", [_app_id])

_expected_sub_topic := sprintf("geisa/api/platform/discovery/rsp/%s", [_app_id])

# ─── Violations ──────────────────────────────────────────────────────────────

violations contains "API: platform discovery response missing or not an object" if {
	not is_object(object.get(_input, "discovery_response", null))
}

violations contains sprintf("API: platform discovery status_code must be 1 (OK), got %v", [_discovery.status_code]) if {
	is_object(_discovery)
	_discovery.status_code != 1
}

violations contains "API: GEISA version must be >= 1.0" if {
	is_object(_discovery)
	is_object(_discovery.geisa_version)
	is_number(_discovery.geisa_version.major)
	_discovery.geisa_version.major < 1
}

# "0" sorts above every number, so a string major version would pass the check above.
violations contains sprintf("API: GEISA version major must be a number, got %v", [_discovery.geisa_version.major]) if {
	is_object(_discovery)
	is_object(_discovery.geisa_version)
	not is_number(object.get(_discovery.geisa_version, "major", null))
}

violations contains "API: discovery_response.pillars.api must be true" if {
	is_object(_discovery)
	is_object(_discovery.pillars)
	not _discovery.pillars.api == true
}

violations contains "API: manifest.geisa.uses must include 'platform-discovery'" if {
	is_array(_uses)
	not "platform-discovery" in _uses
}

violations contains sprintf("API: manifest must declare publish topic '%s'", [_expected_pub_topic]) if {
	is_array(_mqtt_pub)
	not _expected_pub_topic in _mqtt_pub
}

violations contains sprintf("API: manifest must declare subscribe topic '%s'", [_expected_sub_topic]) if {
	is_array(_mqtt_sub)
	not _expected_sub_topic in _mqtt_sub
}

violations contains "API: manifest.applicationId must be set" if {
	not is_string(object.get(_input, ["manifest", "applicationId"], null))
}

violations contains "API: manifest.applicationId must be non-empty" if {
	is_string(input.manifest.applicationId)
	count(input.manifest.applicationId) == 0
}

# Fail-closed: absent evidence must not pass.
violations contains "API: evidence missing — discovery_response.status_code not collected (must be a number)" if {
	not is_number(object.get(_input, ["discovery_response", "status_code"], null))
}

violations contains "API: evidence missing — discovery_response.geisa_version.major not collected (must be a number)" if {
	not is_number(object.get(_input, ["discovery_response", "geisa_version", "major"], null))
}

violations contains "API: evidence missing — discovery_response.pillars.api not collected (must be a boolean)" if {
	not is_boolean(object.get(_input, ["discovery_response", "pillars", "api"], null))
}

violations contains "API: evidence missing — manifest.geisa.uses not collected (must include 'platform-discovery')" if {
	not is_array(object.get(_input, ["manifest", "geisa", "uses"], null))
}

violations contains "API: evidence missing — manifest.permissions.mqtt.publish not collected" if {
	not is_array(object.get(_input, ["manifest", "permissions", "mqtt", "publish"], null))
}

violations contains "API: evidence missing — manifest.permissions.mqtt.subscribe not collected" if {
	not is_array(object.get(_input, ["manifest", "permissions", "mqtt", "subscribe"], null))
}

# ─── Output ──────────────────────────────────────────────────────────────────

compliant if count(violations) == 0

compliance_report := {
	"pillar": "API",
	"compliant": compliant,
	"violation_count": count(violations),
	"violations": violations,
	"app_id": object.get(_input, ["manifest", "applicationId"], "unknown"),
	"geisa_version": object.get(_input, ["discovery_response", "geisa_version"], "unknown"),
	"platform_discovery_status": object.get(_input, ["discovery_response", "status_code"], 0),
}
