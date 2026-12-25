package nerc_cip.cip_005_parts_test

import rego.v1

import data.nerc_cip.cip_005 as c

# Audit 2026-11-28 (H1, M5). One input that meets every CIP-005-7 requirement part the module
# evaluates, and, per part, one input that breaks only that fact. The parity tests matched a
# sentence on empty input and could not see that R2 Part 2.1 passed with no Intermediate System.

esp := {
	"defined": true,
	"boundary_documented": true,
	"documented": true,
	"boundary_defined": true,
	"electronic_access_points_identified": true,
	"electronic_access_points": ["EAP-1"],
	"monitoring": {"enabled": true, "logging_enabled": true, "alerting_configured": true, "review_process_documented": true},
}

eap := {
	"id": "EAP-1",
	"access_control": {
		"enabled": true,
		"inbound_filtering": true,
		"outbound_filtering": true,
		"authentication_required": true,
		"authorization_verified": true,
		"default_deny": true,
	},
	"monitoring": {"enabled": true},
	"logging": {"enabled": true, "retention_adequate": true, "successful_access_logged": true, "failed_access_logged": true},
}

all_pass := {
	"bes_cyber_systems": [{"system_id": "ESP-1", "impact_categorization": "high"}],
	"electronic_security_perimeter_ids": ["ESP-1"],
	"electronic_security_perimeters": {"ESP-1": esp},
	"electronic_access_points": [eap],
	"network_port_management": {"ESP-1": {"unused_ports_disabled": true}},
	"remote_access": {
		"policy_documented": true,
		"authentication": {"multi_factor": true, "implemented": true},
		"session_management": {"idle_timeout_minutes": 15, "timeout_implemented": true},
		"uses_intermediary_device": true,
		"intermediary_device": {"in_esp": false, "access_controlled": true, "monitored": true},
	},
	"remote_access_sessions": [{"encryption_enabled": true, "session_monitoring": true}],
}

# JSON-patch one leaf; "remove" when value is the marker "<absent>"
set_leaf(path, value) := json.patch(all_pass, [{"op": "remove", "path": path}]) if value == "<absent>"

else := json.patch(all_pass, [{"op": "replace", "path": path, "value": value}])

# requirement key in report.requirements -> facts that, broken alone, must fail it
part_facts := {
	"R1_1_systems_in_esp": ["/electronic_security_perimeters/ESP-1/boundary_documented"],
	"R1_2_esps_documented": ["/electronic_security_perimeters/ESP-1/electronic_access_points_identified"],
	"R1_3_eap_controls": ["/electronic_access_points/0/access_control/inbound_filtering"],
	"R1_3_deny_by_default": ["/electronic_access_points/0/access_control/default_deny"],
	"R1_5_esp_monitoring": ["/electronic_security_perimeters/ESP-1/monitoring/alerting_configured"],
	"R1_advisory_unused_ports_disabled": ["/network_port_management/ESP-1/unused_ports_disabled"],
	"R1_advisory_access_logging": ["/electronic_access_points/0/logging/failed_access_logged"],
	"R2_1_intermediate_system": [
		"/remote_access/uses_intermediary_device",
		"/remote_access/intermediary_device/in_esp",
		"/remote_access/intermediary_device/access_controlled",
		"/remote_access/intermediary_device/monitored",
	],
	"R2_2_remote_access_encrypted": ["/remote_access_sessions/0/encryption_enabled"],
	"R2_3_remote_access_mfa": ["/remote_access/authentication/multi_factor"],
	"R2_advisory_session_timeout": ["/remote_access/session_management/timeout_implemented"],
	"R2_advisory_session_monitoring": ["/remote_access_sessions/0/session_monitoring"],
}

test_all_pass_meets_every_part if {
	r := c.report with input as all_pass
	r.compliant == true
	every _, v in r.requirements {
		v == true
	}
	count(r.violations) == 0
}

test_every_evaluated_part_has_a_mutation if {
	r := c.report with input as all_pass
	object.keys(r.requirements) == object.keys(part_facts)
}

# The one fact whose passing value is false: the Intermediate System must not be located inside the
# ESP (NERC Glossary of Terms, "Intermediate System", effective 2016-07-01).
passes_on_false := {"/remote_access/intermediary_device/in_esp"}

bad_values(path) := [true, "false", "true", 0, 1, null, "<absent>"] if path in passes_on_false

else := [false, "false", "true", 1, null, "<absent>"]

# Each fact broken alone (the wrong boolean, "false", "true", a number, null, absent) fails its part,
# and only its part among those that read it, and the report is not compliant.
test_each_part_fails_when_only_its_fact_breaks if {
	every key, paths in part_facts {
		every path in paths {
			every value in bad_values(path) {
				doc := set_leaf(path, value)
				r := c.report with input as doc
				r.requirements[key] == false
				_fails_or_advises(key, r)
			}
		}
	}
}

# H1: R2 Part 2.1 requires an Intermediate System. With every other R2 fact passing, the
# intermediary flag absent, false or "false" fails R2.1.
test_r2_1_fails_without_intermediate_system if {
	every value in ["<absent>", false, "false"] {
		doc := set_leaf("/remote_access/uses_intermediary_device", value)
		r := c.report with input as doc
		r.requirements.R2_1_intermediate_system == false
		r.requirements.R2_2_remote_access_encrypted == true
		r.requirements.R2_3_remote_access_mfa == true
		r.requirements.R2_advisory_session_timeout == true
		r.requirements.R2_advisory_session_monitoring == true
		r.compliant == false
		some v in r.violations
		v.requirement == "R2.1"
	}
}

test_r2_1_fails_when_intermediary_device_block_missing if {
	doc := set_leaf("/remote_access/intermediary_device", "<absent>")
	r := c.report with input as doc
	r.requirements.R2_1_intermediate_system == false
	r.compliant == false
}

# Audit 2026-11-29 (Task 2 of the sweep): the rule used to require in_esp == true, which is the
# location the glossary forbids. An Intermediate System inside the ESP fails R2.1 and says why.
test_r2_1_fails_when_intermediate_system_inside_esp if {
	doc := set_leaf("/remote_access/intermediary_device/in_esp", true)
	r := c.report with input as doc
	r.requirements.R2_1_intermediate_system == false
	r.compliant == false
	some v in r.violations
	v.requirement == "R2.1"
	v.description == "Interactive Remote Access does not go through a controlled Intermediate System: remote_access.intermediary_device.in_esp is true (the Intermediate System must not be located inside the Electronic Security Perimeter)"
}

test_r2_1_passes_when_intermediate_system_outside_esp if {
	r := c.report with input as all_pass
	r.requirements.R2_1_intermediate_system == true
}

# Found by the section bad-input check: a null list made report undefined (the product drops the row).
test_report_defined_and_failing_on_null_lists if {
	every path in ["/electronic_access_points", "/electronic_security_perimeter_ids", "/bes_cyber_systems"] {
		r := c.report with input as set_leaf(path, null)
		r.compliant == false
	}
	r := c.report with input as {}
	r.compliant == false
}

# An advisory check (validation 2026-12-25: not a CIP-005-7 part) is reported and does not decide compliance.
_fails_or_advises(key, r) if {
	not contains(key, "advisory")
	r.compliant == false
	count(r.violations) > 0
}

_fails_or_advises(key, r) if {
	contains(key, "advisory")
	r.compliant == true
}

test_advisory_checks_do_not_decide_compliance if {
	advisory := {k: p | some k, p in part_facts; contains(k, "advisory")}
	count(advisory) == 4
	every key, paths in advisory {
		every path in paths {
			r := c.report with input as set_leaf(path, false)
			r.requirements[key] == false
			r.compliant == true
		}
	}
}
