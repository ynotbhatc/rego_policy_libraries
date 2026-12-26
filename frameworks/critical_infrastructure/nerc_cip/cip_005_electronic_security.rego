# METADATA
# title: "CIP-005-7: Electronic Security Perimeters"
# custom:
#   class: ot
#   framework: nerc_cip
#   source: nerc
#   domains: [ot, energy, bulk-electric]
#   coverage:
#     checks: 34
#     cited: 11
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package nerc_cip.cip_005

import rego.v1

# fail-closed: these booleans are referenced by the report and must be false, not undefined, without facts
default access_attempt_logging := false

default all_applicable_systems_in_esp := false

default deny_by_default_implemented := false

default electronic_access_points_controlled := false

default electronic_security_perimeters_documented := false

default esp_monitoring_enabled := false

default remote_access_authentication_implemented := false

default remote_access_encrypted := false

default remote_access_monitored := false

default remote_access_session_timeout := false

default unused_ports_disabled := false

# CIP-005-7: Electronic Security Perimeters
# Requirement: Manage electronic access to BES Cyber Systems by specifying
# a controlled Electronic Security Perimeter in support of protecting
# BES Cyber Systems against compromise.
#
# NERC Standards Reference: CIP-005-7
# (mandatory and enforceable in the United States; CIP-005-8 is approved with an
# effective date of 2028-07-01).
# Source: https://www.nerc.com/globalassets/standards/reliability-standards/cip/cip-005-7.pdf
#
# Requirement parts of CIP-005-7 and the checks that read them:
#   R1  1.1 Cyber Assets inside a defined ESP, 1.2 External Routable Connectivity
#       through an identified EAP, 1.3 inbound and outbound access permissions
#       with deny by default, 1.4 Dial-up Connectivity authentication (not
#       implemented), 1.5 detection of malicious communications
#   R2  2.1 Intermediate System, located outside the ESP (intermediary_device.in_esp
#       must be false), 2.2 encryption, 2.3 multi-factor authentication, 2.4 and 2.5
#       vendor remote access sessions (not implemented)
#   R3  vendor remote access to EACMS and PACS, 3.1 and 3.2 (not implemented)
#
# Unused ports, EAP access-attempt logging, idle session timeout and session
# monitoring are not numbered parts of CIP-005-7. They are kept as supporting
# checks under R1 or R2 and say so in the finding.

# =============================================================================
# R1: Electronic Security Perimeter (ESP)
# =============================================================================

# A system is in scope when it is high or medium impact, and also when its impact categorization is missing or not
# one of high, medium, low: a row nobody categorized may be in scope, so it is judged and not skipped.
_system_in_scope(system) if not _rated_low(system)

# The impact rating of a row, under the key impact_categorization or impact_level: the CIP modules read the first and
# nerc_cip.main the second, so an inventory written for one was read as unrated by the other. Two different ratings
# in one row (letter case and blanks apart), or one that is null, are no rating (null): the row is judged as in scope and reported by CIP-002.
_rating(row) := r if {
	stated := {_rating_word(row[k]) | some k in ["impact_categorization", "impact_level"]}
	count(stated) == 1
	some r in stated
} else := null

_rating_word(v) := lower(trim_space(v)) if {
	is_string(v)
} else := null

# Only the word "low" takes a row out of scope. Asked this way round an absent rating counts too: `not x in [...]` is
# undefined, not true, when x is missing, and the row was skipped.
_rated_low(system) if _rating(system) == "low"

# R1.1 - All applicable BES Cyber Systems must be within a defined ESP
all_applicable_systems_in_esp if {
	count(_list_at("bes_cyber_systems")) > 0
	violations := [system |
		some system in _list_at("bes_cyber_systems")
		_system_in_scope(system)
		not system_in_esp(system)
	]
	count(violations) == 0
}

system_in_esp(system) if {
	esp := input.electronic_security_perimeters[system.system_id]
	esp.defined == true
	esp.boundary_documented == true
}

# R1.2 - External Routable Connectivity goes through an identified Electronic
# Access Point (EAP): each ESP has identified EAPs
electronic_security_perimeters_documented if {
	every esp_id in input.electronic_security_perimeter_ids {
		esp := input.electronic_security_perimeters[esp_id]
		esp.documented == true
		esp.boundary_defined == true
		esp.electronic_access_points_identified == true
		_access_points_listed(esp.electronic_access_points)
	}
}

# The EAPs of an ESP: a non-empty list in which every entry names or describes one. count() is also above 0 for a
# text, an object and [null].
_access_points_listed(eaps) if {
	is_array(eaps)
	count(eaps) > 0
	every eap in eaps {
		not eap in {null, ""}
		not eap in [[], {}]
	}
}

# R1.3 - Each EAP requires inbound and outbound access permissions
electronic_access_points_controlled if {
	# No EAP inventory is no evidence (an ESP with no EAPs is not "controlled").
	is_array(input.electronic_access_points)
	count(input.electronic_access_points) > 0
	violations := [eap |
		eap := input.electronic_access_points[_]
		not eap_controls_adequate(eap)
	]
	count(violations) == 0
}

eap_controls_adequate(eap) if {
	eap.access_control.enabled == true
	eap.access_control.inbound_filtering == true
	eap.access_control.outbound_filtering == true
	eap.access_control.authentication_required == true
	eap.access_control.authorization_verified == true
	eap.monitoring.enabled == true
	eap.logging.enabled == true
	eap.logging.retention_adequate == true
}

# R1.3 - ...and denies all other access by default. (Part 1.4 is Dial-up
# Connectivity authentication, which is not implemented.)
deny_by_default_implemented if {
	count(_list_at("electronic_access_points")) > 0
	every eap in input.electronic_access_points {
		eap.access_control.default_deny == true
	}
}

# R1 (supporting) - Unused ports disabled. This is a CIP-007-6 R1 control, not a
# numbered part of CIP-005-7 (Part 1.5 is detection of malicious communications).
unused_ports_disabled if {
	is_array(input.bes_cyber_systems)

	# Judge only high/medium systems: an out-of-scope (low impact) system must not
	# make the whole requirement false.
	every system in [s | some s in input.bes_cyber_systems; _system_in_scope(s)] {
		# Missing port-management evidence, or a row without a system_id, is a finding, not a pass.
		input.network_port_management[system.system_id].unused_ports_disabled == true
	}
}

# =============================================================================
# R2: Remote Access Management
# =============================================================================

# R2.3 - Multi-factor authentication for all Interactive Remote Access sessions
remote_access_authentication_implemented if {
	input.remote_access.policy_documented == true
	input.remote_access.authentication.multi_factor == true
	input.remote_access.authentication.implemented == true
}

# R2.2 - Encryption for all Interactive Remote Access sessions
remote_access_encrypted if {
	# The session list must have been collected (an empty list means no sessions).
	is_array(input.remote_access_sessions)
	violations := [session |
		session := input.remote_access_sessions[_]
		not session.encryption_enabled == true
	]
	count(violations) == 0
}

# R2 (supporting) - Terminate remote access sessions that are inactive for 15
# minutes; not a numbered part of CIP-005-7
remote_access_session_timeout if {
	is_number(input.remote_access.session_management.idle_timeout_minutes)

	# 0 switches the timeout off on the usual devices, and a negative number is no timeout
	input.remote_access.session_management.idle_timeout_minutes > 0
	input.remote_access.session_management.idle_timeout_minutes <= 15
	input.remote_access.session_management.timeout_implemented == true
}

# R2.1 - Intermediate System for all Interactive Remote Access: the initiating Cyber
# Asset must not directly access an applicable Cyber Asset. No Intermediate System
# (flag absent, false, or not a boolean) is a finding, not a pass (audit 2026-11-28 H1:
# the former `not input.remote_access.uses_intermediary_device` branch passed it).
#
# Location: the Intermediate System must sit OUTSIDE the ESP, so intermediary_device.in_esp
# passes only as the boolean false. NERC Glossary of Terms, "Intermediate System" (RM13-5-000,
# effective 2016-07-01, the definition CIP-005-7 uses): "The Intermediate System must not be
# located inside the Electronic Security Perimeter." (https://www.nerc.com/glossary-of-terms,
# read 2026-11-29). The definition that replaces it on 2028-07-01 (RM24-8-000, with CIP-005-8)
# drops that sentence; revisit this part when the module moves to CIP-005-8.
# Before 2026-11-29 the rule required in_esp == true, which is inverted.
default controlled_intermediary := false

controlled_intermediary if {
	input.remote_access.uses_intermediary_device == true
	input.remote_access.intermediary_device.in_esp == false
	input.remote_access.intermediary_device.access_controlled == true
	input.remote_access.intermediary_device.monitored == true
}

# Why R2.1 did not pass, for the finding. field -> the one boolean that passes it.
_intermediary_fields := {
	"uses_intermediary_device": true,
	"intermediary_device.in_esp": false,
	"intermediary_device.access_controlled": true,
	"intermediary_device.monitored": true,
}

_intermediary_problems contains sprintf("remote_access.%s %s", [f, _bool_problem(object.get(input, array.concat(["remote_access"], split(f, ".")), null), want)]) if {
	some f, want in _intermediary_fields
	not object.get(input, array.concat(["remote_access"], split(f, ".")), null) == want
}

_bool_problem(v, want) := "is false" if {
	want == true
	v == false
} else := "is true (the Intermediate System must not be located inside the Electronic Security Perimeter)" if {
	want == false
	v == true
} else := "not collected (evidence missing)" if v == null

else := sprintf("is not a boolean (evidence invalid, got %s)", [type_name(v)])

# R2 (supporting) - Monitor remote access sessions; not a numbered part (Part 2.4
# is determining active vendor remote access sessions)
remote_access_monitored if {
	is_array(input.remote_access_sessions)
	violations := [session |
		session := input.remote_access_sessions[_]
		not session.session_monitoring == true
	]
	count(violations) == 0
}

remote_access_managed if {
	remote_access_authentication_implemented
	remote_access_encrypted
	remote_access_session_timeout
	controlled_intermediary
	remote_access_monitored
}

# =============================================================================
# R1 Part 1.5: Detection of malicious communications (ESP monitoring)
# =============================================================================

# R1.5 - Methods for detecting known or suspected malicious communications,
# inbound and outbound: every ESP is monitored with alerting
esp_monitoring_enabled if {
	count(_list_at("electronic_security_perimeter_ids")) > 0
	every esp_id in input.electronic_security_perimeter_ids {
		esp := input.electronic_security_perimeters[esp_id]
		esp.monitoring.enabled == true
		esp.monitoring.logging_enabled == true
		esp.monitoring.alerting_configured == true
		esp.monitoring.review_process_documented == true
	}
}

# R1 (supporting) - Access attempts (successful and failed) logged at each EAP;
# not a numbered part of CIP-005-7
access_attempt_logging if {
	count(_list_at("electronic_access_points")) > 0
	every eap in input.electronic_access_points {
		eap.logging.successful_access_logged == true
		eap.logging.failed_access_logged == true
	}
}

# =============================================================================
# VIOLATIONS
# =============================================================================

_findings contains v if {
	not all_applicable_systems_in_esp
	v := {
		"standard": "CIP-005",
		"requirement": "R1.1",
		"severity": "critical",
		"description": "One or more High or Medium Impact BES Cyber Systems not within a defined ESP",
		"remediation": "Define and document Electronic Security Perimeters for all applicable BES Cyber Systems",
	}
}

_findings contains v if {
	not electronic_security_perimeters_documented
	v := {
		"standard": "CIP-005",
		"requirement": "R1.2",
		"severity": "high",
		"description": "Electronic Security Perimeters not properly documented with identified EAPs",
		"remediation": "Document all ESP boundaries and identify all Electronic Access Points",
	}
}

_findings contains v if {
	not electronic_access_points_controlled
	v := {
		"standard": "CIP-005",
		"requirement": "R1.3",
		"severity": "critical",
		"description": "Electronic Access Points lack required inbound/outbound access controls",
		"remediation": "Implement access controls with authentication, authorization, and logging at all EAPs",
	}
}

_findings contains v if {
	not deny_by_default_implemented
	v := {
		"standard": "CIP-005",
		"requirement": "R1.3",
		"severity": "high",
		"description": "Deny-by-default not implemented at one or more Electronic Access Points",
		"remediation": "Configure firewall/ACL rules to deny all access not explicitly permitted",
	}
}

_findings contains v if {
	not remote_access_authentication_implemented
	v := {
		"standard": "CIP-005",
		"requirement": "R2.3",
		"severity": "critical",
		"description": "Multi-factor authentication not implemented for remote access",
		"remediation": "Implement multi-factor authentication for all remote access to BES Cyber Systems",
	}
}

_findings contains v if {
	not remote_access_encrypted
	v := {
		"standard": "CIP-005",
		"requirement": "R2.2",
		"severity": "critical",
		"description": "Remote access sessions are not encrypted",
		"remediation": "Implement encryption for all remote access connections (TLS/VPN)",
	}
}

_findings contains v if {
	not controlled_intermediary
	v := {
		"standard": "CIP-005",
		"requirement": "R2.1",
		"severity": "critical",
		"description": sprintf("Interactive Remote Access does not go through a controlled Intermediate System: %s", [concat("; ", sort([p | some p in _intermediary_problems]))]),
		"remediation": "Route all Interactive Remote Access through an access-controlled, monitored Intermediate System located outside the Electronic Security Perimeter, so the initiating Cyber Asset never directly accesses an applicable Cyber Asset",
	}
}

_advisory_findings contains v if {
	not remote_access_session_timeout
	v := {
		"standard": "CIP-005",
		"requirement": "R2",
		"severity": "high",
		"description": "Remote access sessions do not terminate after 15 minutes of inactivity (R2 supporting check, not a numbered part of CIP-005-7)",
		"remediation": "Configure session timeout of 15 minutes or less for remote access",
	}
}

_findings contains v if {
	not esp_monitoring_enabled
	v := {
		"standard": "CIP-005",
		"requirement": "R1.5",
		"severity": "high",
		"description": "ESP monitoring not enabled or alerting not configured",
		"remediation": "Enable monitoring, logging, and alerting for all ESP access attempts",
	}
}

# decisions 2026-10-19: every rule that gates compliant has a matching violation.
_advisory_findings contains v if {
	not unused_ports_disabled
	v := {
		"standard": "CIP-005",
		"requirement": "R1",
		"severity": "medium",
		"description": "CIP-005 R1: unused ports disabled requirement not met (supporting check; the control itself is CIP-007-6 R1)",
		"remediation": "Disable or protect unused ports on every high and medium impact BES Cyber System",
	}
}

_findings contains v if {
	not remote_access_required_parts
	v := {
		"standard": "CIP-005",
		"requirement": "R2",
		"severity": "medium",
		"description": "CIP-005 R2: Interactive Remote Access requirements (Parts 2.1 to 2.3) not met",
		"remediation": "Satisfy and evidence the remote access management requirement (CIP-005 R2)",
	}
}

_advisory_findings contains v if {
	not access_attempt_logging
	v := {
		"standard": "CIP-005",
		"requirement": "R1",
		"severity": "medium",
		"description": "CIP-005 R1: access attempt logging requirement not met (supporting check, not a numbered part of CIP-005-7)",
		"remediation": "Log successful and failed access attempts at every Electronic Access Point",
	}
}

# =============================================================================
# OVERALL COMPLIANCE
# =============================================================================

# CIP-005-7 section 4.2.3.5 exempts "Responsible Entities that identify that they have no BES Cyber Systems categorized as
# high impact or medium impact according to the CIP-002 identification and categorization processes", and every
# Applicable Systems column of its tables starts at medium impact
# (https://www.nerc.com/globalassets/standards/reliability-standards/cip/cip-005-7.pdf). With an inventory in which
# every system is readable and rated low, no requirement of this standard applies. One system without a readable
# rating, or an empty or missing inventory, keeps all of them in scope.
# Advisory checks (not CIP-005-7 parts), reported apart; none when the standard does not apply.
advisory_findings contains v if {
	some v in _advisory_findings
	not _every_system_rated_low
}

violations contains v if {
	some v in _findings
	not _every_system_rated_low
}

default compliant := false

compliant if _every_system_rated_low

# The supporting checks (unused ports, which is CIP-007-6 R1; access-attempt logging; the 15-minute idle timeout; session
# monitoring) are not parts of CIP-005-7. They are reported under keys that say "advisory", with their findings in
# advisory_findings, and do not decide compliance (validation 2026-12-25).
compliant if {
	all_applicable_systems_in_esp
	electronic_security_perimeters_documented
	electronic_access_points_controlled
	deny_by_default_implemented
	remote_access_required_parts
	esp_monitoring_enabled
}

# CIP-005-7 R2 Parts 2.1 to 2.3.
default remote_access_required_parts := false

remote_access_required_parts if {
	remote_access_authentication_implemented
	remote_access_encrypted
	controlled_intermediary
}

# The summary counts read lists only, so a null, a non-list or no input at all leaves the report
# defined (an undefined report drops the row); the requirement checks above judge the evidence.
_list_at(key) := v if {
	v := object.get(input, key, [])
	is_array(v)
} else := []

# A per-item check over a list that is absent, not a list or empty judges nothing and used to read as met (audit
# 2026-12-14 follow-up). The requirement rules above need the list; this names the missing evidence.
_findings contains v if {
	count(_list_at("bes_cyber_systems")) == 0
	v := {
		"standard": "CIP-005",
		"requirement": "R1.1",
		"severity": "high",
		"description": "evidence missing — input.bes_cyber_systems not collected, not a list or empty; no BES Cyber System could be placed in an Electronic Security Perimeter",
		"remediation": "Collect the BES Cyber System inventory with impact categorization and ESP membership",
	}
}

# A per-item check over a list that is absent, not a list or empty judges nothing and used to read as met (audit
# 2026-12-14 follow-up). The requirement rules above need the list; this names the missing evidence.
_findings contains v if {
	count(_list_at("electronic_access_points")) == 0
	v := {
		"standard": "CIP-005",
		"requirement": "R1.3",
		"severity": "high",
		"description": "evidence missing — input.electronic_access_points not collected, not a list or empty; no Electronic Access Point could be judged",
		"remediation": "Collect every Electronic Access Point with its access control and logging configuration",
	}
}

# A per-item check over a list that is absent, not a list or empty judges nothing and used to read as met (audit
# 2026-12-14 follow-up). The requirement rules above need the list; this names the missing evidence.
_findings contains v if {
	count(_list_at("electronic_security_perimeter_ids")) == 0
	v := {
		"standard": "CIP-005",
		"requirement": "R1.5",
		"severity": "high",
		"description": "evidence missing — input.electronic_security_perimeter_ids not collected, not a list or empty; no Electronic Security Perimeter could be judged",
		"remediation": "Collect the identifier of every Electronic Security Perimeter",
	}
}

report := {
	"standard": "CIP-005-7",
	"title": "Electronic Security Perimeters",
	"compliant": compliant,
	"applicable": _every_system_rated_low == false,
	"requirements": {
		"R1_1_systems_in_esp": all_applicable_systems_in_esp,
		"R1_2_esps_documented": electronic_security_perimeters_documented,
		"R1_3_eap_controls": electronic_access_points_controlled,
		"R1_3_deny_by_default": deny_by_default_implemented,
		"R1_5_esp_monitoring": esp_monitoring_enabled,
		"R1_advisory_unused_ports_disabled": unused_ports_disabled,
		"R1_advisory_access_logging": access_attempt_logging,
		"R2_1_intermediate_system": controlled_intermediary,
		"R2_2_remote_access_encrypted": remote_access_encrypted,
		"R2_3_remote_access_mfa": remote_access_authentication_implemented,
		"R2_advisory_session_timeout": remote_access_session_timeout,
		"R2_advisory_session_monitoring": remote_access_monitored,
	},
	"esp_summary": {
		"total_esps": count(_list_at("electronic_security_perimeter_ids")),
		"total_eaps": count(_list_at("electronic_access_points")),
		"high_impact_systems": count([s | some s in _list_at("bes_cyber_systems"); _rating(s) == "high"]),
		"medium_impact_systems": count([s | some s in _list_at("bes_cyber_systems"); _rating(s) == "medium"]),
	},
	"violations": violations,
	"violation_count": count(violations),
	"advisory_findings": advisory_findings,
}

# The entrypoint every module exposes (CONTRIBUTING.md): `report` above, unchanged, plus the control counts the
# product reads. One control is one entry of report.requirements, the requirement checks this module makes; a
# control fails when its check is not true. An entry whose key says "advisory" is reported and not scored (it
# does not feed `compliant`), so it is not a control. violation_count stays the finding count: a per-item rule yields one
# finding per person, system or link, so findings are not controls. With no facts supplied every control fails
# (a per-item check over an empty list is true on its own), and a report that is not compliant never states zero
# failed controls.
default _facts_supplied := false

_facts_supplied if {
	is_object(input)
	count(object.keys(input)) > 0
}

_scored_requirements := {k: ok | some k, ok in report.requirements; not contains(k, "advisory")}

total_controls := count(_scored_requirements)

# With every system rated low the whole standard is not applicable (see _every_system_rated_low): not applicable, not
# passed.
_not_applicable contains k if {
	some k, _ in _scored_requirements
	_every_system_rated_low
}

default _every_system_rated_low := false

_every_system_rated_low if {
	is_array(input.bes_cyber_systems)
	count(input.bes_cyber_systems) > 0
	every system in input.bes_cyber_systems {
		_rated_low(system)
	}
	not _rated_higher_elsewhere
}

not_applicable_controls := count([k | some k, _ in _scored_requirements; k in _not_applicable])

_requirements_not_met := count([k | some k, ok in _scored_requirements; ok != true; not k in _not_applicable])

default failed_controls := 0

failed_controls := total_controls if not _facts_supplied

failed_controls := _requirements_not_met if {
	_facts_supplied
	compliant
}

failed_controls := max([_requirements_not_met, 1]) if {
	_facts_supplied
	not compliant
}

# Requirement parts this module does not evaluate (validation 2026-12-25, decision 1): listed in the report and in
# nerc_cip.main, which is not compliant while an applicable standard has a part here. Empty when every part is
# evaluated.
not_implemented := [
	"R1 Part 1.4 (Dial-up Connectivity authentication)",
	"R2 Part 2.4 (determine active vendor remote access sessions)",
	"R2 Part 2.5 (disable active vendor remote access)",
	"R3 Part 3.1 (determine authenticated vendor-initiated remote connections to EACMS and PACS)",
	"R3 Part 3.2 (terminate those connections and control reconnection)",
]

compliance_report := object.union(report, {
	"not_implemented": not_implemented,
	"total_controls": total_controls,
	"failed_controls": failed_controls,
	"not_applicable_controls": not_applicable_controls,
	"passed_controls": (total_controls - failed_controls) - not_applicable_controls,
	"control_results": control_results,
	"control_result_counts": control_result_counts,
})

# A record outside the inventory that rates a system high or medium (insm.systems, electronic_access_control_systems
# ...) contradicts an inventory that rates every system low: the exemption is not granted, and the standard is judged.
_rated_higher_elsewhere if {
	walk(input, [path, node])
	count(path) > 0
	path[0] != "bes_cyber_systems"

	# CIP-014 Transmission station records carry an impact_level of the station, not the rating of a BES Cyber System:
	# they never end the 4.2.3.5 / 4.2.3.6 exemptions (validation 2026-12-25)
	not path[0] in {"applicable_transmission_stations", "station_security_plans", "transmission_risk_assessment", "transmission_topology_changes"}
	is_object(node)
	some key in ["impact_categorization", "impact_level"]
	is_string(node[key])
	lower(trim_space(node[key])) in {"high", "medium"}
}

# =============================================================================
# PER-REQUIREMENT RESULTS: control_results / control_result_counts
# =============================================================================
#
# One row per scored entry of report.requirements (the set total_controls counts), passes included, in key order:
# {id, key, standard, requirement, status, basis, in_scope, profile, evidence, findings}. The status is read from
# report.requirements, the same booleans that gate the findings, never from a second copy of the logic:
#   not_applicable    the key is in this module's not-applicable set (as not_applicable_controls counts it)
#   pass              facts supplied and the requirement is true
#   fail              not met, and every input path the requirement reads was supplied
#   evidence_missing  not met and an input path it reads is absent (basis evidence: facts collected from systems)
#   not_attested      not met and an input path it reads is absent (basis attestation: a documented process, plan
#                     or record that a person supplies)
# With no facts at all no row passes and none is not applicable (failed_controls is total_controls there).
# CONTROL_INDEX is the static half: `requirement` lists the finding labels ("requirement" of a violation) that
# belong to the row, `evidence` the input paths the requirement reads, `profile` the BES Cyber System impact
# ratings the module judges the requirement for. Ids and statuses only: no standard text.
# The same block is in every nerc_cip section package; only CONTROL_INDEX and _cr_not_applicable differ. It is kept
# local because a package here calls no function of another package (every file loads on its own).

CONTROL_STATUSES := ["pass", "fail", "evidence_missing", "not_attested", "not_applicable"]

CONTROL_INDEX := {
	"R1_1_systems_in_esp": {"requirement": ["R1.1"], "basis": "evidence", "evidence": [["bes_cyber_systems"], ["electronic_security_perimeters"]], "profile": ["high", "medium"]},
	"R1_2_esps_documented": {"requirement": ["R1.2"], "basis": "evidence", "evidence": [["electronic_security_perimeter_ids"], ["electronic_security_perimeters"]], "profile": ["high", "medium"]},
	"R1_3_eap_controls": {"requirement": ["R1.3"], "basis": "evidence", "evidence": [["electronic_access_points"]], "profile": ["high", "medium"]},
	"R1_3_deny_by_default": {"requirement": ["R1.3"], "basis": "evidence", "evidence": [["electronic_access_points"]], "profile": ["high", "medium"]},
	"R1_5_esp_monitoring": {"requirement": ["R1.5"], "basis": "evidence", "evidence": [["electronic_security_perimeter_ids"], ["electronic_security_perimeters"]], "profile": ["high", "medium"]},
	"R2_1_intermediate_system": {"requirement": ["R2.1", "R2"], "basis": "evidence", "evidence": [["remote_access"]], "profile": ["high", "medium"]},
	"R2_2_remote_access_encrypted": {"requirement": ["R2.2", "R2"], "basis": "evidence", "evidence": [["remote_access_sessions"]], "profile": ["high", "medium"]},
	"R2_3_remote_access_mfa": {"requirement": ["R2.3", "R2"], "basis": "evidence", "evidence": [["remote_access"]], "profile": ["high", "medium"]},
}

# The keys not_applicable_controls counts.
_cr_not_applicable := {k | some k, _ in _scored_requirements; k in _not_applicable}

# ---- shared block (identical in every nerc_cip section package) ----

# Rows with an input path that was not supplied. Iterating the literal table here (not a path passed to a helper)
# lets scripts/input_refs.py see exactly which paths are read.
_cr_evidence_missing contains k if {
	some k, e in CONTROL_INDEX
	some path in e.evidence
	object.get(input, path, null) == null
}

_cr_unmet(k) := "fail" if {
	_facts_supplied
	not k in _cr_evidence_missing
} else := "not_attested" if {
	CONTROL_INDEX[k].basis == "attestation"
} else := "evidence_missing"

_cr_status(k) := "not_applicable" if {
	_facts_supplied
	k in _cr_not_applicable
} else := "pass" if {
	_facts_supplied
	_scored_requirements[k] == true
} else := _cr_unmet(k)

# Findings grouped by label once. A row that did not pass lists the findings filed under its labels (two rows that
# share a label both list them); a row that passed or does not apply lists none.
_cr_findings_by_label[label] contains v if {
	some v in report.violations
	label := v.requirement
}

_cr_row_findings(k, s) := [] if {
	s in {"pass", "not_applicable"}
} else := sort([v | some label in CONTROL_INDEX[k].requirement; some v in object.get(_cr_findings_by_label, label, set())])

control_results := [r |
	some k in sort(object.keys(_scored_requirements))
	e := CONTROL_INDEX[k]
	s := _cr_status(k)
	r := {
		"id": sprintf("%s %s", [report.standard, k]),
		"key": k,
		"standard": report.standard,
		"requirement": e.requirement,
		"status": s,
		"basis": e.basis,
		"in_scope": s != "not_applicable",
		"profile": e.profile,
		"evidence": [concat(".", path) | some path in e.evidence],
		"findings": _cr_row_findings(k, s),
	}
]

control_result_counts := {s: n |
	some s in CONTROL_STATUSES
	n := count([r | some r in control_results; r.status == s])
}
