# METADATA
# title: "Digital Sovereignty — Operational Sovereignty"
# custom:
#   class: compliance
#   framework: digital_sovereignty
#   source: aac
#   domains: [sovereignty, data-residency]
#   coverage:
#     checks: 34
#     cited: 18
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: report
#     guard: self
#     as_of: v2.4.2
package digital_sovereignty.operational_sovereignty

import rego.v1

import data.digital_sovereignty.evidence as ev

# `not x.field in list` is undefined when x.field is absent (the reference is hoisted outside the negation), so a
# row without the field used to drop out of the check. Fields are read with object.get() (absent -> "", never an
# approved value) and the list defaults to [] when missing, so absence counts against the row (fail closed).
approved := object.get(input, "approved_jurisdictions", [])

# A list section the module iterates must be declared as a list (an empty list when there is none): absent, null or
# another type is evidence missing, not "no rows" (the section_declared pattern of data_residency).
section_declared(name) if is_array(object.get(input, name, null))

_input := input if is_object(input)

default _input := {}

# Digital Sovereignty — Operational Sovereignty
# Ensures that people operating the environment are trusted, that vendor access
# is controlled, and that sensitive operations cannot be compelled by foreign actors.
#
# Input schema:
#   input.approved_jurisdictions[]
#   input.personnel[]
#     .person_id, .role
#     .location_country                  — where the person works
#     .nationality_screened              — bool
#     .security_clearance_level          — none | baseline | nv1 | nv2 | ts
#     .access_level                      — admin | privileged | standard | read_only
#     .vetting_current                   — bool
#     .foreign_government_connection     — bool
#   input.vendor_access[]
#     .vendor_id, .vendor_name
#     .vendor_hq_country
#     .access_type                       — remote | on_site | emergency
#     .sessions_monitored                — bool
#     .sessions_logged                   — bool
#     .sessions_recorded                 — bool
#     .access_requires_approval          — bool
#     .just_in_time_access               — bool
#     .data_classification_accessed
#   input.support_contracts[]
#     .vendor_id, .vendor_name
#     .support_personnel_location        — country where support staff are located
#     .right_to_refuse_foreign_access    — bool
#     .data_handling_agreement           — bool
#     .foreign_government_disclosure_clause — bool
#   input.privileged_access_management
#     .pam_solution_deployed             — bool
#     .session_recording_enabled         — bool
#     .credential_vaulting_enabled       — bool
#     .just_in_time_provisioning         — bool
#     .privileged_access_review_current  — bool
#     .review_frequency_days
#   input.foreign_access_requests
#     .policy_documented                 — bool
#     .legal_review_required             — bool
#     .notification_to_data_owner        — bool
#     .right_to_challenge                — bool
#   input.remote_operations
#     .vpn_in_jurisdiction               — bool
#     .jump_host_in_jurisdiction         — bool
#     .remote_from_approved_countries_only — bool

# =============================================================================
# PERSONNEL VETTING
# =============================================================================

# Privileged/admin personnel must be vetted
privileged_personnel_vetted if {
	section_declared("personnel")
	violations := [p |
		p := input.personnel[_]
		not object.get(p, "access_level", null) in {"standard", "read_only"}
		not p.vetting_current == true
	]
	count(violations) == 0
}

# Privileged personnel should work from approved jurisdictions
privileged_personnel_in_jurisdiction if {
	section_declared("personnel")
	violations := [p |
		p := input.personnel[_]
		not object.get(p, "access_level", null) in {"standard", "read_only"}
		not object.get(p, "location_country", "") in approved
	]
	count(violations) == 0
}

# Personnel with foreign government connections must not have privileged access
no_foreign_connected_privileged_access if {
	section_declared("personnel")
	violations := [p |
		p := input.personnel[_]
		not object.get(p, "access_level", null) in {"standard", "read_only"}
		not p.foreign_government_connection == false
	]
	count(violations) == 0
}

# =============================================================================
# VENDOR ACCESS CONTROLS
# =============================================================================

# All vendor remote access must be monitored, logged, and recorded
vendor_access_monitored if {
	section_declared("vendor_access")
	violations := [va |
		va := input.vendor_access[_]
		ev.regulated(va, "data_classification_accessed")
		not va.sessions_monitored == true
	]
	count(violations) == 0
}

vendor_access_logged if {
	section_declared("vendor_access")
	violations := [va |
		va := input.vendor_access[_]
		not va.sessions_logged == true
	]
	count(violations) == 0
}

# Vendor access to sensitive data must require explicit approval
vendor_access_requires_approval if {
	section_declared("vendor_access")
	violations := [va |
		va := input.vendor_access[_]
		ev.regulated(va, "data_classification_accessed")
		not va.access_requires_approval == true
	]
	count(violations) == 0
}

# Just-in-time access preferred for vendor sessions
vendor_jit_access_implemented if {
	section_declared("vendor_access")
	violations := [va |
		va := input.vendor_access[_]
		ev.regulated(va, "data_classification_accessed")
		not va.just_in_time_access == true
	]
	count(violations) == 0
}

# Vendors from foreign-jurisdiction companies accessing sovereign data must be restricted
foreign_vendor_sovereign_access_controlled if {
	section_declared("vendor_access")
	violations := [va |
		va := input.vendor_access[_]
		ev.strict(va, "data_classification_accessed")
		not object.get(va, "vendor_hq_country", "") in approved
		not va.access_requires_approval == true
	]
	count(violations) == 0
}

# =============================================================================
# SUPPORT CONTRACTS
# =============================================================================

# Support personnel location should be in approved jurisdiction for sensitive systems
support_personnel_in_jurisdiction if {
	section_declared("support_contracts")
	violations := [sc |
		sc := input.support_contracts[_]
		not object.get(sc, "support_personnel_location", "") in approved
		not sc.data_handling_agreement == true
	]
	count(violations) == 0
}

# Contracts must include right to refuse foreign government access
right_to_refuse_foreign_access if {
	section_declared("support_contracts")
	violations := [sc |
		sc := input.support_contracts[_]
		not sc.right_to_refuse_foreign_access == true
	]
	count(violations) == 0
}

# Contracts must specify how foreign government disclosure requests are handled
foreign_disclosure_clause_in_contracts if {
	section_declared("support_contracts")
	violations := [sc |
		sc := input.support_contracts[_]
		not sc.foreign_government_disclosure_clause == true
	]
	count(violations) == 0
}

# =============================================================================
# PRIVILEGED ACCESS MANAGEMENT
# =============================================================================

# PAM solution must be deployed
pam_deployed if {
	input.privileged_access_management.pam_solution_deployed == true
	input.privileged_access_management.credential_vaulting_enabled == true
	input.privileged_access_management.session_recording_enabled == true
}

# Just-in-time provisioning reduces standing privileges
jit_provisioning_enabled if {
	input.privileged_access_management.just_in_time_provisioning == true
}

# Privileged access must be reviewed regularly
privileged_access_review_current if {
	input.privileged_access_management.privileged_access_review_current == true
	is_number(input.privileged_access_management.review_frequency_days)
	input.privileged_access_management.review_frequency_days <= 90
}

# =============================================================================
# FOREIGN ACCESS REQUEST HANDLING
# =============================================================================

# Organisation must have a policy for handling foreign government access requests
foreign_access_request_policy if {
	input.foreign_access_requests.policy_documented == true
	input.foreign_access_requests.legal_review_required == true
	input.foreign_access_requests.notification_to_data_owner == true
	input.foreign_access_requests.right_to_challenge == true
}

# =============================================================================
# REMOTE OPERATIONS CONTROLS
# =============================================================================

# Remote management must go through in-jurisdiction VPN/jump host
remote_operations_controlled if {
	input.remote_operations.vpn_in_jurisdiction == true
	input.remote_operations.jump_host_in_jurisdiction == true
	input.remote_operations.remote_from_approved_countries_only == true
}

# =============================================================================
# VIOLATIONS
# =============================================================================

violations contains v if {
	not privileged_personnel_vetted
	p := input.personnel[_]
	not object.get(p, "access_level", null) in {"standard", "read_only"}
	not p.vetting_current == true
	v := {
		"domain": "operational_sovereignty",
		"control": "OS-001",
		"severity": "critical",
		"person_id": object.get(p, "person_id", "unknown"),
		"description": concat("", ["Privileged personnel not currently vetted: ", object.get(p, "person_id", "unknown"), " (", object.get(p, "role", "unknown"), ")"]),
		"remediation": "Complete background vetting for all privileged/admin personnel",
	}
}

violations contains v if {
	not privileged_personnel_in_jurisdiction
	p := input.personnel[_]
	not object.get(p, "access_level", null) in {"standard", "read_only"}
	not object.get(p, "location_country", "") in approved
	v := {
		"domain": "operational_sovereignty",
		"control": "OS-002",
		"severity": "high",
		"person_id": object.get(p, "person_id", "unknown"),
		"description": concat("", ["Privileged personnel located outside approved jurisdiction: ", object.get(p, "person_id", "unknown"), " in ", object.get(p, "location_country", "unknown")]),
		"remediation": "Restrict privileged access to personnel located in approved jurisdictions or implement compensating controls",
	}
}

violations contains v if {
	not no_foreign_connected_privileged_access
	p := input.personnel[_]
	not object.get(p, "access_level", null) in {"standard", "read_only"}
	not p.foreign_government_connection == false
	v := {
		"domain": "operational_sovereignty",
		"control": "OS-003",
		"severity": "critical",
		"person_id": object.get(p, "person_id", "unknown"),
		"description": concat("", ["Privileged access held by person with foreign government connection: ", object.get(p, "person_id", "unknown")]),
		"remediation": "Revoke privileged access pending review; implement compensating controls",
	}
}

violations contains v if {
	not vendor_access_monitored
	va := input.vendor_access[_]
	ev.regulated(va, "data_classification_accessed")
	not va.sessions_monitored == true
	v := {
		"domain": "operational_sovereignty",
		"control": "OS-004",
		"severity": "critical",
		"vendor_id": object.get(va, "vendor_id", "unknown"),
		"description": concat("", ["Vendor access to sensitive data is not monitored: ", object.get(va, "vendor_name", "unknown")]),
		"remediation": "Implement session monitoring and recording for all vendor access to sensitive systems",
	}
}

violations contains v if {
	not vendor_access_requires_approval
	va := input.vendor_access[_]
	ev.regulated(va, "data_classification_accessed")
	not va.access_requires_approval == true
	v := {
		"domain": "operational_sovereignty",
		"control": "OS-005",
		"severity": "high",
		"vendor_id": object.get(va, "vendor_id", "unknown"),
		"description": concat("", ["Vendor can access sensitive data without explicit approval: ", object.get(va, "vendor_name", "unknown")]),
		"remediation": "Implement just-in-time access with approval workflow for all vendor access",
	}
}

violations contains v if {
	not right_to_refuse_foreign_access
	sc := input.support_contracts[_]
	not sc.right_to_refuse_foreign_access == true
	v := {
		"domain": "operational_sovereignty",
		"control": "OS-006",
		"severity": "high",
		"vendor_id": object.get(sc, "vendor_id", "unknown"),
		"description": concat("", ["Support contract does not include right to refuse foreign government access: ", object.get(sc, "vendor_name", "unknown")]),
		"remediation": "Renegotiate contract to include explicit right to refuse or challenge foreign government access requests",
	}
}

violations contains v if {
	not pam_deployed
	v := {
		"domain": "operational_sovereignty",
		"control": "OS-007",
		"severity": "high",
		"description": "Privileged Access Management (PAM) solution not deployed or lacking credential vaulting/recording",
		"remediation": "Deploy PAM solution with credential vaulting, session recording, and JIT provisioning",
	}
}

violations contains v if {
	not foreign_access_request_policy
	v := {
		"domain": "operational_sovereignty",
		"control": "OS-008",
		"severity": "high",
		"description": "No documented policy for handling foreign government data access requests",
		"remediation": "Document policy requiring legal review, data owner notification, and right to challenge all foreign access requests",
	}
}

violations contains v if {
	not remote_operations_controlled
	v := {
		"domain": "operational_sovereignty",
		"control": "OS-009",
		"severity": "high",
		"description": "Remote operations not routed through in-jurisdiction VPN/jump host or accessible from unapproved countries",
		"remediation": "Route all remote management through VPN and jump hosts located in approved jurisdictions",
	}
}

violations contains v if {
	not privileged_access_review_current
	v := {
		"domain": "operational_sovereignty",
		"control": "OS-010",
		"severity": "medium",
		"description": "Privileged access not reviewed within 90 days",
		"remediation": "Conduct quarterly privileged access reviews; revoke unused or excessive access",
	}
}

violations contains v if {
	not vendor_access_logged
	va := input.vendor_access[_]
	not va.sessions_logged == true
	v := {
		"domain": "operational_sovereignty",
		"control": "OS-011",
		"severity": "high",
		"vendor_id": object.get(va, "vendor_id", "unknown"),
		"description": concat("", ["Vendor access sessions are not logged: ", object.get(va, "vendor_name", "unknown")]),
		"remediation": "Log all vendor access sessions to a tamper-evident store inside the approved jurisdiction",
	}
}

violations contains v if {
	not vendor_jit_access_implemented
	va := input.vendor_access[_]
	ev.regulated(va, "data_classification_accessed")
	not va.just_in_time_access == true
	v := {
		"domain": "operational_sovereignty",
		"control": "OS-012",
		"severity": "medium",
		"vendor_id": object.get(va, "vendor_id", "unknown"),
		"description": concat("", ["Vendor access to sensitive data is not just-in-time: ", object.get(va, "vendor_name", "unknown")]),
		"remediation": "Provision vendor access just-in-time with automatic expiry",
	}
}

violations contains v if {
	not foreign_vendor_sovereign_access_controlled
	va := input.vendor_access[_]
	ev.strict(va, "data_classification_accessed")
	not object.get(va, "vendor_hq_country", "") in approved
	not va.access_requires_approval == true
	v := {
		"domain": "operational_sovereignty",
		"control": "OS-013",
		"severity": "critical",
		"vendor_id": object.get(va, "vendor_id", "unknown"),
		"description": concat("", ["Foreign-headquartered vendor can access sovereign/restricted data without approval: ", object.get(va, "vendor_name", "unknown")]),
		"remediation": "Require explicit approval for foreign-headquartered vendor access to sovereign data",
	}
}

violations contains v if {
	not support_personnel_in_jurisdiction
	sc := input.support_contracts[_]
	not object.get(sc, "support_personnel_location", "") in approved
	not sc.data_handling_agreement == true
	v := {
		"domain": "operational_sovereignty",
		"control": "OS-014",
		"severity": "high",
		"vendor_id": object.get(sc, "vendor_id", "unknown"),
		"description": concat("", ["Support personnel outside approved jurisdictions with no data handling agreement: ", object.get(sc, "vendor_name", "unknown")]),
		"remediation": "Locate support personnel in approved jurisdictions or put a data handling agreement in place",
	}
}

violations contains v if {
	not foreign_disclosure_clause_in_contracts
	sc := input.support_contracts[_]
	not sc.foreign_government_disclosure_clause == true
	v := {
		"domain": "operational_sovereignty",
		"control": "OS-015",
		"severity": "high",
		"vendor_id": object.get(sc, "vendor_id", "unknown"),
		"description": concat("", ["Support contract has no foreign government disclosure clause: ", object.get(sc, "vendor_name", "unknown")]),
		"remediation": "Add a clause specifying how foreign government disclosure requests are handled",
	}
}

violations contains v if {
	not jit_provisioning_enabled
	v := {
		"domain": "operational_sovereignty",
		"control": "OS-016",
		"severity": "medium",
		"description": "Just-in-time privileged provisioning not enabled (standing privileges remain)",
		"remediation": "Enable just-in-time provisioning for privileged access",
	}
}

# =============================================================================
# OVERALL COMPLIANCE
# =============================================================================

violations contains v if {
	some section, controls in {"personnel": ["OS-001", "OS-002", "OS-003"], "vendor_access": ["OS-004", "OS-005", "OS-011", "OS-012", "OS-013"], "support_contracts": ["OS-006", "OS-014", "OS-015"]}
	some control in controls
	not section_declared(section)
	v := {
		"domain": "operational_sovereignty",
		"control": control,
		"severity": "high",
		"description": sprintf("%s: evidence missing — %s not declared", [control, section]),
		"remediation": sprintf("Provide %s (an empty list when there is none) so operational sovereignty can be assessed", [section]),
	}
}

_selectors := {
	"personnel": {
		"access_level": {"allowed": {"admin", "privileged", "standard", "read_only"}, "controls": ["OS-001", "OS-002", "OS-003"]},
		"foreign_government_connection": {"allowed": {true, false}, "controls": ["OS-003"]},
	},
	"vendor_access": {"data_classification_accessed": {"allowed": ev.classes, "controls": ["OS-004", "OS-005", "OS-012", "OS-013"]}},
}

# Row selectors that are missing, null or of the wrong type: evidence findings, one per control that reads the selector.
_evidence_findings contains v if {
	some section, fields in _selectors
	rows := object.get(_input, section, null)
	is_array(rows)
	some i, row in rows
	some field, spec in fields
	msg := ev.problem(row, field, spec.allowed)
	some control in spec.controls
	v := {
		"domain": "operational_sovereignty",
		"control": control,
		"severity": "high",
		"description": sprintf("%s: %s in %s[%d]", [control, msg, section, i]),
		"remediation": sprintf("Record %s on every %s row so the row can be assessed; an unrecorded or unrecognised value is read as the strictest case", [field, section]),
	}
}

violations contains v if some v in _evidence_findings

default compliant := false

compliant if {
	count(_evidence_findings) == 0
	privileged_personnel_vetted
	privileged_personnel_in_jurisdiction
	no_foreign_connected_privileged_access
	vendor_access_monitored
	vendor_access_logged
	vendor_access_requires_approval
	vendor_jit_access_implemented
	foreign_vendor_sovereign_access_controlled
	support_personnel_in_jurisdiction
	right_to_refuse_foreign_access
	foreign_disclosure_clause_in_contracts
	pam_deployed
	jit_provisioning_enabled
	privileged_access_review_current
	foreign_access_request_policy
	remote_operations_controlled
}

_controls_without_evidence := {v.control | some v in _evidence_findings}

# A control whose evidence is missing or unreadable is not met, whatever its predicate says of the other rows.
_reported(id, _) := false if split(id, "_")[0] in _controls_without_evidence

else := _predicates[id]

_predicates := {
	"OS-001_privileged_personnel_vetted": privileged_personnel_vetted,
	"OS-002_privileged_personnel_in_jurisdiction": privileged_personnel_in_jurisdiction,
	"OS-003_no_foreign_connected_access": no_foreign_connected_privileged_access,
	"OS-004_vendor_access_monitored": vendor_access_monitored,
	"OS-005_vendor_access_approval": vendor_access_requires_approval,
	"OS-006_right_to_refuse_foreign_access": right_to_refuse_foreign_access,
	"OS-007_pam_deployed": pam_deployed,
	"OS-008_foreign_access_request_policy": foreign_access_request_policy,
	"OS-009_remote_ops_controlled": remote_operations_controlled,
	"OS-010_privileged_access_review": privileged_access_review_current,
	"OS-011_vendor_access_logged": vendor_access_logged,
	"OS-012_vendor_jit_access": vendor_jit_access_implemented,
	"OS-013_foreign_vendor_access_controlled": foreign_vendor_sovereign_access_controlled,
	"OS-014_support_personnel_in_jurisdiction": support_personnel_in_jurisdiction,
	"OS-015_foreign_disclosure_clause": foreign_disclosure_clause_in_contracts,
	"OS-016_jit_provisioning": jit_provisioning_enabled,
}

report := {
	"domain": "Operational Sovereignty",
	"compliant": compliant,
	"controls": {id: _reported(id, ok) | some id, ok in _predicates},
	"personnel_summary": {
		"total_privileged": count([p | p := input.personnel[_]; not object.get(p, "access_level", null) in {"standard", "read_only"}]),
		"in_jurisdiction": count([p | p := input.personnel[_]; not object.get(p, "access_level", null) in {"standard", "read_only"}; object.get(p, "location_country", "unknown") in input.approved_jurisdictions]),
		"vetted": count([p | p := input.personnel[_]; p.vetting_current == true]),
	},
	"violations": violations,
	"violation_count": count(violations),
}

# Defaults for control rules — ensure report never collapses to {} on absent facts
default privileged_personnel_vetted := false

default privileged_personnel_in_jurisdiction := false

default no_foreign_connected_privileged_access := false

default vendor_access_monitored := false

default vendor_access_logged := false

default vendor_access_requires_approval := false

default vendor_jit_access_implemented := false

default foreign_vendor_sovereign_access_controlled := false

default support_personnel_in_jurisdiction := false

default right_to_refuse_foreign_access := false

default foreign_disclosure_clause_in_contracts := false

default jit_provisioning_enabled := false

default foreign_access_request_policy := false

default pam_deployed := false

default privileged_access_review_current := false

default remote_operations_controlled := false
