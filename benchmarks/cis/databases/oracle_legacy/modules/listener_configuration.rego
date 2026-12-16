# METADATA
# title: "CIS Oracle Database 19c Benchmark - Section 2.1"
# custom:
#   class: security
#   framework: cis_databases
#   source: cis
#   domains: [database, oracle]
#   coverage:
#     checks: 17
#     cited: 8
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.5.0
package cis_oracle.listener_configuration

# CIS Oracle Database 19c Benchmark - Section 2.1
# Listener Configuration
# Validates Oracle listener security settings

import rego.v1

# =============================================================================
# MAIN COMPLIANCE RULES
# =============================================================================

default compliant := false

compliant if {
	count(violations) == 0
}

violations := [v | some v in listener_violations]

# Yes/no facts (admin_restrictions_enabled, logging_enabled, password_protected,
# valid_node_checking_enabled) pass only as the boolean true: the library rule since #358 / #361.
# Boolean false keeps the plain finding; a missing or non-boolean value says why it did not count
# (audit 2026-11-29 sweep: `not x` read the string "false" as true, and `x == false` let a missing
# or string value through).
_bool_problem(obj, field) := "" if {
	object.get(obj, field, null) == false
} else := sprintf(" [evidence missing: %s not collected]", [field]) if {
	object.get(obj, field, null) == null
} else := sprintf(" [evidence invalid: %s is not a boolean (got %s)]", [field, type_name(obj[field])])

_name(listener) := object.get(listener, "name", "unknown")

# The whole input, or {} when there is none, so the report is defined on any input.
default _doc := {}

_doc := input if is_object(input)

default _listener_ora := {}

_listener_ora := input.listener_ora if is_object(input.listener_ora)

# The report is defined on any input: an undefined report drops the row.
default _listeners := []

_listeners := input.listeners if is_array(input.listeners)

# =============================================================================
# EVIDENCE: at least one listener must be reported
# =============================================================================

listeners_present if count(input.listeners) > 0

listener_violations contains violation if {
	not listeners_present
	violation := "CIS 2.1: evidence missing — listeners not collected"
}

# 2.1.1 to 2.1.6 are judged listener by listener. With no listener row none of them was looked at, so each has
# its own evidence-missing finding and is a failed control (until 2026-12-16 they counted as passed whenever the
# input held anything at all).
listener_violations contains violation if {
	not listeners_present
	some id in ["2.1.1", "2.1.2", "2.1.3", "2.1.4", "2.1.5", "2.1.6"]
	violation := sprintf("CIS %s: evidence missing — listeners not collected", [id])
}

# 2.1.1 reads each listener's services and listener.ora's contains_extproc; a listener without its service list,
# or a listener.ora without the flag, was read as "no extproc".
listener_violations contains violation if {
	some listener in _listeners
	not is_array(object.get(listener, "services", null))
	violation := sprintf("CIS 2.1.1: Listener '%v' evidence missing — services not collected", [_name(listener)])
}

listener_violations contains violation if {
	not is_boolean(object.get(_listener_ora, "contains_extproc", null))
	violation := sprintf("CIS 2.1.1: evidence missing — listener_ora.contains_extproc is not a boolean (got %s)", [type_name(object.get(_listener_ora, "contains_extproc", null))])
}

# =============================================================================
# CIS 2.1.1 - ENSURE 'EXTPROC' IS NOT PRESENT IN LISTENER.ORA
# =============================================================================

listener_violations contains violation if {
	some listener in input.listeners
	some service in listener.services
	contains(lower(service), "extproc")
	violation := sprintf("CIS 2.1.1: Listener '%v' has 'extproc' service enabled (CRITICAL: allows arbitrary code execution)", [_name(listener)])
}

listener_violations contains violation if {
	input.listener_ora.contains_extproc
	violation := "CIS 2.1.1: EXTPROC is present in listener.ora (should be removed)"
}

# A listener without the setting is not compliant (absent field must not pass)
admin_on(listener) if listener.admin_restrictions == "ON"

# =============================================================================
# CIS 2.1.2 - ENSURE 'ADMIN_RESTRICTIONS' IS SET TO 'ON'
# =============================================================================

listener_violations contains violation if {
	some listener in input.listeners
	not admin_on(listener)
	violation := sprintf("CIS 2.1.2: Listener '%v' has ADMIN_RESTRICTIONS_%v=%v (should be 'ON')", [
		_name(listener),
		_name(listener),
		object.get(listener, "admin_restrictions", "<not set>"),
	])
}

listener_violations contains violation if {
	not input.listener_ora.admin_restrictions_enabled == true
	violation := sprintf("CIS 2.1.2: ADMIN_RESTRICTIONS is not set to ON in listener.ora%s", [_bool_problem(_listener_ora, "admin_restrictions_enabled")])
}

# =============================================================================
# CIS 2.1.3 - ENSURE LISTENER LOGGING IS CONFIGURED
# =============================================================================

listener_violations contains violation if {
	some listener in input.listeners
	not listener.logging_enabled == true
	violation := sprintf("CIS 2.1.3: Listener '%v' does not have logging enabled%s", [_name(listener), _bool_problem(listener, "logging_enabled")])
}

listener_violations contains violation if {
	some listener in input.listeners
	listener.logging_enabled == true
	not _non_empty_string(object.get(listener, "log_directory", null))
	violation := sprintf("CIS 2.1.3: Listener '%v' logging directory is not configured", [_name(listener)])
}

_non_empty_string(v) if {
	is_string(v)
	v != ""
}

# =============================================================================
# CIS 2.1.4 - ENSURE LISTENER IS NOT USING DEFAULT PORT
# =============================================================================

listener_violations contains violation if {
	some listener in input.listeners
	listener.port == 1521
	violation := sprintf("CIS 2.1.4: Listener '%v' is using default port 1521 (security through obscurity)", [_name(listener)])
}

listener_violations contains violation if {
	some listener in input.listeners
	not is_number(object.get(listener, "port", null))
	violation := sprintf("CIS 2.1.4: Listener '%v' evidence missing — port is not a number", [_name(listener)])
}

# =============================================================================
# CIS 2.1.5 - ENSURE LISTENER SECURITY SETTINGS
# =============================================================================

listener_violations contains violation if {
	some listener in input.listeners
	not listener.password_protected == true
	violation := sprintf("CIS 2.1.5: Listener '%v' is not password protected%s", [_name(listener), _bool_problem(listener, "password_protected")])
}

listener_violations contains violation if {
	some listener in input.listeners
	is_string(listener.secure_protocol)
	listener.secure_protocol != "TCPS"
	violation := sprintf("CIS 2.1.5: Listener '%v' is using insecure protocol '%v'", [
		_name(listener),
		listener.secure_protocol,
	])
}

listener_violations contains violation if {
	some listener in input.listeners
	not is_string(object.get(listener, "secure_protocol", null))
	violation := sprintf("CIS 2.1.5: Listener '%v' evidence missing — secure_protocol not collected", [_name(listener)])
}

# =============================================================================
# CIS 2.1.6 - ENSURE VALID_NODE_CHECKING IS ENABLED
# =============================================================================

listener_violations contains violation if {
	some listener in input.listeners
	not listener.valid_node_checking_enabled == true
	violation := sprintf("CIS 2.1.6: Listener '%v' does not have VALID_NODE_CHECKING enabled%s", [_name(listener), _bool_problem(listener, "valid_node_checking_enabled")])
}

# =============================================================================
# LISTENER FILE PERMISSIONS
# =============================================================================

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

listener_violations contains violation if {
	input.listener_ora.file_permissions
	not mode_within(input.listener_ora.file_permissions, "0640")
	violation := sprintf("CIS 2.1: listener.ora has insecure permissions %s (should be 640 or stricter)", [input.listener_ora.file_permissions])
}

listener_violations contains violation if {
	some key in ["file_permissions", "owner"]
	not listener_ora_has(key)
	violation := sprintf("CIS 2.1: evidence missing — listener_ora.%s not collected", [key])
}

listener_ora_has(key) if input.listener_ora[key]

listener_violations contains violation if {
	input.listener_ora.owner != "oracle"
	violation := sprintf("CIS 2.1: listener.ora owner is '%s' (should be 'oracle')", [input.listener_ora.owner])
}

# =============================================================================
# REPORTING
# =============================================================================

report := {
	"compliant": compliant,
	"total_violations": count(violations),
	"violations": violations,
	"listener_summary": {
		"total_listeners": count(_listeners),
		"extproc_enabled": count([l | some l in _listeners; some s in l.services; contains(lower(s), "extproc")]),
		"admin_restrictions_off": count([l | some l in _listeners; not admin_on(l)]),
		"using_default_port": count([l | some l in _listeners; l.port == 1521]),
		"not_password_protected": count([l | some l in _listeners; not l.password_protected == true]),
	},
	"risk_level": risk_level,
	"collection_timestamp": object.get(_doc, ["collection_timestamp"], null),
}

risk_level := "critical" if {
	some listener in _listeners
	some service in listener.services
	contains(lower(service), "extproc")
} else := "high" if {
	count([l | some l in _listeners; not admin_on(l)]) > 0
} else := "medium" if {
	count(violations) > 0
} else := "low"

# The entrypoint every module exposes (CONTRIBUTING.md): `report` above, unchanged, plus the control counts the
# product reads. One control is one recommendation id this module files findings under (every finding starts
# "CIS <id>:"); a control fails when a finding carries its id. total_violations stays the finding count: one
# recommendation can yield several findings. With no facts supplied every control fails, and a report that is not
# compliant never states zero failed controls.
_control_ids := {"2.1", "2.1.1", "2.1.2", "2.1.3", "2.1.4", "2.1.5", "2.1.6"}

total_controls := count(_control_ids)

_failed_ids contains id if {
	some v in violations
	m := regex.find_all_string_submatch_n(`^CIS ([0-9.]+):`, v, 1)
	count(m) == 1
	id := m[0][1]
}

# A control is passed only when its own facts were collected and none of its findings fired: every control whose
# fact is absent has an evidence-missing finding under its own id (above), so the failed controls are the ids the
# findings carry. Until 2026-12-16 any non-empty input counted every control without a finding as passed, so
# {"x": 1} reported controls passed that had never been looked at.
default failed_controls := 0

failed_controls := max([count(_failed_ids & _control_ids), 1]) if not compliant

compliance_report := object.union(report, {
	"total_controls": total_controls,
	"failed_controls": failed_controls,
	"passed_controls": total_controls - failed_controls,
})
