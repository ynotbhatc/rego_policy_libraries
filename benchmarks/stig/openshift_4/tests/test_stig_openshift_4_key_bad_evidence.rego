# Bad evidence never passes (DISA STIG OpenShift 4, framework-key entrypoint): every boolean and number in the all-pass fixture is sent as a
# string, as null and not at all, and the report must not come back compliant. The two tables below are the
# only exceptions, each with its reason; a new leaf in the fixture is covered without editing this file.

package stig_openshift_4.bad_evidence_test

import rego.v1

_green := data.stig.openshift_4.core_rules_test.green_fixture

_report := data.stig_openshift_4.main.compliance_report

# leaves the module does not read (path pattern: reason): no value of theirs can change the result
_unread := {"scc/items/1/allow(HostDirVolumePlugin|HostIPC|HostNetwork|HostPID|HostPorts|PrivilegedContainer)": "the fixture's privileged SCC is selected by each of these six fields and by its runAsUser.type; CNTR-OS-000660 reads any value but null and false as set (jq), so a string or number in one leaves the SCC selected and its subjects permitted"}

# leaves that may be left out or null (the module then takes the stricter reading, or the check does not
# depend on them); a value of the wrong type is still a finding. Path pattern: reason.
_optional := {
	"openshift/image_config/spec/allowedRegistriesForImport/[0-9]+/insecure": "the API omits insecure when it is false",
	"scc/items/[0-9]+/allow(HostDirVolumePlugin|HostIPC|HostNetwork|HostPID|HostPorts|PrivilegedContainer)": "CNTR-OS-000660 selects an SCC with a jq select over these fields, and jq reads a field the SCC does not carry (null) as false",
}

_key(p) := concat("/", [sprintf("%v", [x]) | some x in p])

_listed(key, patterns) if {
	some pattern, _ in patterns
	regex.match(sprintf("^%s$", [pattern]), key)
}

_booleans := [p | walk(_green, [p, v]); is_boolean(v); not _listed(_key(p), _unread)]

_numbers := [p | walk(_green, [p, v]); is_number(v); not _listed(_key(p), _unread)]

# nothing open: the report's compliant stays false while 14 of the 83 V2R7 rules are implemented (2026-12-25 decision 1)
_passes(inp) if {
	r := _report with input as inp
	r.violation_count == 0
	r.facts_supplied == true
}

test_fixture_passes_and_has_leaves if {
	_passes(_green)
	count(_booleans) + count(_numbers) > 0
}

test_empty_and_null_input_fail if {
	not _passes({})
	not _passes(null)
}

test_boolean_of_the_wrong_type_never_passes if {
	every p in _booleans {
		every bad in ["true", "false", "no", "yes", 0, 1] {
			not _passes(json.patch(_green, [{"op": "replace", "path": p, "value": bad}]))
		}
	}
}

test_boolean_null_or_removed_never_passes if {
	every p in [q | some q in _booleans; not _listed(_key(q), _optional)] {
		not _passes(json.patch(_green, [{"op": "replace", "path": p, "value": null}]))
		not _passes(json.patch(_green, [{"op": "remove", "path": p}]))
	}
}

test_number_as_string_never_passes if {
	every p in _numbers {
		v := json.patch(_green, [{"op": "replace", "path": p, "value": "x"}])
		not _passes(json.patch(_green, [{"op": "replace", "path": p, "value": sprintf("%v", [object.get(_green, p, 0)])}]))
		not _passes(v)
	}
}

test_number_null_or_removed_never_passes if {
	every p in [q | some q in _numbers; not _listed(_key(q), _optional)] {
		not _passes(json.patch(_green, [{"op": "replace", "path": p, "value": null}]))
		not _passes(json.patch(_green, [{"op": "remove", "path": p}]))
	}
}

# The exception lists stay honest: a listed pattern must match a leaf of the fixture.
test_exception_lists_name_real_leaves if {
	keys := {_key(p) | walk(_green, [p, v]); not is_object(v); not is_array(v)}
	every pattern, _ in object.union(_unread, _optional) {
		some k in keys
		regex.match(sprintf("^%s$", [pattern]), k)
	}
}

# CNTR-OS-000660 (V2R7 check text): the SCCs to review are those selected by
# `jq select(.allowHostIPC or .allowHostPID or .allowHostPorts or .allowHostNetwork or .allowHostDirVolumePlugin or
# .allowPrivilegedContainer or .runAsUser.type != "MustRunAsRange")`. jq reads only null and false as false: a field
# the SCC lacks does not select it, and a string or a number (truthy in jq) does.
test_scc_allow_field_is_read_as_jq_reads_it if {
	every field in ["allowHostDirVolumePlugin", "allowHostIPC", "allowHostNetwork", "allowHostPID", "allowHostPorts", "allowPrivilegedContainer"] {
		path := sprintf("/scc/items/0/%s", [field])
		_passes(json.patch(_green, [{"op": "remove", "path": path}]))
		_passes(json.patch(_green, [{"op": "replace", "path": path, "value": null}]))
		every bad in ["false", "no", 0, 1, "true"] {
			not _passes(json.patch(_green, [{"op": "replace", "path": path, "value": bad}]))
		}
	}
}

# a missing runAsUser.type is null in jq, which is not "MustRunAsRange": the SCC is selected
test_scc_without_run_as_user_type_is_selected if {
	not _passes(json.patch(_green, [{"op": "remove", "path": "/scc/items/0/runAsUser"}]))
}

# CNTR-OS-001010 reads what `systemctl is-enabled` / `is-active` print. A word systemctl never prints is not
# an answer: "false", "no", "true" and "" used to pass as "not enabled".
test_sshd_state_that_systemctl_never_prints_never_passes if {
	every field in ["sshd_enabled", "sshd_active"] {
		every bad in ["false", "true", "no", "", "0", null, false, 0, "enabled-runtime", "alias", "generated", "transient", "bad", "activating", "reloading", "refreshing", "deactivating", "maintenance"] {
			not _passes(json.patch(_green, [{"op": "replace", "path": sprintf("/rhcos/nodes/0/%s", [field]), "value": bad}]))
		}
	}
	every ok in ["disabled", "masked", "static", "Disabled"] {
		_passes(json.patch(_green, [{"op": "replace", "path": "/rhcos/nodes/0/sshd_enabled", "value": ok}]))
	}
	every ok in ["inactive", "failed"] {
		_passes(json.patch(_green, [{"op": "replace", "path": "/rhcos/nodes/0/sshd_active", "value": ok}]))
	}
}
