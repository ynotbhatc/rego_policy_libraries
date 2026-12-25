# Decision 2026-12-25 (#7): every AAP gate denies when it cannot read the input it decides on, and still
# allows the real AAP 2.7 job context and the hand-written fixture. Both ways, for all eleven gates.
package aac.aap.policy_fail_closed_test

import rego.v1

import data.aac.aap.policy
import data.aac.aap.policy_test._aap27_input
import data.aac.aap.policy_test._base_input

_gates(inp) := g if {
	g := _no_input_gates with input as inp
}

_no_input_gates := {
	"extra_vars_control": policy.extra_vars_control,
	"team_extra_vars": policy.team_extra_vars,
	"maintenance_window": policy.maintenance_window,
	"maintenance_mode": policy.maintenance_mode,
	"naming_standard": policy.naming_standard,
	"source_control": policy.source_control,
	"deny_all": policy.deny_all,
	"owner_scope": policy.owner_scope,
	"superuser_restriction": policy.superuser_restriction,
	"credential_scope": policy.credential_scope,
	"required_labels": policy.required_labels,
}

test_no_input_document_denies_every_gate if {
	count(_no_input_gates) == 11
	every _, r in _no_input_gates {
		r.allowed == false
		count(r.violations) > 0
	}
}

test_unreadable_job_context_denies_every_gate if {
	bad := [
		{},
		{"unrelated_key": 1},
		{"created_by": null},
		{"created_by": "true"},
		{"created_by": {"username": "alice"}},
		{"created_by": {"username": "alice", "is_superuser": "false"}},
		{"created_by": {"username": "", "is_superuser": false}},
	]
	every inp in bad {
		every _, r in _gates(inp) {
			r.allowed == false
		}
	}
}

test_unreadable_created_by_denies_on_a_full_input if {
	every cb in [null, "x", [], {}, {"username": "alice", "is_superuser": "no"}, {"is_superuser": false}] {
		inp := json.patch(_aap27_input, [{"op": "replace", "path": "/created_by", "value": cb}])
		every _, r in _gates(inp) {
			r.allowed == false
		}
	}
}

# The real AAP 2.7 document: every gate that its default configuration allows still allows.
test_real_aap27_input_still_allowed if {
	g := _gates(_aap27_input)
	g.extra_vars_control.allowed
	g.team_extra_vars.allowed
	g.maintenance_mode.allowed
	g.naming_standard.allowed
	g.source_control.allowed
	g.deny_all.allowed
	g.owner_scope.allowed
	g.superuser_restriction.allowed
}

test_gate_specific_fields_are_required if {
	cases := {
		"source_control": [{"project": null}, {"project": {"scm_url": "", "scm_branch": "main"}}, {"project": {"scm_url": "https://github.com/acme/automation.git", "scm_branch": null}}],
		"owner_scope": [{"inventory": null}, {"inventory": "prod-web"}, {"job_template": null}, {"inventory": {"name": "prod-web", "organization": "1"}}, {"job_template": {"name": "x", "organization": true}}],
		"credential_scope": [{"credentials": null}, {"credentials": {"0": {}}}, {"credentials": [{}]}, {"credentials": [null]}, {"credentials": ["prod-ssh"]}, {"inventory": null}],
	}
	every gate, inps in cases {
		every o in inps {
			r := _gates(_patched(o))[gate]
			r.allowed == false
		}
	}
}

_patched(o) := json.patch(_base_input, [{"op": "replace", "path": sprintf("/%s", [k]), "value": v} | some k, v in o])

test_gate_specific_fields_present_allow if {
	g := _gates(_base_input) with data.aac.aap.config as {"credential_scope": {"require_prefix_match": true}}
	g.source_control.allowed
	g.owner_scope.allowed
	g.credential_scope.allowed
	no_creds := _gates(object.union(_base_input, {"credentials": []}))
	no_creds.credential_scope.allowed
}

# AAP sends created_by null for a job no user launched (a schedule, a webhook, a workflow node): readable for those
# launch types, not for a manual launch, and launch_type itself must be readable.
test_scheduled_job_without_user_is_readable if {
	sched := json.patch(_aap27_input, [
		{"op": "replace", "path": "/created_by", "value": null},
		{"op": "replace", "path": "/launch_type", "value": "scheduled"},
	])
	g := _gates(sched)
	g.superuser_restriction.allowed
	g.extra_vars_control.allowed
	g.naming_standard.allowed
	g.deny_all.allowed
	g.maintenance_mode.allowed
}

test_manual_job_without_user_or_unreadable_launch_type_is_denied if {
	manual := json.patch(_aap27_input, [{"op": "replace", "path": "/created_by", "value": null}])
	every _, r in _gates(manual) {
		r.allowed == false
	}
	every lt in [null, "", 1, ["scheduled"]] {
		bad := json.patch(_aap27_input, [{"op": "replace", "path": "/launch_type", "value": lt}])
		every _, r in _gates(bad) {
			r.allowed == false
		}
	}
	absent := json.patch(_aap27_input, [{"op": "remove", "path": "/created_by"}, {"op": "replace", "path": "/launch_type", "value": "scheduled"}])
	every _, r in _gates(absent) {
		r.allowed == false
	}
}
