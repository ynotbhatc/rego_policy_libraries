# extra_vars sent as text: YAML and JSON are both read, and text that cannot be read is refused by both controls.
package aac.aap.policy_extra_vars_text_test

import rego.v1

import data.aac.aap.policy

_user := {"created_by": {"username": "a", "teams": []}}

_secret_found(text) if {
	r := policy.extra_vars_control with input as object.union(_user, {"extra_vars": text})
	r.allowed == false
	some v in r.violations
	contains(v, "looks like a secret")
}

test_secret_in_yaml_or_json_text_is_denied if {
	_secret_found("db_password: hunter2")
	_secret_found("---\ndb_password: hunter2\nregion: us-east-1\n")
	_secret_found("{\"db_password\": \"hunter2\"}")
	_secret_found({"db_password": "hunter2"})
}

test_unreadable_extra_vars_are_denied if {
	every bad in ["not: [valid", "just text", "- a\n- b", ["a"], 7, true] {
		a := policy.extra_vars_control with input as object.union(_user, {"extra_vars": bad})
		a.allowed == false
		b := policy.team_extra_vars with input as object.union(_user, {"extra_vars": bad})
		b.allowed == false
	}
}

test_ordinary_or_absent_extra_vars_are_allowed if {
	every ok in [null, "", "---", "---\n# none for this job\n", "# none", "null", "~", "{}", {}, "app_version: 1.2.3", "{\"app_version\": \"1.2.3\"}", {"app_version": "1.2.3"}] {
		a := policy.extra_vars_control with input as object.union(_user, {"extra_vars": ok})
		a.allowed == true
		b := policy.team_extra_vars with input as object.union(_user, {"extra_vars": ok})
		b.allowed == true
	}
	r := policy.extra_vars_control with input as _user
	r.allowed == true
}
