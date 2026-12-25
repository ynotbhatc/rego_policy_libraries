package corporate.password_bool_facts_test

import rego.v1

import data.corporate.password as p

# Audit 2026-11-29 sweep: `not input.password.is_temporary` passed when the flag was missing or the
# string "false"; a bare `input.user.mfa_enabled` read "false" as enabled; a missing hash or history
# passed the reuse check. Only the boolean true / false decides.

bad_values := ["false", "true", 1, 0, null]

now_rfc := time.format([time.now_ns(), "UTC", "2006-01-02T15:04:05Z07:00"])

temp_doc(is_temp, must_change) := {
	"password": {"is_temporary": is_temp, "created_date": now_rfc},
	"user": {"must_change_password": must_change},
}

test_not_temporary_boolean_false_passes if {
	p.temporary_password_compliant with input as {"password": {"is_temporary": false}}
}

test_temporary_with_forced_change_passes if {
	p.temporary_password_compliant with input as temp_doc(true, true)
}

test_is_temporary_missing_or_not_boolean_fails if {
	not p.temporary_password_compliant with input as {"password": {}}
	not p.temporary_password_compliant with input as {}
	every v in bad_values {
		not p.temporary_password_compliant with input as {"password": {"is_temporary": v}}
		not p.temporary_password_compliant with input as temp_doc(v, true)
	}
}

test_must_change_password_only_true if {
	every v in array.concat(bad_values, [false]) {
		not p.temporary_password_compliant with input as temp_doc(true, v)
	}
	not p.temporary_password_compliant with input as {"password": {"is_temporary": true, "created_date": now_rfc}, "user": {}}
}

strong := {"password": {"length": 20, "value": "Xk7#qPz9!mWv2$Lr8@Tn"}, "user": {"mfa_enabled": true}}

test_mfa_frequency_reduced_only_on_true if {
	p.mfa_frequency_reduced with input as strong
	every v in array.concat(bad_values, [false]) {
		not p.mfa_frequency_reduced with input as json.patch(strong, [{"op": "replace", "path": "/user/mfa_enabled", "value": v}])
	}
	not p.mfa_frequency_reduced with input as json.remove(strong, ["/user/mfa_enabled"])
}

test_history_needs_hash_and_history if {
	ok := {"password": {"value_hash": "h-new"}, "user": {"password_history": [{"hash": "h-old"}], "password_changes_total": 1}}
	p.history_requirements_met with input as ok
	not p.history_requirements_met with input as {"password": {"value_hash": "h-old"}, "user": {"password_history": [{"hash": "h-old"}], "password_changes_total": 1}}
	not p.history_requirements_met with input as json.remove(ok, ["/password/value_hash"])
	not p.history_requirements_met with input as json.remove(ok, ["/user/password_history"])
	not p.history_requirements_met with input as {}
}

# Validation 2026-12-25: "the last 12" needs 12 entries, or every password the account has had.
test_history_must_cover_the_last_12 if {
	one := {"password": {"value_hash": "h-new"}, "user": {"password_history": [{"hash": "h-old"}]}}
	not p.history_requirements_met with input as one
	not p.history_requirements_met with input as json.patch(one, [{"op": "add", "path": "/user/password_changes_total", "value": 5}])
	twelve := {"password": {"value_hash": "h-new"}, "user": {"password_history": [{"hash": sprintf("h%d", [i])} | some i in numbers.range(1, 12)]}}
	p.history_requirements_met with input as twelve
}

# Validation 2026-12-25: the static legal suffixes are not company terms; the organisation's name is, also when absent elsewhere.
test_company_terms if {
	not p.contains_company_info with input as {"password": {"value": "princess-incorrect"}, "organization": {"name": "Acme Inc"}}
	p.contains_company_info with input as {"password": {"value": "acme2026!"}, "organization": {"name": "Acme Inc"}}
	p.contains_company_info with input as {"password": {"value": "Globex-2026"}, "organization": {"name": "The Globex Corporation"}}
	not p.contains_company_info with input as {"password": {"value": "incorporated"}}
}
