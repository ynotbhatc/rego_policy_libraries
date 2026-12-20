package nist.sp800_53.unreadable_lists_test

import rego.v1

# Regrade 2026-12-20, M4: organization-defined lists of [null] passed, and -1 day since the last review is under every
# limit. One table per module that holds the fact.
_modules := {
	"access_control": data.nist.sp800_53.access_control_logic_test._pass,
	"audit_accountability": data.nist.sp800_53.audit_accountability_logic_test._pass,
	"contingency_planning": data.nist.sp800_53.contingency_planning_logic_test._pass,
	"incident_response": data.nist.sp800_53.incident_response_logic_test._pass,
}

_compliant(module, path, value) if {
	doc := json.patch(_modules[module], [{"op": "replace", "path": path, "value": value}])
	data.nist.sp800_53[module].compliance_report.compliant == true with input as doc
}

_lists := [
	["access_control", "ac_controls/account_management/usage_conditions/odp/conditions"],
	["access_control", "ac_controls/least_privilege/privileged_accounts/odp/authorized_roles"],
	["audit_accountability", "au_controls/session_audit/odp/roles"],
	["audit_accountability", "au_controls/response_to_failures/real_time_alerts/odp/recipients"],
	["contingency_planning", "cp_controls/telecommunications/provider_separation/alternate_providers"],
]

test_lists_of_unreadable_entries if {
	every item in _lists {
		every bad in [null, "x", [], [null], [""], ["x", {}]] {
			not _compliant(item[0], item[1], bad)
		}
	}
}

_elapsed := [
	["access_control", "ac_controls/least_privilege/privilege_review/days_since_last"],
	["contingency_planning", "cp_controls/backup/testing/days_since_last"],
	["incident_response", "ir_controls/training/days_since_last"],
]

test_negative_measurements if {
	every item in _elapsed {
		_compliant(item[0], item[1], 0)
		not _compliant(item[0], item[1], -1)
	}
}

test_a_period_of_zero_is_never if {
	every path in ["disable_accounts/inactivity_threshold_days", "inactivity_logout/logout_after_minutes", "temporary_accounts/max_lifetime_hours"] {
		_compliant("access_control", sprintf("ac_controls/account_management/%s", [path]), 1)
		not _compliant("access_control", sprintf("ac_controls/account_management/%s", [path]), 0)
	}
}

test_ir_sections_that_are_not_objects if {
	every section, control in {"training": "NIST IR-2: evidence missing", "testing": "NIST IR-3: evidence missing"} {
		every bad in [null, "done", []] {
			doc := json.patch(_modules.incident_response, [{"op": "replace", "path": sprintf("ir_controls/%s", [section]), "value": bad}])
			some v in data.nist.sp800_53.incident_response.compliance_report.violations with input as doc
			startswith(v, control)
		}
	}
}
