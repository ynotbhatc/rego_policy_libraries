package corporate.evidence_lists_test

import rego.v1

import data.corporate.access.control as ac
import data.corporate.backup
import data.corporate.environment.controls as env
import data.corporate.password

# Per-item checks over a list that is absent, not a list or empty judged nothing: six backup sub-verdicts and
# environment access segregation were true on empty input, and five access-control violation lists were empty
# (audit 2026-12-14 follow-up). The rows may be a list or an object keyed by id; anything else is not evidence.

_bad_rows := [null, "none", 0, true, [], {}]

_evidence(vs, path) := [v | some v in vs; v.type == "evidence_missing"; contains(v.description, sprintf("input.%s not collected", [path]))]

# ── backup ──
_backup_sub_verdicts(doc) := out if {
	out := [
		backup.backup_schedule_compliant,
		backup.retention_policy_compliant,
		backup.backup_testing_compliant,
		backup.recovery_procedures_compliant,
		backup.backup_security_compliant,
		backup.offsite_backup_compliant,
	] with input as doc
}

test_backup_sub_verdicts_need_systems if {
	every bad in _bad_rows {
		doc := {"systems": bad, "backup_vendors": []}
		every verdict in _backup_sub_verdicts(doc) {
			verdict == false
		}
		not backup.backup_compliant with input as doc
		count(_evidence(backup.backup_violations, "systems")) == 1 with input as doc
	}
}

test_backup_vendor_verdict_needs_the_vendor_list if {
	every bad in [null, "none", 0, true] {
		doc := {"backup_vendors": bad}
		backup.offsite_vendor_compliant == false with input as doc
		count(_evidence(backup.backup_violations, "backup_vendors")) == 1 with input as doc
	}
	backup.offsite_vendor_compliant == false with input as {}

	# an empty list is a readable "no offsite vendor"
	backup.offsite_vendor_compliant with input as {"backup_vendors": []}
	count(_evidence(backup.backup_violations, "backup_vendors")) == 0 with input as {"backup_vendors": []}
}

test_backup_evidence_finding_goes_when_rows_are_sent if {
	doc := {"systems": [{"id": "s1"}], "backup_vendors": []}
	count(_evidence(backup.backup_violations, "systems")) == 0 with input as doc
	keyed := {"systems": {"s1": {"id": "s1"}}, "backup_vendors": []}
	count(_evidence(backup.backup_violations, "systems")) == 0 with input as keyed
}

test_backup_framework_verdicts_are_false_not_undefined if {
	backup.pci_dss_backup_compliant == false with input as {}
	backup.sox_backup_compliant == false with input as {}
	backup.iso27001_backup_compliant == false with input as {}
	backup.backup_performance_score == 0 with input as {}
}

# ── access control ──
test_access_control_violation_lists_name_missing_users if {
	every bad in _bad_rows {
		doc := {"users": bad, "systems": [{"id": "s1", "login_monitoring": {"enabled": true}}]}
		every vs in [ac.rbac_violations, ac.privileged_access_violations, ac.sod_violations, ac.lifecycle_violations] {
			count(_evidence(vs, "users")) == 1
		} with input as doc

		count(_evidence(ac.monitoring_violations, "systems")) == 0 with input as doc
		ac.rbac_implemented == false with input as doc
		ac.segregation_of_duties_enforced == false with input as doc
		ac.account_lifecycle_managed == false with input as doc
		ac.access_control_compliant == false with input as doc
	}
}

test_access_control_monitoring_list_names_missing_systems if {
	every bad in _bad_rows {
		count(_evidence(ac.monitoring_violations, "systems")) == 1 with input as {"systems": bad}
	}

	# the five evidence findings, and since 2026-12-16 one "control_not_met" finding for each of the six controls
	# (was 5: the MFA, emergency access and monitoring checks that fail on empty input had no finding at all)
	count(ac.access_control_violations) == 11 with input as {}
	count([v | some v in ac.access_control_violations; v.type == "evidence_missing"]) == 5 with input as {}
}

test_access_control_evidence_findings_go_when_rows_are_sent if {
	doc := {"users": {"u1": {"id": "u1", "status": "active", "roles": [{"name": "developer"}], "job_function": "developer"}}, "systems": [{"id": "s1", "login_monitoring": {"enabled": true}}]}
	every vs in [ac.rbac_violations, ac.privileged_access_violations, ac.sod_violations, ac.lifecycle_violations, ac.monitoring_violations] {
		count([v | some v in vs; v.type == "evidence_missing"]) == 0
	} with input as doc
}

test_access_control_framework_verdicts_are_false_not_undefined if {
	ac.sox_access_control_compliant == false with input as {}
	ac.pci_dss_access_control_compliant == false with input as {}
	ac.access_control_score == 0 with input as {}
}

# ── environment controls ──
test_environment_access_segregation_needs_users if {
	every bad in _bad_rows {
		env.access_segregation_compliant == false with input as {"users": bad}
		count(_evidence(env.access_violations, "users")) == 1 with input as {"users": bad}
		count(_evidence(env.environment_violations, "users")) == 1 with input as {"users": bad}
	}
	count(_evidence(env.access_violations, "users")) == 0 with input as {"users": [{"id": "u1"}]}
}

test_environment_sub_verdicts_are_false_not_undefined if {
	env.environment_separation_enforced == false with input as {}
	env.data_flow_controls_compliant == false with input as {}
	env.deployment_controls_compliant == false with input as {}
	env.monitoring_controls_compliant == false with input as {}
	env.sox_environment_controls_compliant == false with input as {}
	env.pci_dss_environment_controls_compliant == false with input as {}

	# the score embeds the sub-verdicts: it is a number, not undefined
	env.environment_control_score == 0 with input as {}
}

# ── password ──
test_password_sub_verdicts_are_false_not_undefined if {
	password.service_account_compliant == false with input as {}
	password.temporary_password_compliant == false with input as {}
	password.sox_password_compliant == false with input as {}
	password.pci_dss_password_compliant == false with input as {}
	password.password_compliant == false with input as {}

	# and still true where they held before
	password.service_account_compliant with input as {"user": {"role": "employee"}}
	password.temporary_password_compliant with input as {"password": {"is_temporary": false}}
}
