package corporate.unreadable_values_test

import rego.v1

# Regrade 2026-12-20: a bare reference is true for null and 0, a text sorts above every number, and a finding about a
# null row was dropped with the row. Each value below is one the check cannot read; none may pass.
_fx := data.corporate.row_evidence_test

_now := _fx.now_rfc

_ac(path, value) if data.corporate.access.control.access_control_compliant with input as json.patch(_fx.ac_good, [{"op": "add", "path": path, "value": value}])

_bk(path, value) if data.corporate.backup.backup_compliant with input as json.patch(_fx.backup_good, [{"op": "add", "path": path, "value": value}])

_env(path, value) if data.corporate.environment.controls.environment_controls_compliant with input as json.patch(_fx.env_good, [{"op": "add", "path": path, "value": value}])

test_access_control if {
	_ac("users/u1/roles/0/approved_by", "m1")
	every path, values in {
		"users/u1/roles": [{"name": "developer"}, [null], ["developer"], [{}]],
		"users/u1/roles/0/approved_by": [null, "", {}, true, [], [null], {"name": null}, {"team": "x"}],
		"users/u1/roles/0/business_justification": [null, " "],
		"users/u1/roles/0/approval_date": ["2999-01-01T00:00:00Z", null],
		"users/u1/mfa_methods": [[null, null], ["totp", ""], "totp", ["totp", {}]],
		"users/u1/manager_id": [null, ""],
		"role_definitions/developer": [null, "", "false", [{"documented": true}], {}, {"documented": false}, {"documented": "true"}],
		"active_sessions": [[null], [{"user_id": null}], ["s1"]],
		"emergency_access": [null, [null], ["x"]],
		"financial_processes": [[null], [{"name": "pay", "criticality_level": null, "participants": [{"user_id": "a", "role": "preparer"}, {"user_id": "a", "role": "reviewer"}]}], [{"name": "pay", "criticality_level": "low", "participants": [{"user_id": "a"}]}]],
		"it_processes": [[null], [{"name": "ship", "environment": null, "participants": [{"user_id": "a", "role": "developer"}, {"user_id": "a", "role": "deployer"}]}]],
		"approval_workflows": [[null], [{"self_approval_prohibited": true, "escalation_procedures_defined": true, "risk_level": null}], [{"self_approval_prohibited": true, "escalation_procedures_defined": true, "risk_level": "high", "required_approvers": [null, null]}]],
	} {
		every v in values {
			not _ac(path, v)
		}
	}
}

test_access_control_valid_shapes if {
	every path, value in {
		"active_sessions": [{"user_id": "u1"}],
		"users/u1/roles/0/approved_by": 1007,
		"role_definitions/developer": {"purpose": "writes code"},
		"financial_processes": [{"name": "pay", "criticality_level": "critical", "participants": [{"user_id": "a", "role": "preparer"}, {"user_id": "b", "role": "reviewer"}]}],
		"it_processes": [{"name": "ship", "environment": "test", "participants": [{"user_id": "a", "role": "developer"}, {"user_id": "a", "role": "deployer"}]}],
		"approval_workflows": [{"self_approval_prohibited": true, "escalation_procedures_defined": true, "risk_level": "high", "required_approvers": ["a", "b"]}],
	} {
		_ac(path, value)
	}
}

test_backup if {
	_bk("systems/0/backup_config/test_success_rate", 98)
	_bk("systems/0/backup_config/schedule", {"cron": "0 2 * * *"})
	every path, values in {
		"systems/0/backup_config/test_success_rate": ["99", null, [99], 101],
		"systems/0/backup_config/offsite/distance_km": ["600", null, [600]],
		"systems/0/backup_config/backup_window/duration_hours": [null, true, 0, -1],
		"systems/0/backup_config/schedule": [null, "", {}, [null]],
		"systems/0/backup_config/access_controls/authorized_users": [null, "a", [null], {"a": 1}],
		"systems/0/data_types": [[null], ["operational", ""], "operational"],
		"systems/0/recovery_config/rto_hours": [-1, null],
	} {
		every v in values {
			not _bk(path, v)
		}
	}
}

test_environment if {
	_env("deployments", [])
	_env("environments/qa/network/vlan_id", "vlan-20")
	not data.corporate.environment.controls.environment_controls_compliant with input as object.remove(_fx.env_good, ["deployments"])
	every path, values in {
		"deployments": [null, "none", [null]],
		"users/0/environment_access/development": [null, "yes", []],
		"users/0/environment_access/development/roles": [null, "admin", [null]],
		"environments/qa/network/vlan_id": [null, 0, -1, "", {}, 5000, "0", "VLAN 5000"],
	} {
		every v in values {
			not _env(path, v)
		}
	}
}

test_password_role_and_history if {
	every role in [null, "", "null", "false", "service_account", "Service_Account", true] {
		not data.corporate.password.service_account_compliant with input as {"user": {"role": role}}
	}
	every history, want in {"readable": true, "null_entry": false, "no_hash": false} {
		entries := {"readable": [{"hash": "x"}], "null_entry": [null], "no_hash": [{}]}[history]
		data.corporate.password.history_requirements_met == want with input as {"password": {"value_hash": "y"}, "user": {"password_history": entries, "password_changes_total": 1}}
	}
}

test_readable_shapes if {
	every path, values in {
		"users/u1/roles/0/approved_by": [{"name": "m1"}, ["m1"], [{"id": "m1"}], 1007],
		"role_definitions/developer": ["Writes and tests application code", {"description": "Writes code"}, true],
		"users/u1/status": ["Active"],
		"users/u1/employment_status": ["Employed", "on leave"],
		"users/u1/roles/0/name": ["Developer"],
	} {
		every v in values {
			_ac(path, v)
		}
	}
}

# "10", "VLAN10" and 10 are one VLAN
test_vlans if {
	qa := "environments/qa/network/vlan_id"
	every v in ["20", "VLAN20", 20, "segment-qa", "vlan-prod-b"] {
		_env(qa, v)
	}
	every v in ["10", "VLAN10", "vlan-010", 10] { # development is on VLAN 10
		not _env(qa, v)
	}
	names := array.concat([{"op": "replace", "path": "environments/development/network/vlan_id", "value": "seg-a"}], [{"op": "replace", "path": qa, "value": "SEG-A"}])
	not data.corporate.environment.controls.environment_controls_compliant with input as json.patch(_fx.env_good, names)
}

# Words that select a row for a check: another spelling is the same word, a word nobody knows is a finding.
test_words if {
	every path, values in {
		"users/u1/status": ["zzz"],
		"users/u1/employment_status": ["zzz", "Terminated", "resigned"],
		"systems/0/sensitivity_level": ["Confidential", "secret"],
		"it_processes": [
			[{"name": "s", "environment": "Production", "participants": [{"user_id": "a", "role": "Developer"}, {"user_id": "a", "role": "Deployer"}]}],
			[{"name": "s", "environment": "live", "participants": [{"user_id": "a", "role": "developer"}, {"user_id": "a", "role": "deployer"}]}],
		],
		"financial_processes": [[{"name": "p", "criticality_level": "Critical", "participants": [{"user_id": "a", "role": "Preparer"}, {"user_id": "a", "role": "reviewer"}]}]],
		"approval_workflows": [[{"self_approval_prohibited": true, "escalation_procedures_defined": true, "risk_level": "High", "required_approvers": ["a"]}]],
	} {
		every v in values {
			not _ac(path, v)
		}
	}
	not _env("deployments", [{"target_environment": "Production"}])
	not _env("users/0/environment_access/Production", {"authorized": true, "roles": ["root"]})
	not _bk("systems/0/data_types", ["Financial"]) # seven years, the fixture keeps three
	not _bk("systems/0/data_types", ["zzz"])
	_bk("systems/0/data_types", ["Operational"])
	_bk("systems/0/criticality_level", "Critical")
}
