package corporate.backup_bool_facts_test

import rego.v1

import data.corporate.backup as b

# Audit 2026-11-29 sweep: yes/no facts read with `not x` or a bare `x` counted the string "false" as
# enabled. Only the boolean true passes; absent, null and every other type fail the rule.

bad_values := [false, "false", "true", 1, 0, null]

good_system := {
	"id": "s1", "name": "Sys", "criticality_level": "critical", "data_types": ["cardholder_data"],
	"backup_config": {
		"automated_deletion": {"enabled": true},
		"test_documentation": {"complete": true},
		"encryption": {"enabled": true},
		"access_controls": {"rbac_enabled": true, "mfa_required": true, "authorized_users": ["a"]},
		"immutable_storage": {"enabled": true},
		"integrity_verification": {"enabled": true},
		"offsite": {"encryption_in_transit": true},
	},
	"recovery_config": {"procedures_documented": true, "rto_hours": 4, "rpo_hours": 1},
}

good_vendor := {"certifications": ["SOC 2"], "sla": {"availability": 99.95}, "contract": {"data_residency_compliant": true}}

# fact path (JSON pointer under the system) -> the rule that must pass only on true
system_facts := {
	"/backup_config/automated_deletion/enabled": "automated_deletion_configured",
	"/backup_config/test_documentation/complete": "restore_test_documentation_complete",
	"/backup_config/encryption/enabled": "backup_encryption_enabled",
	"/backup_config/access_controls/rbac_enabled": "backup_access_controls_implemented",
	"/backup_config/access_controls/mfa_required": "backup_access_controls_implemented",
	"/backup_config/immutable_storage/enabled": "immutable_storage_configured",
	"/backup_config/integrity_verification/enabled": "backup_integrity_verified",
	"/backup_config/offsite/encryption_in_transit": "secure_transmission_configured",
	"/recovery_config/procedures_documented": "recovery_procedures_documented",
}

doc(system) := {"systems": [system], "backup_vendors": [good_vendor]}

with_fact(ptr, value) := doc(json.patch(good_system, [{"op": "replace", "path": ptr, "value": value}]))

without_fact(ptr) := doc(json.remove(good_system, [ptr]))

holds(rule, inp) if {
	rule == "automated_deletion_configured"
	b.automated_deletion_configured with input as inp
}

holds(rule, inp) if {
	rule == "restore_test_documentation_complete"
	b.restore_test_documentation_complete with input as inp
}

holds(rule, inp) if {
	rule == "backup_encryption_enabled"
	b.backup_encryption_enabled with input as inp
}

holds(rule, inp) if {
	rule == "backup_access_controls_implemented"
	b.backup_access_controls_implemented with input as inp
}

holds(rule, inp) if {
	rule == "immutable_storage_configured"
	b.immutable_storage_configured with input as inp
}

holds(rule, inp) if {
	rule == "backup_integrity_verified"
	b.backup_integrity_verified with input as inp
}

holds(rule, inp) if {
	rule == "secure_transmission_configured"
	b.secure_transmission_configured with input as inp
}

holds(rule, inp) if {
	rule == "recovery_procedures_documented"
	b.recovery_procedures_documented with input as inp
}

test_good_system_passes_every_rule if {
	every _, rule in system_facts {
		holds(rule, doc(good_system))
	}
	b.offsite_vendor_compliant with input as doc(good_system)
}

test_each_fact_passes_only_on_true if {
	every ptr, rule in system_facts {
		every v in bad_values {
			not holds(rule, with_fact(ptr, v))
		}
		not holds(rule, without_fact(ptr))
	}
}

test_security_violation_says_why if {
	v := b.security_violations with input as with_fact("/backup_config/encryption/enabled", "false")
	v[0].description == "Backup encryption not enabled for Sys [evidence invalid: backup_config.encryption.enabled is not a boolean (got string)]"
	w := b.security_violations with input as with_fact("/backup_config/encryption/enabled", false)
	w[0].description == "Backup encryption not enabled for Sys"
	x := b.security_violations with input as without_fact("/backup_config/encryption/enabled")
	x[0].description == "Backup encryption not enabled for Sys [evidence missing: backup_config.encryption.enabled not collected]"
	y := b.security_violations with input as doc(good_system)
	count(y) == 0
}

test_vendor_data_residency_only_true if {
	every v in bad_values {
		vendor := json.patch(good_vendor, [{"op": "replace", "path": "/contract/data_residency_compliant", "value": v}])
		not b.offsite_vendor_compliant with input as {"systems": [good_system], "backup_vendors": [vendor]}
	}
}

test_pci_requires_true_encryption_and_mfa if {
	b.pci_dss_backup_compliant with input as doc(good_system) with b.backup_compliant as true
	every ptr in ["/backup_config/encryption/enabled", "/backup_config/access_controls/mfa_required"] {
		every v in bad_values {
			not b.pci_dss_backup_compliant with input as with_fact(ptr, v) with b.backup_compliant as true
		}
	}
}

test_performance_security_score_needs_true if {
	s := object.union(good_system, {"backup_config": {"frequency": "daily", "retention_policy": {"years": 1}}})
	good := b.backup_performance_score with input as {"systems": [object.union(s, {"data_types": ["operational"]})]}
	bad := b.backup_performance_score with input as {"systems": [json.patch(object.union(s, {"data_types": ["operational"]}), [{"op": "replace", "path": "/backup_config/encryption/enabled", "value": "false"}])]}
	bad < good
}

test_rto_rpo_must_be_numbers if {
	b.rto_objectives_defined with input as doc(good_system)
	every v in ["4", "false", true, null] {
		not b.rto_objectives_defined with input as with_fact("/recovery_config/rto_hours", v)
		not b.rpo_objectives_defined with input as with_fact("/recovery_config/rpo_hours", v)
	}
}
