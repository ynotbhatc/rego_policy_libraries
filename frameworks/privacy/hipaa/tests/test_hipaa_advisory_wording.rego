package hipaa.advisory_wording_test

import rego.v1

# Threshold review of 2026-12-04: advisories prefixed "library practice, not a 45 CFR requirement" went on to
# say that HIPAA requires or recommends the library's number (6 years for audit logs, 12 characters, daily
# integrity checks, MFA). An advisory must not attribute a library value to the rule.

_attributes_to_the_rule(msg) if contains(msg, "HIPAA requires")

_attributes_to_the_rule(msg) if contains(msg, "HIPAA guidance recommends")

_attributes_to_the_rule(msg) if contains(msg, "is required for")

_attributes_to_the_rule(msg) if contains(msg, "are required for")

_library_advisories(set) := {m | some m in set; startswith(m, "Advisory (library practice, not a 45 CFR requirement)")}

test_audit_log_retention_advisory_names_the_library if {
	a := _library_advisories(data.hipaa.audit_controls.advisories) with input as {"audit_logging": {"retention_days": 30}}
	count(a) > 0
	some m in a
	contains(m, "This library advises 6 years (2190 days)")
	every x in a {
		not _attributes_to_the_rule(x)
	}
	missing := _library_advisories(data.hipaa.audit_controls.advisories) with input as {}
	every y in missing {
		not _attributes_to_the_rule(y)
	}
}

test_password_and_mfa_advisories_name_the_library if {
	a := _library_advisories(data.hipaa.authentication.advisories) with input as {"password_policy": {"minimum_length": 8}, "mfa": {"enabled": false}}
	some m in a
	contains(m, "This library advises a minimum of 12 characters")
	every x in a {
		not _attributes_to_the_rule(x)
	}
}

test_integrity_check_advisory_names_the_library if {
	a := _library_advisories(data.hipaa.integrity.advisories) with input as {"phi_systems": [{"name": "ehr", "integrity_checking_enabled": true, "integrity_check_frequency_hours": 48}]}
	some m in a
	contains(m, "This library advises daily or more frequent checks")
	every x in a {
		not _attributes_to_the_rule(x)
	}
}

test_advisory_at_the_library_value_is_absent if {
	a := data.hipaa.audit_controls.advisories with input as {"audit_logging": {"retention_days": 2190}}
	every m in a {
		not contains(m, "Audit log retention is")
	}
}
