package nist.sp800_171.system_communications_bad_input_test

# Bad evidence on the 03.13 facts (issue #301, section scan of 2026-11-28).
#
# The ten Rev 3 requirements pass only on the boolean true. The four retired Rev 2 checks (3.13.2, 3.13.3,
# 3.13.7, 3.13.14) are reported under retired_rev2_checks and gate nothing: a bad value for one of their facts
# shows there as false and leaves `compliant` alone (accepted in scripts/bad_input_accepted.txt).

import rego.v1

sc := data.nist.sp800_171.system_communications

# Built by a function so that no rule of this package is itself an input document.
_base(flag) := {"nist_800_171": {"system_communications": {
	"boundary": {"external_boundaries_monitored": flag, "key_internal_boundaries_monitored": flag, "communications_controlled": flag},
	"engineering": {"security_by_design": flag, "secure_sdlc": flag, "principles_documented": flag},
	"separation": {"user_mgmt_separated": flag, "technical_controls_implemented": flag, "admin_interfaces_distinct": flag},
	"shared_resources": {"unauthorized_transfer_prevented": flag, "resource_isolation": flag, "controls_documented": flag},
	"dmz": {"public_components_separated": flag, "physical_or_logical_separation": flag, "internal_network_protected": flag},
	"deny_all": {"default_deny_implemented": flag, "permit_by_exception": flag, "exceptions_documented": flag},
	"split_tunneling": {"prevention_implemented": flag, "vpn_configured_correctly": flag, "policy_enforced": flag},
	"transmission": {"encryption_implemented": flag, "approved_algorithms": flag, "covers_all_cui_transmission": flag},
	"session_timeout": {"inactivity_timeout_defined": flag, "automatic_termination": flag, "all_connection_types_covered": flag},
	"key_management": {"key_generation_documented": flag, "key_distribution_secured": flag, "key_rotation_policy": flag, "key_destruction_procedures": flag},
	"fips": {"fips_validated_modules": flag, "covers_cui_protection": flag, "inventory_maintained": flag},
	"collaborative_devices": {"remote_activation_prohibited": flag, "presence_indicator": flag, "policy_documented": flag},
	"mobile_code": {"usage_policy_defined": flag, "technical_controls": flag, "monitoring_implemented": flag},
	"voip": {"usage_policy_defined": flag, "technical_controls": flag, "monitoring_implemented": flag},
	"authenticity": {"session_authentication": flag, "replay_protection": flag, "mechanisms_documented": flag},
	"data_at_rest": {"encryption_implemented": flag, "approved_algorithms": flag, "covers_all_cui_storage": flag},
}}}

_retired_groups := {
	"engineering": "rev2_3.13.2_security_engineering_principles",
	"separation": "rev2_3.13.3_functionality_separation",
	"split_tunneling": "rev2_3.13.7_split_tunneling_prevention",
	"voip": "rev2_3.13.14_voip_control",
}

_bad_values := [false, "true", "false", "no", 1, null]

test_all_true_is_compliant if {
	r := sc.compliance_report with input as _base(true)
	r.compliant == true
	count(r.violations) == 0
	every _, v in r.retired_rev2_checks {
		v == true
	}
}

# Every fact of a Rev 3 requirement: a bad value or an absent fact fails the report with one finding.
test_rev3_fact_bad_value_fails if {
	every group, facts in _base(true).nist_800_171.system_communications {
		every fact, _ in facts {
			_rev3_fact_fails(group, fact)
		}
	}
}

_rev3_fact_fails(group, _) if group in object.keys(_retired_groups)

_rev3_fact_fails(group, fact) if {
	not group in object.keys(_retired_groups)
	path := sprintf("/nist_800_171/system_communications/%s/%s", [group, fact])
	every bad in _bad_values {
		r := sc.compliance_report with input as json.patch(_base(true), [{"op": "add", "path": path, "value": bad}])
		r.compliant == false
		count(r.violations) == 1
	}
	gone := sc.compliance_report with input as json.remove(_base(true), [path])
	gone.compliant == false
	count(gone.violations) == 1
}

# A retired Rev 2 fact gates nothing; its check reads false on anything but the boolean true.
test_retired_rev2_fact_does_not_gate if {
	every group, check in _retired_groups {
		every fact, _ in _base(true).nist_800_171.system_communications[group] {
			path := sprintf("/nist_800_171/system_communications/%s/%s", [group, fact])
			every bad in _bad_values {
				r := sc.compliance_report with input as json.patch(_base(true), [{"op": "add", "path": path, "value": bad}])
				r.compliant == true
				r.retired_rev2_checks[check] == false
			}
			gone := sc.compliance_report with input as json.remove(_base(true), [path])
			gone.compliant == true
			gone.retired_rev2_checks[check] == false
		}
	}
}

test_no_input_document_is_defined_and_not_compliant if {
	r := sc.compliance_report
	r.compliant == false
	count(r.violations) == 12
}
