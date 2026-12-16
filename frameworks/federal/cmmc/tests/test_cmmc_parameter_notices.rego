package cmmc_parameter_notices_test

import rego.v1

# Review of 2026-12-16, item 15. input.org_defined carries the organisation-defined values. A block that was a
# string or an array was read as "no value supplied" without a word about the block; it is now a finding in
# every domain module that reads it. Each of those modules lists the parameters it reads in its report
# (organization_parameters). Only IR.L2-3.6.1 has a library default (365 days), so only there can a value be
# looser than a default and get a notice (parameter_notices). Verdicts are unchanged.

# module -> [domain label in the finding, the parameters the module reads]
_modules := {
	"access_control": ["AC", {"session_lock_minutes"}],
	"audit_accountability": ["AU", {"audit_event_review_interval_days", "audit_log_retention_days", "audit_logging_managers"}],
	"awareness_training": ["AT", {"awareness_training_interval_days"}],
	"identification_authentication": ["IA", {"identifier_inactivity_days", "identifier_reuse_period_days", "password_history_generations", "password_min_length"}],
	"incident_response": ["IR", {"incident_response_plan_review_days"}],
	"physical_protection": ["PE", {"physical_access_log_retention_days"}],
	"risk_assessment": ["RA", {"critical_vulnerability_remediation_days", "high_vulnerability_remediation_days", "risk_assessment_interval_days", "vulnerability_scan_interval_days"}],
	"security_assessment": ["CA", {"control_assessment_interval_days"}],
	"system_communications_protection": ["SC", {"network_session_inactivity_minutes"}],
	"system_information_integrity": ["SI", {"flaw_correction_days", "malware_scan_interval_days"}],
}

_has(vs, prefix) if {
	some v in vs
	startswith(v, prefix)
}

_param(r, name) := p if {
	some p in r.organization_parameters
	p.name == name
}

_block_finding(dom, bad) := sprintf("CMMC %s input contract: input.org_defined is not an object (got %s); no organisation-defined value is read from it", [dom, type_name(bad)])

test_block_that_is_not_an_object_is_a_finding_in_every_module if {
	every m, spec in _modules {
		every bad in ["x", [30], 30, true, null] {
			r := data.cmmc[m].compliance_report with input as {"cmmc_level": 2, "org_defined": bad}
			_has(r.violations, _block_finding(spec[0], bad))
			r.compliant == false
			r.parameter_notices == []
			every p in r.organization_parameters {
				p.source in {"not supplied", "library default"}
			}
		}
	}
}

test_every_module_lists_exactly_the_parameters_it_reads if {
	every m, spec in _modules {
		every i in [{"cmmc_level": 2}, {"cmmc_level": 2, "org_defined": {}}] {
			r := data.cmmc[m].compliance_report with input as i
			{p.name | some p in r.organization_parameters} == spec[1]
			not _has(r.violations, sprintf("CMMC %s input contract: input.org_defined", [spec[0]]))
			r.parameter_notices == []
		}
	}
}

# No library default: the value applied is the organisation's, or none.
test_parameters_without_a_library_default if {
	r := data.cmmc.awareness_training.compliance_report with input as {"cmmc_level": 2, "org_defined": {"awareness_training_interval_days": 365}}
	_param(r, "awareness_training_interval_days") == {
		"name": "awareness_training_interval_days",
		"path": "input.org_defined.awareness_training_interval_days",
		"value": 365,
		"library_default": null,
		"source": "organization",
		"limit": "max",
		"looser_than_default": false,
	}
	r.parameter_notices == []
	none := data.cmmc.awareness_training.compliance_report with input as {"cmmc_level": 2}
	_param(none, "awareness_training_interval_days").value == null
	_param(none, "awareness_training_interval_days").source == "not supplied"
	_has(none.violations, "3.2.1: evidence missing - input.org_defined.awareness_training_interval_days")
	bad := data.cmmc.awareness_training.compliance_report with input as {"cmmc_level": 2, "org_defined": {"awareness_training_interval_days": "365"}}
	_param(bad, "awareness_training_interval_days").value == null
	_param(bad, "awareness_training_interval_days").source == "not usable"
	bad.parameter_notices == []
}

test_access_control_session_lock_is_listed if {
	r := data.cmmc.access_control.compliance_report with input as {"cmmc_level": 2, "session": {"lock_timeout_minutes": 30}, "org_defined": {"session_lock_minutes": 30}}
	p := _param(r, "session_lock_minutes")
	p.value == 30
	p.source == "organization"
	p.library_default == null
	every bad in [0, "15"] {
		b := data.cmmc.access_control.compliance_report with input as {"cmmc_level": 2, "session": {"lock_timeout_minutes": 30}, "org_defined": {"session_lock_minutes": bad}}
		_param(b, "session_lock_minutes").source == "not usable"
		_param(b, "session_lock_minutes").value == null
	}
}

test_audit_logging_managers_list_is_listed if {
	r := data.cmmc.audit_accountability.compliance_report with input as {"cmmc_level": 2, "org_defined": {"audit_logging_managers": ["alice"], "audit_log_retention_days": 365}}
	_param(r, "audit_logging_managers").value == ["alice"]
	_param(r, "audit_logging_managers").source == "organization"
	_param(r, "audit_logging_managers").limit == "list"
	_param(r, "audit_log_retention_days").value == 365
	_param(r, "audit_log_retention_days").limit == "min"
	_param(r, "audit_event_review_interval_days").source == "not supplied"
	r.parameter_notices == []
}

# --- IR.L2-3.6.1: the one parameter with a library default (365 days, a "max" limit) ---
_ir(age, block) := object.union({"cmmc_level": 2, "incident_response": {"plan_documented": true, "plan_tested": true, "plan_age_days": age}}, block)

_ir_review := "CMMC IR.L2-3.6.1: Incident response plan is not shown reviewed within"

test_ir_looser_interval_keeps_the_verdict_and_gets_a_notice if {
	i := _ir(500, {"org_defined": {"incident_response_plan_review_days": 730}})
	r := data.cmmc.incident_response.compliance_report with input as i

	# as before the change: a plan 500 days old is inside the organisation's 730 days
	not _has(r.violations, _ir_review)
	notice := "input.org_defined.incident_response_plan_review_days is 730, looser than this library's default of 365; the organization set it"
	r.parameter_notices == [notice]
	_param(r, "incident_response_plan_review_days") == {
		"name": "incident_response_plan_review_days",
		"path": "input.org_defined.incident_response_plan_review_days",
		"value": 730,
		"library_default": 365,
		"source": "organization",
		"limit": "max",
		"looser_than_default": true,
		"notice": notice,
	}
}

test_ir_stricter_or_equal_interval_has_no_notice if {
	every v in [180, 365] {
		r := data.cmmc.incident_response.compliance_report with input as _ir(500, {"org_defined": {"incident_response_plan_review_days": v}})
		_has(r.violations, _ir_review)
		r.parameter_notices == []
		_param(r, "incident_response_plan_review_days").source == "organization"
		_param(r, "incident_response_plan_review_days").value == v
		not _param(r, "incident_response_plan_review_days").notice
	}
}

test_ir_without_a_block_the_default_is_listed if {
	r := data.cmmc.incident_response.compliance_report with input as _ir(500, {})
	_has(r.violations, _ir_review)
	p := _param(r, "incident_response_plan_review_days")
	p.value == 365
	p.library_default == 365
	p.source == "library default"
	p.looser_than_default == false
	r.parameter_notices == []
}

test_ir_block_that_is_not_an_object_leaves_the_default_in_force if {
	every bad in ["x", [730]] {
		r := data.cmmc.incident_response.compliance_report with input as _ir(500, {"org_defined": bad})
		_has(r.violations, "CMMC IR input contract: input.org_defined is not an object")
		some v in r.violations
		endswith(v, "no organisation-defined value is read from it and the library default applies")

		# the default of 365 days still decides
		_has(r.violations, _ir_review)
		_param(r, "incident_response_plan_review_days").value == 365
		_param(r, "incident_response_plan_review_days").source == "library default"
		r.parameter_notices == []
	}
}

# The framework report carries each domain finding as an unscored finding, which blocks compliance.
test_framework_report_shows_the_block_finding if {
	v := data.cmmc.violations with input as {"cmmc_level": 2, "org_defined": "x"}
	_has(v, "CMMC unscored finding (names no practice): CMMC AT input contract: input.org_defined is not an object (got string)")
	_has(v, "CMMC unscored finding (names no practice): CMMC IR input contract: input.org_defined is not an object (got string)")
	not data.cmmc.compliant with input as {"cmmc_level": 2, "org_defined": "x"}
}
