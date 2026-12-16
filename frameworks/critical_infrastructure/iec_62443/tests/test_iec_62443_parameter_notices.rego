package iec_62443_parameter_notices_test

import rego.v1

# Review of 2026-12-16, item 15. The limits in input.iec_62443_parameters are the organization's, so a looser
# value removes a finding; nothing in the output said so, and a block that was a string or an array was
# ignored without a word. The verdicts are unchanged. A block that is present and is not an object is a
# finding, and the report lists every parameter applied (organization_parameters) with a notice for each value
# looser than this library's default (parameter_notices).

_modules := ["fr1", "fr2", "fr3", "fr6", "fr7", "part2_1", "part2_3", "part2_4", "part3_2"]

# The reproducing input of the review.
_fr1(params) := {"iec_62443_parameters": params, "ics_systems": [{"name": "plc1", "security_level": 3, "password_auth_enabled": true, "password_min_length": 1}]}

_fr1_no_block := json.remove(_fr1({}), ["/iec_62443_parameters"])

_length_finding := "IEC 62443 SR 1.7 (IAC): ICS system 'plc1' has minimum password length of 1 characters."

_has(vs, prefix) if {
	some v in vs
	startswith(v, prefix)
}

_param(r, name) := p if {
	some p in r.organization_parameters
	p.name == name
}

_block_finding(bad) := sprintf("IEC 62443 parameters: iec_62443_parameters is not an object (got %s); this library's defaults apply", [type_name(bad)])

test_fr1_looser_value_still_removes_the_finding_and_is_noticed if {
	i := _fr1({"password_min_length_min": 1, "password_min_length_sl2_min": 1})
	r := data.iec_62443.fr1.compliance_report with input as i

	# the verdict is the one from before the change: the organization's limit of 1 is met
	not _has(r.violations, _length_finding)
	r.parameter_notices == [
		"iec_62443_parameters.password_min_length_min is 1, looser than this library's default of 8; the organization set it",
		"iec_62443_parameters.password_min_length_sl2_min is 1, looser than this library's default of 12; the organization set it",
	]
	_param(r, "password_min_length_min") == {
		"name": "password_min_length_min",
		"path": "iec_62443_parameters.password_min_length_min",
		"value": 1,
		"library_default": 8,
		"source": "organization",
		"limit": "min",
		"looser_than_default": true,
		"notice": "iec_62443_parameters.password_min_length_min is 1, looser than this library's default of 8; the organization set it",
	}
	r.parameter_notices == data.iec_62443.fr1.parameter_notices with input as i
}

test_fr1_empty_or_absent_block_lists_the_defaults_without_a_notice if {
	every i in [_fr1({}), _fr1_no_block] {
		r := data.iec_62443.fr1.compliance_report with input as i
		_has(r.violations, _length_finding)
		not _has(r.violations, "IEC 62443 parameters:")
		r.parameter_notices == []
		{p.name: p.value | some p in r.organization_parameters} == {"lockout_threshold_max": 10, "lockout_threshold_sl2_max": 5, "password_min_length_min": 8, "password_min_length_sl2_min": 12}
		every p in r.organization_parameters {
			p.source == "library default"
			p.value == p.library_default
			p.looser_than_default == false
			not p.notice
		}
	}
}

test_fr1_block_that_is_not_an_object_is_a_finding_and_the_defaults_apply if {
	every bad in ["x", [1], ["password_min_length_min"], 5, true, null] {
		r := data.iec_62443.fr1.compliance_report with input as _fr1(bad)
		_block_finding(bad) in r.violations
		r.compliant == false

		# the default of 8 still decides
		_has(r.violations, _length_finding)
		r.parameter_notices == []
		every p in r.organization_parameters {
			p.source == "library default"
			p.value == p.library_default
		}
	}
}

test_stricter_or_equal_value_has_no_notice if {
	every v in [8, 14] {
		r := data.iec_62443.fr1.compliance_report with input as _fr1({"password_min_length_min": v})
		r.parameter_notices == []
		p := _param(r, "password_min_length_min")
		p.value == v
		p.source == "organization"
		p.looser_than_default == false
		not p.notice
	}
}

# A "max" limit is looser when it is larger.
test_fr2_larger_max_limit_is_noticed_and_smaller_is_not if {
	sys := {"target_sl": 1, "ics_systems": [{"name": "plc1", "session_lock_timeout_minutes": 45}]}
	lock := "IEC 62443 SR 2.5 (UC): ICS system 'plc1' session lock timeout"
	loose := data.iec_62443.fr2.compliance_report with input as object.union(sys, {"iec_62443_parameters": {"session_lock_timeout_minutes_max": 60}})
	not _has(loose.violations, lock)
	loose.parameter_notices == ["iec_62443_parameters.session_lock_timeout_minutes_max is 60, looser than this library's default of 30; the organization set it"]
	every v in [10, 30] {
		strict := data.iec_62443.fr2.compliance_report with input as object.union(sys, {"iec_62443_parameters": {"session_lock_timeout_minutes_max": v}})
		_has(strict.violations, lock)
		strict.parameter_notices == []
		_param(strict, "session_lock_timeout_minutes_max").source == "organization"
	}
}

# A value that is not a number above 0 was already reported; the default applies and the report says so.
test_unusable_value_is_listed_with_the_default if {
	r := data.iec_62443.fr1.compliance_report with input as _fr1({"password_min_length_min": "1"})
	_has(r.violations, "IEC 62443 parameters: iec_62443_parameters.password_min_length_min is")
	p := _param(r, "password_min_length_min")
	p.value == 8
	p.source == "library default"
	r.parameter_notices == []
}

test_every_module_reports_a_block_that_is_not_an_object if {
	every m in _modules {
		every bad in ["x", [1]] {
			r := data.iec_62443[m].compliance_report with input as {"iec_62443_parameters": bad}
			_block_finding(bad) in r.violations
			r.compliant == false
			r.parameter_notices == []
			count(r.organization_parameters) > 0
		}
		ok := data.iec_62443[m].compliance_report with input as {"iec_62443_parameters": {}}
		not _has(ok.violations, "IEC 62443 parameters:")
	}
}

# The report lists exactly the limits the module reads, each with the default written at its check.
test_every_module_lists_exactly_the_limits_it_reads if {
	every m in _modules {
		r := data.iec_62443[m].compliance_report with input as {}
		{p.name | some p in r.organization_parameters} == data.iec_62443[m]._org_value_names
		every p in r.organization_parameters {
			p.source == "library default"
			p.value == p.library_default
			p.limit in {"max", "min"}
		}
		r.parameter_notices == []
	}
}

# Every limit of every module: one step looser than the default is noticed, the default itself is not.
test_every_limit_one_step_looser_is_noticed if {
	every m in _modules {
		every name, spec in data.iec_62443[m]._op_spec {
			looser := spec.default + {"max": 1, "min": -1}[spec.limit]
			r := data.iec_62443[m].compliance_report with input as {"iec_62443_parameters": {name: looser}}
			r.parameter_notices == [sprintf("iec_62443_parameters.%s is %v, looser than this library's default of %v; the organization set it", [name, looser, spec.default])]
			same := data.iec_62443[m].compliance_report with input as {"iec_62443_parameters": {name: spec.default}}
			same.parameter_notices == []
		}
	}
}
