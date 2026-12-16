package iso27701.limits_test

# Review of 2026-12-16, item 15. The limits under input.iso27701.org_defined are the organization's; a value
# looser than this library's default lets a fact pass. The report now says so (parameter_notices) and lists the
# limits applied (organization_parameters). A block that is present and is not an object is a finding.
# Verdicts are otherwise unchanged. The helpers (_fact, _odp, _status, _compliant) are those of
# test_iso27701_limits.rego, the same package.

import rego.v1

import data.iso27701.main_test._good as good

_pn_report(inp) := r if r := data.iso27701.main.compliance_report with input as inp

_pn_param(inp, name) := p if {
	some p in _pn_report(inp).organization_parameters
	p.name == name
}

_pn_block(inp, block) := json.patch(inp, [{"op": "add", "path": "/iso27701/org_defined", "value": block}])

test_looser_backup_age_keeps_the_verdict_and_gets_a_notice if {
	i := _odp(_fact("backup/last_success_age_days", 20), "backup_max_age_days", 30)

	# as before the change: a backup 20 days old is inside the organization's 30 days
	_status(i, "A.3.24") == "pass"
	_compliant(i)
	notice := "input.iso27701.org_defined.backup_max_age_days is 30, looser than this library's default of 7; the organization set it"
	_pn_report(i).parameter_notices == [notice]
	_pn_param(i, "backup_max_age_days") == {
		"name": "backup_max_age_days",
		"path": "input.iso27701.org_defined.backup_max_age_days",
		"value": 30,
		"library_default": 7,
		"source": "organization",
		"limit": "max",
		"looser_than_default": true,
		"notice": notice,
	}
	_pn_param(i, "tls_min_version").source == "library default"
}

# tls_min_version is a "min" limit: a lower minimum is looser.
test_lower_tls_minimum_keeps_the_verdict_and_gets_a_notice if {
	i := _odp(_fact("transport/tls_min_version", 1.1), "tls_min_version", 1.1)
	_status(i, "A.1.4.10") == "pass"
	_pn_report(i).parameter_notices == ["input.iso27701.org_defined.tls_min_version is 1.1, looser than this library's default of 1.2; the organization set it"]
}

test_stricter_or_equal_limit_has_no_notice if {
	every v in [1, 7] {
		i := _odp(good, "backup_max_age_days", v)
		_pn_report(i).parameter_notices == []
		_pn_param(i, "backup_max_age_days").value == v
		_pn_param(i, "backup_max_age_days").source == "organization"
		_pn_param(i, "backup_max_age_days").looser_than_default == false
		not _pn_param(i, "backup_max_age_days").notice
	}
	every v in [1.2, 1.3] {
		_pn_report(_odp(good, "tls_min_version", v)).parameter_notices == []
	}
}

test_without_a_block_the_defaults_are_listed if {
	_compliant(good)
	{p.name: [p.value, p.library_default, p.source, p.limit, p.looser_than_default] | some p in _pn_report(good).organization_parameters} == {
		"backup_max_age_days": [7, 7, "library default", "max", false],
		"tls_min_version": [1.2, 1.2, "library default", "min", false],
	}
	_pn_report(good).parameter_notices == []
	_pn_report({}).parameter_notices == []
	count(_pn_report({}).organization_parameters) == 2
}

test_block_that_is_not_an_object_is_a_finding_and_the_defaults_apply if {
	_compliant(_pn_block(good, {}))
	every bad in ["x", [30], ["backup_max_age_days"], 30, true, null] {
		i := _pn_block(_fact("backup/last_success_age_days", 20), bad)
		r := _pn_report(i)
		sprintf("ISO 27701 input: input.iso27701.org_defined is not an object (got %s); this library's default limits apply", [type_name(bad)]) in r.violations
		r.violation_count == count(r.violations)

		# the default of 7 days still decides
		_status(i, "A.3.24") == "fail"
		every p in r.organization_parameters {
			p.source == "library default"
			p.value == p.library_default
		}
		r.parameter_notices == []

		# on the all-pass fixture the block finding alone makes the report not compliant
		not _compliant(_pn_block(good, bad))
	}
}

test_unusable_limit_is_listed_as_not_usable if {
	i := _odp(good, "backup_max_age_days", "30")
	_pn_param(i, "backup_max_age_days").value == null
	_pn_param(i, "backup_max_age_days").source == "not usable"
	_pn_report(i).parameter_notices == []
}
