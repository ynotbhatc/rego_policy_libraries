package cis.rhel9.simple_verdict_test

import rego.v1

# Issue #431. The module reported compliant at 80 percent of its checks; CIS defines no such threshold.
# Compliant now means every check passes, unless the organization names a lower score in
# input.policy.minimum_compliance_score_percent, and then the report says it is the organization's value.

good := {
	"modules": {
		"cramfs": {"loaded": false},
		"freevxfs": {"loaded": false},
		"jffs2": {"loaded": false},
		"hfs": {"loaded": false},
	},
	"files": {"/etc/ssh/sshd_config": {"mode": "0600", "owner": "root", "group": "root"}},
	"ssh_config": {
		"X11Forwarding": "no",
		"MaxAuthTries": "4",
		"PermitRootLogin": "no",
		"PermitUserEnvironment": "no",
		"Banner": "/etc/issue.net",
	},
}

# n of the ten checks failed (n from 0 to 4), in this order
breaks := [
	{"op": "replace", "path": "/ssh_config/X11Forwarding", "value": "yes"},
	{"op": "replace", "path": "/ssh_config/PermitRootLogin", "value": "yes"},
	{"op": "replace", "path": "/modules/cramfs/loaded", "value": true},
	{"op": "replace", "path": "/ssh_config/MaxAuthTries", "value": "6"},
]

failing(n) := json.patch(good, array.slice(breaks, 0, n))

with_threshold(i, t) := object.union(i, {"policy": {"minimum_compliance_score_percent": t}})

summary(i) := s if {
	s := data.cis.rhel9.test.summary with input as i
}

test_all_ten_pass_is_compliant_on_cis_basis if {
	s := summary(good)
	s.compliant == true
	s.passed == 10
	s.failed == 0
	s.compliance_score == 100
	s.verdict_basis == "CIS: every check passed"
	s.parameter_notices == []
	s.organization_parameters[0].source == "library default"
	s.organization_parameters[0].value == 100
}

# 90 and 80 percent passed before the fix was intended to report compliant
test_nine_of_ten_is_not_compliant_without_the_parameter if {
	s := summary(failing(1))
	s.compliant == false
	s.passed == 9
	s.compliance_score == 90
	s.failed_checks == ["ssh_configuration.x11_forwarding_disabled"]
	s.verdict_basis == "not compliant: 9 of 10 checks passed and every check must pass; failed: ssh_configuration.x11_forwarding_disabled"
	s.parameter_notices == []
}

test_eight_of_ten_is_not_compliant_without_the_parameter if {
	s := summary(failing(2))
	s.compliant == false
	s.compliance_score == 80
	s.parameter_notices == []
}

# the boundary of the organization's value: at it compliant, one check below it not
test_organization_threshold_80_boundary if {
	at := summary(with_threshold(failing(2), 80))
	at.compliant == true
	at.compliance_score == 80
	below := summary(with_threshold(failing(3), 80))
	below.compliant == false
	below.compliance_score == 70
}

test_organization_threshold_90_boundary if {
	summary(with_threshold(failing(1), 90)).compliant == true
	summary(with_threshold(failing(2), 90)).compliant == false
	summary(with_threshold(failing(1), 90.5)).compliant == false
}

test_report_says_the_threshold_is_the_organizations_not_cis if {
	s := summary(with_threshold(failing(2), 80))
	s.verdict_basis == "organization threshold, not CIS: 8 of 10 checks passed (80 percent) and 2 failed (ssh_configuration.root_login_disabled, ssh_configuration.x11_forwarding_disabled); reported compliant only because the organization set input.policy.minimum_compliance_score_percent to 80. The CIS benchmark defines no passing percentage"
	s.parameter_notices == ["input.policy.minimum_compliance_score_percent is 80, looser than this library's default of 100 (every check passes); the organization set it, the CIS benchmark defines no passing percentage"]
	p := s.organization_parameters[0]
	p.name == "minimum_compliance_score_percent"
	p.path == "input.policy.minimum_compliance_score_percent"
	p.value == 80
	p.library_default == 100
	p.source == "organization"
	p.looser_than_default == true
	s.failed == 2
}

test_failed_under_organization_threshold_names_it if {
	s := summary(with_threshold(failing(3), 80))
	s.compliant == false
	startswith(s.verdict_basis, "not compliant: 7 of 10 checks passed (70 percent), below the organization's input.policy.minimum_compliance_score_percent of 80 (the organization's value, not CIS's); failed: ")
}

test_organization_threshold_100_is_the_default_and_has_no_notice if {
	s := summary(with_threshold(good, 100))
	s.compliant == true
	s.verdict_basis == "CIS: every check passed"
	s.parameter_notices == []
	s.organization_parameters[0].source == "organization"
	summary(with_threshold(failing(1), 100)).compliant == false
}

# a value that is not a number above 0 and up to 100 is not used: every check must pass
test_unusable_threshold_is_not_applied if {
	every bad in ["80", 0, -5, 101, true, null, [80], {"percent": 80}] {
		s := summary(with_threshold(failing(1), bad))
		s.compliant == false
		s.organization_parameters[0].value == 100
		s.parameter_notices == []
	}
	summary(with_threshold(failing(1), "80")).organization_parameters[0].source == "not usable, library default applied"
	summary(with_threshold(failing(1), null)).organization_parameters[0].source == "library default"
}

# no evidence is never a pass, with or without the parameter
test_missing_evidence_is_not_compliant if {
	every i in [{}, {"modules": {}}, {"ssh_config": {}, "files": {}}] {
		s := summary(i)
		s.compliant == false
		s.passed == 0
		s.failed == 10
		s.compliance_score == 0
	}
	summary(with_threshold({}, 1)).compliant == false
	not data.cis.rhel9.test.compliant with input as {}
}

# before the fix a kernel-module fact that was not collected counted as "not loaded"
test_missing_or_wrongly_typed_fact_fails_its_check if {
	every p in ["/modules/cramfs", "/modules/hfs/loaded", "/ssh_config/Banner", "/ssh_config/MaxAuthTries", "/files"] {
		s := summary(json.remove(good, [p]))
		s.compliant == false
		s.failed == 1
	}
	every patch in [
		{"op": "replace", "path": "/modules/jffs2/loaded", "value": "false"},
		{"op": "replace", "path": "/modules/jffs2/loaded", "value": null},
		{"op": "replace", "path": "/ssh_config/Banner", "value": 1},
		{"op": "replace", "path": "/ssh_config/Banner", "value": "none"},
		{"op": "replace", "path": "/ssh_config/MaxAuthTries", "value": "abc"},
		{"op": "replace", "path": "/ssh_config/MaxAuthTries", "value": "-1"},
		{"op": "replace", "path": "/ssh_config/MaxAuthTries", "value": "5"},
	] {
		s := summary(json.patch(good, [patch]))
		s.compliant == false
		s.failed == 1
	}
}
