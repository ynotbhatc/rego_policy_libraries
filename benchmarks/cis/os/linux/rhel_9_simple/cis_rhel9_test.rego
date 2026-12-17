package cis.rhel9.test

# Simplified CIS RHEL 9 Compliance Policy for Testing
# This validates a subset of CIS RHEL 9 Benchmark controls
#
# Verdict (issue #431): compliant only when every check passes. The CIS benchmark defines no passing
# percentage, so this module no longer applies one of its own (it used to report compliant at 80 percent).
# An organization that accepts a lower score names it in input.policy.minimum_compliance_score_percent
# (a number above 0 and up to 100). The report then says the verdict rests on the organization's value, not
# on CIS: see verdict_basis, organization_parameters and parameter_notices in summary.
#
# Evidence: a check passes only on the value it names. A fact that is missing or has another type fails the
# check; it is never a pass.
#
# Input:
#   modules.<cramfs|freevxfs|jffs2|hfs>.loaded   boolean
#   files["/etc/ssh/sshd_config"].{mode, owner, group}   strings
#   ssh_config.{X11Forwarding, MaxAuthTries, PermitRootLogin, PermitUserEnvironment, Banner}   strings
#   policy.minimum_compliance_score_percent   number, optional (organization parameter)

import rego.v1

# CIS 1.1.1.1 - mounting of cramfs filesystems must be turned off
default cramfs_disabled := false

cramfs_disabled if {
	input.modules.cramfs.loaded == false
}

# CIS 1.1.1.2 - mounting of freevxfs filesystems must be turned off
default freevxfs_disabled := false

freevxfs_disabled if {
	input.modules.freevxfs.loaded == false
}

# CIS 1.1.1.3 - mounting of jffs2 filesystems must be turned off
default jffs2_disabled := false

jffs2_disabled if {
	input.modules.jffs2.loaded == false
}

# CIS 1.1.1.4 - mounting of hfs filesystems must be turned off
default hfs_disabled := false

hfs_disabled if {
	input.modules.hfs.loaded == false
}

# CIS 5.2.1 - owner, group, and mode of /etc/ssh/sshd_config must be tightened
default sshd_config_perms := false

sshd_config_perms if {
	input.files["/etc/ssh/sshd_config"].mode == "0600"
	input.files["/etc/ssh/sshd_config"].owner == "root"
	input.files["/etc/ssh/sshd_config"].group == "root"
}

# CIS 5.2.4 - SSH X11 forwarding must be turned off
default ssh_x11_disabled := false

ssh_x11_disabled if {
	input.ssh_config.X11Forwarding == "no"
}

# CIS 5.2.5 - required value of SSH MaxAuthTries is 4 or less
default ssh_max_auth_tries := false

ssh_max_auth_tries if {
	regex.match(`^[0-9]+$`, input.ssh_config.MaxAuthTries)
	n := to_number(input.ssh_config.MaxAuthTries)
	n >= 1
	n <= 4
}

# CIS 5.2.7 - SSH root login must be turned off
default ssh_root_login_disabled := false

ssh_root_login_disabled if {
	input.ssh_config.PermitRootLogin == "no"
}

# CIS 5.2.12 - SSH PermitUserEnvironment must be turned off
default ssh_user_env_disabled := false

ssh_user_env_disabled if {
	input.ssh_config.PermitUserEnvironment == "no"
}

# CIS 5.2.15 - SSH warning banner must be explicitly configured
default ssh_banner_configured := false

ssh_banner_configured if {
	is_string(input.ssh_config.Banner)
	trim_space(input.ssh_config.Banner) != ""
	lower(trim_space(input.ssh_config.Banner)) != "none"
}

# Aggregate results
results := {
	"filesystem_modules": {
		"cramfs_disabled": cramfs_disabled,
		"freevxfs_disabled": freevxfs_disabled,
		"jffs2_disabled": jffs2_disabled,
		"hfs_disabled": hfs_disabled,
	},
	"ssh_configuration": {
		"sshd_config_perms": sshd_config_perms,
		"x11_forwarding_disabled": ssh_x11_disabled,
		"max_auth_tries": ssh_max_auth_tries,
		"root_login_disabled": ssh_root_login_disabled,
		"permit_user_env_disabled": ssh_user_env_disabled,
		"banner_configured": ssh_banner_configured,
	},
}

# Count passed and failed checks
passed_checks := count([check | some category; checks := results[category]; some check; status := checks[check]; status == true])

failed_checks := count(failed_check_names)

failed_check_names := sort([sprintf("%s.%s", [category, check]) |
	some category
	checks := results[category]
	some check
	checks[check] != true
])

total_checks := passed_checks + failed_checks

# Compliance score
compliance_score := (passed_checks / total_checks) * 100

# ── Organization parameter ───────────────────────────────────────────────────────────────────
# The score a host needs to be reported compliant. CIS sets none: without the parameter every check must
# pass (100). A value that is not a number above 0 and up to 100 is not used, and the default applies.
minimum_compliance_score_percent := t if {
	t := input.policy.minimum_compliance_score_percent
	is_number(t)
	t > 0
	t <= 100
} else := 100

# Overall compliance decision
default compliant := false

compliant if {
	compliance_score >= minimum_compliance_score_percent
}

# What the verdict rests on, in words. A pass below 100 percent exists only by the organization's value.
verdict_basis := "CIS: every check passed" if {
	failed_checks == 0
} else := msg if {
	compliant
	msg := sprintf(
		"organization threshold, not CIS: %d of %d checks passed (%v percent) and %d failed (%s); reported compliant only because the organization set input.policy.minimum_compliance_score_percent to %v. The CIS benchmark defines no passing percentage",
		[passed_checks, total_checks, compliance_score, failed_checks, concat(", ", failed_check_names), minimum_compliance_score_percent],
	)
} else := msg if {
	_op_source("minimum_compliance_score_percent") == "organization"
	msg := sprintf(
		"not compliant: %d of %d checks passed (%v percent), below the organization's input.policy.minimum_compliance_score_percent of %v (the organization's value, not CIS's); failed: %s",
		[passed_checks, total_checks, compliance_score, minimum_compliance_score_percent, concat(", ", failed_check_names)],
	)
} else := sprintf(
	"not compliant: %d of %d checks passed and every check must pass; failed: %s",
	[passed_checks, total_checks, concat(", ", failed_check_names)],
)

# ── Organization parameters in the report ────────────────────────────────────────────────────
# The parameter this module applies is listed in the report (organization_parameters) with the value applied,
# this library's default and where the value came from. A value looser than the default (below 100) gets a
# notice, also listed in parameter_notices.
_op_path := "input.policy"

_op_spec := {"minimum_compliance_score_percent": {"default": 100, "limit": "min"}}

_op_raw("minimum_compliance_score_percent") := object.get(input, ["policy", "minimum_compliance_score_percent"], null)

default _op_applied(_) := null

_op_applied("minimum_compliance_score_percent") := minimum_compliance_score_percent

_op_source(name) := "organization" if {
	_op_raw(name) != null
	_op_applied(name) == _op_raw(name)
} else := "not usable, library default applied" if {
	_op_raw(name) != null
} else := "library default"

_op_looser(name) if {
	_op_source(name) == "organization"
	_op_spec[name].limit == "min"
	_op_applied(name) < _op_spec[name].default
}

_op_notice(name) := sprintf(
	"%s.%s is %v, looser than this library's default of %v (every check passes); the organization set it, the CIS benchmark defines no passing percentage",
	[_op_path, name, _op_applied(name), _op_spec[name].default],
)

_op_notice_part(name) := {"looser_than_default": true, "notice": _op_notice(name)} if {
	_op_looser(name)
} else := {"looser_than_default": false}

organization_parameters := [object.union(
	{
		"name": name,
		"path": sprintf("%s.%s", [_op_path, name]),
		"value": _op_applied(name),
		"library_default": _op_spec[name].default,
		"source": _op_source(name),
		"limit": _op_spec[name].limit,
	},
	_op_notice_part(name),
) |
	some name in sort(object.keys(_op_spec))
]

parameter_notices := [_op_notice(name) |
	some name in sort(object.keys(_op_spec))
	_op_looser(name)
]

# Summary report
summary := {
	"total_checks": total_checks,
	"passed": passed_checks,
	"failed": failed_checks,
	"failed_checks": failed_check_names,
	"compliance_score": compliance_score,
	"compliant": compliant,
	"verdict_basis": verdict_basis,
	"organization_parameters": organization_parameters,
	"parameter_notices": parameter_notices,
	"results": results,
}
