package cra.corrective_action_severity_test

import rego.v1

# "critical" and "High" asked for no withdrawal: the rule compared with "high" only.
_findings(severity) := n if {
	vs := data.cra.importer_obligations.violation with input as {"importer": {"non_conformity_known": true, "corrective_action": {"severity": severity}}}
	n := count([v | some v in vs; contains(v, "withdrawn or recalled")])
}

_distributor(severity) := n if {
	vs := data.cra.distributor_obligations.violation with input as {"distributor": {"non_conformity_confirmed": true, "corrective_action": {"severity": severity}}}
	n := count([v | some v in vs; contains(v, "withdrawn / recalled")])
}

test_severities if {
	every severity in ["high", "High", "critical", "zzz"] {
		_findings(severity) == 1
		_distributor(severity) == 1
	}
	every severity in ["low", "Medium"] {
		_findings(severity) == 0
		_distributor(severity) == 0
	}
}
