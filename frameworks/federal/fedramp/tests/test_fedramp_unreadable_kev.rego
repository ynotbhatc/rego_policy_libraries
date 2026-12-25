package fedramp.unreadable_kev_test

import rego.v1

_fx := data.fedramp.levels_test.all_pass_moderate

_violations(doc) := v if v := data.fedramp.main.compliance_report.violations with input as doc

test_kev_findings_that_are_not_a_list if {
	every bad in [null, "none", {"cve": "CVE-2026-1"}] {
		some v in _violations(json.patch(_fx, [{"op": "add", "path": "continuous_monitoring/kev_findings", "value": bad}]))
		contains(v, "kev_findings is not a list")
	}
	count(_violations(json.patch(_fx, [{"op": "add", "path": "continuous_monitoring/kev_findings", "value": []}]))) == 0
}

test_authorized_without_a_type if {
	some v in _violations(json.patch(_fx, [{"op": "remove", "path": "authorization/authorization_type"}]))
	contains(v, "Authorization type 'not collected'")
}
