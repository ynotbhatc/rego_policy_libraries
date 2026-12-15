# CSA CCM identity and access management (csa_ccm.identity_access): the module on its own facts.
#
# The fixture holds the facts this module reads and nothing else: input.csa_ccm.identity_access, every fact
# boolean true, taken from the id-lock table (tests/test_csa_ccm_control_ids.rego). The fifteen sibling domains
# share leaf names with this one (policy_established and policy_reviewed_annually sit under iam_policy here and
# under change_policy, crypto_policy, ir_policy ... elsewhere), and this module reads none of them. A test of this
# package on the whole 549-fact document says nothing about those facts, and `make check-bad-input` takes the
# largest passing object of the test files that name the package as the module's evidence, so the fixture named
# here is the module's own.
package csa_ccm.identity_access_facts_test

import rego.v1

_own_facts := data.csa_ccm.control_ids_test._all_true.csa_ccm.identity_access

identity_access_all_true := {"csa_ccm": {"identity_access": _own_facts}}

_paths := [[group, fact] | some group, facts in _own_facts; some fact, _ in facts]

_set(path, value) := json.patch(identity_access_all_true, [{"op": "replace", "path": sprintf("/csa_ccm/identity_access/%s/%s", path), "value": value}])

test_own_facts_all_true_pass if {
	r := data.csa_ccm.identity_access.compliance_report with input as identity_access_all_true
	r.compliant == true
	r.violation_count == 0
	r.failed_control_ids == []
	r.library_finding_ids == []
	r.checks_total == count(_paths)
}

# Every fact of the fixture is one the module depends on: false, null, a string or a missing key on any one of
# them is a finding that names the fact, and the report is no longer compliant.
test_every_own_fact_is_depended_on if {
	every path in _paths {
		every bad in [false, null, "true", "false", "no", 1] {
			r := data.csa_ccm.identity_access.compliance_report with input as _set(path, bad)
			r.compliant == false
			r.violation_count >= 1
		}
		dropped := json.remove(identity_access_all_true, [sprintf("/csa_ccm/identity_access/%s/%s", path)])
		v := data.csa_ccm.identity_access.violations with input as dropped
		some msg in v
		contains(msg, sprintf("input.csa_ccm.identity_access.%s.%s not collected", path))
	}
}

# The same leaf name under another domain is not this module's evidence: a sibling policy that is not established
# changes nothing here, and a sibling's true does not stand in for this module's own fact.
test_sibling_facts_with_the_same_leaf_name_are_not_read if {
	sibling_false := object.union(identity_access_all_true, {"csa_ccm": {"change_control": {"change_policy": {"policy_established": false, "policy_reviewed_annually": false}}}})
	own := data.csa_ccm.identity_access.compliance_report with input as identity_access_all_true
	other := data.csa_ccm.identity_access.compliance_report with input as sibling_false
	own == other

	sibling_only := {"csa_ccm": {"change_control": {"change_policy": {"policy_established": true, "policy_reviewed_annually": true}}}}
	v := data.csa_ccm.identity_access.violations with input as sibling_only
	"IAM-01: Identity and access management policy not formally established — evidence missing: input.csa_ccm.identity_access.iam_policy.policy_established not collected" in v
	"IAM-01: IAM policy not reviewed and updated at least annually — evidence missing: input.csa_ccm.identity_access.iam_policy.policy_reviewed_annually not collected" in v
}

# A library id is not a CCM control, and IAM-14 holds only the strong-authentication checks (audit 2026-12-14).
test_iam_14_holds_only_authentication_checks if {
	v := data.csa_ccm.identity_access.violations with input as {}
	r := data.csa_ccm.identity_access.compliance_report with input as {}
	r.library_finding_ids == ["LIB-FED", "LIB-LOCKOUT", "LIB-MANAGED-ID", "LIB-SSO"]
	iam14 := {msg | some msg in v; startswith(msg, "IAM-14: ")}
	count(iam14) == 4
	every msg in iam14 {
		not contains(msg, "SSO")
		not contains(msg, "lockout")
		not contains(msg, "Federated identity not implemented")
		not contains(msg, "Managed identities")
	}
}
