# Hand-written 2026-12-23: a list of users, recipients, IP ranges or roles names one in every entry. An entry that is
# null, {} or "" names nothing: it does not count as a protected user (2.1.7), a notification recipient (2.4.1) or a
# trusted IP range (5.2.2.14), and it could be an add-in role, so 6.3.1 cannot be decided over it. The checker
# (_check) is the one in test_field_evidence.rego.
package cis_m365_v7.field_evidence_test

import data.cis_m365_v7.control_results_test.fixture_compliant as F
import rego.v1

_alerts(notify) := {"defender": {"priority_account_alerts": [_alert("Phish", {}), _alert("Malware", {"NotifyUser": notify})]}}

NAMED_LIST_CASES := [
	{"pkg": "defender", "id": "2.1.7", "expect": "evidence_missing", "patch": _def("anti_phish_policies", {"TargetedUsersToProtect": [null]})},
	{"pkg": "defender", "id": "2.1.7", "expect": "evidence_missing", "patch": _def("anti_phish_policies", {"TargetedUsersToProtect": [""]})},
	{"pkg": "defender", "id": "2.1.7", "expect": "evidence_missing", "patch": _def("anti_phish_policies", {"TargetedUsersToProtect": [{}]})},
	{"pkg": "defender", "id": "2.1.7", "expect": "pass", "patch": _def("anti_phish_policies", {"TargetedUsersToProtect": ["Chief Executive;ceo@example.com", "CFO;cfo@example.com"]})},
	{"pkg": "defender", "id": "2.4.1", "expect": "evidence_missing", "patch": _alerts([""])},
	{"pkg": "defender", "id": "2.4.1", "expect": "evidence_missing", "patch": _alerts("")},
	{"pkg": "defender", "id": "2.4.1", "expect": "pass", "patch": _alerts(["soc@contoso.example", "secops@contoso.example"])},
	{"pkg": "entra", "id": "5.2.2.14", "expect": "fail", "patch": _el("entra", "named_locations", 0, {"ip_ranges": [null]})},
	{"pkg": "entra", "id": "5.2.2.14", "expect": "fail", "patch": _el("entra", "named_locations", 0, {"ip_ranges": [""]})},
	{"pkg": "entra", "id": "5.2.2.14", "expect": "fail", "patch": _el("entra", "named_locations", 0, {"ip_ranges": [{}]})},
	{"pkg": "entra", "id": "5.2.2.14", "expect": "pass", "patch": _el("entra", "named_locations", 0, {"ip_ranges": ["192.0.2.0/24", "2001:db8::/32"]})},
	{"pkg": "exchange", "id": "6.3.1", "expect": "evidence_missing", "patch": _el("exchange", "role_assignment_policies", 0, {"AssignedRoles": ["MyBaseOptions", null]})},
	{"pkg": "exchange", "id": "6.3.1", "expect": "evidence_missing", "patch": _el("exchange", "role_assignment_policies", 0, {"AssignedRoles": [""]})},
	{"pkg": "exchange", "id": "6.3.1", "expect": "evidence_missing", "patch": _el("exchange", "role_assignment_policies", 0, {"AssignedRoles": [{}]})},
	{"pkg": "exchange", "id": "6.3.1", "expect": "pass", "patch": _el("exchange", "role_assignment_policies", 0, {"AssignedRoles": ["MyBaseOptions", "MyVoiceMail"]})},
]

test_named_list_entry_cases_slice_0 if _all_pass(NAMED_LIST_CASES, 0, 3)

test_named_list_entry_cases_slice_1 if _all_pass(NAMED_LIST_CASES, 1, 3)

test_named_list_entry_cases_slice_2 if _all_pass(NAMED_LIST_CASES, 2, 3)
