package ami_headend.unreadable_lists_test

import rego.v1

test_roles_are_a_list_of_roles if {
	every roles, want in {"admin": false, "[null]": false, "[{}]": false, "[\"admin\"]": true} {
		value := object.get({"[null]": [null], "[{}]": [{}], "[\"admin\"]": ["admin"]}, roles, roles)
		doc := json.patch(data.ami_headend.all_pass_test.all_pass_headend, [{"op": "replace", "path": "mdms/api_gateway/authorization/roles", "value": value}])
		data.ami_headend.main.compliance_report.compliant == want with input as doc
	}
}
