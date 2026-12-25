package ai_governance.unreadable_identity_test

import rego.v1

_fx := data.ai_governance.all_pass_test.allowed_action

_compliant(path, value) if data.ai_governance.main.compliance_report.compliant == true with input as json.patch(_fx, [{"op": "replace", "path": path, "value": value}])

test_id_is_a_text if {
	_compliant("ai_system/id", "agent-7")
	every bad in [null, "", " ", true, [null], {}] {
		not _compliant("ai_system/id", bad)
	}
}

test_negative_action_count if {
	_compliant("context/actions_in_window", 0)
	not _compliant("context/actions_in_window", -1)
}

test_reports_are_defined_without_an_input_document if {
	data.ai_governance.authorization.authorization_report.authorized == false
	data.ai_governance.mcp.response.allow == false
	data.governance.geisa.manifest_validation.valid == false
}
