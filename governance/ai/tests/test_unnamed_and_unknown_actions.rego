package ai_governance.unnamed_actions_test

import rego.v1

# "critical" is stricter than the former default "high", so an action without a readable name, or with another spelling,
# was allowed where the named critical action is denied. The fixture: an ai_admin with two approvers.
_fx := data.ai_governance.all_pass_test.allowed_action

_allowed(patches) if data.ai_governance.main.compliance_report.compliant == true with input as json.patch(_fx, patches)

_action(v) := [{"op": "replace", "path": "action", "value": v}]

test_an_action_without_a_readable_name_is_denied if {
	not _allowed([{"op": "remove", "path": "action"}])
	every bad in [null, "", " ", true, 1, ["disable_control"], {"name": "disable_control"}] {
		not _allowed(_action(bad))
		not data.ai_governance.authorization.authorized with input as json.patch(_fx, array.concat(_action(bad), [{"op": "replace", "path": "ai_system/role", "value": "ai_emergency"}]))
	}
}

test_known_names_in_any_spelling if {
	every name in [_fx.action, upper(_fx.action), replace(_fx.action, "_", "-"), replace(_fx.action, "_", " ")] {
		_allowed(_action(name))
	}
	every name in ["disable_control", "Disable_Control", "DELETE-PROJECT", "delete project"] {
		not _allowed(_action(name))
		data.ai_governance.classification.action_risk_level == "critical" with input as {"action": name}
	}
	data.ai_governance.classification.jewel_class == "business_rules" with input as {"action": "Disable_Control"}
	data.ai_governance.classification.action_risk_level == "read_only" with input as {"action": "View_Dashboard"}
}

test_an_unknown_name_is_critical if {
	not _allowed(_action("shutdown_production"))
	data.ai_governance.classification.action_risk_level == "critical" with input as {"action": "shutdown_production"}
}

test_limits_that_are_not_numbers if {
	every key in ["rate_limit", "scope_limit"] {
		_allowed([{"op": "remove", "path": sprintf("context/%s", [key])}])
		every bad in [false, null, "10", true] {
			not _allowed([{"op": "replace", "path": sprintf("context/%s", [key]), "value": bad}])
		}
	}
}

test_blocked_operations if {
	_allowed([{"op": "add", "path": "context/blocked_operations", "value": ["something_else"]}])
	every list in [[_fx.action], [upper(_fx.action)], null, _fx.action, [null]] {
		not _allowed([{"op": "add", "path": "context/blocked_operations", "value": list}])
	}
}
