package eu_ai_act.transparency_bad_input_test

import rego.v1

import data.eu_ai_act.transparency

# Bad input never passes (issue #301): an assessment that is absent, null or not an object is "not provided",
# with or without an input document, and a section that is not an object is not a declared section.

_not_provided := "Article 50: evidence missing — eu_ai_act.transparency assessment not provided"

all_na := {"eu_ai_act": {"transparency": {
	"chatbot": {"interacts_with_natural_persons": false},
	"emotion_recognition": {"system_deployed": false},
	"biometric_categorization": {"system_deployed": false},
	"deep_fake": {"generates_synthetic_image": false},
	"public_interest_text": {"generates_text_on_public_interest": false},
	"deployment": {"high_risk_system": false},
}}}

test_all_na_fixture_is_compliant if {
	r := transparency.compliance_report with input as all_na
	r.compliant == true
	r.total_violations == 0
}

# no `with input`: no input document at all
test_report_not_compliant_without_input_document if {
	transparency.compliance_report.compliant == false
	transparency.compliance_report.violations == {_not_provided}
}

test_assessment_null_or_not_an_object_is_not_provided if {
	every bad in [null, "true", "1", 7, true, ["chatbot"]] {
		top := transparency.compliance_report with input as {"eu_ai_act": bad}
		top.compliant == false
		top.violations[_not_provided]
		top.violations[sprintf("Article 50: evidence invalid — eu_ai_act is not an object (got %s)", [type_name(bad)])]
		inner := transparency.compliance_report with input as {"eu_ai_act": {"transparency": bad}}
		inner.compliant == false
		inner.violations[_not_provided]
		inner.violations[sprintf("Article 50: evidence invalid — eu_ai_act.transparency is not an object (got %s)", [type_name(bad)])]
	}
}

test_section_that_is_not_an_object_is_not_declared if {
	articles := {
		"chatbot": "Article 50.1", "emotion_recognition": "Article 50.2", "biometric_categorization": "Article 50.2",
		"deep_fake": "Article 50.3", "public_interest_text": "Article 50.4", "deployment": "Article 50.5",
	}
	every name, article in articles {
		every bad in ["true", "false", "not applicable", 7, true, false, null, ["x"]] {
			inp := json.patch(all_na, [{"op": "replace", "path": sprintf("/eu_ai_act/transparency/%s", [name]), "value": bad}])
			r := transparency.compliance_report with input as inp
			r.compliant == false
			r.violations[sprintf("%s: applicability not determined — transparency.%s not declared (use explicit false flags where not applicable)", [article, name])]
			r.violations[sprintf("%s: evidence invalid — eu_ai_act.transparency.%s is not an object (got %s)", [article, name, type_name(bad)])]
		}
		empty := json.patch(all_na, [{"op": "replace", "path": sprintf("/eu_ai_act/transparency/%s", [name]), "value": {}}])
		not transparency.compliant with input as empty
	}
}

test_flag_typing_is_unchanged if {
	inp := json.patch(all_na, [{"op": "replace", "path": "/eu_ai_act/transparency/chatbot/interacts_with_natural_persons", "value": "false"}])
	v := transparency.violations with input as inp
	v == {"Article 50.1: evidence invalid — eu_ai_act.transparency.chatbot.interacts_with_natural_persons is not a boolean (got string)"}
}
