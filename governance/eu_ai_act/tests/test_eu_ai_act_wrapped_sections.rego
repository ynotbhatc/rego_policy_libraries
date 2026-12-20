package eu_ai_act.wrapped_sections_test

import rego.v1

# Regrade 2026-12-20, M4: prohibited.csam {"value": {"can_generate_csam": true}} was compliant (Article 5), because an
# object that holds anything counted as assessed.
_clean := data.eu_ai_act.main_test.clean_minimal

_prohibited(section, value) := r if {
	r := data.eu_ai_act.prohibited.compliance_report with input as json.patch(_clean, [{"op": "replace", "path": ["eu_ai_act", "prohibited", section], "value": value}])
}

test_wrapped_practice_is_not_assessed if {
	every section, facts in _clean.eu_ai_act.prohibited {
		_prohibited(section, facts).compliant == true
		every bad in [{"value": facts}, [facts], {"value": {"can_generate_csam": true}}, {"notes": "none"}, {}, null] {
			r := _prohibited(section, bad)
			r.compliant == false
			some v in r.violations
			contains(v, sprintf("prohibited.%s was not assessed", [section]))
		}
	}
	_prohibited("csam", {"effective_safeguards_prevent_output": true}).compliant == false
}

# a true fact whose counterpart is left out cannot be read as "not prohibited"
test_combined_facts_are_stated if {
	every section, facts in {
		"social_scoring": {"deployed_by_public_authority": true},
		"realtime_biometric_id": {"deployed_in_public_spaces": true},
		"predictive_policing": {"assesses_individual_criminal_risk": true},
		"vulnerability_exploitation": {"targets_age_vulnerability": true},
	} {
		_prohibited(section, facts).compliant == false
	}
	_prohibited("realtime_biometric_id", {"deployed_in_public_spaces": true, "deployed_by_law_enforcement": false, "geographically_unlimited": false}).compliant == true
	_prohibited("vulnerability_exploitation", {"targets_age_vulnerability": true, "causes_significant_harm": false}).compliant == true
}

test_wrapped_transparency_section_is_not_declared if {
	fx := data.eu_ai_act.transparency_bad_input_test.all_na
	data.eu_ai_act.transparency.compliance_report.compliant == true with input as fx
	every section, facts in fx.eu_ai_act.transparency {
		data.eu_ai_act.transparency.compliance_report.compliant == false with input as json.patch(fx, [{"op": "replace", "path": ["eu_ai_act", "transparency", section], "value": {"value": facts}}])
	}
}
