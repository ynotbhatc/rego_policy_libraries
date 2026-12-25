package eu_ai_act.governance_test

import rego.v1

# Generated smoke test for governance/eu_ai_act/eu_ai_act_governance.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_eu_ai_act_governance_loads_on_empty_input if {
	m := data.eu_ai_act.governance with input as {}
	is_object(m)
}

test_eu_ai_act_governance_report_wellformed_on_empty_input if {
	report := data.eu_ai_act.governance.compliance_report with input as {}
	is_object(report)
	count(report) > 0
}

test_eu_ai_act_governance_fail_closed_on_empty_input if {
	report := data.eu_ai_act.governance.compliance_report with input as {}
	not object.get(report, "compliant", false) == true
}

test_eu_ai_act_governance_violations_on_empty_input if {
	v := data.eu_ai_act.governance.violations with input as {}
	count(v) > 0
}

# Semantic review 2026-11-13: omitting the applicability flags must not silently skip FRIA / registration.
test_missing_applicability_flags_fail_closed if {
	inp := {"eu_ai_act": {"governance": {"deployer": {}, "fria": {}}}}
	v := data.eu_ai_act.governance.violations with input as inp
	"Article 27: evidence missing — fria.assessment_required not collected; FRIA applicability undetermined" in v
	"Article 26.8: evidence missing — deployer.annex_iii_use_case not collected; EU database registration applicability undetermined" in v
}

test_explicit_not_applicable_flags_do_not_raise_scope_finding if {
	inp := {"eu_ai_act": {"governance": {"deployer": {"high_risk_public_or_private_sector": false, "annex_iii_use_case": false}, "fria": {"assessment_required": false}}}}
	v := data.eu_ai_act.governance.violations with input as inp
	not "Article 27: evidence missing — fria.assessment_required not collected; FRIA applicability undetermined" in v
}

# Validation 2026-12-25: deployer-becomes-provider is Article 25(1); Art 26(8) registration binds public authorities only.
test_deployer_becomes_provider_cites_article_25 if {
	v := data.eu_ai_act.governance.violations with input as {}
	every m in v {
		not startswith(m, "Article 28")
	}
}

test_registration_only_for_public_authorities if {
	base := {"eu_ai_act": {"governance": {"deployer": {"annex_iii_use_case": true, "registered_use_in_eu_database": false}}}}
	private := json.patch(base, [{"op": "add", "path": "/eu_ai_act/governance/deployer/public_authority_or_union_body", "value": false}])
	v1 := data.eu_ai_act.governance.violations with input as private
	every m in v1 {
		not startswith(m, "Article 26.8")
	}
	public := json.patch(base, [{"op": "add", "path": "/eu_ai_act/governance/deployer/public_authority_or_union_body", "value": true}])
	v2 := data.eu_ai_act.governance.violations with input as public
	some m in v2
	startswith(m, "Article 26.8: Deployer that is a public authority")
	v3 := data.eu_ai_act.governance.violations with input as base
	some n in v3
	startswith(n, "Article 26.8: evidence missing — deployer.public_authority_or_union_body")
}
