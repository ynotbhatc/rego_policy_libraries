package eu_ai_act.governance_validation_2026_12_25_test

import rego.v1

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
