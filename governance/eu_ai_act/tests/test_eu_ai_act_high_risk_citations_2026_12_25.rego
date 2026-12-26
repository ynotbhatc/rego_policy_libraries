package eu_ai_act.high_risk_citations_test

import rego.v1

# Validation 2026-12-25: registration is Article 49(1), serious incidents Article 73, post-market monitoring Article 72,
# log retention Article 19(1); the module assesses Articles 9-17 plus those duties, not "Articles 6-49".

test_citations_on_empty_input if {
	r := data.eu_ai_act.high_risk.compliance_report with input as {"eu_ai_act": {"high_risk": {"record_keeping": {"is_biometric_system": true}}}}
	some a in r.violations
	startswith(a, "Article 16(i) / Article 49(1): High-risk AI system (Annex III use case) not registered")
	some b in r.violations
	startswith(b, "Article 73(1): Serious incident reporting procedure")
	some c in r.violations
	startswith(c, "Article 72(1): Post-market monitoring")
	some d in r.violations
	startswith(d, "Article 19(1) / Article 26(6): Logs of the biometric identification system")
	not contains(r.standard, "6-49")
}
