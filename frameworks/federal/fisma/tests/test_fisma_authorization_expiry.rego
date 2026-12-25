package fisma.authorization_expiry_test

import rego.v1

# 2026-12-25 validation: an authorization whose expiration date is past is EXPIRED, whatever authorization_current says

_decision(exp) := {"fisma": {
	"assessment_date": "2026-12-25",
	"authorize": {"decision": {
		"authorizing_official_decision": "authorize",
		"authorization_expiration_date": exp,
		"authorization_current": true,
	}},
}}

test_past_expiration_date_is_expired if {
	data.fisma.main.authorization_status == "EXPIRED" with input as _decision("2019-01-01")
	not data.fisma.main.authorization_granted with input as _decision("2019-01-01")
}

test_future_expiration_date_is_authorized if {
	data.fisma.main.authorization_status == "AUTHORIZED" with input as _decision("2029-12-31")
	data.fisma.main.authorization_granted with input as _decision("2029-12-31")
}

test_unreadable_expiration_date_is_not_authorized if {
	not data.fisma.main.authorization_status == "AUTHORIZED" with input as _decision("next year")
	not data.fisma.main.authorization_granted with input as _decision("next year")
}
