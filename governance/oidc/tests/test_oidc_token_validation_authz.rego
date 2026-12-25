package governance.oidc_test

import rego.v1

# Behavioural tests for the role/framework decisions (replaces reliance on the
# load-only smoke test). Token-claim checks (iss/aud/exp/signature) are NOT
# covered by the base tok() helper, which builds a fully valid token; claim
# checks are in test_oidc_token_validation_claims.rego.

# Test-only HMAC key (not a secret): tokens are signed here and verified by the policy against this JWKS, because
# since 2026-12-25 every claim is read from the verified token only.
signing_key_for_tests := {"kty": "oct", "k": base64url.encode_no_pad("aac-oidc-test-key-not-a-secret-0123456789"), "alg": "HS256"}

signed(claims) := {
	"issuer": "https://sso.example.com/realms/aac",
	"client_id": "aac-portal",
	"jwt": io.jwt.encode_sign({"alg": "HS256", "typ": "JWT"}, claims, signing_key_for_tests),
	"jwks": {"keys": [signing_key_for_tests]},
}

tok_claims(roles) := {
	"sub": "u1", "preferred_username": "u1",
	"iss": "https://sso.example.com/realms/aac", "aud": "aac-portal",
	"exp": 4102444800,
	"realm_access": {"roles": roles},
}

tok(roles) := signed(tok_claims(roles))

test_viewer_can_read_results if {
	data.governance.oidc.authorized with input as {"token": tok(["viewer"]), "resource": {"type": "results", "framework": "cis_rhel9"}}
}

test_viewer_cannot_launch_assessment if {
	not data.governance.oidc.authorized with input as {"token": tok(["viewer"]), "resource": {"type": "assessment_launch", "framework": "cis_rhel9"}}
}

test_admin_can_launch_assessment if {
	data.governance.oidc.authorized with input as {"token": tok(["admin"]), "resource": {"type": "assessment_launch", "framework": "cis_rhel9"}}
}

test_analyst_cannot_read_ot_framework if {
	not data.governance.oidc.authorized with input as {"token": tok(["analyst"]), "resource": {"type": "report", "framework": "nerc_cip"}}
}

test_auditor_can_read_ot_framework_report if {
	data.governance.oidc.authorized with input as {"token": tok(["auditor"]), "resource": {"type": "report", "framework": "nerc_cip"}}
}

test_no_roles_denied_with_reason if {
	i := {"token": {"claims": {"sub": "u1"}}, "resource": {"type": "results"}}
	not data.governance.oidc.authorized with input as i
	r := data.governance.oidc.deny_reasons with input as i
	"Invalid or missing OIDC token" in r
}

test_summary_default_denies_without_token if {
	s := data.governance.oidc.summary with input as {}
	s.authorized == false
}

# Decision 2026-12-25 (#5): roles come only from the verified token. A validly signed viewer token with forged
# claims beside it is still a viewer; claims without a token are nothing.
test_forged_claims_beside_a_signed_viewer_token_are_ignored if {
	forged := object.union(tok(["viewer"]), {"claims": tok_claims(["admin"])})
	not data.governance.oidc.authorized with input as {"token": forged, "resource": {"type": "assessment_launch", "framework": "cis_rhel9"}}
	data.governance.oidc.user_roles == {"viewer"} with input as {"token": forged}
}

test_claims_without_a_verified_token_are_not_valid if {
	unsigned := {"issuer": "https://sso.example.com/realms/aac", "client_id": "aac-portal", "claims": tok_claims(["admin"])}
	not data.governance.oidc.token_valid with input as {"token": unsigned}
	not data.governance.oidc.authorized with input as {"token": unsigned, "resource": {"type": "assessment_launch", "framework": "cis_rhel9"}}
}

test_token_signed_with_another_key_is_not_valid if {
	other := {"kty": "oct", "k": base64url.encode_no_pad("another-key-that-the-jwks-does-not-hold-0123"), "alg": "HS256"}
	t := object.union(tok(["admin"]), {"jwt": io.jwt.encode_sign({"alg": "HS256", "typ": "JWT"}, tok_claims(["admin"]), other)})
	not data.governance.oidc.token_valid with input as {"token": t}
}

# Finding 41: preferred_username is not an OIDC Core required claim; the summary falls back to sub.
test_summary_without_preferred_username if {
	t := signed(object.remove(tok_claims(["viewer"]), ["preferred_username"]))
	s := data.governance.oidc.summary with input as {"token": t, "resource": {"type": "results", "framework": "cis_rhel9"}}
	s.authorized == true
	s.user == "u1"
}
