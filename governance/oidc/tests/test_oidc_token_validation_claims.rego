package governance.oidc_test

import rego.v1

# Token claim checks (decisions 2026-10-19, theme F): iss, aud, exp, nbf, signature.

now := 1800000000000000000 # ns; 2027-01-15

base_claims := {
	"sub": "u1", "iss": "https://sso.example.com/realms/aac", "aud": "aac-portal",
	"exp": 1900000000, "realm_access": {"roles": ["viewer"]},
}

# The token signed from claims c; token-level fields (issuer, client_id, trusted_issuers) are patched separately.
base := data.governance.oidc_test.signed(base_claims)

withc(ops) := data.governance.oidc_test.signed(json.patch(base_claims, ops))

valid(t) if data.governance.oidc.token_valid with input as {"token": t} with time.now_ns as now

test_valid_token_accepted if valid(base)

test_aud_list_accepted if valid(withc([{"op": "replace", "path": "/aud", "value": ["x", "aac-portal"]}]))

test_wrong_issuer_rejected if {
	not valid(withc([{"op": "replace", "path": "/iss", "value": "https://evil.example.com"}]))
}

test_missing_issuer_rejected if {
	not valid(data.governance.oidc_test.signed(object.remove(base_claims, ["iss"])))
}

test_extra_trusted_issuer_accepted if {
	t := object.union(withc([{"op": "replace", "path": "/iss", "value": "https://sso2.example.com"}]), {"trusted_issuers": ["https://sso2.example.com"]})
	valid(t)
}

test_wrong_audience_rejected if {
	not valid(withc([{"op": "replace", "path": "/aud", "value": "other-client"}]))
}

test_missing_client_config_rejected if {
	not valid(json.remove(base, ["client_id"]))
}

test_expired_rejected if {
	not valid(withc([{"op": "replace", "path": "/exp", "value": 1700000000}]))
}

test_missing_exp_rejected if {
	not valid(data.governance.oidc_test.signed(object.remove(base_claims, ["exp"])))
}

test_future_nbf_rejected if {
	not valid(withc([{"op": "add", "path": "/nbf", "value": 1850000000}]))
}

test_past_nbf_accepted if {
	valid(withc([{"op": "add", "path": "/nbf", "value": 1700000000}]))
}

test_jwt_without_key_material_not_accepted if {
	not valid(object.remove(base, ["jwks"]))
	not valid({"issuer": base.issuer, "client_id": base.client_id, "jwt": "a.b.c"})
}

test_bad_signature_rejected_when_jwks_supplied if {
	not valid(object.union(base, {"jwt": "eyJhbGciOiJIUzI1NiJ9.e30.bogus"}))
}

test_valid_signature_accepted_when_key_supplied if valid(base)

test_denied_with_reason_when_expired if {
	i := {"token": withc([{"op": "replace", "path": "/exp", "value": 1700000000}]), "resource": {"type": "results"}}
	r := data.governance.oidc.deny_reasons with input as i with time.now_ns as now
	"Invalid or missing OIDC token" in r
}
