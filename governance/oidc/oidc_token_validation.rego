# METADATA
# title: "OIDC Token Validation Policy"
# custom:
#   class: governance
#   framework: oidc
#   source: aac
#   domains: [identity]
#   coverage:
#     checks: 3
#     cited: 0
#     density: gate
#     basis: role
#     tested: true
#     entrypoint: none
#     guard: n/a
#     as_of: v2.4.2
package governance.oidc

import rego.v1

# ── OIDC Token Validation Policy ─────────────────────────────────────────────
#
# Validates JWT claims from Keycloak / Red Hat SSO before allowing access to
# AAC compliance operations via the MCP server or portal API.
#
# Input schema:
#   input.token.jwt          — the raw token (compact JWS), REQUIRED
#   input.token.jwks         — verification material, REQUIRED: a JWKS document (object or JSON text) or a PEM cert
#   input.token.issuer       — trusted issuer (e.g. "https://sso.example.com/realms/aac")
#   input.token.trusted_issuers — optional list of further trusted issuers
#   input.token.client_id    — expected audience (this client's id)
#   input.token.claims       — NOT read (since 2026-12-25). Every claim, roles included, is taken from the
#                              payload of the verified token, never from a claims object the caller supplies.
#   input.resource.type      — what is being accessed: "assessment" | "report" | "remediation"
#   input.resource.framework — framework key, e.g. "cis_rhel9", "nerc_cip"
#   input.resource.hostname  — target host
#
# OPA evaluation:
#   POST http://localhost:8181/v1/data/governance/oidc
#   { "input": { "token": { "jwt": "...", "jwks": {...}, "issuer": "...", "client_id": "..." }, "resource": {...} } }

# ── Role definitions ──────────────────────────────────────────────────────────

# Roles defined in Keycloak realm — assigned in realm_access.roles claim
viewer_roles := {"viewer", "analyst", "auditor", "admin"}
analyst_roles := {"analyst", "auditor", "admin"}
auditor_roles := {"auditor", "admin"}
admin_roles := {"admin"}

# ── Token verification ────────────────────────────────────────────────────────
# Decision 2026-12-25 (#5): roles and every other claim come only from the verified token. The signature, exp and
# nbf are checked by io.jwt.decode_verify against the supplied key material and the evaluation time; the audience
# is a constraint of the same call. A token without key material, a token that does not verify, or claims sent
# beside the token are never read as verified: with a validly signed viewer token, a forged
# claims.realm_access.roles = ["admin"] used to authorise an admin action.

jwks_text := input.token.jwks if is_string(input.token.jwks)

jwks_text := json.marshal(input.token.jwks) if is_object(input.token.jwks)

_verification := io.jwt.decode_verify(input.token.jwt, {
	"cert": jwks_text,
	"aud": input.token.client_id,
	"time": time.now_ns(),
}) if {
	is_string(input.token.jwt)
	input.token.jwt != ""
	is_string(input.token.client_id)
	input.token.client_id != ""
}

signature_ok if _verification[0] == true

# The verified payload; empty when the token does not verify, so no claim can be read from anything else.
claims := _verification[2] if signature_ok

else := {}

# ── Token validation ──────────────────────────────────────────────────────────

default token_valid := false

# A token is valid only when ALL of these hold (fail closed on any missing fact):
#   - the signature verifies against the supplied key material (and exp/nbf hold, checked by the same call)
#   - sub present and at least one role, both from the verified payload
#   - iss is one of the configured trusted issuers
#   - aud contains the expected client id
#   - exp is present and in the future; nbf, when present, is not in the future
token_valid if {
	signature_ok
	is_string(claims.sub)
	count(claims.sub) > 0
	count(user_roles) > 0
	issuer_trusted
	audience_ok
	not_expired
	not_before_ok
}

# Trusted issuers: input.token.issuer (single, the historical field) and/or
# input.token.trusted_issuers (list). An empty set trusts nothing.
trusted_issuers := {i | i := input.token.issuer; is_string(i); i != ""} | {i | some i in input.token.trusted_issuers; is_string(i); i != ""}

issuer_trusted if claims.iss in trusted_issuers

# Expected client: input.token.client_id. aud may be a string or a list.
audience_ok if {
	is_string(input.token.client_id)
	input.token.client_id != ""
	aud_values[input.token.client_id]
}

aud_values[a] if {
	is_string(claims.aud)
	a := claims.aud
}

aud_values[a] if {
	is_array(claims.aud)
	some a in claims.aud
}

# JWT numeric dates are seconds; time.now_ns() is nanoseconds.
not_expired if {
	is_number(claims.exp)
	claims.exp * 1000000000 > time.now_ns()
}

not_before_ok if {
	not has_nbf
}

not_before_ok if {
	is_number(claims.nbf)
	claims.nbf * 1000000000 <= time.now_ns()
}

has_nbf if "nbf" in object.keys(claims)

user_roles := {r | some r in claims.realm_access.roles; is_string(r)} if {
	is_array(claims.realm_access.roles)
} else := set()

# ── Access decisions ──────────────────────────────────────────────────────────

default allow := false

# Viewers can read compliance results and framework summaries
allow if {
	token_valid
	input.resource.type in {"results", "frameworks", "hosts", "trend"}
	count(user_roles & viewer_roles) > 0
}

# Analysts can additionally download reports and OSCAL exports
allow if {
	token_valid
	input.resource.type in {"report", "oscal"}
	count(user_roles & analyst_roles) > 0
}

# Auditors can access remediation tracking
allow if {
	token_valid
	input.resource.type == "remediation"
	count(user_roles & auditor_roles) > 0
}

# Admins can launch assessments (triggers AAP job templates)
allow if {
	token_valid
	input.resource.type == "assessment_launch"
	count(user_roles & admin_roles) > 0
}

# ── Framework-level restrictions ──────────────────────────────────────────────
# Certain frameworks require elevated roles regardless of resource type.
# OT and critical infrastructure frameworks (the packages of class `ot` in this library) require auditor+.

ot_frameworks := {
	"nerc_cip", "iec_62443", "ami_nist_ir7628", "ami_headend", "ami_device", "nist_800_82", "tsa_pipeline",
	"nrc_73_54", "maritime_33cfr101f",
}

# What every spelling and variant of those names holds once case, blanks and punctuation are gone: nerc_cip_ocp,
# "NERC CIP-007", "ISA/IEC 62443-3-3", "NIST SP 800-82", nist_800_82_r3, ami.
_ot_fragments := {"nerc", "62443", "7628", "80082", "tsapipeline", "7354", "33cfr101"}

_ot_prefixes := {"ami", "cip0"}

# An auditor may read every framework, also a record whose framework is not stated or cannot be read.
framework_access_allowed if count(user_roles & auditor_roles) > 0

# Everybody else reads a record that names its framework, when the name is readable and is not an OT one. A resource
# without `framework` (or with it under another key) is refused: nobody could tell that it is not an OT record.
framework_access_allowed if {
	_framework_readable
	name := _compact(input.resource.framework)
	every fragment in _ot_fragments {
		not contains(name, fragment)
	}
	every prefix in _ot_prefixes {
		not startswith(name, prefix)
	}
}

# One name in plain ASCII: a wildcard, a list, or a letter of another alphabet that looks like one of these is not read.
_framework_readable if {
	is_string(input.resource.framework)
	regex.match(`^[A-Za-z0-9][A-Za-z0-9 _./:()-]*$`, input.resource.framework)
	count({_compact(input.resource.framework)} & {"all", "any"}) == 0
}

_compact(name) := regex.replace(lower(name), `[^a-z0-9]`, "")

# Combined decision: allow only if base role + framework access both pass
default authorized := false

authorized if {
	allow
	framework_access_allowed
}

# ── Denial reasons ────────────────────────────────────────────────────────────

deny_reasons contains msg if {
	not token_valid
	msg := "Invalid or missing OIDC token"
}

deny_reasons contains msg if {
	token_valid
	not allow
	msg := sprintf(
		"Role insufficient for resource '%v'. User roles: %v",
		[input.resource.type, user_roles],
	)
}

deny_reasons contains msg if {
	token_valid
	allow
	not framework_access_allowed
	msg := sprintf(
		"Framework '%v' requires auditor role. User roles: %v",
		[object.get(input.resource, "framework", "<not stated>"), user_roles],
	)
}

# ── Summary report ────────────────────────────────────────────────────────────

default summary := {
	"authorized": false,
	"user": null,
	"roles": [],
	"resource": {},
	"deny_reasons": ["Invalid or missing OIDC token"],
}

summary := {
	"authorized": authorized,
	"user": object.get(claims, "preferred_username", claims.sub),
	"roles": user_roles,
	"resource": object.get(input, "resource", {}),
	"deny_reasons": deny_reasons,
} if {
	token_valid
}
