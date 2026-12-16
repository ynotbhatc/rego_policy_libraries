# METADATA
# title: "Online marketplace due diligence for products with digital elements — NON-CRA ADJUNCT MODULE"
# custom:
#   class: compliance
#   framework: cra
#   source: eu
#   domains: [eu, product-security]
#   coverage:
#     checks: 0
#     cited: 0
#     density: unrecognised
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: orchestrator
#     as_of: v2.7.0
package cra.online_marketplace

import rego.v1

# Online marketplace due diligence for products with digital elements —
# NON-CRA ADJUNCT MODULE.
#
# The final CRA (Regulation (EU) 2024/2847) defines NO economic-operator
# category for online marketplaces: recital 78 notes that providers of
# pure intermediation services do not qualify as any of the Regulation's
# operator types (the final Art. 22 is substantial modification). The
# checks below derive from the adjacent EU framework that DOES bind
# marketplaces — the Digital Services Act and the General Product
# Safety Regulation (GPSR Art. 22) — applied to listings of products
# with digital elements. They are useful marketplace due diligence for
# CRA-regulated products, not CRA obligations.

default compliant := false

# true when no good-practice finding is raised and the facts that decide whether the checks apply are stated;
# it is reported beside `compliant` and never feeds it
default good_practice_met := false

good_practice_met if {
	count(good_practice) == 0
	count(good_practice_applicability) == 0
}

# No check in this module has a provision in Regulation (EU) 2024/2847 behind it (owner decision 2026-12-16):
# every check is good practice, and every finding says so and names no article. The findings are reported in
# `good_practice` only. `violation` is empty and `compliant` is the regulation's verdict, which this module
# cannot fail: it holds no check of the regulation (`controls_evaluated` is 0). The module's own verdict on
# marketplace due diligence is `good_practice_met`, which is false on a gap and on missing or bad evidence.
# Earlier on 2026-12-16 the same findings were also in `violation`, so the module's report said
# "not compliant" on good-practice findings while cra.main reported the module as compliant.
violation := set()

# Threshold gate — applies only to providers of online marketplaces.
applies if {
	input.online_marketplace.is_marketplace_provider == true
	input.online_marketplace.products_offered.includes_products_with_digital_elements == true
}

# Applicability (conditional-applicability gate): the checks below apply only to marketplace
# providers offering products with digital elements. Decisions 2026-10-19: both flags must be
# declared. An explicit `false` is "not applicable"; an undeclared flag is "applicability
# not determined", reported in `good_practice_applicability`.
declared(name) if is_boolean(object.get(object.get(_root, "online_marketplace", {}), name, null))

declared_in_products(name) if is_boolean(object.get(object.get(object.get(_root, "online_marketplace", {}), "products_offered", {}), name, null))

good_practice_applicability contains "Good practice (not a requirement of the regulation): marketplace due diligence (DSA/GPSR-derived): applicability not determined — is_marketplace_provider not declared" if {
	not declared("is_marketplace_provider")
}

good_practice_applicability contains "Good practice (not a requirement of the regulation): marketplace due diligence (DSA/GPSR-derived): applicability not determined — products_offered.includes_products_with_digital_elements not declared" if {
	input.online_marketplace.is_marketplace_provider == true
	not declared_in_products("includes_products_with_digital_elements")
}

# Single point of contact for market surveillance authorities
good_practice contains msg if {
	applies
	note := _unmet(_root, ["online_marketplace", "single_point_of_contact", "designated_for_authorities"])
	text := "Good practice (not a requirement of the regulation): marketplace due diligence (DSA/GPSR-derived): Online marketplace has not designated a single point of contact for market surveillance authorities"
	msg := concat("", [text, note])
}

# Single point of contact also for end-users
good_practice contains msg if {
	applies
	note := _unmet(_root, ["online_marketplace", "single_point_of_contact", "designated_for_end_users"])
	text := "Good practice (not a requirement of the regulation): marketplace due diligence (DSA/GPSR-derived): Online marketplace has not designated a single point of contact for end users on cybersecurity matters"
	msg := concat("", [text, note])
}

# Cooperate with national authorities to ensure compliance
good_practice contains msg if {
	applies
	note := _unmet(_root, ["online_marketplace", "cooperation", "with_authorities_documented"])
	text := "Good practice (not a requirement of the regulation): marketplace due diligence (DSA/GPSR-derived): Marketplace's cooperation process with national authorities not documented"
	msg := concat("", [text, note])
}

# Act on authority orders to remove illegal listings
good_practice contains msg if {
	applies
	input.online_marketplace.authority_takedown_order_received == true
	is_number(input.online_marketplace.authority_takedown_order_hours_pending)
	input.online_marketplace.authority_takedown_order_hours_pending > 48
	note := _unmet(_root, ["online_marketplace", "authority_takedown_order_actioned"])
	text := sprintf("Good practice (not a requirement of the regulation): marketplace due diligence (DSA/GPSR-derived): Marketplace has not actioned an authority takedown order within 48h (current: %dh pending)", [input.online_marketplace.authority_takedown_order_hours_pending])
	msg := concat("", [text, note])
}

good_practice contains "Good practice (not a requirement of the regulation): marketplace due diligence (DSA/GPSR-derived): evidence missing — a takedown order was received but authority_takedown_order_hours_pending was not declared" if {
	applies
	input.online_marketplace.authority_takedown_order_received == true
	not is_number(object.get(input.online_marketplace, "authority_takedown_order_hours_pending", null))
}

# Trader identification (CRA-relevant info: traceability of the seller)
good_practice contains msg if {
	applies
	note := _unmet(_root, ["online_marketplace", "trader_due_diligence", "identity_verified"])
	text := "Good practice (not a requirement of the regulation): marketplace due diligence (DSA/GPSR-derived): Marketplace has not verified the identity of traders offering products with digital elements"
	msg := concat("", [text, note])
}

good_practice contains msg if {
	applies
	note := _unmet(_root, ["online_marketplace", "trader_due_diligence", "cra_compliance_attested"])
	text := "Good practice (not a requirement of the regulation): marketplace due diligence (DSA/GPSR-derived): Marketplace has not obtained trader attestation of CRA compliance before listing"
	msg := concat("", [text, note])
}

# Random sampling / checks
good_practice contains msg if {
	applies
	note := _unmet(_root, ["online_marketplace", "random_checks", "performed"])
	text := "Good practice (not a requirement of the regulation): marketplace due diligence (DSA/GPSR-derived): Marketplace has not implemented random checks for CRA non-compliance among offered products"
	msg := concat("", [text, note])
}

good_practice contains msg if {
	applies
	input.online_marketplace.random_checks.performed == true
	is_number(input.online_marketplace.random_checks.sample_size_pct)
	input.online_marketplace.random_checks.sample_size_pct < 1.0
	msg := sprintf("Good practice (not a requirement of the regulation): marketplace due diligence (DSA/GPSR-derived): Marketplace random-check sample size (%v%%) is below a defensible threshold (1%% min)", [input.online_marketplace.random_checks.sample_size_pct])
}

good_practice contains "Good practice (not a requirement of the regulation): marketplace due diligence (DSA/GPSR-derived): evidence missing — random_checks.performed is true but sample_size_pct was not declared" if {
	applies
	input.online_marketplace.random_checks.performed == true
	not is_number(object.get(input.online_marketplace.random_checks, "sample_size_pct", null))
}

# Where compliance issue identified, manufacturer notified + listing handled
good_practice contains msg if {
	applies
	input.online_marketplace.non_compliant_listing_identified == true
	note := _unmet(_root, ["online_marketplace", "manufacturer_notified"])
	text := "Good practice (not a requirement of the regulation): marketplace due diligence (DSA/GPSR-derived): marketplace identified non-compliant listing but did not notify the manufacturer/seller"
	msg := concat("", [text, note])
}

good_practice contains msg if {
	applies
	input.online_marketplace.non_compliant_listing_identified == true
	lower(input.online_marketplace.severity) in {"high", "critical"}
	note := _unmet(_root, ["online_marketplace", "listing_removed"])
	text := "Good practice (not a requirement of the regulation): marketplace due diligence (DSA/GPSR-derived): marketplace has not removed a high-severity non-compliant listing"
	msg := concat("", [text, note])
}

good_practice contains "Good practice (not a requirement of the regulation): marketplace due diligence (DSA/GPSR-derived): evidence missing — a non-compliant listing was identified but its severity was not declared" if {
	applies
	input.online_marketplace.non_compliant_listing_identified == true
	not is_string(object.get(input.online_marketplace, "severity", null))
}

# End-user information on identified non-compliance affecting them
good_practice contains msg if {
	applies
	input.online_marketplace.non_compliant_listing_identified == true
	input.online_marketplace.buyers_affected == true
	note := _unmet(_root, ["online_marketplace", "affected_buyers_notified"])
	text := "Good practice (not a requirement of the regulation): marketplace due diligence (DSA/GPSR-derived): marketplace has not notified buyers affected by a previously-sold non-compliant product"
	msg := concat("", [text, note])
}

# Marketplace must publish a CRA-specific reporting channel
good_practice contains msg if {
	applies
	note := _unmet(_root, ["online_marketplace", "reporting_channel", "exists_for_consumers"])
	text := "Good practice (not a requirement of the regulation): marketplace due diligence (DSA/GPSR-derived): marketplace has no published channel for consumers to report suspected CRA non-compliance"
	msg := concat("", [text, note])
}

# Internal process documentation
good_practice contains msg if {
	applies
	note := _unmet(_root, ["online_marketplace", "process_documentation", "cra_process_documented"])
	text := "Good practice (not a requirement of the regulation): marketplace due diligence (DSA/GPSR-derived): marketplace has not documented its CRA-compliance process for traders + products"
	msg := concat("", [text, note])
}

# ── Facts that switch an obligation on or off ───────────────────────────
# Each must be stated as true or false wherever its own condition holds. A missing, null or
# non-boolean value is an evidence problem and is reported; it is never read as "does not apply".
_conditions contains ["Good practice (not a requirement of the regulation)", ["online_marketplace", "authority_takedown_order_received"]] if applies

_conditions contains ["Good practice (not a requirement of the regulation)", ["online_marketplace", "non_compliant_listing_identified"]] if applies

_conditions contains ["Good practice (not a requirement of the regulation)", ["online_marketplace", "buyers_affected"]] if {
	applies
	input.online_marketplace.non_compliant_listing_identified == true
}

# Such a note is not a check: it says that a good-practice check could not be decided.
good_practice_applicability contains msg if {
	some [cite, path] in _conditions
	msg := sprintf("%s: applicability not determined — %s", [cite, _problem(_root, path)])
}

compliant if count(violation) == 0

# controls_evaluated counts checks of the regulation: this module has none ("basis": "good_practice"). Its 13
# checks are counted in good_practice_evaluated and in cra.main's good_practice_total.
compliance_report := {
	"family": "Marketplace due diligence (non-CRA adjunct)",
	"name": "Online marketplace obligations",
	"basis": "good_practice",
	"controls_evaluated": 0,
	"violations": violation,
	"violation_count": count(violation),
	"good_practice_evaluated": 13,
	"good_practice": good_practice,
	"good_practice_count": count(good_practice),
	"good_practice_applicability": good_practice_applicability,
	"good_practice_met": good_practice_met,
	"compliant": compliant,
}

# ── Evidence helpers ─────────────────────────────────────────────────────────
# Evidence rule: only the boolean true passes a yes/no fact. _unmet is defined when the fact is not the
# boolean true; its value is appended to the finding and names the evidence problem (missing, null, or a
# value that is not a boolean, such as the strings "true" and "false"). A collected false adds nothing.
# _problem names the same evidence problem for a fact that switches an obligation on or off: such a fact
# must be stated as true or false and is never inferred from a missing field.
# The input document itself may be absent or not an object: every fact then reads as not collected.
default _root := {}

_root := input if is_object(input)

_fact(root, path) := value if {
	is_object(root)
	value := object.get(root, path, null)
} else := null

_problem(root, path) := sprintf("evidence missing: %s not collected", [concat(".", path)]) if _fact(root, path) == null

_problem(root, path) := sprintf("evidence invalid: %s is not a boolean (got %s)", [concat(".", path), type_name(_fact(root, path))]) if {
	_fact(root, path) != null
	not is_boolean(_fact(root, path))
}

_unmet(root, path) := "" if _fact(root, path) == false

_unmet(root, path) := concat("", [" — ", _problem(root, path)]) if not is_boolean(_fact(root, path))
