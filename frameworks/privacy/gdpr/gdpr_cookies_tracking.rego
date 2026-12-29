# METADATA
# title: "Defaults so report/details never collapse to {} on empty input"
# custom:
#   class: compliance
#   framework: gdpr
#   source: eu
#   domains: [privacy, eu]
#   coverage:
#     checks: 23
#     cited: 11
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package gdpr.cookies_tracking

import rego.v1

# Defaults so report/details never collapse to {} on empty input
default cookie_consent_mechanism := false

default consent_quality := false

default strictly_necessary_exempt := false

default cookie_inventory := false

default cookie_categories_compliant := false

default cookie_notice := false

default local_storage_compliant := false

default fingerprinting_controlled := false

default tracking_pixels_compliant := false

default cmp_implementation := false

default consent_records := false

default email_marketing_consent := false

default automated_decision_making := false

default behavioural_advertising := false

default childrens_data := false

# GDPR + ePrivacy Directive (2002/58/EC as amended by 2009/136/EC)
# Controls for cookie consent, tracking technologies, and digital marketing
#
# Note: ePrivacy Regulation (pending) will replace the Directive when enacted.
# This policy covers current obligations under ePrivacy Directive + GDPR Art 6.

# =============================================================================
# CONDITIONAL OBLIGATIONS — APPLICABILITY
# =============================================================================
# Five obligations in this module apply only on a condition: device fingerprinting, tracking pixels and
# behavioural advertising are in use (ePrivacy Art. 5(3), GDPR Art. 6/7), solely automated decisions with
# legal or similarly significant effect are taken (GDPR Art. 22), and information society services are
# offered directly to a child (GDPR Art. 8).
# Whether the condition holds is a fact the collector states as a boolean. Only the boolean false is an
# exemption and only the boolean true selects the evidence branch. A fact that is absent, null or not a
# boolean (the string "false", 0, an empty object) is missing evidence: the gate fails and the fact is
# listed under evidence_missing. Nothing is read as "not applicable" because it was not collected.

_conditional := {
	"fingerprinting_controlled": {
		"article": "ePrivacy Art. 5(3)",
		"field": "input.cookies.fingerprinting.used",
		"question": "state whether device fingerprinting is used",
	},
	"tracking_pixels_compliant": {
		"article": "ePrivacy Art. 5(3)",
		"field": "input.cookies.tracking_pixels.used",
		"question": "state whether tracking pixels or web beacons are used",
	},
	"automated_decision_making": {
		"article": "Art. 22",
		"field": "input.profiling.solely_automated_with_legal_effect.used",
		"question": "state whether decisions based solely on automated processing with legal or similarly significant effect are taken",
	},
	"behavioural_advertising": {
		"article": "Art. 6-7",
		"field": "input.marketing.behavioural_advertising.used",
		"question": "state whether behavioural advertising is used",
	},
	"childrens_data": {
		"article": "Art. 8",
		"field": "input.gdpr.childrens_data.services_directed_at_children",
		"question": "state whether information society services are offered directly to a child",
	},
}

# The stated condition, read once per gate. One rule per gate, so a gate whose fact cannot be read (no
# input at all, a null or non-object section) is undefined on its own and falls to evidence_missing.
_stated["fingerprinting_controlled"] := object.get(input, ["cookies", "fingerprinting", "used"], null)

_stated["tracking_pixels_compliant"] := object.get(input, ["cookies", "tracking_pixels", "used"], null)

_stated["automated_decision_making"] := object.get(input, ["profiling", "solely_automated_with_legal_effect", "used"], null)

_stated["behavioural_advertising"] := object.get(input, ["marketing", "behavioural_advertising", "used"], null)

_stated["childrens_data"] := object.get(input, ["gdpr", "childrens_data", "services_directed_at_children"], null)

# applicable | not_applicable | evidence_missing, per gate
applicability[name] := _applicability(name) if some name, _ in _conditional

_applicability(name) := "applicable" if {
	_stated[name] == true
} else := "not_applicable" if {
	_stated[name] == false
} else := "evidence_missing"

_fact_text(name) := sprintf("got %v", [json.marshal(_stated[name])]) if {
	_stated[name] != null
} else := "not collected"

evidence_missing := array.concat(_gate_evidence_missing, _op_block_findings)

_gate_evidence_missing := [finding |
	some name in sort(object.keys(_conditional))
	applicability[name] == "evidence_missing"
	gate := _conditional[name]
	finding := {
		"control": name,
		"article": gate.article,
		"status": "evidence_missing",
		"path": gate.field,
		"title": sprintf(
			"GDPR %v (%v): evidence missing — %v must be true or false (%v); %v",
			[gate.article, name, gate.field, _fact_text(name), gate.question],
		),
	}
]

# =============================================================================
# COOKIE CONSENT (ePrivacy Art. 5(3) + GDPR Art. 7)
# =============================================================================

# Cookie banner / consent mechanism
cookie_consent_mechanism if {
	input.cookies.consent.mechanism.implemented == true
	input.cookies.consent.mechanism.prior_to_placement == true
	input.cookies.consent.mechanism.clearly_displayed == true
	input.cookies.consent.mechanism.cookie_wall.not_used == true # Pre-ticking / no cookie walls
	input.cookies.consent.mechanism.decline_as_easy_as_accept == true
}

# Consent quality requirements
consent_quality if {
	input.cookies.consent.freely_given == true
	input.cookies.consent.specific == true
	input.cookies.consent.informed == true
	input.cookies.consent.unambiguous_affirmative_act == true
	input.cookies.consent.granular.per_purpose_or_per_cookie == true
	input.cookies.consent.records_maintained == true
	input.cookies.consent.withdrawal.easy == true
	input.cookies.consent.withdrawal.effects_honored == true
}

# Strictly necessary cookies — exempt from consent
strictly_necessary_exempt if {
	input.cookies.strictly_necessary.identified == true
	input.cookies.strictly_necessary.documented == true
	input.cookies.strictly_necessary.only_essential_functionality == true
	input.cookies.strictly_necessary.not_used_for_tracking == true
}

# =============================================================================
# COOKIE CATEGORIES AND CLASSIFICATION
# =============================================================================

cookie_inventory if {
	input.cookies.inventory.maintained == true
	input.cookies.inventory.all_cookies.listed == true
	input.cookies.inventory.categories.classified == true
	input.cookies.inventory.third_party_cookies.identified == true
	input.cookies.inventory.retention_period.documented == true
	input.cookies.inventory.regularly_reviewed == true
}

# Cookie categories properly handled
cookie_categories_compliant if {
	# Necessary: no consent required
	input.cookies.categories.necessary.no_consent_required == true

	# Preferences/functional: consent required
	input.cookies.categories.preferences.consent_required == true

	# Statistics/analytics: consent required (unless anonymised to browser level)
	input.cookies.categories.statistics.consent_required == true

	# Marketing: consent required
	input.cookies.categories.marketing.consent_required == true
}

# =============================================================================
# COOKIE NOTICE / PRIVACY NOTICE
# =============================================================================

cookie_notice if {
	input.cookies.notice.available == true
	input.cookies.notice.plain_language == true
	input.cookies.notice.purpose_of_each_cookie.explained == true
	input.cookies.notice.duration_of_each_cookie.explained == true
	input.cookies.notice.third_parties.identified == true
	input.cookies.notice.how_to_withdraw_consent.explained == true
	input.cookies.notice.link_from_banner == true
}

# =============================================================================
# TRACKING TECHNOLOGIES BEYOND COOKIES
# =============================================================================

# Local storage / session storage
local_storage_compliant if {
	input.cookies.local_storage.classified == true
	input.cookies.local_storage.consent_required_where_non_essential == true
	input.cookies.local_storage.retention.managed == true
}

# Fingerprinting
fingerprinting_controlled if {
	applicability.fingerprinting_controlled == "not_applicable"
} else if {
	applicability.fingerprinting_controlled == "applicable"
	input.cookies.fingerprinting.consent.obtained == true
	input.cookies.fingerprinting.purpose.documented == true
	input.cookies.fingerprinting.privacy_notice.disclosed == true
}

# Tracking pixels / web beacons
tracking_pixels_compliant if {
	applicability.tracking_pixels_compliant == "not_applicable"
} else if {
	applicability.tracking_pixels_compliant == "applicable"
	input.cookies.tracking_pixels.consent.obtained == true
	input.cookies.tracking_pixels.third_parties.disclosed == true
}

# =============================================================================
# CONSENT MANAGEMENT PLATFORM (CMP)
# =============================================================================

cmp_implementation if {
	input.cookies.cmp.implemented == true
	input.cookies.cmp.iab_tcf_or_equivalent.compliant == true
	input.cookies.cmp.consent_string.stored_and_passed == true
	input.cookies.cmp.vendor_list.current == true
	input.cookies.cmp.consent_expiry.configured == true
	input.cookies.cmp.re_consent.triggered_on_material_change == true
}

# Consent record keeping
# How long consent records are kept is not stated by the GDPR or the ePrivacy Directive: Art. 7(1) requires
# that "the controller shall be able to demonstrate that the data subject has consented", with no period
# (http://publications.europa.eu/resource/celex/32016R0679). The minimum is therefore the organization's:
# input.cookies.org_defined.consent_record_retention_months, a number above zero. When it is absent the
# library default of 24 months applies (the number compared before 2026-12-16; not a figure from the GDPR).
# A value that is supplied but is not a number above zero does not pass (threshold review 2026-12-04).
_consent_retention_default_months := 24

# read through a document that is always an object: object.get on an input that is absent, null or a list is
# undefined, and the report was undefined with it (found by the bad-input harness, 2026-12-16)
default _op_document := {}

_op_document := input if is_object(input)

_consent_retention_supplied := object.get(_op_document, ["cookies", "org_defined", "consent_record_retention_months"], null)

_consent_retention_months := _consent_retention_default_months if _consent_retention_supplied == null

_consent_retention_months := _consent_retention_supplied if {
	is_number(_consent_retention_supplied)
	_consent_retention_supplied > 0
}

default _consent_retention_applied := null

_consent_retention_applied := _consent_retention_months

_consent_retention_basis := "library default, not a figure from the GDPR or the ePrivacy Directive; set input.cookies.org_defined.consent_record_retention_months" if _consent_retention_supplied == null

_consent_retention_basis := "organization-defined, input.cookies.org_defined.consent_record_retention_months" if {
	_consent_retention_supplied != null
	_consent_retention_months
}

_consent_retention_basis := "not usable: input.cookies.org_defined.consent_record_retention_months must be a number above zero" if {
	_consent_retention_supplied != null
	not _consent_retention_months
}

consent_records if {
	input.cookies.consent.records.timestamp.stored == true
	input.cookies.consent.records.user_id_or_session.stored == true
	input.cookies.consent.records.choices_stored == true
	input.cookies.consent.records.cmp_version.stored == true
	is_number(input.cookies.consent.records.retention_months)
	input.cookies.consent.records.retention_months >= _consent_retention_months
}

# =============================================================================
# DIRECT MARKETING AND PROFILING
# =============================================================================

# Email marketing consent
# unsubscribe.honored_within_10_days: the ten days in the fact name are a library practice (the figure comes
# from US CAN-SPAM). The GDPR states no number of days: Art. 21(3) says "Where the data subject objects to
# processing for direct marketing purposes, the personal data shall no longer be processed for such
# purposes." The fact keeps its name; it attests that opt-outs are honoured within the organization's period.
email_marketing_consent if {
	input.marketing.email.opt_in.required == true
	input.marketing.email.double_opt_in.implemented == true
	input.marketing.email.unsubscribe.in_every_email == true
	input.marketing.email.unsubscribe.honored_within_10_days == true
	input.marketing.email.existing_customers.soft_opt_in_if_similar_products == true
	input.marketing.email.records.maintained == true
}

# Profiling and automated decision-making (GDPR Art. 22)
automated_decision_making if {
	applicability.automated_decision_making == "not_applicable"
} else if {
	applicability.automated_decision_making == "applicable"
	input.profiling.lawful_basis.one_of_three_bases == true
	input.profiling.data_subjects.informed == true
	input.profiling.data_subjects.right_to_human_review == true
	input.profiling.data_subjects.right_to_contest == true
	input.profiling.special_category_data.not_used_without_explicit_consent == true
}

# Behavioural advertising
behavioural_advertising if {
	applicability.behavioural_advertising == "not_applicable"
} else if {
	applicability.behavioural_advertising == "applicable"
	input.marketing.behavioural_advertising.consent.obtained == true
	input.marketing.behavioural_advertising.profiling.disclosed == true
	input.marketing.behavioural_advertising.opt_out.easy == true
	input.marketing.behavioural_advertising.sensitive_categories.not_targeted == true
}

# =============================================================================
# CHILDREN'S DATA (GDPR Art. 8 + COPPA equivalent considerations)
# =============================================================================

childrens_data if {
	applicability.childrens_data == "not_applicable"
} else if {
	applicability.childrens_data == "applicable"
	input.gdpr.childrens_data.age_verification.implemented == true
	input.gdpr.childrens_data.parental_consent.required_under_16 == true
	input.gdpr.childrens_data.parental_consent.verification == true
	input.gdpr.childrens_data.privacy_notice.child_friendly == true
	input.gdpr.childrens_data.behavioural_advertising.not_to_children == true
	input.gdpr.childrens_data.profiling.not_to_children == true
}

# =============================================================================
# OVERALL COMPLIANCE
# =============================================================================

default compliant := false

compliant if {
	# a malformed input.cookies.org_defined block is a finding (see _op_block_findings)
	not _op_block_not_object
	cookie_consent_mechanism
	consent_quality
	strictly_necessary_exempt
	cookie_inventory
	cookie_categories_compliant
	cookie_notice
	cmp_implementation
	consent_records
	email_marketing_consent
	local_storage_compliant

	# decisions 2026-10-19: N/A branches pass only on an explicit `used == false` flag
	fingerprinting_controlled
	tracking_pixels_compliant
	automated_decision_making
	behavioural_advertising
	childrens_data
}

# ── Organization parameters in the report (review 2026-12-16) ────────────────────────────────
# A parameter block that is present must be an object: a string or an array used to be ignored without a word.
# Every parameter this module applies is listed in the report (organization_parameters) with the value applied,
# this library's default and where the value came from. Each value looser than the default (a larger "max"
# limit, a smaller "min" limit) gets a notice, also listed in parameter_notices. A notice is information: it
# does not change which values pass.
_op_path := "input.cookies.org_defined"

_op_spec := {
	"consent_record_retention_months": {"default": 24, "limit": "min"},
}

_op_block_not_object := type_name(block) if {
	block := object.get(input, ["cookies", "org_defined"], {})
	not is_object(block)
}

_op_raw(name) := object.get(_op_document, ["cookies", "org_defined", name], null)

default _op_applied(_) := null

_op_applied("consent_record_retention_months") := _consent_retention_months

_op_source(name) := "organization" if {
	_op_raw(name) != null
	_op_applied(name) == _op_raw(name)
} else := "not usable" if {
	_op_raw(name) != null
	_op_applied(name) == null
} else := "library default" if {
	_op_applied(name) != null
} else := "not supplied"

_op_looser(name) if {
	_op_source(name) == "organization"
	is_number(_op_spec[name].default)
	_op_spec[name].limit == "max"
	_op_applied(name) > _op_spec[name].default
}

_op_looser(name) if {
	_op_source(name) == "organization"
	is_number(_op_spec[name].default)
	_op_spec[name].limit == "min"
	_op_applied(name) < _op_spec[name].default
}

_op_notice(name) := sprintf("%s.%s is %v, looser than this library's default of %v; the organization set it", [_op_path, name, _op_applied(name), _op_spec[name].default])

_op_notice_part(name) := {"looser_than_default": true, "notice": _op_notice(name)} if {
	_op_looser(name)
} else := {"looser_than_default": false}

organization_parameters := [object.union(
	{
		"name": name,
		"path": sprintf("%s.%s", [_op_path, name]),
		"value": _op_applied(name),
		"library_default": _op_spec[name].default,
		"source": _op_source(name),
		"limit": _op_spec[name].limit,
	},
	_op_notice_part(name),
) |
	some name in sort(object.keys(_op_spec))
]

parameter_notices := [_op_notice(name) |
	some name in sort(object.keys(_op_spec))
	_op_looser(name)
]

_op_block_findings := [finding |
	t := _op_block_not_object
	finding := {
		"control": "organization_parameters",
		"article": "Art. 7(1)",
		"status": "evidence_invalid",
		"path": "input.cookies.org_defined",
		"title": sprintf("GDPR Art. 7(1) (organization_parameters): evidence invalid, input.cookies.org_defined is not an object (got %s); this library's defaults apply", [t]),
	}
]

# =============================================================================
# VIOLATIONS
# =============================================================================
# One entry per check behind `compliant` that is not met. No check is added here: the names are the rules above.
# (A list built by comprehension, and one rule per check in _met: neither is a new control to the counter.)

_articles := {
	"cookie_consent_mechanism": "ePrivacy Art. 5(3)",
	"consent_quality": "Art. 7",
	"strictly_necessary_exempt": "ePrivacy Art. 5(3)",
	"cookie_inventory": "ePrivacy Art. 5(3)",
	"cookie_categories_compliant": "ePrivacy Art. 5(3)",
	"cookie_notice": "ePrivacy Art. 5(3)",
	"local_storage_compliant": "ePrivacy Art. 5(3)",
	"fingerprinting_controlled": "ePrivacy Art. 5(3)",
	"tracking_pixels_compliant": "ePrivacy Art. 5(3)",
	"cmp_implementation": "Art. 7",
	"consent_records": "Art. 7(1)",
	"email_marketing_consent": "ePrivacy Art. 13",
	"automated_decision_making": "Art. 22",
	"behavioural_advertising": "Art. 6-7",
	"childrens_data": "Art. 8",
	"organization_parameters": "Art. 7(1)",
}

_met["cookie_consent_mechanism"] := cookie_consent_mechanism

_met["consent_quality"] := consent_quality

_met["strictly_necessary_exempt"] := strictly_necessary_exempt

_met["cookie_inventory"] := cookie_inventory

_met["cookie_categories_compliant"] := cookie_categories_compliant

_met["cookie_notice"] := cookie_notice

_met["local_storage_compliant"] := local_storage_compliant

_met["fingerprinting_controlled"] := fingerprinting_controlled

_met["tracking_pixels_compliant"] := tracking_pixels_compliant

_met["cmp_implementation"] := cmp_implementation

_met["consent_records"] := consent_records

_met["email_marketing_consent"] := email_marketing_consent

_met["automated_decision_making"] := automated_decision_making

_met["behavioural_advertising"] := behavioural_advertising

_met["childrens_data"] := childrens_data

_met["organization_parameters"] if not _op_block_not_object

# a check with a finding under evidence_missing takes that finding's article and title, so the two agree
_missing := {finding.control: finding | some finding in evidence_missing}

violations := [violation |
	some name in sort(object.keys(_articles))
	not _met[name]
	violation := {
		"control": name,
		"article": object.get(_missing, [name, "article"], _articles[name]),
		"title": object.get(_missing, [name, "title"], sprintf("GDPR %v (%v): requirement not met", [_articles[name], name])),
	}
]

report := {
	"organization_parameters": organization_parameters,
	"parameter_notices": parameter_notices,
	"standard": "GDPR Art. 6/7 + ePrivacy Directive — Cookies and Tracking",
	"compliant": compliant,
	"violations": violations,
	"cookie_consent": {
		"mechanism": cookie_consent_mechanism,
		"quality": consent_quality,
		"strictly_necessary_exempt": strictly_necessary_exempt,
	},
	"cookie_governance": {
		"inventory": cookie_inventory,
		"categories": cookie_categories_compliant,
		"notice": cookie_notice,
	},
	"tracking_technologies": {
		"local_storage": local_storage_compliant,
		"fingerprinting": fingerprinting_controlled,
		"tracking_pixels": tracking_pixels_compliant,
	},
	"consent_management": {
		"cmp_implementation": cmp_implementation,
		"consent_records": consent_records,
	},
	"marketing_and_profiling": {
		"email_marketing": email_marketing_consent,
		"automated_decisions": automated_decision_making,
		"behavioural_advertising": behavioural_advertising,
	},
	"childrens_data": childrens_data,
	"applicability": applicability,
	"evidence_missing": evidence_missing,
	"organization_defined": {
		"consent_record_retention_months": {"applied": _consent_retention_applied, "basis": _consent_retention_basis},
		"unsubscribe_honored_within_10_days": "library practice; the GDPR and the ePrivacy Directive state no number of days",
	},
}

# Library entrypoint name; `report` stays for existing callers.
compliance_report := report
