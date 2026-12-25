# METADATA
# title: "Ccpa Sensitive Data"
# custom:
#   class: compliance
#   framework: ccpa
#   source: us-state
#   domains: [privacy, us-state]
#   coverage:
#     checks: 7
#     cited: 6
#     density: section
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package ccpa.sensitive_data

import rego.v1

# Sensitive personal information (SPI) is defined in Civil Code §1798.140(ae); the definition imposes no duty of
# its own. The duties a business has for SPI are (statute text: https://cppa.ca.gov/regulations/pdf/cppa_act.pdf):
#   §1798.100(a)(2)  the notice at collection lists the categories of SPI collected and the purposes of their use
#   §1798.121(a)     the consumer may direct the business to limit its use of SPI to the purposes in §1798.121(a)
#                    and 11 CCR §7027(m); §1798.121(d): SPI collected or processed without the purpose of inferring
#                    characteristics about a consumer is not subject to the right
#   §1798.135(a)(2)  a "Limit the Use of My Sensitive Personal Information" link (or the alternative opt-out link
#                    of §1798.135(a)(3)), unless the business uses SPI only for the permitted purposes
#   11 CCR §7027     the business honours requests to limit
# A risk assessment for processing SPI (11 CCR §7150(b)(2)) is checked in ccpa_risk_assessments.rego.
#
# Library practices (validation 2026-12-25): the per-category safeguards this module checked before (encryption
# of government ids, no plaintext credentials, a DPIA for racial or ethnic data, minimisation of religious or union
# data, HIPAA-aligned controls, genetic-data access controls, biometric consent and retention) are not duties of the
# CCPA. They are reported in `library_practices` and take no part in `compliant`. The precise-geolocation radius
# is 1,850 feet (§1798.140(w)), about 564 m; the earlier text said 1,852 m.
#
# Input: ccpa.sensitive_data.collected (boolean) switches the duties on; false makes the module not applicable.
# ccpa.sensitive_data.use_limited_to_permitted_purposes (boolean, when collected): true takes the right to limit
# and its link away (§1798.121(a), 11 CCR §7027(m)).

_spi_collected := _fact(_root, ["ccpa", "sensitive_data", "collected"])

violations contains msg if {
	not is_boolean(_spi_collected)
	msg := sprintf("CPRA §1798.121: applicability not determined — %s", [_problem(_root, ["ccpa", "sensitive_data", "collected"])])
}

violations contains msg if {
	_spi_collected == true
	note := _unmet(_root, ["ccpa", "sensitive_data", "notice_at_collection", "spi_categories_and_purposes_listed"])
	text := "CPRA §1798.100(a)(2): notice at collection does not list the categories of sensitive personal information collected and the purposes of their use"
	msg := concat("", [text, note])
}

_permitted_only := _fact(_root, ["ccpa", "sensitive_data", "use_limited_to_permitted_purposes"])

violations contains msg if {
	_spi_collected == true
	not is_boolean(_permitted_only)
	msg := sprintf("CPRA §1798.121(a): applicability not determined — %s", [_problem(_root, ["ccpa", "sensitive_data", "use_limited_to_permitted_purposes"])])
}

violations contains msg if {
	_spi_collected == true
	_permitted_only == false
	note := _unmet(_root, ["ccpa", "sensitive_data", "right_to_limit", "link_or_alternative_provided"])
	text := "CPRA §1798.135(a)(2): no \"Limit the Use of My Sensitive Personal Information\" link or alternative opt-out link, while sensitive personal information is used beyond the permitted purposes"
	msg := concat("", [text, note])
}

violations contains msg if {
	_spi_collected == true
	_permitted_only == false
	note := _unmet(_root, ["ccpa", "sensitive_data", "right_to_limit", "requests_honored"])
	text := "CPRA §1798.121(a) / 11 CCR §7027: requests to limit the use of sensitive personal information are not honoured"
	msg := concat("", [text, note])
}

# Library practices: reported, not scored (see the header).
_library_practice_facts := [
	[["ccpa", "sensitive_data", "government_ids", "access_limited_and_encrypted"], "SSN and government id data access-limited and encrypted"],
	[["ccpa", "sensitive_data", "account_credentials", "not_stored_in_plaintext"], "account credentials not stored in plaintext"],
	[["ccpa", "sensitive_data", "precise_geolocation", "explicit_purpose_limitation"], "precise geolocation (within 1,850 feet, §1798.140(w)) collected only for a stated purpose"],
	[["ccpa", "sensitive_data", "racial_ethnic_origin", "dpias_conducted"], "impact assessment for racial or ethnic origin data"],
	[["ccpa", "sensitive_data", "religious_beliefs", "collection_minimized"], "collection of religious or philosophical beliefs minimised"],
	[["ccpa", "sensitive_data", "union_membership", "collection_minimized"], "collection of union membership minimised"],
	[["ccpa", "sensitive_data", "mail_email_text", "not_accessed_except_for_delivery"], "mail, e-mail and text content not accessed except for delivery"],
	[["ccpa", "sensitive_data", "genetic_data", "access_controls_implemented"], "access controls for genetic data"],
	[["ccpa", "sensitive_data", "genetic_data", "not_sold"], "genetic data not sold or shared"],
	[["ccpa", "sensitive_data", "biometric_data", "consent_obtained"], "consent for biometric data"],
	[["ccpa", "sensitive_data", "biometric_data", "retention_limited"], "biometric data retention limited to the stated purpose"],
	[["ccpa", "sensitive_data", "health_information", "hipaa_aligned_controls"], "HIPAA-aligned controls for health information"],
	[["ccpa", "sensitive_data", "sex_life_orientation", "not_collected_unless_necessary"], "sex life or sexual orientation data collected only when necessary"],
]

library_practices contains msg if {
	some [path, what] in _library_practice_facts
	_fact(_root, path) != true
	msg := sprintf("Library practice (not a CCPA duty): %s — %s", [what, concat(".", path)])
}

violations contains msg if {
	note := _unmet(_root, ["ccpa", "sensitive_data", "automated_decisions", "opt_out_available"])
	text := "CPRA §1798.185(a)(21): Consumers cannot opt out of automated decisions affecting them significantly"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["ccpa", "sensitive_data", "automated_decisions", "logic_explanation_available"])
	text := "CPRA §1798.185(a)(21): Explanation of automated decision-making logic not available upon request"
	msg := concat("", [text, note])
}

default compliant := false

compliant if {
	count(violations) == 0
}

compliance_report := {
	"standard": "CCPA/CPRA",
	"domain": "Sensitive Personal Information (§1798.100(a)(2), §1798.121, §1798.135(a)(2), 11 CCR §7027; §1798.185(a)(21))",
	"compliant": compliant,
	"violation_count": count(violations),
	"violations": violations,
	"library_practices": library_practices,
	"library_practice_count": count(library_practices),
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
