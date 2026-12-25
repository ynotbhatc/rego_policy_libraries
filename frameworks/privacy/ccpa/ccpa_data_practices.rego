# METADATA
# title: "Ccpa Data Practices"
# custom:
#   class: compliance
#   framework: ccpa
#   source: us-state
#   domains: [privacy, us-state]
#   coverage:
#     checks: 12
#     cited: 5
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package ccpa.data_practices

import rego.v1

violations contains msg if {
	note := _unmet(_root, ["ccpa", "data_practices", "data_minimization", "collected_only_for_disclosed_purposes"])
	text := "CPRA §1798.100(a)(3): Personal information collected for purposes not disclosed to consumer"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["ccpa", "data_practices", "data_minimization", "collection_limited_to_necessary"])
	text := "CPRA §1798.100(a)(3): Personal information collection not limited to what is reasonably necessary"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["ccpa", "data_practices", "data_minimization", "not_used_incompatibly"])
	text := "CPRA §1798.100(a)(3): Personal information used in manner incompatible with disclosed purpose"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["ccpa", "data_practices", "purpose_limitation", "not_used_beyond_disclosed_purposes"])
	text := "CPRA §1798.100(a)(3): Personal information used for purposes materially different from those disclosed"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["ccpa", "data_practices", "purpose_limitation", "not_sold_beyond_disclosed_categories"])
	text := "CPRA §1798.100(a)(3): Personal information sold or shared beyond disclosed categories"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["ccpa", "data_practices", "retention_limitation", "schedule_established_and_documented"])
	text := "CPRA §1798.100(a)(3): Retention schedule for personal information not established or not documented"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["ccpa", "data_practices", "retention_limitation", "not_retained_longer_than_necessary"])
	text := "CPRA §1798.100(a)(3): Personal information retained longer than necessary for disclosed purpose"
	msg := concat("", [text, note])
}

# Automated deletion is good practice, not a CCPA duty (1798.100(a)(3) limits the retention period, not the
# means): reported in `advisories`, outside violations and compliant (validation 2026-12-25).
advisories contains msg if {
	note := _unmet(_root, ["ccpa", "data_practices", "retention_limitation", "automated_deletion_enforced"])
	text := "CCPA library criterion (good practice, not required by §1798.100(a)(3)): Retention schedule not technically enforced with automated deletion"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["ccpa", "data_practices", "security", "reasonable_security_implemented"])
	text := "CPRA §1798.100(e): Reasonable security procedures and practices appropriate to the nature of the personal information not implemented"
	msg := concat("", [text, note])
}

# No 72-hour report to the CPPA exists: §1798.150 is the consumers' private right of action for a breach caused
# by a failure to keep reasonable security, and neither the statute nor the CPPA regulations set an incident
# report to the Agency. The check that claimed one was removed on 2026-12-25 (validation against the text);
# security.breach_notification_within_72_hours is no longer read. Breach notice to residents is Civil Code
# §1798.82, outside the CCPA, and is checked below under its own section.

violations contains msg if {
	note := _unmet(_root, ["ccpa", "data_practices", "security", "consumer_notification_without_unreasonable_delay"])
	text := "Cal. Civ. Code §1798.82(a): Notice of a breach of security to affected California residents not made in the most expedient time possible and without unreasonable delay"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["ccpa", "data_practices", "data_protection_assessments", "conducted_for_high_risk"])
	text := "CPRA §1798.185(a)(15): Data Protection Assessments not conducted for high-risk processing (profiling, sensitive PI, sharing)"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["ccpa", "data_practices", "data_protection_assessments", "submitted_to_cppa_on_request"])
	text := "CPRA §1798.185(a)(15): Data Protection Assessments not available for submission to CPPA upon request"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["ccpa", "data_practices", "data_protection_assessments", "reviewed_at_least_every_three_years"])
	text := "11 CCR §7155(a)(2): Risk assessments not reviewed, and updated as necessary, at least once every three years"
	msg := concat("", [text, note])
}

default compliant := false

compliant if {
	count(violations) == 0
}

compliance_report := {
	"standard": "CCPA/CPRA",
	"domain": "Data Practices (§1798.100, §1798.185, 11 CCR §7155; breach notice Civ. Code §1798.82)",
	"compliant": compliant,
	"violation_count": count(violations),
	"violations": violations,
	"advisories": advisories,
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
