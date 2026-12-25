# METADATA
# title: "EU Cyber Resilience Act (CRA) — Article 14 (Regulation (EU) 2024/2847, final OJ text). Manufacturer reporting obligations for actively"
# custom:
#   class: compliance
#   framework: cra
#   source: eu
#   domains: [eu, product-security]
#   coverage:
#     checks: 26
#     cited: 9
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package cra.incident_reporting

import rego.v1

# EU Cyber Resilience Act (CRA) — Article 14 (Regulation (EU) 2024/2847,
# final OJ text). Manufacturer reporting obligations for actively
# exploited vulnerabilities and severe incidents.
#
# APPLIES FROM 11 SEPTEMBER 2026 (Art. 71(2)) — these are live legal
# obligations, ahead of the general 11 December 2027 application date.
#
# Recipients (Art. 14(1)/(3)): SIMULTANEOUSLY to the CSIRT designated
# as coordinator (per Art. 14(7)) AND to ENISA, via the single
# reporting platform established by Art. 16. There is no platform
# "registration" obligation.
#
# Actively exploited vulnerability (Art. 14(2)):
#   (a) early warning within 24h of becoming aware
#   (b) vulnerability notification within 72h of becoming aware
#   (c) final report no later than 14 days after a corrective or
#       mitigating measure IS AVAILABLE (not after awareness)
# Severe incident (Art. 14(4)):
#   (a) early warning within 24h of becoming aware
#   (b) incident notification within 72h of becoming aware
#   (c) final report within 1 month after the (b) notification
#
# Art. 14(8): inform impacted users in a timely manner, including
# corrective measures / mitigations — where appropriate in a
# structured, machine-readable format (e.g. CSAF).
#
# Input contract — input.incident_reporting.*
#   hours_since_aware_of_vuln / hours_since_aware_of_incident  (number)
#   days_since_corrective_measure_available  (number — the 14(2)(c) clock)
#   days_since_incident_notification         (number — the 14(4)(c) clock)
#   incident_notification_date               ("YYYY-MM-DD", optional — sets the length of the 14(4)(c) month)
#   *_hours_after_awareness / *_days_after_*  (number — when a sent report was submitted; needed once the clock
#                                              is past its deadline, see "Late submission" below)
#   plus the boolean facts referenced below.

default compliant := false

# true when no good-practice finding is raised; it is reported beside `compliant` and never feeds it
default good_practice_met := false

good_practice_met if count(good_practice) == 0

# ── Art. 14(2) — actively exploited vulnerability ──────────────────────────

violation contains msg if {
	input.incident_reporting.actively_exploited_vuln_known == true
	is_number(input.incident_reporting.hours_since_aware_of_vuln)
	input.incident_reporting.hours_since_aware_of_vuln > 24
	note := _unmet(_root, ["incident_reporting", "early_warning_sent"])
	text := sprintf("CRA Art.14(2)(a): no early warning submitted to the CSIRT coordinator and ENISA within 24h of awareness (current: %dh)", [input.incident_reporting.hours_since_aware_of_vuln])
	msg := concat("", [text, note])
}

violation contains msg if {
	input.incident_reporting.actively_exploited_vuln_known == true
	is_number(input.incident_reporting.hours_since_aware_of_vuln)
	input.incident_reporting.hours_since_aware_of_vuln > 72
	note := _unmet(_root, ["incident_reporting", "vulnerability_notification_sent"])
	text := sprintf("CRA Art.14(2)(b): no vulnerability notification submitted within 72h of awareness (current: %dh)", [input.incident_reporting.hours_since_aware_of_vuln])
	msg := concat("", [text, note])
}

# The final-report clock starts when a corrective or mitigating measure
# becomes AVAILABLE — not at awareness.
violation contains msg if {
	input.incident_reporting.actively_exploited_vuln_known == true
	input.incident_reporting.corrective_measure_available == true
	is_number(input.incident_reporting.days_since_corrective_measure_available)
	input.incident_reporting.days_since_corrective_measure_available > 14
	note := _unmet(_root, ["incident_reporting", "final_vuln_report_sent"])
	text := sprintf("CRA Art.14(2)(c): final vulnerability report not submitted within 14 days of a corrective/mitigating measure becoming available (current: %dd)", [input.incident_reporting.days_since_corrective_measure_available])
	msg := concat("", [text, note])
}

# ── Art. 14(4) — severe incident ───────────────────────────────────────────

violation contains msg if {
	input.incident_reporting.severe_incident_occurred == true
	is_number(input.incident_reporting.hours_since_aware_of_incident)
	input.incident_reporting.hours_since_aware_of_incident > 24
	note := _unmet(_root, ["incident_reporting", "incident_early_warning_sent"])
	text := "CRA Art.14(4)(a): severe incident early warning not submitted to the CSIRT coordinator and ENISA within 24h of awareness"
	msg := concat("", [text, note])
}

violation contains msg if {
	input.incident_reporting.severe_incident_occurred == true
	is_number(input.incident_reporting.hours_since_aware_of_incident)
	input.incident_reporting.hours_since_aware_of_incident > 72
	note := _unmet(_root, ["incident_reporting", "incident_notification_sent"])
	text := "CRA Art.14(4)(b): severe incident notification not submitted within 72h of awareness"
	msg := concat("", [text, note])
}

# The final-report clock starts at the Art. 14(4)(b) notification. Art.14(4)(c): "a final report, within one month
# after the submission of the incident notification under point (b)" (Regulation (EU) 2024/2847,
# http://data.europa.eu/eli/reg/2024/2847/oj). One month is not 30 days: it runs to the same day of the next
# month, or to that month's last day when it has no such day, which is 28 to 31 days. Until 2026-12-16 the limit
# was 30 days, so a report 29 or 30 days after a February notification passed.
#   incident_notification_date ("YYYY-MM-DD", optional) gives the exact number of days in that month.
#   Without it only the day count is known, and the limit is 28 days, the shortest month: a longer count
#   cannot be shown to be within one month.
_day_ns := 86400000000000

_notification_date_ns := ns if {
	is_string(input.incident_reporting.incident_notification_date)
	regex.match(`^\d{4}-\d{2}-\d{2}$`, input.incident_reporting.incident_notification_date)
	ns := time.parse_ns("2006-01-02", input.incident_reporting.incident_notification_date)
}

_one_month_days := days if {
	[y, m, d] := time.date(_notification_date_ns)
	first := time.parse_ns("2006-01-02", sprintf("%04d-%02d-01", [y, m]))
	next_first := time.add_date(first, 0, 1, 0)
	this_month := (next_first - first) / _day_ns
	next_month := (time.add_date(first, 0, 2, 0) - next_first) / _day_ns
	days := (this_month - d) + min([d, next_month])
} else := 28

_notification_date_supplied if "incident_notification_date" in object.keys(object.get(_root, ["incident_reporting"], {}))

violation contains msg if {
	_notification_date_supplied
	not _notification_date_ns
	msg := "CRA Art.14(4)(c): evidence invalid: incident_reporting.incident_notification_date is not a YYYY-MM-DD date; the one-month limit is taken as 28 days"
}

violation contains msg if {
	input.incident_reporting.severe_incident_occurred == true
	input.incident_reporting.incident_notification_sent == true
	is_number(input.incident_reporting.days_since_incident_notification)
	input.incident_reporting.days_since_incident_notification > _one_month_days
	note := _unmet(_root, ["incident_reporting", "incident_final_report_sent"])
	text := "CRA Art.14(4)(c): final incident report not submitted within 1 month of the incident notification"
	msg := concat("", [text, note])
}

# ── Evidence missing: a timing clock that was not supplied cannot be assumed met ─
# The clock is required whenever its obligation is switched on, whether or not the report is said to
# have been sent: a string or a missing value is not a time.

violation contains "CRA Art.14(2)(a): evidence missing — hours_since_aware_of_vuln not collected; early warning timeliness cannot be verified" if {
	input.incident_reporting.actively_exploited_vuln_known == true
	not is_number(object.get(_root, ["incident_reporting", "hours_since_aware_of_vuln"], null))
}

violation contains "CRA Art.14(2)(b): evidence missing — hours_since_aware_of_vuln not collected; vulnerability notification timeliness cannot be verified" if {
	input.incident_reporting.actively_exploited_vuln_known == true
	not is_number(object.get(_root, ["incident_reporting", "hours_since_aware_of_vuln"], null))
}

violation contains "CRA Art.14(2)(c): evidence missing — days_since_corrective_measure_available not collected; final report timeliness cannot be verified" if {
	input.incident_reporting.actively_exploited_vuln_known == true
	input.incident_reporting.corrective_measure_available == true
	not is_number(object.get(_root, ["incident_reporting", "days_since_corrective_measure_available"], null))
}

violation contains "CRA Art.14(4)(a): evidence missing — hours_since_aware_of_incident not collected; early warning timeliness cannot be verified" if {
	input.incident_reporting.severe_incident_occurred == true
	not is_number(object.get(_root, ["incident_reporting", "hours_since_aware_of_incident"], null))
}

violation contains "CRA Art.14(4)(b): evidence missing — hours_since_aware_of_incident not collected; incident notification timeliness cannot be verified" if {
	input.incident_reporting.severe_incident_occurred == true
	not is_number(object.get(_root, ["incident_reporting", "hours_since_aware_of_incident"], null))
}

violation contains "CRA Art.14(4)(c): evidence missing — days_since_incident_notification not collected; final report timeliness cannot be verified" if {
	input.incident_reporting.severe_incident_occurred == true
	input.incident_reporting.incident_notification_sent == true
	not is_number(object.get(_root, ["incident_reporting", "days_since_incident_notification"], null))
}

# ── Late submission: a report that was sent, but after its deadline ─────────
# The sent flags say a report was made, not when. Once the clock is past a deadline, a sent report must also state
# how long after its trigger it was submitted, and that time must be within the limit; a missing or non-numeric
# submission time is a finding (validation 2026-12-25: a late early warning passed).
#   early_warning_hours_after_awareness, vulnerability_notification_hours_after_awareness (14(2)(a)/(b), hours)
#   final_vuln_report_days_after_measure_available (14(2)(c), days)
#   incident_early_warning_hours_after_awareness, incident_notification_hours_after_awareness (14(4)(a)/(b), hours)
#   incident_final_report_days_after_notification (14(4)(c), days)

_late(path, limit) := sprintf(" (submitted %v after its trigger)", [v]) if {
	v := _fact(_root, path)
	is_number(v)
	v > limit
} else := sprintf(" — evidence missing: %s not collected as a number", [concat(".", path)]) if {
	not is_number(_fact(_root, path))
}

violation contains msg if {
	input.incident_reporting.actively_exploited_vuln_known == true
	input.incident_reporting.early_warning_sent == true
	is_number(input.incident_reporting.hours_since_aware_of_vuln)
	input.incident_reporting.hours_since_aware_of_vuln > 24
	note := _late(["incident_reporting", "early_warning_hours_after_awareness"], 24)
	msg := concat("", ["CRA Art.14(2)(a): early warning not shown to be submitted within 24h of awareness", note])
}

violation contains msg if {
	input.incident_reporting.actively_exploited_vuln_known == true
	input.incident_reporting.vulnerability_notification_sent == true
	is_number(input.incident_reporting.hours_since_aware_of_vuln)
	input.incident_reporting.hours_since_aware_of_vuln > 72
	note := _late(["incident_reporting", "vulnerability_notification_hours_after_awareness"], 72)
	msg := concat("", ["CRA Art.14(2)(b): vulnerability notification not shown to be submitted within 72h of awareness", note])
}

violation contains msg if {
	input.incident_reporting.actively_exploited_vuln_known == true
	input.incident_reporting.corrective_measure_available == true
	input.incident_reporting.final_vuln_report_sent == true
	is_number(input.incident_reporting.days_since_corrective_measure_available)
	input.incident_reporting.days_since_corrective_measure_available > 14
	note := _late(["incident_reporting", "final_vuln_report_days_after_measure_available"], 14)
	msg := concat("", ["CRA Art.14(2)(c): final vulnerability report not shown to be submitted within 14 days of a corrective or mitigating measure becoming available", note])
}

violation contains msg if {
	input.incident_reporting.severe_incident_occurred == true
	input.incident_reporting.incident_early_warning_sent == true
	is_number(input.incident_reporting.hours_since_aware_of_incident)
	input.incident_reporting.hours_since_aware_of_incident > 24
	note := _late(["incident_reporting", "incident_early_warning_hours_after_awareness"], 24)
	msg := concat("", ["CRA Art.14(4)(a): severe incident early warning not shown to be submitted within 24h of awareness", note])
}

violation contains msg if {
	input.incident_reporting.severe_incident_occurred == true
	input.incident_reporting.incident_notification_sent == true
	is_number(input.incident_reporting.hours_since_aware_of_incident)
	input.incident_reporting.hours_since_aware_of_incident > 72
	note := _late(["incident_reporting", "incident_notification_hours_after_awareness"], 72)
	msg := concat("", ["CRA Art.14(4)(b): severe incident notification not shown to be submitted within 72h of awareness", note])
}

violation contains msg if {
	input.incident_reporting.severe_incident_occurred == true
	input.incident_reporting.incident_notification_sent == true
	input.incident_reporting.incident_final_report_sent == true
	is_number(input.incident_reporting.days_since_incident_notification)
	input.incident_reporting.days_since_incident_notification > _one_month_days
	note := _late(["incident_reporting", "incident_final_report_days_after_notification"], _one_month_days)
	msg := concat("", ["CRA Art.14(4)(c): final incident report not shown to be submitted within one month of the incident notification", note])
}

# ── Art. 14(8) — informing impacted users ──────────────────────────────────

violation contains msg if {
	input.incident_reporting.users_impacted == true
	note := _unmet(_root, ["incident_reporting", "affected_users_notified"])
	text := "CRA Art.14(8): impacted users not informed in a timely manner about the incident/vulnerability"
	msg := concat("", [text, note])
}

violation contains msg if {
	input.incident_reporting.users_impacted == true
	input.incident_reporting.affected_users_notified == true
	note := _unmet(_root, ["incident_reporting", "mitigation_guidance_provided"])
	text := "CRA Art.14(8): user notification did not include risk mitigations and, where appropriate, corrective measures"
	msg := concat("", [text, note])
}

violation contains msg if {
	input.incident_reporting.users_impacted == true
	input.incident_reporting.affected_users_notified == true
	note := _unmet(_root, ["incident_reporting", "notification_machine_readable_where_appropriate"])
	text := "CRA Art.14(8): user notification not provided in a structured, machine-readable format where appropriate (e.g. CSAF)"
	msg := concat("", [text, note])
}

# ── Reporting readiness (good practice: Article 14 obliges the notifications, not these preparations) ──────

good_practice contains msg if {
	note := _unmet(_root, ["incident_reporting", "csirt_coordinator_identified"])
	text := "Good practice (not a requirement of the regulation): the CSIRT designated as coordinator that would receive notifications has not been identified in advance"
	msg := concat("", [text, note])
}

good_practice contains msg if {
	note := _unmet(_root, ["incident_reporting", "process_documented"])
	text := "Good practice (not a requirement of the regulation): documented reporting process (recipients, timelines, content per notification stage) not in place"
	msg := concat("", [text, note])
}

good_practice contains msg if {
	note := _unmet(_root, ["incident_reporting", "process_tested_annually"])
	text := "Good practice (not a requirement of the regulation): reporting process not exercised at least annually"
	msg := concat("", [text, note])
}

# ── Facts that switch an obligation on or off ───────────────────────────
# Each must be stated as true or false wherever its own condition holds. A missing, null or
# non-boolean value is an evidence problem and is reported; it is never read as "does not apply".
# Each path is written out where it is read (not taken from a table of paths), so the facts this module reads
# can be listed from its source (scripts/input_refs.py).
violation contains msg if {
	msg := sprintf("CRA Art.14(1): applicability not determined — %s", [_problem(_root, ["incident_reporting", "actively_exploited_vuln_known"])])
}

violation contains msg if {
	input.incident_reporting.actively_exploited_vuln_known == true
	msg := sprintf("CRA Art.14(2)(c): applicability not determined — %s", [_problem(_root, ["incident_reporting", "corrective_measure_available"])])
}

violation contains msg if {
	msg := sprintf("CRA Art.14(3): applicability not determined — %s", [_problem(_root, ["incident_reporting", "severe_incident_occurred"])])
}

violation contains msg if {
	msg := sprintf("CRA Art.14(8): applicability not determined — %s", [_problem(_root, ["incident_reporting", "users_impacted"])])
}

compliant if {
	count(violation) == 0
}

# Good practice (owner decision 2026-12-16). A check with no provision behind it in Regulation (EU) 2024/2847
# is kept and reported in `good_practice`. It carries no article or annex citation and takes no part in
# `compliant`, `violation` or `controls_evaluated`; `good_practice_evaluated` counts those checks.
compliance_report := {
	"family": "Article 14",
	"name": "Reporting obligations of manufacturers",
	"applies_from": "2026-09-11 (Art.71(2) — ahead of the general 2027-12-11 date)",
	"controls_evaluated": 9,
	"violations": violation,
	"violation_count": count(violation),
	"good_practice_evaluated": 3,
	"good_practice": good_practice,
	"good_practice_count": count(good_practice),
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
