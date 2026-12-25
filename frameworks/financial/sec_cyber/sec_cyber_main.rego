# METADATA
# title: "SEC Cybersecurity Disclosure Rules"
# custom:
#   class: compliance
#   framework: sec_cyber
#   source: sec
#   domains: [financial, public-company]
#   coverage:
#     checks: 23
#     cited: 7
#     expected: 14
#     found: 23
#     scope: directory
#     density: over
#     basis: declared-total
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package sec_cyber.main

import rego.v1

# SEC Cybersecurity Disclosure Rules
# Final Rule: "Cybersecurity Risk Management, Strategy, Governance, and Incident Disclosure"
# Release 33-11216, effective September 5, 2023. Form 8-K Item 1.05 compliance from December 18, 2023;
# Regulation S-K Item 106 (Form 10-K) for fiscal years ending on or after December 15, 2023.
#
# Key requirements for SEC-registered public companies:
#   1. Material incident disclosure — Form 8-K Item 1.05 within 4 business days
#   2. Annual cybersecurity governance disclosure — Form 10-K
#   3. Board oversight of cybersecurity risk
#   4. Management cybersecurity expertise
#   5. Cybersecurity risk strategy documentation
#
# OPA endpoint: POST http://<host>:8182/v1/data/sec_cyber/main/compliance_report

# ── Evidence rule ────────────────────────────────────────────────────────────
# Only the boolean true passes a yes/no fact. A fact that is missing, null, or any
# other type ("true", "false", "no", 0, 1) is an evidence problem: the control fails
# and the finding names the problem. A boolean false keeps the plain finding.

default _input := {}

_input := input if is_object(input)

_fact(path) := object.get(_input, path, null)

_not_true(path) if _fact(path) != true

_finding(msg, path) := msg if _fact(path) == false

_finding(msg, path) := sprintf("%s [evidence missing: input.%s not collected]", [msg, concat(".", path)]) if {
	_fact(path) == null
}

_finding(msg, path) := sprintf("%s [evidence invalid: input.%s is not a boolean (got %s)]", [msg, concat(".", path), type_name(_fact(path))]) if {
	value := _fact(path)
	value != null
	not is_boolean(value)
}

default compliant := false

compliant if {
	count(violations) == 0
}

# ── Form 8-K Item 1.05 — Material Incident Disclosure ───────────────────────

violations contains msg if {
	finding := "SEC Cyber Rule §229.106: No documented process to determine materiality of cybersecurity incidents"
	_not_true(["incident_disclosure", "materiality_determination", "process_documented"])
	msg := _finding(finding, ["incident_disclosure", "materiality_determination", "process_documented"])
}

violations contains msg if {
	finding := "SEC Cyber Rule Item 1.05: Materiality determination not made without unreasonable delay after discovery"
	_not_true(["incident_disclosure", "materiality_determination", "timely"])
	msg := _finding(finding, ["incident_disclosure", "materiality_determination", "timely"])
}

violations contains msg if {
	finding := "SEC Cyber Rule Item 1.05: Material cybersecurity incident disclosure not filed on Form 8-K within 4 business days"
	_not_true(["incident_disclosure", "form_8k", "filed_within_4_business_days"])
	msg := _finding(finding, ["incident_disclosure", "form_8k", "filed_within_4_business_days"])
}

violations contains msg if {
	finding := "SEC Cyber Rule Item 1.05(a): Form 8-K does not describe nature, scope, and timing of incident"
	_not_true(["incident_disclosure", "form_8k", "includes_nature_and_scope"])
	msg := _finding(finding, ["incident_disclosure", "form_8k", "includes_nature_and_scope"])
}

violations contains msg if {
	finding := "SEC Cyber Rule Item 1.05(a): Form 8-K does not describe material impact on registrant"
	_not_true(["incident_disclosure", "form_8k", "includes_material_impact"])
	msg := _finding(finding, ["incident_disclosure", "form_8k", "includes_material_impact"])
}

# ── Form 10-K — Annual Cybersecurity Disclosures ────────────────────────────

violations contains msg if {
	finding := "SEC Cyber Rule §229.106(b)(1): Cybersecurity risk management strategy not documented for 10-K disclosure"
	_not_true(["annual_disclosure", "risk_management", "strategy_documented"])
	msg := _finding(finding, ["annual_disclosure", "risk_management", "strategy_documented"])
}

violations contains msg if {
	finding := "SEC Cyber Rule §229.106(b)(1): Cybersecurity risk management not integrated with overall enterprise risk management"
	_not_true(["annual_disclosure", "risk_management", "integrated_with_overall_risk"])
	msg := _finding(finding, ["annual_disclosure", "risk_management", "integrated_with_overall_risk"])
}

violations contains msg if {
	finding := "SEC Cyber Rule §229.106(b)(1): Third-party cybersecurity risk assessment process not established and disclosed"
	_not_true(["annual_disclosure", "third_party_risk", "assessment_process"])
	msg := _finding(finding, ["annual_disclosure", "third_party_risk", "assessment_process"])
}

violations contains msg if {
	finding := "SEC Cyber Rule §229.106(b)(2): Material cybersecurity risks and their potential impact not identified and disclosed"
	_not_true(["annual_disclosure", "material_risks", "identified_and_disclosed"])
	msg := _finding(finding, ["annual_disclosure", "material_risks", "identified_and_disclosed"])
}

violations contains msg if {
	finding := "SEC Cyber Rule §229.106(b)(2): Prior material incidents not disclosed with description of impact on operations"
	_not_true(["annual_disclosure", "previous_incidents", "impact_disclosed"])
	msg := _finding(finding, ["annual_disclosure", "previous_incidents", "impact_disclosed"])
}

# ── Board Oversight Disclosures ──────────────────────────────────────────────

violations contains msg if {
	finding := "SEC Cyber Rule §229.106(c)(1): Board-level committee or full board responsibility for cybersecurity oversight not assigned"
	_not_true(["governance", "board", "oversight_responsibility_assigned"])
	msg := _finding(finding, ["governance", "board", "oversight_responsibility_assigned"])
}

violations contains msg if {
	finding := "SEC Cyber Rule §229.106(c)(1): Board cybersecurity oversight process not disclosed in annual report"
	_not_true(["governance", "board", "oversight_process_disclosed"])
	msg := _finding(finding, ["governance", "board", "oversight_process_disclosed"])
}

# ── Management Cybersecurity Expertise ───────────────────────────────────────

violations contains msg if {
	finding := "SEC Cyber Rule §229.106(c)(2): Management roles responsible for cybersecurity not defined"
	_not_true(["governance", "management", "cybersecurity_roles_defined"])
	msg := _finding(finding, ["governance", "management", "cybersecurity_roles_defined"])
}

violations contains msg if {
	finding := "SEC Cyber Rule §229.106(c)(2): Management reporting process to board on cybersecurity risks not established"
	_not_true(["governance", "management", "reports_to_board"])
	msg := _finding(finding, ["governance", "management", "reports_to_board"])
}

# ── Library criteria (advisory) ──────────────────────────────────────────────
# Item 106 is a disclosure rule: 229.106(b)(1) asks the registrant to "describe [its] processes, if any",
# and 106(c) asks whether and which positions are responsible and their expertise. It does not require a
# CISO, a framework, a formal program, a set board-reporting frequency or a written IR plan, and Item
# 1.05(c) lets the Attorney General (not the registrant) seek a delay. A registrant that lawfully
# discloses it has none of these is not in breach (validation 2026-12-25). These checks are kept as good
# practice: reported in `advisories`, outside `violations`, `compliant` and the control counts.
_advisory_checks := [
	{"path": ["incident_disclosure", "delay_request", "national_security_process"], "finding": "SEC Cyber library criterion (good practice, not a duty of Item 1.05(c)): No process to request disclosure delay when national security exception applies"},
	{"path": ["incident_disclosure", "incident_register", "maintained"], "finding": "SEC Cyber library criterion (good practice, not a duty of §229.106): Cybersecurity incident register not maintained for materiality review"},
	{"path": ["governance", "board", "informed_of_risks_frequency"], "finding": "SEC Cyber library criterion (good practice, not a duty of §229.106(c)(1)): Board not informed of cybersecurity risks at a defined frequency (Item 106 sets none)"},
	{"path": ["governance", "management", "expertise_or_expertise_access"], "finding": "SEC Cyber library criterion (good practice, not a duty of §229.106(c)(2)): Management lacks cybersecurity expertise or access to expertise"},
	{"path": ["governance", "management", "ciso_or_equivalent"], "finding": "SEC Cyber library criterion (good practice, not a duty of §229.106(c)(2)): No CISO or equivalent role with cybersecurity responsibility designated"},
	{"path": ["risk_management", "program", "formal_program_exists"], "finding": "SEC Cyber library criterion (good practice, not a duty of §229.106(b)(1)): Formal cybersecurity risk management program not established"},
	{"path": ["risk_management", "standards", "framework_adopted"], "finding": "SEC Cyber library criterion (good practice, not a duty of §229.106(b)(1)): No recognized cybersecurity framework (NIST CSF, ISO 27001, etc.) adopted"},
	{"path": ["risk_management", "assessments", "regular_risk_assessments"], "finding": "SEC Cyber library criterion (good practice, not a duty of §229.106(b)(1)): Regular cybersecurity risk assessments not conducted"},
	{"path": ["risk_management", "incident_response", "plan_exists"], "finding": "SEC Cyber library criterion (good practice, not a duty of §229.106(b)(1)): Cybersecurity incident response plan not established"},
]

advisories contains msg if {
	some c in _advisory_checks
	_not_true(c.path)
	msg := _finding(c.finding, c.path)
}

# ── Compliance Report ────────────────────────────────────────────────────────

# Defaults — without these, an undefined input field makes the
# entire compliance_report object undefined (Rego v1 behavior).
default assessment_date := "unknown"

assessment_date := input.assessment_date

default entity_name := "unknown"

entity_name := input.entity_name

default fiscal_year_end := "unknown"

fiscal_year_end := input.fiscal_year_end

default ticker := "unknown"

ticker := input.ticker

compliance_report := {
	"framework": "SEC Cybersecurity Disclosure Rules",
	"rule": "17 CFR Parts 229, 232, 239, 240, and 249",
	"effective_date": "2023-12-18",
	"entity_name": entity_name,
	"ticker": ticker,
	"assessed_at": assessment_date,
	"fiscal_year_end": fiscal_year_end,
	"compliant": compliant,
	"total_controls": total_controls,
	"violations": violations,
	"violation_count": count(violations),
	"failed_controls": count(violations),
	"passed_controls": total_controls - count(violations),
	"not_applicable_controls": 0,
	"advisories": advisories,
	"advisory_count": count(advisories),
	"section_summary": {
		"item_105_8k_disclosure": [v | some v in violations; _incident_section(v)],
		"annual_10k_disclosure": [v | some v in violations; contains(v, "§229.106(b)")],
		"board_oversight": [v | some v in violations; contains(v, "§229.106(c)(1)")],
		"management_expertise": [v | some v in violations; contains(v, "§229.106(c)(2)")],
	},
}

# Incident disclosure: the Item 1.05 checks and the materiality process behind them ("§229.106:").
_incident_section(v) if contains(v, "Item 1.05")

_incident_section(v) if startswith(v, "SEC Cyber Rule §229.106:")

# ── Counting ─────────────────────────────────────────────────────────────────
# One control per check rule above, one finding per control, each reading its own fact. By section:
#   incident disclosure (Form 8-K Item 1.05 and the materiality process behind it) 5
#   annual disclosure, Regulation S-K Item 106(b) 5 · board oversight, 106(c)(1) 2
#   management's role, 106(c)(2) 2  = 14
# It was 23 until 2026-12-25: nine posture checks that Item 106 and Item 1.05 do not require (CISO,
# expertise, framework, formal program, risk assessments, IR plan, board-reporting frequency, the
# national-security delay process and the incident register) moved to `advisories`. No check is ever
# out of scope, so not_applicable_controls is 0 and passed + failed = 14 on every input.
total_controls := 14
