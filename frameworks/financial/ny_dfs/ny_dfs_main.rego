# METADATA
# title: "New York Department of Financial Services — 23 NYCRR Part 500"
# custom:
#   class: compliance
#   framework: ny_dfs
#   source: ny-dfs
#   domains: [financial, us-state]
#   coverage:
#     checks: 48
#     cited: 35
#     expected: 46
#     found: 48
#     scope: directory
#     density: over
#     basis: declared-total
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.7.0
package ny_dfs.main

import rego.v1

# New York Department of Financial Services — 23 NYCRR Part 500
# Cybersecurity Requirements for Financial Services Companies
# Version 2 (November 2023) — significant updates from original 2017 rule.
# Every citation in a finding is the paragraph of the text as amended by the
# Second Amendment (effective 2023-11-01), not the 2017 lettering.
# The second amendment's phased effective dates ran through 2025-11-01;
# the FINAL tranche is now fully enforceable (DFS examines against it):
#   500.12(a) MFA for ANY individual accessing ANY information system
#            (500.12(b): the CISO may approve in writing reasonably
#            equivalent or more secure compensating controls, reviewed
#            at least annually)
#   500.13(a) complete asset inventory tracking owner, location,
#            classification, support expiration and recovery-time
#            objectives
#
# Applies to: all DFS-licensed/registered entities including banks, insurance companies,
#             money transmitters, mortgage servicers, and virtual currency businesses
#
# Key sections:
#   500.2   Cybersecurity Program
#   500.3   Cybersecurity Policy
#   500.4   Cybersecurity Governance (CISO, senior governing body)
#   500.5   Vulnerability Management
#   500.6   Audit Trail
#   500.7   Access Privileges and Management
#   500.9   Risk Assessment
#   500.10  Cybersecurity Personnel and Intelligence
#   500.11  Third-Party Service Provider Security Policy
#   500.12  Multi-Factor Authentication
#   500.13  Asset Management and Data Retention Requirements
#   500.14  Monitoring and Training
#   500.15  Encryption of Nonpublic Information
#   500.16  Incident Response and Business Continuity Management
#   500.17  Notices to Superintendent
#
# Input contract: every fact is a yes/no fact at the path shown in its rule and only the boolean true
# passes; a missing, null or non-boolean fact is a finding (fail closed). One optional evidence check
# (500.15(a)) reads the PQC readiness module's input, input.pqc.crypto_inventory,
# input.pqc.inventory.migration_plan_exists, and runs only when the caller supplies input.pqc; without it the
# check is not evaluated, no violation is raised and the report names it under not_evaluated (see below).
# Record retention, 500.6(b) — the fact names state the period the text requires:
#   audit_trail.retention.minimum_5_years_financial        records under 500.6(a)(1), material financial
#                                                          transactions, kept not fewer than five years
#   audit_trail.retention.minimum_3_years_cybersecurity_events  records under 500.6(a)(2), audit trails for
#                                                          cybersecurity events, kept not fewer than three years
# BREAKING (2026-12): these replace minimum_3_years_financial and minimum_5_years_security, whose names
# stated the two periods the wrong way round. The old names are no longer read: a collector that still
# sends them gets both retention findings as "evidence missing".
# Two more facts were renamed for the same reason, a name that stated a cadence the text does not:
#   testing.vulnerability_assessment.at_risk_assessment_frequency   was ...semi_annual; 500.5(a)(2) sets no
#                                                          fixed interval
#   personnel.training.cybersecurity.updates_and_training_provided  was ...cybersecurity.annual; 500.10(a)(2)
#                                                          has no annual interval
# BREAKING (2026-12-25): mfa.third_party_access.enforced is now mfa.third_party_applications.enforced.
# 500.12(a)(2) is remote access to third-party applications (cloud-based included) from which nonpublic
# information is accessible, not third-party access to internal networks; the old name is no longer read.
# Not checked one by one (validation 2026-12-25): 500.5(b) monitoring for new vulnerabilities, 500.7(a)(2)
# and (a)(3) limiting the number and use of privileged accounts, 500.7(a)(5) remote control protocols,
# 500.14(a)(2) malicious-code controls and 500.14(b)(2) centralized logging (class A).
# Not modelled: the 500.19 exemptions and the class A company test (500.1). Every check applies to every
# entity, including the 500.14(b)(1) check that the text requires of class A companies only.
#
# OPA endpoint: POST http://<host>:8182/v1/data/ny_dfs/main/compliance_report

default compliant := false

compliant if {
	count(violations) == 0
}

# ── 500.2 — Cybersecurity Program ────────────────────────────────────────────

violations contains msg if {
	note := _unmet(_root, ["cybersecurity_program", "exists"])
	text := "23 NYCRR 500.2(a): Cybersecurity program not established to protect information systems and nonpublic information"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["cybersecurity_program", "risk_based", "design"])
	text := "23 NYCRR 500.2(b): Cybersecurity program not designed based on covered entity's risk assessment"
	msg := concat("", [text, note])
}

# ── 500.3 — Cybersecurity Policy ─────────────────────────────────────────────

violations contains msg if {
	note := _unmet(_root, ["cybersecurity_policy", "documented"])
	text := "23 NYCRR 500.3: Written cybersecurity policy not implemented and maintained"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["cybersecurity_policy", "board_approved"])
	text := "23 NYCRR 500.3: Cybersecurity policy not approved by a senior officer or the senior governing body"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["cybersecurity_policy", "annual_review"])
	text := "23 NYCRR 500.3: Cybersecurity policy not reviewed and approved at least annually"
	msg := concat("", [text, note])
}

# ── 500.4 — CISO ─────────────────────────────────────────────────────────────

violations contains msg if {
	note := _unmet(_root, ["ciso", "designated"])
	text := "23 NYCRR 500.4(a): Qualified CISO not designated to oversee cybersecurity program"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["ciso", "annual_report", "to_board"])
	text := "23 NYCRR 500.4(b): CISO has not reported in writing at least annually to the senior governing body on the cybersecurity program"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["ciso", "annual_report", "includes_material_issues"])
	text := "23 NYCRR 500.4(b)(3), (b)(5): CISO annual report does not address material cybersecurity risks and material cybersecurity events"
	msg := concat("", [text, note])
}

# ── 500.5 — Vulnerability Management ─────────────────────────────────────────

violations contains msg if {
	note := _unmet(_root, ["testing", "penetration_test", "annual"])
	text := "23 NYCRR 500.5(a)(1): Annual penetration testing of information systems not performed"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["testing", "vulnerability_assessment", "at_risk_assessment_frequency"])
	text := "23 NYCRR 500.5(a)(2): Automated scans of information systems, with manual review of systems the scans do not cover, not conducted at the frequency determined by the risk assessment and promptly after material system changes"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["testing", "findings", "remediation_tracked"])
	text := "23 NYCRR 500.5(c): Vulnerabilities found by penetration tests and scans not tracked to timely remediation, prioritized by risk"
	msg := concat("", [text, note])
}

# ── 500.6 — Audit Trail ──────────────────────────────────────────────────────

violations contains msg if {
	note := _unmet(_root, ["audit_trail", "systems", "tamper_resistant"])
	text := "23 NYCRR 500.6(a): Audit trail systems not securely maintained — not protected against tampering and alteration"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["audit_trail", "retention", "minimum_5_years_financial"])
	text := "23 NYCRR 500.6(b): Records of material financial transactions (500.6(a)(1)) not retained for not fewer than 5 years"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["audit_trail", "retention", "minimum_3_years_cybersecurity_events"])
	text := "23 NYCRR 500.6(b): Cybersecurity event audit trail records (500.6(a)(2)) not retained for not fewer than 3 years"
	msg := concat("", [text, note])
}

# ── 500.7 — Access Privileges ────────────────────────────────────────────────

violations contains msg if {
	note := _unmet(_root, ["access_control", "least_privilege", "enforced"])
	text := "23 NYCRR 500.7(a)(1): Least privilege not enforced — user access privileges not limited to those necessary to perform the user's job"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["access_control", "privileged_accounts", "regular_review"])
	text := "23 NYCRR 500.7(a)(4): User access privileges, privileged accounts included, not reviewed at least annually with unneeded accounts and access removed or disabled"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["access_control", "terminated_users", "prompt_revocation"])
	text := "23 NYCRR 500.7(a)(6): Access not promptly terminated following departures"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["access_control", "password_policy", "strong"])
	text := "23 NYCRR 500.7(b): Written password policy that meets industry standards not implemented"
	msg := concat("", [text, note])
}

# ── 500.9 — Risk Assessment ───────────────────────────────────────────────────

violations contains msg if {
	note := _unmet(_root, ["risk_assessment", "conducted"])
	text := "23 NYCRR 500.9(a): Cybersecurity risk assessment not conducted"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["risk_assessment", "periodic_review"])
	text := "23 NYCRR 500.9(a): Risk assessment not reviewed and updated at least annually and on a material change to cyber risk"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["risk_assessment", "covers_nonpublic_information"])
	text := "23 NYCRR 500.9(a): Risk assessment does not address risks to nonpublic information collected or stored"
	msg := concat("", [text, note])
}

# ── 500.10 — Cybersecurity Personnel ─────────────────────────────────────────

violations contains msg if {
	note := _unmet(_root, ["personnel", "qualified_staff", "available"])
	text := "23 NYCRR 500.10(a)(1): Qualified cybersecurity personnel not employed or engaged"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["personnel", "training", "cybersecurity", "updates_and_training_provided"])
	text := "23 NYCRR 500.10(a)(2): Cybersecurity personnel not provided with cybersecurity updates and training sufficient to address relevant cybersecurity risks"
	msg := concat("", [text, note])
}

# ── 500.11 — Third-Party Service Provider Security ────────────────────────────

violations contains msg if {
	note := _unmet(_root, ["third_party", "policy", "documented"])
	text := "23 NYCRR 500.11(a): Written third-party service provider security policy not implemented"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["third_party", "contracts", "security_controls_required"])
	text := "23 NYCRR 500.11(a)(2), (b): Third-party contracts do not require the minimum cybersecurity practices the covered entity sets"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["third_party", "contracts", "prompt_notification_required"])
	text := "23 NYCRR 500.11(b)(3): Third-party contracts do not require notice to the covered entity of cybersecurity events"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["third_party", "assessment", "periodic_due_diligence"])
	text := "23 NYCRR 500.11(a)(4): Periodic assessment of third-party service providers not conducted"
	msg := concat("", [text, note])
}

# ── 500.12 — Multi-Factor Authentication ─────────────────────────────────────

violations contains msg if {
	note := _unmet(_root, ["mfa", "remote_access", "enforced"])
	text := "23 NYCRR 500.12(a)(1): MFA not implemented for remote access to information systems"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["mfa", "third_party_applications", "enforced"])
	text := "23 NYCRR 500.12(a)(2): MFA not implemented for remote access to third-party applications, cloud-based ones included, from which nonpublic information is accessible"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["mfa", "privileged_accounts", "enforced"])
	text := "23 NYCRR 500.12(a)(3): MFA not implemented for privileged account access"
	msg := concat("", [text, note])
}

# Final-tranche obligation (enforceable since 2025-11-01): MFA for ANY
# individual accessing ANY information system — the narrow remote/
# third-party/privileged scoping above is no longer sufficient on its
# own (500.12(a)(1)-(3) is the whole duty only for an entity with a
# 500.19(a) limited exemption). Exceptions only via compensating
# controls the CISO approved in writing (500.12(b)).
violations contains msg if {
	not input.mfa.all_individuals_all_systems.enforced == true
	not input.mfa.ciso_approved_compensating_controls.documented == true
	msg := "23 NYCRR 500.12(a) (second amendment, enforceable 2025-11-01): MFA not enforced for all individuals accessing any information system, and no CISO-approved compensating controls (500.12(b)) are documented"
}

# ── 500.13 — Asset Inventory and Data Retention ──────────────────────────────

# 500.13(a) (second amendment, enforceable 2025-11-01): written policies
# and procedures for a complete, accurate asset inventory.
violations contains msg if {
	note := _unmet(_root, ["asset_inventory", "maintained"])
	text := "23 NYCRR 500.13(a) (second amendment, enforceable 2025-11-01): complete asset inventory of information systems not maintained"
	msg := concat("", [text, note])
}

violations contains msg if {
	input.asset_inventory.maintained == true
	note := _unmet(_root, ["asset_inventory", "tracks_required_fields"])
	text := "23 NYCRR 500.13(a)(1): asset inventory does not track the required fields — owner, location, classification/sensitivity, support expiration date, recovery time objectives"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["data_retention", "policy", "documented"])
	text := "23 NYCRR 500.13(b): Data retention and disposal policy not documented"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["data_retention", "nonpublic_info", "disposed_when_no_longer_needed"])
	text := "23 NYCRR 500.13(b): Nonpublic information not securely disposed when no longer needed"
	msg := concat("", [text, note])
}

# ── 500.14 — Training and Monitoring ─────────────────────────────────────────

violations contains msg if {
	note := _unmet(_root, ["training", "security_awareness", "annual"])
	text := "23 NYCRR 500.14(a)(3): Annual cybersecurity awareness training that includes social engineering not provided to all personnel"
	msg := concat("", [text, note])
}

# 500.14(b)(1) binds class A companies only (unless the CISO approved compensating controls in writing).
# The module has no class A fact, so this check is applied to every entity.
violations contains msg if {
	note := _unmet(_root, ["monitoring", "anomalous_activity", "systems_in_place"])
	text := "23 NYCRR 500.14(b)(1): Endpoint detection and response solution not in place to monitor anomalous activity (required of class A companies)"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["monitoring", "user_activity", "privileged_users_monitored"])
	text := "23 NYCRR 500.14(a)(1): Authorized user activity not monitored to detect unauthorized access"
	msg := concat("", [text, note])
}

# ── 500.15 — Encryption ───────────────────────────────────────────────────────

violations contains msg if {
	note := _unmet(_root, ["encryption", "nonpublic_info", "in_transit"])
	text := "23 NYCRR 500.15(a): Nonpublic information not encrypted in transit over external networks"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["encryption", "nonpublic_info", "at_rest"])
	text := "23 NYCRR 500.15(a): Nonpublic information not encrypted at rest"
	msg := concat("", [text, note])
}

# ── Optional evidence toward 500.15(a): the cryptographic inventory ───────────
#
# 500.13(a) is an inventory of INFORMATION SYSTEMS (owner, location, classification or sensitivity, support
# expiration, recovery time objectives); it is checked above from the attested asset_inventory facts only. A
# list of cryptographic algorithms is not that inventory, so input.pqc is never read for 500.13(a).
#
# 500.15(a) requires encryption that meets industry standards. The cryptographic inventory the PQC readiness
# module reads (input.pqc.*, see frameworks/federal/pqc/README.md) is evidence toward it: the algorithms in use
# are listed and a plan exists to replace those the standards retire. It is not the requirement itself, and an
# entity may encrypt to industry standards with no separate replacement plan, so this check runs ONLY when the
# caller opts in by supplying input.pqc. Then:
#   - input.pqc present, inventory and plan evidence complete: no finding.
#   - input.pqc present but the evidence missing or malformed (including input.pqc not an object, or null):
#     one finding that names the evidence gap. It says the evidence is incomplete, not that the encryption is
#     deficient; the attested in_transit and at_rest facts above carry the verdict on the encryption.
#   - input.pqc absent: no violation. The report lists the check under not_evaluated and counts it in
#     not_applicable_controls, so it is neither a pass nor a fail.
# Fail closed on what is supplied: the policy never reads the clock and nothing but the boolean true passes the plan.

default _pqc_supplied := false

_pqc_supplied if "pqc" in object.keys(_root)

violations contains msg if {
	_pqc_supplied
	problems := _crypto_inventory_problems | _crypto_plan_problems
	count(problems) > 0
	msg := sprintf(
		"23 NYCRR 500.15(a): evidence toward encryption that meets industry standards is incomplete — the supplied cryptographic inventory (input.pqc) does not list the algorithms in use or record a plan to replace those the standards retire; this is missing evidence, not a finding that the encryption is deficient — %s",
		[concat("; ", sort(problems))],
	)
}

_crypto_rows := _fact(_root, ["pqc", "crypto_inventory"])

_crypto_inventory_problems contains "evidence invalid: pqc is not an object" if {
	_pqc_supplied
	not is_object(object.get(_root, "pqc", null))
}

_crypto_inventory_problems contains "evidence missing: pqc.crypto_inventory not collected" if _crypto_rows == null

_crypto_inventory_problems contains msg if {
	_crypto_rows != null
	not is_array(_crypto_rows)
	msg := sprintf("evidence invalid: pqc.crypto_inventory is not a list (got %s)", [type_name(_crypto_rows)])
}

_crypto_inventory_problems contains "pqc.crypto_inventory is empty: no cryptographic asset is listed" if _crypto_rows == []

_crypto_inventory_problems contains msg if {
	is_array(_crypto_rows)
	some i, row in _crypto_rows
	not _crypto_row_listed(row)
	msg := sprintf("pqc.crypto_inventory[%d] does not state asset, algorithm and usage", [i])
}

_crypto_row_listed(row) if {
	_nonblank(row.asset)
	_nonblank(row.algorithm)
	_nonblank(row.usage)
}

_nonblank(v) if {
	is_string(v)
	trim_space(v) != ""
}

_crypto_plan := _fact(_root, ["pqc", "inventory", "migration_plan_exists"])

_crypto_plan_problems contains "evidence missing: pqc.inventory.migration_plan_exists not collected" if _crypto_plan == null

_crypto_plan_problems contains "pqc.inventory.migration_plan_exists is false: no migration plan" if _crypto_plan == false

_crypto_plan_problems contains msg if {
	_crypto_plan != null
	not is_boolean(_crypto_plan)
	msg := sprintf("evidence invalid: pqc.inventory.migration_plan_exists is not a boolean (got %s)", [type_name(_crypto_plan)])
}

# ── 500.16 — Incident Response Plan ──────────────────────────────────────────

violations contains msg if {
	note := _unmet(_root, ["incident_response", "plan", "documented"])
	text := "23 NYCRR 500.16(a)(1): Written incident response plan not established and maintained"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["incident_response", "plan", "tested_annually"])
	text := "23 NYCRR 500.16(d)(1): Incident response plan not tested at least annually"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["incident_response", "plan", "roles_defined"])
	text := "23 NYCRR 500.16(a)(1)(iii): Roles and responsibilities not defined in incident response plan"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["business_continuity", "plan", "documented"])
	text := "23 NYCRR 500.16(a)(2): Business continuity and disaster recovery plan not established for cybersecurity-related disruptions"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["business_continuity", "plan", "tested_annually"])
	text := "23 NYCRR 500.16(d)(1): Business continuity and disaster recovery plan not tested at least annually with the staff and management critical to the response"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["backups", "restore_tested_annually"])
	text := "23 NYCRR 500.16(d)(2): Ability to restore critical data and information systems from backups not tested at least annually"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["backups", "protected"])
	text := "23 NYCRR 500.16(e): Backups necessary to restore material operations not maintained, or not adequately protected from unauthorized alteration or destruction"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["incident_response", "plans", "distributed_and_accessible"])
	text := "23 NYCRR 500.16(b): Current copies of the incident response and BCDR plans not distributed or otherwise accessible, including during a cybersecurity event, to all employees needed to implement them"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["incident_response", "plans", "role_training_provided"])
	text := "23 NYCRR 500.16(c): Employees responsible for implementing the incident response and BCDR plans not trained in their roles and responsibilities"
	msg := concat("", [text, note])
}

# ── 500.17 — Notices to Superintendent ───────────────────────────────────────

violations contains msg if {
	note := _unmet(_root, ["superintendent_notice", "process", "within_72_hours"])
	text := "23 NYCRR 500.17(a)(1): Process not established to notify DFS Superintendent within 72 hours of determining that a cybersecurity incident has occurred"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["superintendent_notice", "annual_certification", "filed"])
	text := "23 NYCRR 500.17(b)(1): Annual certification of material compliance, or acknowledgment of noncompliance, not filed with DFS Superintendent by April 15"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["superintendent_notice", "process", "updates_and_requested_information"])
	text := "23 NYCRR 500.17(a)(2): Process not established to promptly provide information the superintendent requests about a notified incident and to update and supplement it"
	msg := concat("", [text, note])
}

violations contains msg if {
	note := _unmet(_root, ["superintendent_notice", "extortion_payment", "process"])
	text := "23 NYCRR 500.17(c): Process not established to notify the superintendent within 24 hours of an extortion payment made in connection with a cybersecurity event, and to give within 30 days a written description of why the payment was necessary, the alternatives and diligence considered, and compliance with applicable rules"
	msg := concat("", [text, note])
}

# ── Compliance Report ────────────────────────────────────────────────────────

# Defaults — without these, an undefined input field makes the
# entire compliance_report object undefined (Rego v1 behavior).
default assessment_date := "unknown"

assessment_date := input.assessment_date

default dfs_license_number := "unknown"

dfs_license_number := input.dfs_license_number

default entity_name := "unknown"

entity_name := input.entity_name

default entity_type := "unknown"

entity_type := input.entity_type

compliance_report := {
	"framework": "NY DFS Cybersecurity Regulation",
	"regulation": "23 NYCRR Part 500 (second amendment, Nov 2023; final tranche enforceable 2025-11-01)",
	"entity_name": entity_name,
	"entity_type": entity_type,
	"dfs_license": dfs_license_number,
	"assessed_at": assessment_date,
	"compliant": compliant,
	"total_controls": total_controls,
	"violations": violations,
	"violation_count": count(violations),
	"failed_controls": count(violations),
	"passed_controls": (total_controls - count(violations)) - not_applicable_controls,
	"not_applicable_controls": not_applicable_controls,
	"not_evaluated": not_evaluated,
}

# ── Counting ─────────────────────────────────────────────────────────────────
# 46 controls, one finding each. By section of 23 NYCRR 500:
#   .2: 2 · .3: 3 · .4: 3 · .5: 3 · .6: 3 · .7: 4 · .9: 3 · .10: 2 · .11: 4 · .12: 4 · .13: 3
#   .14: 3 · .15: 3 · .16: 9 · .17: 4  = 53
# 500.16(b), (c), (d)(1) BCDR testing, (d)(2) restore testing and (e) backups, and 500.17(a)(2) and (c),
# were added on 2026-12-25 (validation against the regulation text); the total was 46 before.
# One of them (under .15) is the optional cryptographic inventory evidence check toward 500.15(a), which reads
# input.pqc.* and reports every problem with that evidence in one finding. It is evaluated only when the caller
# supplies input.pqc; otherwise it is out of scope, counted once in not_applicable_controls, listed in
# not_evaluated, and never a pass or a violation. 500.13 has three controls (the asset inventory of
# information systems, the retention policy and the disposal fact); input.pqc is not read for it.
# The module has 47 check rules: the two attested 500.13(a) rules are one control (the asset inventory is
# maintained and tracks the required fields). The field rule fires only when the inventory is stated as
# maintained and the other fires only when it is not, so they never report together and a failed
# control is one finding. The total was declared as 44, from before the 2025-11-01 tranche added the
# 500.12 all-individuals check: 45 findings sat beside 44 and failed_controls was capped (audit
# 2026-11-24).
total_controls := 53

default not_applicable_controls := 1

not_applicable_controls := 0 if _pqc_supplied

default not_evaluated := [{
	"control": "23 NYCRR 500.15(a)",
	"check": "cryptographic inventory evidence toward encryption that meets industry standards",
	"reason": "input.pqc was not supplied; this optional evidence check is neither passed nor failed. The attested encryption.nonpublic_info facts above still apply.",
}]

not_evaluated := [] if _pqc_supplied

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
