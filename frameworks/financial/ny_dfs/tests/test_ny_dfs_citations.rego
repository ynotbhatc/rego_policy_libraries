# Citation tests (weekly audit 2026-12-07, H1). Each finding id is the paragraph of 23 NYCRR Part 500 as
# amended by the Second Amendment (effective 2023-11-01), and each sentence states the obligation and the
# number that paragraph carries. The table below maps a fact to its one finding, so a letter or a period
# cannot drift without a test failing.

package ny_dfs.citations_test

import rego.v1

fx := data.ny_dfs.evidence_rule_test.all_pass_input

# fact path (dotted) → the one finding a collected false produces
expected := {
	"cybersecurity_program.exists": "23 NYCRR 500.2(a): Cybersecurity program not established to protect information systems and nonpublic information",
	"cybersecurity_policy.annual_review": "23 NYCRR 500.3: Cybersecurity policy not reviewed and approved at least annually",
	"ciso.annual_report.includes_material_issues": "23 NYCRR 500.4(b)(3), (b)(5): CISO annual report does not address material cybersecurity risks and material cybersecurity events",
	"testing.penetration_test.annual": "23 NYCRR 500.5(a)(1): Annual penetration testing of information systems not performed",
	"testing.vulnerability_assessment.at_risk_assessment_frequency": "23 NYCRR 500.5(a)(2): Automated scans of information systems, with manual review of systems the scans do not cover, not conducted at the frequency determined by the risk assessment and promptly after material system changes",
	"testing.findings.remediation_tracked": "23 NYCRR 500.5(c): Vulnerabilities found by penetration tests and scans not tracked to timely remediation, prioritized by risk",
	"audit_trail.systems.tamper_resistant": "23 NYCRR 500.6(a): Audit trail systems not securely maintained — not protected against tampering and alteration",
	"audit_trail.retention.minimum_5_years_financial": "23 NYCRR 500.6(b): Records of material financial transactions (500.6(a)(1)) not retained for not fewer than 5 years",
	"audit_trail.retention.minimum_3_years_cybersecurity_events": "23 NYCRR 500.6(b): Cybersecurity event audit trail records (500.6(a)(2)) not retained for not fewer than 3 years",
	"access_control.least_privilege.enforced": "23 NYCRR 500.7(a)(1): Least privilege not enforced — user access privileges not limited to those necessary to perform the user's job",
	"access_control.privileged_accounts.regular_review": "23 NYCRR 500.7(a)(4): User access privileges, privileged accounts included, not reviewed at least annually with unneeded accounts and access removed or disabled",
	"access_control.terminated_users.prompt_revocation": "23 NYCRR 500.7(a)(6): Access not promptly terminated following departures",
	"access_control.password_policy.strong": "23 NYCRR 500.7(b): Written password policy that meets industry standards not implemented",
	"risk_assessment.conducted": "23 NYCRR 500.9(a): Cybersecurity risk assessment not conducted",
	"risk_assessment.periodic_review": "23 NYCRR 500.9(a): Risk assessment not reviewed and updated at least annually and on a material change to cyber risk",
	"risk_assessment.covers_nonpublic_information": "23 NYCRR 500.9(a): Risk assessment does not address risks to nonpublic information collected or stored",
	"personnel.qualified_staff.available": "23 NYCRR 500.10(a)(1): Qualified cybersecurity personnel not employed or engaged",
	"personnel.training.cybersecurity.updates_and_training_provided": "23 NYCRR 500.10(a)(2): Cybersecurity personnel not provided with cybersecurity updates and training sufficient to address relevant cybersecurity risks",
	"third_party.policy.documented": "23 NYCRR 500.11(a): Written third-party service provider security policy not implemented",
	"third_party.contracts.security_controls_required": "23 NYCRR 500.11(a)(2), (b): Third-party contracts do not require the minimum cybersecurity practices the covered entity sets",
	"third_party.contracts.prompt_notification_required": "23 NYCRR 500.11(b)(3): Third-party contracts do not require notice to the covered entity of cybersecurity events",
	"third_party.assessment.periodic_due_diligence": "23 NYCRR 500.11(a)(4): Periodic assessment of third-party service providers not conducted",
	"mfa.remote_access.enforced": "23 NYCRR 500.12(a)(1): MFA not implemented for remote access to information systems",
	"mfa.third_party_applications.enforced": "23 NYCRR 500.12(a)(2): MFA not implemented for remote access to third-party applications, cloud-based ones included, from which nonpublic information is accessible",
	"mfa.privileged_accounts.enforced": "23 NYCRR 500.12(a)(3): MFA not implemented for privileged account access",
	"asset_inventory.tracks_required_fields": "23 NYCRR 500.13(a)(1): asset inventory does not track the required fields — owner, location, classification/sensitivity, support expiration date, recovery time objectives",
	"data_retention.policy.documented": "23 NYCRR 500.13(b): Data retention and disposal policy not documented",
	"data_retention.nonpublic_info.disposed_when_no_longer_needed": "23 NYCRR 500.13(b): Nonpublic information not securely disposed when no longer needed",
	"monitoring.user_activity.privileged_users_monitored": "23 NYCRR 500.14(a)(1): Authorized user activity not monitored to detect unauthorized access",
	"training.security_awareness.annual": "23 NYCRR 500.14(a)(3): Annual cybersecurity awareness training that includes social engineering not provided to all personnel",
	"monitoring.anomalous_activity.systems_in_place": "23 NYCRR 500.14(b)(1): Endpoint detection and response solution not in place to monitor anomalous activity (required of class A companies)",
	"encryption.nonpublic_info.in_transit": "23 NYCRR 500.15(a): Nonpublic information not encrypted in transit over external networks",
	"encryption.nonpublic_info.at_rest": "23 NYCRR 500.15(a): Nonpublic information not encrypted at rest",
	"incident_response.plan.documented": "23 NYCRR 500.16(a)(1): Written incident response plan not established and maintained",
	"incident_response.plan.roles_defined": "23 NYCRR 500.16(a)(1)(iii): Roles and responsibilities not defined in incident response plan",
	"business_continuity.plan.documented": "23 NYCRR 500.16(a)(2): Business continuity and disaster recovery plan not established for cybersecurity-related disruptions",
	"incident_response.plan.tested_annually": "23 NYCRR 500.16(d)(1): Incident response plan not tested at least annually",
	"superintendent_notice.process.within_72_hours": "23 NYCRR 500.17(a)(1): Process not established to notify DFS Superintendent within 72 hours of determining that a cybersecurity incident has occurred",
	"business_continuity.plan.tested_annually": "23 NYCRR 500.16(d)(1): Business continuity and disaster recovery plan not tested at least annually with the staff and management critical to the response",
	"backups.restore_tested_annually": "23 NYCRR 500.16(d)(2): Ability to restore critical data and information systems from backups not tested at least annually",
	"backups.protected": "23 NYCRR 500.16(e): Backups necessary to restore material operations not maintained, or not adequately protected from unauthorized alteration or destruction",
	"incident_response.plans.distributed_and_accessible": "23 NYCRR 500.16(b): Current copies of the incident response and BCDR plans not distributed or otherwise accessible, including during a cybersecurity event, to all employees needed to implement them",
	"incident_response.plans.role_training_provided": "23 NYCRR 500.16(c): Employees responsible for implementing the incident response and BCDR plans not trained in their roles and responsibilities",
	"superintendent_notice.process.updates_and_requested_information": "23 NYCRR 500.17(a)(2): Process not established to promptly provide information the superintendent requests about a notified incident and to update and supplement it",
	"superintendent_notice.extortion_payment.process": "23 NYCRR 500.17(c): Process not established to notify the superintendent within 24 hours of an extortion payment made in connection with a cybersecurity event, and to give within 30 days a written description of why the payment was necessary, the alternatives and diligence considered, and compliance with applicable rules",
	"superintendent_notice.annual_certification.filed": "23 NYCRR 500.17(b)(1): Annual certification of material compliance, or acknowledgment of noncompliance, not filed with DFS Superintendent by April 15",
}

_findings(inp) := v if {
	v := data.ny_dfs.main.violations with input as inp
}

_with(path, value) := json.patch(fx, [{"op": "replace", "path": split(path, "."), "value": value}])

test_each_fact_maps_to_its_paragraph_and_obligation if {
	count(expected) == 46
	every path, sentence in expected {
		_findings(_with(path, false)) == {sentence}
	}
}

# Fail closed: the same fact missing or as the string "true" is the same finding with the evidence problem named.
test_each_mapped_fact_fails_closed if {
	every path, sentence in expected {
		missing := _findings(json.remove(fx, [split(path, ".")]))
		missing == {concat("", [sentence, " — evidence missing: ", path, " not collected"])}
		wrong := _findings(_with(path, "true"))
		wrong == {concat("", [sentence, " — evidence invalid: ", path, " is not a boolean (got string)"])}
	}
}

# 500.6(b): five years for the financial records of (a)(1), three years for the cybersecurity-event records
# of (a)(2). The periods were the other way round before 2026-12.
test_retention_periods_are_five_years_financial_three_years_events if {
	financial := _findings(_with("audit_trail.retention.minimum_5_years_financial", false))
	every m in financial {
		contains(m, "financial transactions")
		contains(m, "not fewer than 5 years")
		not contains(m, "3 years")
	}
	count(financial) == 1
	events := _findings(_with("audit_trail.retention.minimum_3_years_cybersecurity_events", false))
	every m in events {
		contains(m, "Cybersecurity event")
		contains(m, "not fewer than 3 years")
		not contains(m, "5 years")
	}
	count(events) == 1
}

# The fact names that stated the periods the wrong way round are not read: sending only them leaves both
# retention findings standing as missing evidence.
test_old_retention_fact_names_are_not_read if {
	old := json.patch(fx, [{"op": "replace", "path": ["audit_trail", "retention"], "value": {
		"minimum_3_years_financial": true,
		"minimum_5_years_security": true,
	}}])
	_findings(old) == {
		concat("", [expected["audit_trail.retention.minimum_5_years_financial"], " — evidence missing: audit_trail.retention.minimum_5_years_financial not collected"]),
		concat("", [expected["audit_trail.retention.minimum_3_years_cybersecurity_events"], " — evidence missing: audit_trail.retention.minimum_3_years_cybersecurity_events not collected"]),
	}
}

# Paragraphs the amended text does not have, or uses for a different duty, and the superseded sentences.
# 500.16(b) left this list on 2026-12-25: in the amended text it is the distribution of the plans (checked).
_retired := [
	"500.7(c)", "500.7(d)", "500.9(a)(2)", "500.10(b)", "500.11(a)(1)", "500.11(a)(3)", "500.12(c)",
	"500.14(a):", "500.14(b):", "Bi-annual", "minimum 3 years", "minimum 5 years",
]

test_no_finding_uses_a_retired_citation_or_sentence if {
	every doc in [{}, json.patch(fx, [{"op": "replace", "path": split(path, "."), "value": false} | some path, _ in expected])] {
		every m in _findings(doc) {
			every old in _retired {
				not contains(m, old)
			}
		}
	}
}

# 500.7(b) is the written password policy and nothing else; the annual access review is (a)(4).
test_500_7_b_is_the_password_policy_only if {
	b := {m | some m in _findings({}); startswith(m, "23 NYCRR 500.7(b):")}
	count(b) == 1
	every m in b {
		contains(m, "password policy")
	}
}

# Every finding names a paragraph of Part 500.
test_every_finding_starts_with_a_part_500_citation if {
	every m in _findings({}) {
		regex.match(`^23 NYCRR 500\.(2|3|4|5|6|7|9|10|11|12|13|14|15|16|17)(\([a-z0-9]+\))*(, \([a-z0-9]+\)(\([a-z0-9]+\))*)?( \(second amendment, enforceable 2025-11-01\))?: `, m)
	}
}

# The all-individuals MFA duty is 500.12(a); the compensating-controls exception is 500.12(b).
test_universal_mfa_cites_a_and_b if {
	v := _findings(json.patch(fx, [{"op": "replace", "path": ["mfa", "all_individuals_all_systems", "enforced"], "value": false}]))
	count(v) == 1
	every m in v {
		startswith(m, "23 NYCRR 500.12(a) (second amendment, enforceable 2025-11-01): ")
		contains(m, "(500.12(b))")
	}
}
