package cra.citation_lock_test

import rego.v1

# Locks the citation of a CRA check to the fact it reads (audit 2026-12-07), the same shape as the CSA CCM id
# lock. The citations are those of Regulation (EU) 2024/2847 as published in the Official Journal (OJ L,
# 2024/2847, 20.11.2024). Each row was read against that text; the comment on a row is what the provision
# says. To move a check to another provision, change the message in the module, this table and the CHANGELOG
# together: a citation cannot drift without this test failing.
#
# A row is: the citation (the literal prefix of the finding), the module, the yes/no fact the check reads, and
# the facts that switch the obligation on ("when"). A row written _p(...) is a good-practice check (owner decision
# 2026-12-16): it tests something the regulation does not require, so its finding is in the module's
# `good_practice` set, starts with the good-practice marker and names no provision. The argument of _p is the
# provision the check used to be filed under; it is kept in the table as a record and is not in the finding.

_practice := "Good practice (not a requirement of the regulation)"

_p(formerly) := _practice if is_string(formerly)

_lock := [
	# ── Article 13, manufacturers ────────────────────────────────────────────────────────────────────────
	# 13(1) designed, developed and produced in accordance with Annex I Part I
	{"cite": "CRA Art.13(1)", "module": "manufacturer_obligations", "fact": "manufacturer.essential_requirements.met"},
	# 13(2) undertake an assessment of the cybersecurity risks
	{"cite": "CRA Art.13(2)", "module": "manufacturer_obligations", "fact": "manufacturer.risk_assessment.performed"},
	# 13(4) include the risk assessment in the technical documentation
	{"cite": "CRA Art.13(4)", "module": "manufacturer_obligations", "fact": "manufacturer.risk_assessment.in_technical_documentation"},
	# 13(5) due diligence when integrating components sourced from third parties
	{"cite": "CRA Art.13(5)", "module": "manufacturer_obligations", "fact": "manufacturer.third_party_components.due_diligence_performed"},
	# 13(6) a vulnerability identified in an integrated component is reported to its maintainer and remediated
	{"cite": "CRA Art.13(6)", "module": "manufacturer_obligations", "fact": "manufacturer.third_party_components.vulnerabilities_monitored"},
	# 13(8) vulnerabilities handled for the support period; the manufacturer determines the support period
	{"cite": "CRA Art.13(8)", "module": "manufacturer_obligations", "fact": "manufacturer.vulnerability_handling.lifetime_coverage"},
	{"cite": "CRA Art.13(8)", "module": "manufacturer_obligations", "fact": "manufacturer.support_period.declared"},
	# 13(18) the product is accompanied by the information and instructions of Annex II
	{"cite": "CRA Art.13(18)", "module": "manufacturer_obligations", "fact": "manufacturer.user_information.instructions_provided"},
	# 13(19) second subparagraph: where technically feasible, a notification that the product has reached the
	# end of its support period. Not 13(14) (conformity of series production); no advance-notice period exists.
	{"cite": "CRA Art.13(19)", "module": "manufacturer_obligations", "fact": "manufacturer.eol.end_of_support_notification_planned"},
	# 13(22) information on reasoned request and cooperation with the market surveillance authority
	{"cite": "CRA Art.13(22)", "module": "manufacturer_obligations", "fact": "manufacturer.market_surveillance.cooperation_committed"},
	# Article 13 names no product security role
	{"cite": _p("CRA Art.13"), "module": "manufacturer_obligations", "fact": "manufacturer.governance.product_security_role_assigned"},
	# ── Article 18, authorised representatives (three paragraphs; 18(3) has points (a) to (c)) ───────────
	# 18(1) a manufacturer may appoint one by a written mandate; appointing is not an obligation
	{"cite": "CRA Art.18(1)", "module": "authorised_representative", "fact": "authorised_representative.written_mandate_in_place", "when": {"authorised_representative": {"appointed": true}}},
	{"cite": _p("CRA Art.18"), "module": "authorised_representative", "fact": "authorised_representative.appointed", "when": {"authorised_representative": {"manufacturer_outside_eu": true}}},
	# 18(3) the mandate allows at least (a) keeping the declaration and the technical documentation for at
	# least 10 years, (b) information on reasoned request, (c) cooperation on eliminating the risks
	{"cite": "CRA Art.18(3)", "module": "authorised_representative", "fact": "authorised_representative.mandate_enables_required_tasks", "when": {"authorised_representative": {"appointed": true}}},
	{"cite": "CRA Art.18(3)(a)", "module": "authorised_representative", "fact": "authorised_representative.tasks.keeps_declaration_of_conformity", "when": {"authorised_representative": {"appointed": true}}},
	{"cite": "CRA Art.18(3)(a)", "module": "authorised_representative", "fact": "authorised_representative.tasks.keeps_technical_documentation", "when": {"authorised_representative": {"appointed": true}}},
	{"cite": "CRA Art.18(3)(a)", "module": "authorised_representative", "fact": "authorised_representative.tasks.retention_10_years", "when": {"authorised_representative": {"appointed": true}}},
	{"cite": "CRA Art.18(3)(b)", "module": "authorised_representative", "fact": "authorised_representative.tasks.provide_info_on_request", "when": {"authorised_representative": {"appointed": true}}},
	{"cite": "CRA Art.18(3)(c)", "module": "authorised_representative", "fact": "authorised_representative.tasks.cooperate_on_cyber_risk_action", "when": {"authorised_representative": {"appointed": true}}},
	# not in Article 18: reporting a manufacturer breach, ending the mandate, contact details in user information
	{"cite": _p("CRA Art.18"), "module": "authorised_representative", "fact": "authorised_representative.tasks.notified_competent_authority", "when": {"authorised_representative": {"appointed": true, "manufacturer_breaching_cra": true}}},
	{"cite": _p("CRA Art.18"), "module": "authorised_representative", "fact": "authorised_representative.tasks.mandate_termination_considered", "when": {"authorised_representative": {"appointed": true, "manufacturer_breaching_cra": true}}},
	{"cite": _p("CRA Art.18"), "module": "authorised_representative", "fact": "authorised_representative.contact_in_user_info", "when": {"authorised_representative": {"appointed": true}}},
	# ── Article 19, importers ────────────────────────────────────────────────────────────────────────────
	# 19(2) before placing on the market: (a) conformity assessment carried out, (b) technical documentation
	# drawn up, (c) CE marking, declaration of conformity and Annex II information accompany the product
	{"cite": "CRA Art.19(2)(a)", "module": "importer_obligations", "fact": "importer.verification.conformity_assessment_performed"},
	{"cite": "CRA Art.19(2)(b)", "module": "importer_obligations", "fact": "importer.verification.technical_documentation_exists"},
	{"cite": "CRA Art.19(2)(c)", "module": "importer_obligations", "fact": "importer.verification.ce_marking_present"},
	{"cite": "CRA Art.19(2)(c)", "module": "importer_obligations", "fact": "importer.verification.declaration_of_conformity_accompanies_product"},
	# 19(3) no placing of a non-conforming product; a significant cybersecurity risk is told to the
	# manufacturer and the market surveillance authorities
	{"cite": "CRA Art.19(3)", "module": "importer_obligations", "fact": "importer.risk_awareness.manufacturer_informed", "when": {"importer": {"risk_awareness": {"product_presents_cyber_risk": true}}}},
	{"cite": "CRA Art.19(3)", "module": "importer_obligations", "fact": "importer.risk_awareness.market_surveillance_informed", "when": {"importer": {"risk_awareness": {"significant_risk": true}}}},
	# 19(4) name and contact details of the importer on the product, its packaging or an accompanying document
	{"cite": "CRA Art.19(4)", "module": "importer_obligations", "fact": "importer.identification.name_on_product"},
	{"cite": "CRA Art.19(4)", "module": "importer_obligations", "fact": "importer.identification.postal_address_on_product"},
	# 19(5) immediate corrective measures, or withdrawal or recall, for a product placed on the market
	{"cite": "CRA Art.19(5)", "module": "importer_obligations", "fact": "importer.corrective_action.taken_immediately", "when": {"importer": {"non_conformity_known": true}}},
	# 19(6) a copy of the declaration kept for at least 10 years; 19(7) information and cooperation
	{"cite": "CRA Art.19(6)", "module": "importer_obligations", "fact": "importer.cooperation.documentation_available_10_years"},
	{"cite": "CRA Art.19(7)", "module": "importer_obligations", "fact": "importer.cooperation.cooperate_with_authorities"},
	# Article 19 has no storage or transport sentence
	{"cite": _p("CRA Art.19"), "module": "importer_obligations", "fact": "importer.handling.storage_transport_preserves_compliance"},
	# ── Article 20, distributors ─────────────────────────────────────────────────────────────────────────
	# 20(2) before making available: (a) CE marking, (b) manufacturer and importer met Art.13(15), (16), (18),
	# (19), (20) and Art.19(4)
	{"cite": "CRA Art.20(2)(a)", "module": "distributor_obligations", "fact": "distributor.verification.ce_marking_present"},
	{"cite": "CRA Art.20(2)(b)", "module": "distributor_obligations", "fact": "distributor.verification.declaration_of_conformity_provided"},
	# 20(3) no making available of a non-conforming product; a significant cybersecurity risk is told to the
	# manufacturer and the market surveillance authorities without undue delay
	{"cite": "CRA Art.20(3)", "module": "distributor_obligations", "fact": "distributor.action.availability_suspended", "when": {"distributor": {"non_conformity_suspected": true}}},
	{"cite": "CRA Art.20(3)", "module": "distributor_obligations", "fact": "distributor.action.manufacturer_informed", "when": {"distributor": {"non_conformity_suspected": true}}},
	# 20(4) corrective measures, withdrawal or recall; authorities told at once of a significant risk
	{"cite": "CRA Art.20(4)", "module": "distributor_obligations", "fact": "distributor.risk_awareness.market_surveillance_informed", "when": {"distributor": {"risk_awareness": {"significant_risk_known": true}}}},
	{"cite": "CRA Art.20(4)", "module": "distributor_obligations", "fact": "distributor.corrective_action.taken", "when": {"distributor": {"non_conformity_confirmed": true}}},
	# 20(5) information on reasoned request and cooperation
	{"cite": "CRA Art.20(5)", "module": "distributor_obligations", "fact": "distributor.cooperation.provide_info_on_request"},
	# Article 20 has no storage or transport sentence
	{"cite": _p("CRA Art.20"), "module": "distributor_obligations", "fact": "distributor.handling.storage_preserves_compliance"},
	# ── Article 3(30) and Article 22, substantial modification (3(40) is 'vulnerability') ───────────────
	{"cite": _p("CRA Art.3(30) / Art.22 readiness"), "module": "substantial_modification", "fact": "substantial_modification.assessment_process.documented"},
	{"cite": _p("CRA Art.3(30) / Art.22 readiness"), "module": "substantial_modification", "fact": "substantial_modification.assessment_process.criteria_published"},
	{"cite": _p("CRA Art.22 readiness"), "module": "substantial_modification", "fact": "substantial_modification.assessment_process.reviewed_annually"},
	# 22(1) another person who substantially modifies and makes available is considered a manufacturer;
	# 22(2) Articles 13 and 14 apply for the affected part, or the whole product
	{"cite": "CRA Art.22(1)", "module": "substantial_modification", "fact": "substantial_modification.modifier_assumed_manufacturer_obligations", "when": {"substantial_modification": {"modification_classified_substantial": true, "modifier_is_not_original_manufacturer": true}}},
	{"cite": "CRA Art.22(2)", "module": "substantial_modification", "fact": "substantial_modification.conformity_reassessment.performed", "when": {"substantial_modification": {"modification_classified_substantial": true}}},
	# ── Annex V, EU declaration of conformity (eight points) ─────────────────────────────────────────────
	{"cite": "CRA Annex V(1)", "module": "declaration_of_conformity", "fact": "declaration_of_conformity.product_identification.model_id"},
	{"cite": "CRA Annex V(2)", "module": "declaration_of_conformity", "fact": "declaration_of_conformity.manufacturer.name"},
	{"cite": "CRA Annex V(3)", "module": "declaration_of_conformity", "fact": "declaration_of_conformity.statement_of_sole_responsibility"},
	{"cite": "CRA Annex V(4)", "module": "declaration_of_conformity", "fact": "declaration_of_conformity.object_description.sufficient_for_traceability"},
	{"cite": "CRA Annex V(5)", "module": "declaration_of_conformity", "fact": "declaration_of_conformity.conformity_statement.references_cra"},
	{"cite": "CRA Annex V(6)", "module": "declaration_of_conformity", "fact": "declaration_of_conformity.standards.harmonised_standards_referenced"},
	{"cite": "CRA Annex V(7)", "module": "declaration_of_conformity", "fact": "declaration_of_conformity.notified_body.id_number", "when": {"declaration_of_conformity": {"notified_body": {"involved": true}}}},
	{"cite": "CRA Annex V(8)", "module": "declaration_of_conformity", "fact": "declaration_of_conformity.signature.signed_for_manufacturer"},
	# point 8 is "Additional information"; the annex does not ask for the support period (there is no point 9)
	{"cite": _p("CRA Annex V(8)"), "module": "declaration_of_conformity", "fact": "declaration_of_conformity.additional_info.support_period_stated"},
	# 28(2) the declaration is available in the languages the Member State requires
	{"cite": "CRA Art.28(2)", "module": "declaration_of_conformity", "fact": "declaration_of_conformity.languages.translated_for_member_states"},
	# ── Annex VII, technical documentation (eight points; point 6 has no sub-points) ─────────────────────
	{"cite": "CRA Annex VII(1)(a)", "module": "technical_documentation", "fact": "technical_documentation.product_description.intended_purpose"},
	{"cite": "CRA Annex VII(2)(a)", "module": "technical_documentation", "fact": "technical_documentation.design.architecture_diagram"},
	{"cite": "CRA Annex VII(2)(b)", "module": "technical_documentation", "fact": "technical_documentation.sbom.included"},
	{"cite": "CRA Annex VII(3)", "module": "technical_documentation", "fact": "technical_documentation.risk_assessment.documented"},
	{"cite": "CRA Annex VII(4)", "module": "technical_documentation", "fact": "technical_documentation.product_description.support_period_declared"},
	{"cite": "CRA Annex VII(6)", "module": "technical_documentation", "fact": "technical_documentation.testing.results_documented"},
	# 32(3) class II and 32(4) critical products use a procedure with a notified body or a certification scheme
	{"cite": "CRA Art.32(3) / Art.32(4)", "module": "technical_documentation", "fact": "technical_documentation.testing.third_party_assessment", "when": {"technical_documentation": {"product": {"classification": "important_class_2"}}}},
	# 13(13) technical documentation at the disposal of the authorities for at least 10 years
	{"cite": "CRA Art.13(13)", "module": "technical_documentation", "fact": "technical_documentation.retention.maintained_10_years"},
	# ── Annex I Part I, point (2): (d) access control, (f) integrity (Annex I has no point 4, 6 or 6(b)) ──
	{"cite": _p("CRA Annex I Part I (2)(f)"), "module": "crypto_evidence", "fact": "cryptography.signing.anti_rollback_enforced"},
	{"cite": _p("CRA Annex I Part I (2)(f) (interaction with (2)(d))"), "module": "crypto_evidence", "fact": "cryptography.signing.hardware_backed_key_storage", "when": {"cryptography": {"signing": {"in_use": true}}}},
	{"cite": _p("CRA Annex I Part I (2)(d) (auth interaction)"), "module": "crypto_evidence", "fact": "cryptography.fips_validated"},
	# ── Annex II, information and instructions to the user ───────────────────────────────────────────────
	# (7) the end date of the support period; (9) where the SBOM can be accessed, if it is made available
	{"cite": "CRA Annex II(7)", "module": "user_information", "fact": "user_information.support_period.end_of_support_date_disclosed"},
	{"cite": "CRA Annex II(9)", "module": "user_information", "fact": "user_information.sbom_access.disclosed_to_user"},
]

# The input of a row: the facts that switch the obligation on, and the fact itself with the given value.
_input(row, value) := object.union(object.get(row, "when", {}), _nested(split(row.fact, "."), value))

# Fact paths in the table are two to four names deep (Rego has no recursion).
_nested(p, value) := {p[0]: {p[1]: value}} if count(p) == 2

_nested(p, value) := {p[0]: {p[1]: {p[2]: value}}} if count(p) == 3

_nested(p, value) := {p[0]: {p[1]: {p[2]: {p[3]: value}}}} if count(p) == 4

test_every_fact_path_is_two_to_four_names_deep if {
	every row in _lock {
		count(split(row.fact, ".")) in {2, 3, 4}
	}
}

# Findings that state a result. A finding about a fact that was not collected carries "evidence" or
# "applicability not determined" and is the same whatever the value of the row's fact.
# A good-practice row (cite == _practice) is read from the module's `good_practice` set and not from `violation`.
_stated(m) if {
	not contains(m, "evidence missing")
	not contains(m, "evidence invalid")
	not contains(m, "applicability not determined")
}

_clean(module, "violation", inp) := {m |
	some m in data.cra[module].violation with input as inp
	_stated(m)
}

_clean(module, "good_practice", inp) := {m |
	some m in data.cra[module].good_practice with input as inp
	_stated(m)
}

_set_of(row) := "good_practice" if row.cite == _practice

_set_of(row) := "violation" if row.cite != _practice

# The fact answered "no" adds exactly one finding to the fact answered "yes", and it carries the locked citation.
_row_holds(row) if {
	which := _set_of(row)
	added := _clean(row.module, which, _input(row, false)) - _clean(row.module, which, _input(row, true))
	count(added) == 1
	some m in added
	startswith(m, concat("", [row.cite, ": "]))
}

_slice(xs, i, n) := [x | some j, x in xs; j % n == i]

test_every_fact_is_filed_under_its_locked_citation_0 if every row in _slice(_lock, 0, 3) {
	_row_holds(row)
}

test_every_fact_is_filed_under_its_locked_citation_1 if every row in _slice(_lock, 1, 3) {
	_row_holds(row)
}

test_every_fact_is_filed_under_its_locked_citation_2 if every row in _slice(_lock, 2, 3) {
	_row_holds(row)
}

# The lock itself must not be vacuous: every module of the table is loaded and reports on an empty input.
test_every_locked_module_reports if {
	every row in _lock {
		count(data.cra[row.module].violation) > 0 with input as {}
	}
}

# ── Article 18(2): what may not be in the mandate ────────────────────────────────────────────────────────
# Art.13(1) to (11), Art.13(12) first subparagraph and Art.13(14) "shall not form part of the authorised
# representative's mandate". Compliance with the essential requirements is Art.13(1): in the list. Carrying
# out the conformity assessment is Art.13(12) second subparagraph: not in the list, so that check is practice.
_rep(tasks) := {"authorised_representative": {"appointed": true, "manufacturer_outside_eu": true, "tasks": tasks}}

test_delegated_essential_requirements_is_art_18_2 if {
	v := data.cra.authorised_representative.violation with input as _rep({"essential_requirements_delegated": true})
	some m in v
	startswith(m, "CRA Art.18(2): Manufacturer's obligation to ensure essential requirements compliance has been delegated")
}

test_delegated_conformity_assessment_is_practice if {
	v := data.cra.authorised_representative.violation with input as _rep({"conformity_assessment_delegated": true})
	a := data.cra.authorised_representative.good_practice with input as _rep({"conformity_assessment_delegated": true})
	some m in a
	startswith(m, "Good practice (not a requirement of the regulation): The manufacturer's conformity assessment has been delegated")
	not _any_contains(v, "conformity assessment has been delegated")
	a == data.cra.authorised_representative.advisory with input as _rep({"conformity_assessment_delegated": true})
}

# ── End of support: Art.13(19), no advance-notice period ─────────────────────────────────────────────────
test_end_of_support_notice_is_art_13_19_without_a_period if {
	v := data.cra.manufacturer_obligations.violation with input as {"manufacturer": {"eol": {"end_of_support_notification_planned": false}}}
	"CRA Art.13(19): No provision to notify users that the product has reached the end of its support period (required where technically feasible)" in v
	not _any_contains(v, "12 months")
	not _any_contains(v, "Art.13(14)")
}

# ── Article 14 clocks: 24 hours, 72 hours, 14 days, one month ────────────────────────────────────────────
# 14(2)(a) early warning within 24 hours; 14(2)(b) vulnerability notification within 72 hours; 14(2)(c) final
# report no later than 14 days after a corrective or mitigating measure is available; 14(4)(a) and (b) the
# same 24 and 72 hours for a severe incident; 14(4)(c) final report within one month of the 14(4)(b)
# notification.
test_article_14_citations_exist_on_an_empty_input if {
	v := data.cra.incident_reporting.violation with input as {}
	every cite in ["CRA Art.14(1): ", "CRA Art.14(3): ", "CRA Art.14(8): "] {
		_any_startswith(v, cite)
	}
}

# ── Provisions that do not exist, or do not say what was attributed to them ──────────────────────────────
# Art.3(40) is 'vulnerability' (substantial modification is 3(30)); Art.13(14) is series production; Article 18
# ends at 18(3)(c); Annex I is Part I points (1) and (2)(a) to (m) and Part II points (1) to (8), so "Annex I.4",
# "Annex I.6" and "Annex I.6(b)" name nothing; Annex V ends at point 8; Annex VII point 6 has no sub-points.
_retired := [
	"Art.3(40)", "Art. 3(40)", "Art.13(14)", "Art.18(3)(d)", "Art.18(5)", "Annex I.4", "Annex I.5", "Annex I.6",
	"Annex V.9", "Annex V(9)", "Annex VII.6(b)", "12 months", "12-month",
]

_modules := [
	"authorised_representative", "conformity_assessment", "crypto_evidence", "declaration_of_conformity",
	"distributor_obligations", "essential_requirements", "foss_exclusion", "importer_obligations",
	"incident_reporting", "manufacturer_obligations", "online_marketplace", "oss_steward",
	"substantial_modification", "supply_chain_evidence", "technical_documentation", "user_information",
	"vulnerability_handling",
]

# Every row of the table answered "no", with its switches on, in one input per module; and the empty input.
_all_no(module) := object.union_n([_input(row, false) | some row in _lock; row.module == module])

test_no_finding_cites_a_retired_provision if {
	every module in _modules {
		every inp in [{}, _all_no(module)] {
			v := data.cra[module].violation with input as inp
			every m in v {
				every gone in _retired {
					not contains(m, gone)
				}
			}
		}
	}
}

# The two evidence bridges are left out: their report needs the upstream package (data.supply_chain.slsa_governance,
# data.iso27001.cryptography), which is not loaded when this directory is tested alone.
_bridges := {"crypto_evidence", "supply_chain_evidence"}

test_report_families_cite_no_retired_provision if {
	every module in _modules {
		_family_is_clean(module)
	}
}

_family_is_clean(module) if module in _bridges

_family_is_clean(module) if {
	not module in _bridges
	r := data.cra[module].compliance_report with input as {}
	every gone in _retired {
		not contains(r.family, gone)
	}
}

test_substantial_modification_family_names_art_3_30 if {
	r := data.cra.substantial_modification.compliance_report with input as {}
	r.family == "Article 22 (definition: Art. 3(30))"
}

_any_contains(v, text) if {
	some m in v
	contains(m, text)
}

_any_startswith(v, text) if {
	some m in v
	startswith(m, text)
}
