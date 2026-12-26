# METADATA
# title: "EU Cyber Resilience Act (CRA) — Master orchestrator"
# custom:
#   class: compliance
#   framework: cra
#   source: eu
#   domains: [eu, product-security]
#   coverage:
#     checks: 0
#     cited: 0
#     expected: 194
#     found: 246
#     scope: directory
#     density: over
#     basis: declared-total
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package cra.main

import rego.v1

# EU Cyber Resilience Act (CRA) — Master orchestrator.
#
# Regulation (EU) 2024/2847. In force 10 Dec 2024 (OJ 20 Nov 2024);
# applies generally from 11 Dec 2027 — but Art.14 reporting applies
# from 11 SEPTEMBER 2026 and Chapter IV (notification bodies) from
# 11 June 2026 (Art. 71(2)).
#
# Applies to:
#   - Manufacturers           (Art.13)
#   - Authorised representatives (Art.18)
#   - Importers               (Art.19)
#   - Distributors            (Art.20)
#   - Open-source stewards    (Art.24 — new CRA category)
#
# Product classification (Article 7 + Annex III):
#   - Default (most products)
#   - Important — Class I
#   - Important — Class II  (third-party conformity assessment required)
#   - Critical               (European cybersecurity certification scheme)
#
# OPA endpoint: POST <opa_compliance>/v1/data/cra/main/compliance_report
#
# Sub-modules aggregated:
#   Annex I Part I   — Essential cybersecurity requirements         (data.cra.essential_requirements)
#   Annex I Part II  — Vulnerability handling                       (data.cra.vulnerability_handling)
#   Article 14       — Incident reporting (24h / 72h / final)       (data.cra.incident_reporting)
#   Article 31 / Annex VII — Technical documentation                (data.cra.technical_documentation)
#   Art.32 / Annex VIII — Conformity assessment + CE marking        (data.cra.conformity_assessment)
#   Article 13       — Manufacturer obligations                     (data.cra.manufacturer_obligations)
#   Article 18       — Authorised representative obligations        (data.cra.authorised_representative)
#   Article 19       — Importer obligations                         (data.cra.importer_obligations)
#   Article 20       — Distributor obligations                      (data.cra.distributor_obligations)
#   Article 24       — Open-source software steward obligations     (data.cra.oss_steward)
#   Annex II         — User information                             (data.cra.user_information)
#   Annex V          — Declaration of Conformity content            (data.cra.declaration_of_conformity)
#   Article 22       — Substantial modification (def. Art.3(30))    (data.cra.substantial_modification)
#   (non-CRA)        — Marketplace due diligence, good practice only (data.cra.online_marketplace)
#   Art.3(22)/rec.15,18 — FOSS exclusion boundary check             (data.cra.foss_exclusion)
#   evidence-bridge  — Supply-chain via data.supply_chain.slsa_governance       (data.cra.supply_chain_evidence)
#   evidence-bridge  — Crypto via data.iso27001.cryptography         (data.cra.crypto_evidence)

import data.cra.authorised_representative as ar
import data.cra.conformity_assessment as ca
import data.cra.crypto_evidence as crypto
import data.cra.declaration_of_conformity as doc
import data.cra.distributor_obligations as do_
import data.cra.essential_requirements as er
import data.cra.foss_exclusion as foss
import data.cra.importer_obligations as io_
import data.cra.incident_reporting as ir
import data.cra.manufacturer_obligations as mo
import data.cra.online_marketplace as om
import data.cra.oss_steward as oss
import data.cra.substantial_modification as sm
import data.cra.supply_chain_evidence as sce
import data.cra.technical_documentation as td
import data.cra.user_information as ui
import data.cra.vulnerability_handling as vh

default compliant := false

default entity_name := "unknown"

default product_name := "unknown"

default product_class := "unknown"

default assessed_at := "unknown"

entity_name := input.entity_name
product_name := input.product_name
product_class := input.product_class
assessed_at := input.assessment_date

er_v := [v | some v in er.violation]
vh_v := [v | some v in vh.violation]
ir_v := [v | some v in ir.violation]
td_v := [v | some v in td.violation]
ca_v := [v | some v in ca.violation]
mo_v := [v | some v in mo.violation]
ar_v := [v | some v in ar.violation]
io_v := [v | some v in io_.violation]
do_v := [v | some v in do_.violation]
oss_v := [v | some v in oss.violation]
ui_v := [v | some v in ui.violation]
doc_v := [v | some v in doc.violation]
sm_v := [v | some v in sm.violation]
foss_v := [v | some v in foss.violation]
sce_v := [v | some v in sce.violation]
crypto_v := [v | some v in crypto.violation]

# Nested 2-arg array.concat per repo convention.
_a := array.concat(er_v, vh_v)
_b := array.concat(_a, ir_v)
_c := array.concat(_b, td_v)
_d := array.concat(_c, ca_v)
_e := array.concat(_d, mo_v)
_f := array.concat(_e, ar_v)
_g := array.concat(_f, io_v)
_h := array.concat(_g, do_v)
_i := array.concat(_h, oss_v)
_j := array.concat(_i, ui_v)
_k := array.concat(_j, doc_v)
_l := array.concat(_k, sm_v)

# cra.online_marketplace is left out: all of its findings are good practice (see `good_practice` below)
_n := array.concat(_l, foss_v)
_o := array.concat(_n, sce_v)
all_violations := array.concat(_o, crypto_v)

violations := all_violations

# Failed controls, module by module. A finding "applicability not determined" (or "not evaluated") stands for the
# checks that fact switches on, and those checks cannot be judged until it is stated; so a module that holds one
# counts all its checks as failed, never as passed. Otherwise a finding is a check.
_unassessed(vs) if {
	some v in vs
	regex.match(`applicability not determined|not evaluated`, v)
}

_failed_in(vs, evaluated, _) := evaluated if _unassessed(vs)

_failed_in(vs, evaluated, unassessed) := min([evaluated, count(vs) + unassessed]) if not _unassessed(vs)

# a module whose upstream package is not loaded has no report: its own findings are then all there is to count
default _report_of_er := {}

_report_of_er := er.compliance_report

default _report_of_vh := {}

_report_of_vh := vh.compliance_report

default _report_of_ir := {}

_report_of_ir := ir.compliance_report

default _report_of_td := {}

_report_of_td := td.compliance_report

default _report_of_ca := {}

_report_of_ca := ca.compliance_report

default _report_of_mo := {}

_report_of_mo := mo.compliance_report

default _report_of_ar := {}

_report_of_ar := ar.compliance_report

default _report_of_io_ := {}

_report_of_io_ := io_.compliance_report

default _report_of_do_ := {}

_report_of_do_ := do_.compliance_report

default _report_of_oss := {}

_report_of_oss := oss.compliance_report

default _report_of_ui := {}

_report_of_ui := ui.compliance_report

default _report_of_doc := {}

_report_of_doc := doc.compliance_report

default _report_of_sm := {}

_report_of_sm := sm.compliance_report

default _report_of_foss := {}

_report_of_foss := foss.compliance_report

default _report_of_sce := {}

_report_of_sce := sce.compliance_report

default _report_of_crypto := {}

_report_of_crypto := crypto.compliance_report

_modules := [
	[er_v, object.get(_report_of_er, "controls_evaluated", count(er_v)), object.get(_report_of_er, "controls_unassessed", 0)],
	[vh_v, object.get(_report_of_vh, "controls_evaluated", count(vh_v)), object.get(_report_of_vh, "controls_unassessed", 0)],
	[ir_v, object.get(_report_of_ir, "controls_evaluated", count(ir_v)), object.get(_report_of_ir, "controls_unassessed", 0)],
	[td_v, object.get(_report_of_td, "controls_evaluated", count(td_v)), object.get(_report_of_td, "controls_unassessed", 0)],
	[ca_v, object.get(_report_of_ca, "controls_evaluated", count(ca_v)), object.get(_report_of_ca, "controls_unassessed", 0)],
	[mo_v, object.get(_report_of_mo, "controls_evaluated", count(mo_v)), object.get(_report_of_mo, "controls_unassessed", 0)],
	[ar_v, object.get(_report_of_ar, "controls_evaluated", count(ar_v)), object.get(_report_of_ar, "controls_unassessed", 0)],
	[io_v, object.get(_report_of_io_, "controls_evaluated", count(io_v)), object.get(_report_of_io_, "controls_unassessed", 0)],
	[do_v, object.get(_report_of_do_, "controls_evaluated", count(do_v)), object.get(_report_of_do_, "controls_unassessed", 0)],
	[oss_v, object.get(_report_of_oss, "controls_evaluated", count(oss_v)), object.get(_report_of_oss, "controls_unassessed", 0)],
	[ui_v, object.get(_report_of_ui, "controls_evaluated", count(ui_v)), object.get(_report_of_ui, "controls_unassessed", 0)],
	[doc_v, object.get(_report_of_doc, "controls_evaluated", count(doc_v)), object.get(_report_of_doc, "controls_unassessed", 0)],
	[sm_v, object.get(_report_of_sm, "controls_evaluated", count(sm_v)), object.get(_report_of_sm, "controls_unassessed", 0)],
	[foss_v, object.get(_report_of_foss, "controls_evaluated", count(foss_v)), object.get(_report_of_foss, "controls_unassessed", 0)],
	[sce_v, object.get(_report_of_sce, "controls_evaluated", count(sce_v)), object.get(_report_of_sce, "controls_unassessed", 0)],
	[crypto_v, object.get(_report_of_crypto, "controls_evaluated", count(crypto_v)), object.get(_report_of_crypto, "controls_unassessed", 0)],
]

failed_controls := min([total_controls, sum([_failed_in(m[0], m[1], m[2]) | some m in _modules])])

# Control counts per module (each module's compliance_report states the same numbers as `controls_evaluated`
# and `good_practice_evaluated`, and tests/test_cra_main.rego fails when a total here is not their sum): checks
# of the regulation, and good-practice checks beside them. A check is one requirement tested: a yes/no fact, or
# a threshold with its branches (the support period of Art.13(8) is one check in vulnerability_handling and one
# in manufacturer_obligations). An "evidence missing", "evidence invalid" or "applicability not determined"
# finding belongs to the check it stands for and is not counted again.
#                                               regulation  good practice
#   Annex I Part I    essential_requirements        20          0
#   Annex I Part II   vulnerability_handling        15          1
#   Article 14        incident_reporting             9          3
#   Art.31/Annex VII  technical_documentation       15          0
#   Art.32/Annex VIII conformity_assessment         11          0
#   Article 13        manufacturer_obligations      12          2
#   Article 18        authorised_representative      8          5
#   Article 19        importer_obligations          13          1
#   Article 20        distributor_obligations       14          1
#   Article 24        oss_steward                   12          1
#   Annex II          user_information              20          0
#   Annex V           declaration_of_conformity     19          1
#   Article 22        substantial_modification       9          4
#   (non-CRA adjunct) online_marketplace             0         13
#   Art.3(22)/recitals foss_exclusion                5          2
#   evidence bridge   supply_chain_evidence         10          4  (re-frames data.supply_chain.slsa_governance findings)
#   evidence bridge   crypto_evidence                2         11  (re-frames data.iso27001.cryptography findings)
# Total: 194 checks of the regulation and 49 good-practice checks across 17 modules. The first total was 196
# until 2026-12-16: essential_requirements declared 21 for its 20 checks, and vulnerability_handling counted the
# support period twice.
#
# Good practice (owner decision 2026-12-16: "Keep the cra checks and relable them as good practice"). A check
# with no provision behind it in Regulation (EU) 2024/2847 is kept with its logic. Its finding starts
# "Good practice (not a requirement of the regulation):" and names no article or annex. It is reported in
# `good_practice` and takes no part in `compliant`, `violations`, `total_controls` or `failed_controls`.
# Until that date 46 of the 49 were counted in the verdict and in a total of 242; the other three were the
# ADVISORY checks of 2026-12-07 (a non-EU manufacturer without an authorised representative, conformity
# assessment delegated to the representative, the support period stated in the declaration of conformity).
# `advisories` and `advisory_count` are kept as aliases of `good_practice` and `good_practice_count`.
total_controls := 194

good_practice_total := 49

_gp_a := array.concat([m | some m in vh.good_practice], [m | some m in ir.good_practice])
_gp_b := array.concat(_gp_a, [m | some m in mo.good_practice])
_gp_c := array.concat(_gp_b, [m | some m in ar.good_practice])
_gp_d := array.concat(_gp_c, [m | some m in io_.good_practice])
_gp_e := array.concat(_gp_d, [m | some m in do_.good_practice])
_gp_f := array.concat(_gp_e, [m | some m in oss.good_practice])
_gp_g := array.concat(_gp_f, [m | some m in doc.good_practice])
_gp_h := array.concat(_gp_g, [m | some m in sm.good_practice])
_gp_i := array.concat(_gp_h, [m | some m in om.good_practice])
_gp_j := array.concat(_gp_i, [m | some m in foss.good_practice])
_gp_k := array.concat(_gp_j, [m | some m in sce.good_practice])
good_practice := sort(array.concat(_gp_k, [m | some m in crypto.good_practice]))

# "Applicability not determined" notes on a good-practice check: the fact that switches the check on was not
# stated as true or false. A note is not a check, so it is not in `good_practice` and not in
# `good_practice_count`, which therefore never exceeds `good_practice_total` for that reason (until 2026-12-16
# the notes were inside `good_practice`).
_gpa_a := array.concat([m | some m in ar.good_practice_applicability], [m | some m in sm.good_practice_applicability])
_gpa_b := array.concat(_gpa_a, [m | some m in om.good_practice_applicability])
good_practice_applicability := sort(array.concat(_gpa_b, [m | some m in crypto.good_practice_applicability]))

# true when every module that holds good-practice checks reports them decided and met. A module's own
# `good_practice_met` is false while its applicability facts are missing, so an empty document is never "met".
default good_practice_met := false

good_practice_met if {
	every met in _module_good_practice_met {
		met == true
	}
}

_module_good_practice_met := [
	vh.good_practice_met, ir.good_practice_met, mo.good_practice_met, ar.good_practice_met,
	io_.good_practice_met, do_.good_practice_met, oss.good_practice_met, doc.good_practice_met,
	sm.good_practice_met, om.good_practice_met, foss.good_practice_met, sce.good_practice_met,
	crypto.good_practice_met,
]

advisories := good_practice

compliant if count(violations) == 0

compliance_report := {
	"framework": "EU Cyber Resilience Act (CRA)",
	"regulation": "Regulation (EU) 2024/2847",
	"in_force": "2024-11",
	"mandatory_from": "2027-12",
	"entity_name": entity_name,
	"product_name": product_name,
	"product_class": product_class,
	"assessed_at": assessed_at,
	"compliant": compliant,
	"total_controls": total_controls,
	"violations": violations,
	"violation_count": count(violations),
	"failed_controls": failed_controls,
	"passed_controls": total_controls - failed_controls,
	"good_practice_total": good_practice_total,
	"good_practice": good_practice,
	"good_practice_count": count(good_practice),
	"good_practice_applicability": good_practice_applicability,
	"good_practice_met": good_practice_met,
	"advisories": advisories,
	"advisory_count": count(advisories),
	"module_summary": {
		"essential_requirements": {"violations": count(er_v), "compliant": count(er_v) == 0},
		"vulnerability_handling": {"violations": count(vh_v), "compliant": count(vh_v) == 0, "good_practice": count(vh.good_practice)},
		"incident_reporting": {"violations": count(ir_v), "compliant": count(ir_v) == 0, "good_practice": count(ir.good_practice)},
		"technical_documentation": {"violations": count(td_v), "compliant": count(td_v) == 0},
		"conformity_assessment": {"violations": count(ca_v), "compliant": count(ca_v) == 0},
		"manufacturer_obligations": {"violations": count(mo_v), "compliant": count(mo_v) == 0, "good_practice": count(mo.good_practice)},
		"authorised_representative": {"violations": count(ar_v), "compliant": count(ar_v) == 0, "good_practice": count(ar.good_practice)},
		"importer_obligations": {"violations": count(io_v), "compliant": count(io_v) == 0, "good_practice": count(io_.good_practice)},
		"distributor_obligations": {"violations": count(do_v), "compliant": count(do_v) == 0, "good_practice": count(do_.good_practice)},
		"oss_steward": {"violations": count(oss_v), "compliant": count(oss_v) == 0, "good_practice": count(oss.good_practice)},
		"user_information": {"violations": count(ui_v), "compliant": count(ui_v) == 0},
		"declaration_of_conformity": {"violations": count(doc_v), "compliant": count(doc_v) == 0, "good_practice": count(doc.good_practice)},
		"substantial_modification": {"violations": count(sm_v), "compliant": count(sm_v) == 0, "good_practice": count(sm.good_practice)},
		"online_marketplace": {"violations": 0, "compliant": true, "good_practice": count(om.good_practice), "basis": "good_practice"},
		"foss_exclusion": {
			"violations": count(foss_v), "compliant": count(foss_v) == 0, "good_practice": count(foss.good_practice),
			"exempt": foss.exempt,
		},
		"supply_chain_evidence": {
			"violations": count(sce_v), "compliant": count(sce_v) == 0, "good_practice": count(sce.good_practice),
			"upstream": "data.supply_chain.slsa_governance",
		},
		"crypto_evidence": {
			"violations": count(crypto_v), "compliant": count(crypto_v) == 0, "good_practice": count(crypto.good_practice),
			"upstream": "data.iso27001.cryptography",
		},
	},
}
