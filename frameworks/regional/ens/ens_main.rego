# METADATA
# title: "ENS (Real Decreto 311/2022) — attested results for the security measures of Anexo II at the declared system category, with reinforcements, one result per measure"
# custom:
#   class: compliance
#   framework: ens
#   source: boe
#   domains: [spain, isms]
#   coverage:
#     checks: 9
#     cited: 9
#     density: orchestrator
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.5.0
package ens.main

import data.ens.index
import rego.v1

# =============================================================================
# Esquema Nacional de Seguridad (ENS), Real Decreto 311/2022, de 3 de mayo (Spain), Anexo II: medidas de seguridad
#
# Entry point: data.ens.main.compliance_report (framework key `ens`).
# Place in the library: frameworks/regional/, next to bsi_c5, cyber_essentials and essential_eight (national schemes).
#
# FACTS CHECKED AGAINST THE OFFICIAL TEXT, fetched 2026-11-27 (UTC) from the Boletin Oficial del Estado:
#   - Instrument: Real Decreto 311/2022, de 3 de mayo, por el que se regula el Esquema Nacional de Seguridad, BOE-A-2022-7191,
#     published in the BOE no. 106 on 2022-05-04, in force from 2022-05-05; it repealed Real Decreto 3/2010. The BOE metadata
#     show no repeal and no annulment. The consolidated text has been amended once: Real Decreto 1125/2024, de 5 de noviembre
#     (BOE-A-2024-22935) modified disposicion adicional segunda only; Anexo II is unchanged. The BOE record was last
#     updated 2026-10-30 (the fetched document's own date); the consolidated page says "Ultima actualizacion publicada el 06/11/2024".
#   - Documents used: https://www.boe.es/diario_boe/xml.php?id=BOE-A-2022-7191 (the official text as published; sha256
#     3ba79c1edcfcff3899d7080d4e3be17b4b286f19a2f0b05d9a4e65a1cb116a64, recorded in scripts/ens_measures.json) and, to compare,
#     https://www.boe.es/buscar/act.php?id=BOE-A-2022-7191 (consolidated page, sha256 47b037eb658cedfa08e481c72488be3902548f4f00118fd1bc12bc0289113235).
#     The table of Anexo II 2.4 is identical in both (checked row by row, 95 rows).
#   - Structure of Anexo II (section 1.2): three groups of measures: marco organizativo [org], marco operacional [op] and medidas
#     de proteccion [mp]. 73 measures: org 4 (org.1 to org.4), op 33 (op.pl 5, op.acc 6, op.exp 10, op.ext 4, op.nub 1, op.cont 4,
#     op.mon 3), mp 36 (mp.if 7, mp.per 4, mp.eq 4, mp.com 4, mp.si 5, mp.sw 2, mp.info 6, mp.s 4). The ids come from the table and
#     were cross-checked against the bracketed id in the heading of each measure's section (the same 73).
#   - Applicability (Anexo II 2.4): for every measure the table says, for each system category BASICA, MEDIA, ALTA (the decree's
#     BAJO, MEDIO, ALTO columns of the dimension levels read the same), "n.a.", "aplica" or "aplica plus refuerzos" (R1, R2, ...,
#     written "+ R1 + R2"; "[R1 o R2]" is a one-of group). The generator also checks every cell against the measure's own
#     "Aplicacion de la medida" lines and every reinforcement the table names against its definition in the measure's section.
#     Measures applicable: BASICA 52, MEDIA 68, ALTA 73 (counted from the table). Reinforcements are required, read literally per
#     cell and not cumulatively, at BASICA for 3 measures, MEDIA for 29 and ALTA for 38.
#   - Conformity (Art. 38.1): systems of category MEDIA or ALTA need an audit for the certification of their conformity (the
#     Art. 31 audit may serve); systems of category BASICA need only a self-assessment for their declaration of conformity (they may
#     also be certified). Anexo III 2.1: the self-assessment is documented, says whether each measure is implemented and subject to
#     regular review, and cites the evidence; the security officer analyses it. Art. 31.1: a regular audit at least every two years
#     (extraordinary after substantial changes; extendable by three months in force majeure). Art. 38.2: declarations and
#     certifications of conformity are published on the entity's portal or sede electronica.
#   - Policy and roles: Art. 12.2 (a security policy formally approved by the competent body), Art. 11.1 and 13.2 (information,
#     service, security and system officers are distinct and named in the policy), Art. 13.3 (the security officer is distinct from the
#     system officer, no hierarchical dependence; exceptions need compensatory measures). Declaracion de Aplicabilidad: Art. 28.2 (the
#     selected measures are formalised in a document signed by the security officer); Art. 28.3 (compensatory measures are part of it).
# UNVERIFIED (not in the decree's text, left out or flagged):
#   - The conformity certificate's own validity period and the accreditation requirements on the certification body: Art. 38.1 leaves
#     both to the Instruccion Tecnica de Seguridad on conformity, which is not part of the fetched text. The module attests that an audit
#     within the two-year cycle of Art. 31.1 exists, not that a certificate is valid.
#   - The decree has no clause that excludes a measure from the Declaracion de Aplicabilidad on the ground that it does not apply. The
#     nearest bases are Art. 28.1 (measures chosen with regard to the assets, the category and the risk decisions) and Anexo II 2.1
#     (steps: asset types present, dimensions relevant, selection of measures). `not_applicable` below is this module's reading of those, it
#     needs a written reason, and it is a decision for the owner (see the report).
#   - Measures selected by security dimension (the table's "Por categoria o dimension(es)" column: D, T A, C I T A, ...): the decree
#     selects them by the level of those dimensions, and the category is the highest of the dimension levels (Anexo I), so assessing at
#     the declared category is never narrower than the decree and can ask for more (for example op.cont.2 at ALTA when availability is
#     only BAJO). The remedy is `not_applicable` with a reason naming the dimension. No per-dimension input is modelled.
#
# NOT APPROVED BY THE CCN OR ANY BODY. This module is an independent work. It is not a Declaracion de Aplicabilidad, an
# autoevaluacion or a certificate of conformity with the ENS, and the CCN-STIC guides and the Instrucciones Tecnicas de Seguridad are
# not evaluated. Source of the data: "Basado en datos de la Agencia Estatal Boletin Oficial del Estado" (https://www.boe.es), under the
# BOE's reuse conditions (licencia tipo of 2024-06-27, https://www.boe.es/informacion/aviso_legal/index.php). Only ids, group and
# family codes, the applicability table and this library's own English labels are carried; no measure text. Where this header cites the
# consolidated text it is a consolidated text of informative character only; the official text is the one published on 2022-05-04.
#
# WHAT IS CHECKED. An ENS measure is implemented by the organisation and judged by self-assessment (BASICA) or audit (MEDIA, ALTA); this
# module cannot run that. It takes the assessor's result for each measure as an attestation and applies the library's evidence rule:
# only the boolean true passes; false is a failed measure; a missing, null or non-boolean result is a finding naming the id.
#
# Input contract (everything under input.ens):
#   category                  "basica", "media" or "alta" (lower case, a JSON string): the security category of the system (Anexo I).
#                             Required. A missing or other value is a finding and ALTA, the widest scope, is assessed, so a bad
#                             declaration never narrows the scope.
#   measures                  object: measure id -> boolean, e.g. {"org.1": true, "op.acc.6": true}: the measure is implemented.
#                             Only measures applicable at the category are assessed. A result for a known measure that does not
#                             apply at the category is ignored (listed in results_out_of_scope); an id the decree does not have is a
#                             finding.
#   reinforcements            object: measure id -> object of reinforcement -> boolean, e.g. {"op.acc.6": {"R2": true, "R5": true}}.
#                             The cell of Anexo II 2.4 for the declared category says which reinforcements a measure needs: each
#                             "+ Rn" must be true; for a one-of group "+ [R1 o R2 o R3]" at least one alternative must be true (give
#                             one alternative and omit the others, or false for those not used). A measure passes only when its own
#                             result is true and its reinforcements are satisfied. A required reinforcement that is missing, null or
#                             not a boolean is a finding naming it. Reinforcements the cell does not require are ignored and listed
#                             in reinforcements_ignored. Reinforcements are not cumulative across categories: read each cell as printed.
#   not_applicable            object: measure id -> reason (a non-empty string). Marks a measure that does not apply to this system
#                             (see UNVERIFIED above). Counted in not_applicable_controls. Only for a measure that applies at the
#                             category: a marker for a measure the table marks n.a., an unknown id, a blank or non-string reason, or an
#                             id that also has a result is a finding. Absence of a result is never read as "does not apply".
#   programme                 object of booleans, the organisation-level facts, each only true passes:
#                               security_policy_approved            Art. 12.2
#                               roles_assigned                      Art. 11.1, 13.2 (the four officers named in the policy)
#                               security_responsible_separate       Art. 13.3 (security officer distinct from the system officer, or
#                                                                   the compensatory measures of the exception applied)
#                               applicability_declaration_signed    Art. 28.2 (Declaracion de Aplicabilidad signed by the security officer)
#                               conformity_published                Art. 38.2
#                             category basica only:
#                               self_assessment_documented          Anexo III 2.1.a, Art. 38.1 (measure by measure, with evidence)
#                               self_assessment_reviewed            Anexo III 2.1.b (analysed by the security officer)
#                             category media and alta (and an undeclared category, which assesses alta):
#                               certification_audit_current         Art. 38.1, 31.1 (audit for certification within the two-year cycle)
#                               audit_report_reviewed               Anexo III 2.2.b (analysed by the security officer)
#
# Report contract: total_controls is the number of measures applicable at the assessed category (52, 68 or 73), a fixed property of the
# decree. passed_controls + failed_controls + not_applicable_controls == total_controls; failed_controls counts every measure that is
# neither passed nor marked not applicable, however many findings it has. control_results lists every measure in scope in the decree's
# order with status pass | fail | evidence_missing | evidence_invalid | not_applicable and the reinforcements required. group_results and
# family_results summarise. programme_results lists the organisation-level facts; they are not counted in total_controls but block
# compliant. compliant means: a valid category, no finding, and at least one measure passed.
# When no control failed and a finding belongs to no control (the declaration, an attestation, an unknown id), one
# control counts as failed (report_level_finding): a report that is not compliant never states 0 failed (failed_control_ids is then empty).
#
# OPA endpoint: POST http://<host>:8182/v1/data/ens/main/compliance_report

measures_total := 73 # measures of Anexo II (all categories); the tests check the index against it. Not named standard_total on

# purpose: the coverage stamp would read it as a declared check count, and the checks here are table-driven (no literal rule per id).

# ── Input, read defensively ──────────────────────────────────────────────────

_raw := object.get(input, "ens", null)

_in := _raw if is_object(_raw)

else := {}

_raw_results := object.get(_in, "measures", null)

_results := _raw_results if is_object(_raw_results)

else := {}

_raw_na := object.get(_in, "not_applicable", null)

_na := _raw_na if is_object(_raw_na)

else := {}

_raw_reinf := object.get(_in, "reinforcements", null)

_reinfs := _raw_reinf if is_object(_raw_reinf)

else := {}

_raw_prog := object.get(_in, "programme", null)

_prog := _raw_prog if is_object(_raw_prog)

else := {}

# ── Category and scope ───────────────────────────────────────────────────────

_category_raw := object.get(_in, "category", null)

category_declared if _category_raw in {"basica", "media", "alta"}

default assessed_category := "alta"

assessed_category := _category_raw if category_declared

# Comprehensions below bind the sets they test membership in before the loop: on the oldest supported OPA a rule that is
# referenced inside a loop is evaluated again for every element.
in_scope := index.applies[assessed_category]

_known := {id | some id in index.order}

# ── Per-measure result of the measure itself ─────────────────────────────────

_has_result(id) if _ = _results[id]

_has_na(id) if _ = _na[id]

_present := {id | some id, _ in _results}

_marked := {id | some id, _ in _na}

_marked_ok := {id | some id, reason in _na; is_string(reason); trim_space(reason) != ""}

_true_ids := {id | some id, v in _results; v == true}

_false_ids := {id | some id, v in _results; v == false}

_null_ids := {id | some id, v in _results; v == null}

_not_applicable := (_marked_ok & in_scope) - _present

_base_passed := (_true_ids & in_scope) - _marked

_base_failed := (_false_ids & in_scope) - _marked

_missing := ((in_scope - _present) - _marked) | ((_null_ids & in_scope) - _marked)

_invalid := (((in_scope - _not_applicable) - _base_passed) - _base_failed) - _missing

# ── Reinforcements of the measures whose own result is true ──────────────────

_cls(v) := "ok" if v == true

_cls(v) := "fail" if v == false

_cls(v) := "missing" if v == null

_cls(v) := "invalid" if {
	v != true
	v != false
	v != null
}

_ro(id) := v if {
	v := object.get(_reinfs, id, null)
	is_object(v)
} else := {}

_required(id) := index.reinforcements[assessed_category][id]

_required(id) := {"all": [], "any": []} if not index.reinforcements[assessed_category][id]

# one row per unsatisfied requirement: a single reinforcement, or a one-of group
_single_rows(id) := {{"what": r, "cls": c} |
	ro := _ro(id)
	some r in _required(id).all
	c := _cls(object.get(ro, r, null))
	c != "ok"
}

_group_class(ro, group) := "invalid" if {
	some r in group
	_cls(object.get(ro, r, null)) == "invalid"
}

_group_class(ro, group) := "missing" if {
	not _group_has(ro, group, "invalid")
	_group_has(ro, group, "missing")
}

_group_class(ro, group) := "fail" if {
	not _group_has(ro, group, "invalid")
	not _group_has(ro, group, "missing")
}

_group_has(ro, group, c) if {
	some r in group
	_cls(object.get(ro, r, null)) == c
}

_group_rows(id) := {{"what": sprintf("one of %s", [concat(", ", group)]), "cls": _group_class(ro, group)} |
	ro := _ro(id)
	some group in _required(id).any
	not _group_has(ro, group, "ok")
}

_rows(id) := _single_rows(id) | _group_rows(id)

_reinf_status_of(id) := "pass" if count(_rows(id)) == 0

_reinf_status_of(id) := "fail" if {
	rows := _rows(id)
	count(rows) > 0
	some r in rows
	r.cls == "fail"
}

_reinf_status_of(id) := "evidence_missing" if {
	rows := _rows(id)
	count({r | some r in rows; r.cls == "fail"}) == 0
	some r in rows
	r.cls == "missing"
}

_reinf_status_of(id) := "evidence_invalid" if {
	rows := _rows(id)
	count(rows) > 0
	count({r | some r in rows; r.cls == "fail"}) == 0
	count({r | some r in rows; r.cls == "missing"}) == 0
}

_reinf_status := {id: s |
	passed := _base_passed
	some id in passed
	s := _reinf_status_of(id)
}

_status_of := object.union_n([
	_reinf_status,
	{id: "fail" | some id in _base_failed},
	{id: "evidence_missing" | some id in _missing},
	{id: "evidence_invalid" | some id in _invalid},
	{id: "not_applicable" | some id in _not_applicable},
])

_ids_with(st) := {id | some id, s in _status_of; s == st}

_passed := _ids_with("pass")

# ── Findings ─────────────────────────────────────────────────────────────────

_detail(_, "fail") := "implementation result is false: the measure is not met"

_detail(id, "evidence_missing") := sprintf("evidence missing: input.ens.measures[%q] not collected", [id]) if not _has_result(id)

_detail(id, "evidence_missing") := sprintf("evidence missing: input.ens.measures[%q] is null", [id]) if _has_result(id)

_detail(id, "evidence_invalid") := sprintf("input.ens.measures[%q] is not a boolean (got %v)", [id, type_name(_results[id])]) if {
	not _has_na(id)
	_has_result(id)
}

_detail(id, "evidence_invalid") := sprintf("input.ens.not_applicable[%q] needs a non-empty string reason (got %v)", [id, type_name(_na[id])]) if {
	_has_na(id)
	not _has_result(id)
}

_detail(id, "evidence_invalid") := sprintf("input.ens.not_applicable[%q] conflicts with input.ens.measures[%q]: a measure has a result or is not applicable, not both", [id, id]) if {
	_has_na(id)
	_has_result(id)
}

_finding(id, st) := sprintf("ENS %s: %v", [id, _detail(id, st)])

_base_messages := {_finding(id, st) |
	some id, st in object.filter(_status_of, _base_not_passed)
}

_base_not_passed := (_base_failed | _missing) | _invalid

_row_text(_, row) := sprintf("reinforcement %s is false (required for this measure at category %s)", [row.what, assessed_category]) if row.cls == "fail"

_row_text(id, row) := sprintf("evidence missing: input.ens.reinforcements[%q] has no value for %s (required at category %s)", [id, row.what, assessed_category]) if row.cls == "missing"

_row_text(id, row) := sprintf("input.ens.reinforcements[%q]: %s is not a boolean (required at category %s)", [id, row.what, assessed_category]) if row.cls == "invalid"

_reinf_messages_of(id) := {sprintf("ENS %s: %s", [id, _row_text(id, row)]) | some row in _rows(id)}

_reinf_messages := {m |
	passed := _base_passed
	some id in passed
	some m in _reinf_messages_of(id)
}

_control_messages := _base_messages | _reinf_messages

# ── Input problems that are not measures but still block a compliant result ──

_input_notes contains "ENS input: input.ens.category is missing or is not \"basica\", \"media\" or \"alta\"; ALTA (all 73 measures) is assessed" if {
	not category_declared
}

_input_notes contains "ENS input: input.ens is missing or not an object; no result was supplied" if {
	not is_object(_raw)
}

_input_notes contains "ENS input: input.ens.measures is missing or not an object" if {
	is_object(_raw)
	not is_object(_raw_results)
}

_input_notes contains "ENS input: input.ens.not_applicable is not an object (measure id -> reason)" if {
	_raw_na != null
	not is_object(_raw_na)
}

_input_notes contains "ENS input: input.ens.reinforcements is not an object (measure id -> {reinforcement -> boolean})" if {
	_raw_reinf != null
	not is_object(_raw_reinf)
}

_input_notes contains "ENS input: input.ens.programme is missing or not an object" if {
	not is_object(_raw_prog)
}

_input_notes contains sprintf("ENS input: measures[%q] is not a measure id of Anexo II", [id]) if {
	known := _known
	some id, _ in _results
	not id in known
}

_input_notes contains sprintf("ENS input: not_applicable[%q] is not a measure id of Anexo II", [id]) if {
	known := _known
	some id, _ in _na
	not id in known
}

_input_notes contains sprintf("ENS input: reinforcements[%q] is not a measure id of Anexo II", [id]) if {
	known := _known
	some id, _ in _reinfs
	not id in known
}

_input_notes contains sprintf("ENS input: reinforcements[%q] is not an object of reinforcement -> boolean", [id]) if {
	known := _known
	some id, v in _reinfs
	id in known
	not is_object(v)
}

_input_notes contains sprintf("ENS input: not_applicable[%q] is a measure that does not apply at category %s (the table marks it n.a.); a measure outside the scope cannot be marked not applicable", [id, assessed_category]) if {
	scope := in_scope
	known := _known
	some id, _ in _na
	id in known
	not id in scope
}

# ── Organisation-level facts ─────────────────────────────────────────────────

_programme_all := [
	{"key": "security_policy_approved", "article": "Art. 12.2", "categories": ["basica", "media", "alta"]},
	{"key": "roles_assigned", "article": "Art. 11.1, 13.2", "categories": ["basica", "media", "alta"]},
	{"key": "security_responsible_separate", "article": "Art. 13.3", "categories": ["basica", "media", "alta"]},
	{"key": "applicability_declaration_signed", "article": "Art. 28.2", "categories": ["basica", "media", "alta"]},
	{"key": "conformity_published", "article": "Art. 38.2", "categories": ["basica", "media", "alta"]},
	{"key": "self_assessment_documented", "article": "Anexo III 2.1.a, Art. 38.1", "categories": ["basica"]},
	{"key": "self_assessment_reviewed", "article": "Anexo III 2.1.b", "categories": ["basica"]},
	{"key": "certification_audit_current", "article": "Art. 38.1, 31.1", "categories": ["media", "alta"]},
	{"key": "audit_report_reviewed", "article": "Anexo III 2.2.b", "categories": ["media", "alta"]},
]

_prog_status(key) := "pass" if _prog[key] == true

_prog_status(key) := "fail" if _prog[key] == false

_prog_status(key) := "evidence_missing" if not _has_prog(key)

_prog_status(key) := "evidence_missing" if _prog[key] == null

_prog_status(key) := "evidence_invalid" if {
	_has_prog(key)
	_prog[key] != true
	_prog[key] != false
	_prog[key] != null
}

_has_prog(key) if _ = _prog[key]

programme_results := [{"key": p.key, "article": p.article, "status": _prog_status(p.key)} |
	some p in _programme_all
	assessed_category in p.categories
]

_programme_messages := {sprintf("ENS programme %s (%s): %s", [r.key, r.article, _prog_text(r.key, r.status)]) |
	some r in programme_results
	r.status != "pass"
}

_prog_text(_, "fail") := "attested false"

_prog_text(key, "evidence_missing") := sprintf("evidence missing: input.ens.programme.%s not collected", [key])

_prog_text(key, "evidence_invalid") := sprintf("input.ens.programme.%s is not a boolean (got %v)", [key, type_name(_prog[key])])

violations := (_control_messages | _input_notes) | _programme_messages

# ── Report ───────────────────────────────────────────────────────────────────

_messages := _control_messages

_required_text(id) := {"all": r.all, "any": r.any} if r := _required(id)

control_results := [{
	"id": id,
	"label": index.labels[id],
	"group": split(id, ".")[0],
	"family": family,
	"status": st,
	"requires": _required_text(id),
	"findings": [m | st != "pass"; st != "not_applicable"; some m in sort([x | some x in msgs; startswith(x, concat("", ["ENS ", id, ":"]))])],
} |
	status_of := _status_of
	msgs := _messages
	some id in index.order
	st := status_of[id]
	family := _family(id)
]

_family(id) := "org" if startswith(id, "org.")

_family(id) := concat(".", array.slice(split(id, "."), 0, 2)) if not startswith(id, "org.")

passed_ids := [id | passed := _passed; some id in index.order; id in passed]

not_applicable_ids := [id | na := _not_applicable; some id in index.order; id in na]

failed_control_ids := [id | status_of := _status_of; some id in index.order; st := status_of[id]; st != "pass"; st != "not_applicable"]

# The rows of control_results by status, adjusted like passed_controls: report_level_finding is the control counted as
# failed for a finding that belongs to no row.
control_result_counts := object.union(_row_counts, {
	"pass": _row_counts.pass - _from_passed,
	"not_applicable": _row_counts.not_applicable - _from_not_applicable,
	"report_level_finding": 1,
}) if {
	_from_passed + _from_not_applicable == 1
} else := _row_counts

_row_counts := {
	"pass": count(_passed),
	"fail": count(_ids_with("fail")),
	"evidence_missing": count(_ids_with("evidence_missing")),
	"evidence_invalid": count(_ids_with("evidence_invalid")),
	"not_applicable": count(_not_applicable),
}

family_results[fam] := {
	"label": index.family_labels[fam],
	"total": count(ids),
	"passed": count(ids & passed),
	"not_applicable": count(ids & na),
	"failed": (count(ids) - count(ids & passed)) - count(ids & na),
} if {
	scope := in_scope
	passed := _passed
	na := _not_applicable
	some fam, members in index.by_family
	ids := {id | some id in members; id in scope}
	count(ids) > 0
}

group_results[g] := {
	"label": index.group_labels[g],
	"total": sum([r.total | some fam, r in family_results; _group_of_family(fam) == g]),
	"passed": sum([r.passed | some fam, r in family_results; _group_of_family(fam) == g]),
	"not_applicable": sum([r.not_applicable | some fam, r in family_results; _group_of_family(fam) == g]),
	"failed": sum([r.failed | some fam, r in family_results; _group_of_family(fam) == g]),
} if {
	some g, _ in index.group_labels
}

_group_of_family(fam) := split(fam, ".")[0]

results_out_of_scope := sort([id |
	scope := in_scope
	known := _known
	some id in ({x | some x, _ in _results} | {x | some x, _ in _reinfs})
	id in known
	not id in scope
])

reinforcements_ignored := sort([sprintf("%s.%s", [id, r]) |
	some id in _passed
	ro := _ro(id)
	req := _required(id)
	needed := {x | some x in req.all} | {x | some g in req.any; some x in g}
	some r, _ in ro
	not r in needed
])

default compliant := false

compliant if {
	category_declared
	count(violations) == 0
	count(passed_ids) > 0
}

# A report that is not compliant has at least one failed control. A finding that belongs to no control (an unrecognised
# category, level, role or entity type, a missing attestation, an organization that declares the standard does not
# apply) leaves the controls it scopes open: one of the controls that passed, or when none was judged one of the not
# applicable ones, is counted as failed.
default _from_passed := 0

_from_passed := 1 if {
	not compliant
	count(failed_control_ids) == 0
	count(passed_ids) > 0
}

default _from_not_applicable := 0

_from_not_applicable := 1 if {
	not compliant
	count(failed_control_ids) == 0
	count(passed_ids) == 0
	count(not_applicable_ids) > 0
}

compliance_report := {
	"framework": "Esquema Nacional de Seguridad (ENS), Real Decreto 311/2022, Anexo II",
	"framework_key": "ens",
	"standard_version": "Real Decreto 311/2022 (BOE-A-2022-7191)",
	"approval": "Not approved by the CCN or any body: an independent check set over the assessor's results, not an ENS declaration of conformity or certificate",
	"attribution": "Basado en datos de la Agencia Estatal Boletin Oficial del Estado (https://www.boe.es); ids, group and family codes and the applicability table only, no measure text",
	"measures_total": measures_total,
	"declared_category": object.get(_in, "category", null),
	"assessed_category": assessed_category,
	"compliant": compliant,
	"total_controls": count(in_scope),
	"passed_controls": count(passed_ids) - _from_passed,
	"failed_controls": (count(failed_control_ids) + _from_passed) + _from_not_applicable,
	"not_applicable_controls": count(not_applicable_ids) - _from_not_applicable,
	"failed_control_ids": failed_control_ids,
	"not_applicable_ids": not_applicable_ids,
	"control_results": control_results,
	"control_result_counts": control_result_counts,
	"group_results": group_results,
	"family_results": family_results,
	"programme_results": programme_results,
	"results_out_of_scope": results_out_of_scope,
	"reinforcements_ignored": reinforcements_ignored,
	"violations": violations,
	"violation_count": count(violations),
}
