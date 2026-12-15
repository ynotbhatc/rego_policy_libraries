# METADATA
# title: "DORA — cryptographic inventory evidence (Regulation (EU) 2022/2554 Arts 7-9; Delegated Regulation (EU) 2024/1774 Arts 6-7)"
# custom:
#   class: compliance
#   framework: dora
#   source: eu
#   domains: [financial, eu]
#   coverage:
#     checks: 6
#     cited: 3
#     expected: 3
#     found: 3
#     scope: module
#     density: full
#     basis: declared-total
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.7.0
package dora.crypto_inventory

import rego.v1

# DORA — cryptographic inventory evidence (optional: runs only when input.pqc is supplied).
#
# Three checks read the cryptographic inventory the PQC readiness module reads (input.pqc.*, see
# frameworks/federal/pqc/README.md), so one inventory is reported against DORA as well. Each check names the
# provisions whose attested checks it supports; those stay where they are (dora.main Level-1 checks on
# Arts 8 and 9, dora.rts_ict_risk rows Art.6(1)-(5) and Art.7(1)-(5)) and are not replaced by these.
#
#   inventory_maintained    Regulation (EU) 2022/2554 Art.8(4), Art.8(6): information assets and ICT assets are
#                           identified, and the inventories are updated periodically. Cryptographic assets are
#                           ICT assets, so this is a real evidence check: the cryptographic assets are listed
#                           (pqc.crypto_inventory, each row stating asset, algorithm and usage) and the list was
#                           reviewed not more than 12 months before pqc.assessment_date
#                           (pqc.inventory.reviewed_date). Art.8(6) says "periodically" and on every major
#                           change; 12 months is the outer limit this module accepts.
#   techniques_identified   EVIDENCE TOWARD Regulation Art.9(4)(d) (protection of cryptographic keys, data
#                           encrypted according to the approved classification and risk assessment) and Delegated
#                           Regulation (EU) 2024/1774 Art.6(1)-(3) (policy on encryption and cryptographic
#                           controls, criteria for selecting techniques) and Art.7(1)-(2) (keys managed through
#                           their lifecycle). A list of the algorithms and keys in use per asset and use is not
#                           proof of key protection, an encryption policy or key lifecycle management: the
#                           finding says the list is incomplete, never that those provisions are met or failed.
#                           The inventory is not the register of certificates and certificate-storing devices
#                           of Art.7(4); that stays an attested row.
#   update_plan             Delegated Regulation Art.6(4): provisions for updating or changing the
#                           cryptographic technology on the basis of developments in cryptanalysis (recital 9
#                           names threats from quantum advancements). Evidence: the inventory exists and a
#                           migration plan is recorded (pqc.inventory.migration_plan_exists). Regulation Art.7
#                           (ICT systems, protocols and tools kept updated) is context only; a plan does not
#                           show it met.
#
# Opt-in: a cryptographic inventory is not itself a DORA requirement, so the three checks run only when the
# caller supplies input.pqc (the key is present, whatever its value). Without it no violation is raised and the
# report lists the three under not_evaluated and counts them in not_applicable_controls: never a pass. This
# package's own verdict is then `compliant: false` with controls_evaluated 0, because nothing was assessed: a
# verdict of true is given only on evidence that was supplied and found complete. dora.main does not read this
# verdict; it takes the findings and the counts, so a DORA report without input.pqc is unaffected.
# Fail closed on what is supplied: input.pqc that is not an object, an empty or malformed inventory, a missing
# or unparseable date, a review older than 12 months or dated after the assessment, and anything but the
# boolean true on the plan are findings. The policy never reads the clock. A check is one finding however many
# problems its evidence has, so passed + failed + not applicable == total on every input.
#
# Scope the module does not narrow (as in dora.main): Articles 6 and 7 of the Delegated Regulation are in its
# Title II and Article 16(1) of the Regulation exempts simplified-framework entities from Articles 5-15; these
# checks are evaluated for every entity.
#
# Citations checked against Regulation (EU) 2022/2554 (Publications Office, CELEX 32022R2554, English XHTML
# retrieved 2026-12-07, sha256 cf50d8f023d23b2a56f535aaee0760eba7f1925ef08a9858c5c31d43d414f46b) and
# Commission Delegated Regulation (EU) 2024/1774 (CELEX 32024R1774, retrieved 2026-12-07, sha256
# 3fbf45496164c4951eb66c56de0f08c3b8c9749a00532fd6f1ee7a831f037920).

default compliant := false

# Not evaluated is not compliant: without input.pqc there is no evidence to pass on.
compliant if {
	_pqc_supplied
	count(violation) == 0
}

default _pqc_supplied := false

_pqc_supplied if "pqc" in object.keys(_root)

violation contains msg if {
	_pqc_supplied
	problems := _inventory_problems | _review_problems
	count(problems) > 0
	msg := sprintf(
		"DORA cryptographic inventory evidence — Regulation (EU) 2022/2554 Art.8(4), Art.8(6): cryptographic assets are not in an inventory updated within the last 12 months — %s",
		[concat("; ", sort(problems))],
	)
}

violation contains msg if {
	_pqc_supplied
	count(_inventory_problems) > 0
	msg := sprintf(
		"DORA cryptographic inventory evidence — evidence toward Regulation (EU) 2022/2554 Art.9(4)(d) and Delegated Regulation (EU) 2024/1774 Art.6(1)-(3), Art.7(1)-(2): the cryptographic algorithms and keys in use are not listed per asset and use; a list is evidence toward key protection, an encryption policy and key lifecycle management, not proof of them, and this finding does not state that those provisions are met or failed — %s",
		[concat("; ", sort(_inventory_problems))],
	)
}

violation contains msg if {
	_pqc_supplied
	problems := _inventory_problems | _plan_problems
	count(problems) > 0
	msg := sprintf(
		"DORA cryptographic inventory evidence — Delegated Regulation (EU) 2024/1774 Art.6(4): no plan to update or change the cryptographic technology in use as cryptanalysis develops is recorded (Regulation (EU) 2022/2554 Art.7, ICT systems and tools kept updated, is context only and is not shown met by a plan) — %s",
		[concat("; ", sort(problems))],
	)
}

# ── Evidence ─────────────────────────────────────────────────────────────────
# The input document itself may be absent or not an object: every fact then reads as not collected.
default _root := {}

_root := input if is_object(input)

_fact(path) := object.get(_root, path, null)

_rows := _fact(["pqc", "crypto_inventory"])

_inventory_problems contains "evidence invalid: pqc is not an object" if {
	_pqc_supplied
	not is_object(object.get(_root, "pqc", null))
}

_inventory_problems contains "evidence missing: pqc.crypto_inventory not collected" if _rows == null

_inventory_problems contains msg if {
	_rows != null
	not is_array(_rows)
	msg := sprintf("evidence invalid: pqc.crypto_inventory is not a list (got %s)", [type_name(_rows)])
}

_inventory_problems contains "pqc.crypto_inventory is empty: no cryptographic asset is listed" if _rows == []

_inventory_problems contains msg if {
	is_array(_rows)
	some i, row in _rows
	not _row_listed(row)
	msg := sprintf("pqc.crypto_inventory[%d] does not state asset, algorithm and usage", [i])
}

_row_listed(row) if {
	_nonblank(row.asset)
	_nonblank(row.algorithm)
	_nonblank(row.usage)
}

_nonblank(v) if {
	is_string(v)
	trim_space(v) != ""
}

_is_date(v) if {
	is_string(v)
	regex.match(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`, v)
	time.parse_ns("2006-01-02", v) > 0
}

_reviewed := _fact(["pqc", "inventory", "reviewed_date"])

_assessed := _fact(["pqc", "assessment_date"])

_review_problems contains "evidence missing: pqc.inventory.reviewed_date not collected" if _reviewed == null

_review_problems contains "evidence missing: pqc.assessment_date not collected" if _assessed == null

_review_problems contains msg if {
	some name, value in {"pqc.inventory.reviewed_date": _reviewed, "pqc.assessment_date": _assessed}
	value != null
	not _is_date(value)
	msg := sprintf("evidence invalid: %s is not a YYYY-MM-DD date", [name])
}

_review_problems contains msg if {
	_is_date(_reviewed)
	_is_date(_assessed)
	reviewed := time.parse_ns("2006-01-02", _reviewed)
	assessed := time.parse_ns("2006-01-02", _assessed)
	reviewed > assessed
	msg := sprintf("pqc.inventory.reviewed_date %s is after pqc.assessment_date %s", [_reviewed, _assessed])
}

_review_problems contains msg if {
	_is_date(_reviewed)
	_is_date(_assessed)
	reviewed := time.parse_ns("2006-01-02", _reviewed)
	assessed := time.parse_ns("2006-01-02", _assessed)
	time.add_date(reviewed, 0, 12, 0) < assessed
	msg := sprintf("inventory last reviewed %s, more than 12 months before the assessment date %s", [_reviewed, _assessed])
}

_plan := _fact(["pqc", "inventory", "migration_plan_exists"])

_plan_problems contains "evidence missing: pqc.inventory.migration_plan_exists not collected" if _plan == null

_plan_problems contains "pqc.inventory.migration_plan_exists is false: no migration plan" if _plan == false

_plan_problems contains msg if {
	_plan != null
	not is_boolean(_plan)
	msg := sprintf("evidence invalid: pqc.inventory.migration_plan_exists is not a boolean (got %s)", [type_name(_plan)])
}

# ── Report ───────────────────────────────────────────────────────────────────
# Every check is one `violation contains` rule with its own message, so each violation is one failed check.
# total_controls is the number of those rules. Without input.pqc none of them is evaluated: all three are
# counted in not_applicable_controls and listed in not_evaluated, and are neither passed nor failed.
total_controls := 3

default not_applicable_controls := 3

not_applicable_controls := 0 if _pqc_supplied

default not_evaluated := [
	{"control": "Regulation (EU) 2022/2554 Art.8(4), Art.8(6)", "reason": "input.pqc was not supplied; optional evidence check not evaluated"},
	{"control": "evidence toward Regulation (EU) 2022/2554 Art.9(4)(d); Delegated Regulation (EU) 2024/1774 Art.6(1)-(3), Art.7(1)-(2)", "reason": "input.pqc was not supplied; optional evidence check not evaluated"},
	{"control": "Delegated Regulation (EU) 2024/1774 Art.6(4)", "reason": "input.pqc was not supplied; optional evidence check not evaluated"},
]

not_evaluated := [] if _pqc_supplied

compliance_report := {
	"family": "Cryptographic inventory evidence",
	"regulation": "Regulation (EU) 2022/2554 Arts 7, 8, 9; Commission Delegated Regulation (EU) 2024/1774 Arts 6, 7",
	"evidence": "input.pqc (the PQC readiness module's cryptographic inventory), optional",
	"total_controls": total_controls,
	"controls_evaluated": total_controls - not_applicable_controls,
	"passed_controls": (total_controls - count(violation)) - not_applicable_controls,
	"failed_controls": count(violation),
	"not_applicable_controls": not_applicable_controls,
	"not_evaluated": not_evaluated,
	"violations": violation,
	"violation_count": count(violation),
	"compliant": compliant,
}
