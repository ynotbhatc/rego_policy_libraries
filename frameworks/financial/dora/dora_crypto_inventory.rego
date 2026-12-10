# METADATA
# title: "DORA — cryptographic inventory evidence (Regulation (EU) 2022/2554 Arts 7-9; Delegated Regulation (EU) 2024/1774 Arts 6-7)"
# custom:
#   class: compliance
#   framework: dora
#   source: eu
#   domains: [financial, eu]
#   coverage:
#     checks: 3
#     cited: 0
#     expected: 3
#     found: 3
#     scope: module
#     density: full
#     basis: declared-total
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.6.0
package dora.crypto_inventory

import rego.v1

# DORA — cryptographic inventory evidence.
#
# Three checks read the cryptographic inventory the PQC readiness module reads (input.pqc.*, see
# frameworks/federal/pqc/README.md), so one inventory is reported against DORA as well. Each check names the
# provisions whose attested checks it supports; those stay where they are (dora.main Level-1 checks on
# Arts 8 and 9, dora.rts_ict_risk rows Art.6(1)-(5) and Art.7(1)-(5)) and are not replaced by these.
#
#   inventory_maintained    Regulation (EU) 2022/2554 Art.8(4), Art.8(6): information assets and ICT assets are
#                           identified, and the inventories are updated periodically. Evidence: the
#                           cryptographic assets are listed (pqc.crypto_inventory, each row stating asset,
#                           algorithm and usage) and the list was reviewed not more than 12 months before
#                           pqc.assessment_date (pqc.inventory.reviewed_date). Art.8(6) says "periodically" and
#                           on every major change; 12 months is the outer limit this module accepts.
#   techniques_identified   Regulation Art.9(4)(d) (protection of cryptographic keys, data encrypted according
#                           to the approved classification and risk assessment) and Delegated Regulation (EU)
#                           2024/1774 Art.6(1)-(3) (policy on encryption and cryptographic controls, criteria
#                           for selecting techniques) and Art.7(1)-(2) (keys managed through their lifecycle).
#                           Evidence: the algorithms and keys actually in use are listed per asset and use.
#                           The inventory is not the register of certificates and certificate-storing devices
#                           of Art.7(4); that stays an attested row.
#   update_plan             Delegated Regulation Art.6(4): provisions for updating or changing the
#                           cryptographic technology on the basis of developments in cryptanalysis (recital 9
#                           names threats from quantum advancements), and Regulation Art.7 (ICT systems,
#                           protocols and tools kept updated). Evidence: the inventory exists and a migration
#                           plan is recorded (pqc.inventory.migration_plan_exists).
#
# Fail closed: no input.pqc, an empty or malformed inventory, a missing or unparseable date, a review older
# than 12 months or dated after the assessment, and anything but the boolean true on the plan are findings.
# The policy never reads the clock. A check is one finding however many problems its evidence has, so
# passed + failed == total on every input.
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

compliant if {
	count(violation) == 0
}

violation contains msg if {
	problems := _inventory_problems | _review_problems
	count(problems) > 0
	msg := sprintf(
		"DORA cryptographic inventory evidence — Regulation (EU) 2022/2554 Art.8(4), Art.8(6): cryptographic assets are not in an inventory updated within the last 12 months — %s",
		[concat("; ", sort(problems))],
	)
}

violation contains msg if {
	count(_inventory_problems) > 0
	msg := sprintf(
		"DORA cryptographic inventory evidence — Regulation (EU) 2022/2554 Art.9(4)(d); Delegated Regulation (EU) 2024/1774 Art.6(1)-(3), Art.7(1)-(2): the cryptographic techniques and keys in use are not identified per asset and use — %s",
		[concat("; ", sort(_inventory_problems))],
	)
}

violation contains msg if {
	problems := _inventory_problems | _plan_problems
	count(problems) > 0
	msg := sprintf(
		"DORA cryptographic inventory evidence — Delegated Regulation (EU) 2024/1774 Art.6(4); Regulation (EU) 2022/2554 Art.7: no plan to update or change the cryptographic technology in use as cryptanalysis develops — %s",
		[concat("; ", sort(problems))],
	)
}

# ── Evidence ─────────────────────────────────────────────────────────────────
# The input document itself may be absent or not an object: every fact then reads as not collected.
default _root := {}

_root := input if is_object(input)

_fact(path) := object.get(_root, path, null)

_rows := _fact(["pqc", "crypto_inventory"])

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
# total_controls is the number of those rules; the tests pin it (on an empty input every rule fires).
total_controls := 3

compliance_report := {
	"family": "Cryptographic inventory evidence",
	"regulation": "Regulation (EU) 2022/2554 Arts 7, 8, 9; Commission Delegated Regulation (EU) 2024/1774 Arts 6, 7",
	"evidence": "input.pqc (the PQC readiness module's cryptographic inventory)",
	"total_controls": total_controls,
	"controls_evaluated": total_controls,
	"passed_controls": total_controls - count(violation),
	"failed_controls": count(violation),
	"violations": violation,
	"violation_count": count(violation),
	"compliant": compliant,
}
