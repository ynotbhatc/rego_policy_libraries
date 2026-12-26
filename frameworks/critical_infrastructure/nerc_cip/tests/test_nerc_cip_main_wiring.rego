package nerc_cip_main_wiring_test

import rego.v1

# Validation 2026-12-25: each standard's verdict is its section module's. With every standard assessed (one of its
# own keys present) and every section verdict stubbed, flipping one section verdict flips that standard only.

_standards := {sprintf("CIP-%03d", [n]) | some n in numbers.range(2, 15)}

_doc := {ks[0]: {"stub": true} | some _, ks in data.nerc_cip_main._owned_keys}

_status := {std: s.status | some std, s in data.nerc_cip_main.report.standards}

_flip(a, b) := a != b

test_a_failing_section_fails_only_its_standard if {
	every std in _standards {
		st := _status with input as _doc
			with data.nerc_cip.cip_002.compliant as _flip("CIP-002", std)
			with data.nerc_cip.cip_003.compliant as _flip("CIP-003", std)
			with data.nerc_cip.cip_004.compliant as _flip("CIP-004", std)
			with data.nerc_cip.cip_005.compliant as _flip("CIP-005", std)
			with data.nerc_cip.cip_006.compliant as _flip("CIP-006", std)
			with data.nerc_cip.cip_007.compliant as _flip("CIP-007", std)
			with data.nerc_cip.cip_008.compliant as _flip("CIP-008", std)
			with data.nerc_cip.cip_009.compliant as _flip("CIP-009", std)
			with data.nerc_cip.cip_010.compliant as _flip("CIP-010", std)
			with data.nerc_cip.cip_011.compliant as _flip("CIP-011", std)
			with data.nerc_cip.cip_012.compliant as _flip("CIP-012", std)
			with data.nerc_cip.cip_013.compliant as _flip("CIP-013", std)
			with data.nerc_cip.cip_014.compliant as _flip("CIP-014", std)
			with data.nerc_cip_cip015.cip_015_compliant as _flip("CIP-015", std)
		{s | some s, v in st; v != "compliant"} == {std}
		st[std] == "non_compliant"
	}
}

test_every_section_passing_is_compliant if {
	r := data.nerc_cip_main.report with input as _doc
		with data.nerc_cip.cip_002.compliant as true
		with data.nerc_cip.cip_003.compliant as true
		with data.nerc_cip.cip_004.compliant as true
		with data.nerc_cip.cip_005.compliant as true
		with data.nerc_cip.cip_006.compliant as true
		with data.nerc_cip.cip_007.compliant as true
		with data.nerc_cip.cip_008.compliant as true
		with data.nerc_cip.cip_009.compliant as true
		with data.nerc_cip.cip_010.compliant as true
		with data.nerc_cip.cip_011.compliant as true
		with data.nerc_cip.cip_012.compliant as true
		with data.nerc_cip.cip_013.compliant as true
		with data.nerc_cip.cip_014.compliant as true
		with data.nerc_cip_cip015.cip_015_compliant as true
	r.assessed_parts_compliant == true
	r.standards_passing == 14

	# decision 1 (validation 2026-12-25): requirement parts the sections do not evaluate keep the entry point from
	# stating compliance
	r.overall_compliant == false
	count(r.requirement_parts_not_assessed) > 0
}

test_every_part_evaluated_and_passing_is_compliant if {
	r := data.nerc_cip_main.report with input as _doc
		with data.nerc_cip.cip_002.compliant as true
		with data.nerc_cip.cip_003.compliant as true
		with data.nerc_cip.cip_004.compliant as true
		with data.nerc_cip.cip_005.compliant as true
		with data.nerc_cip.cip_006.compliant as true
		with data.nerc_cip.cip_007.compliant as true
		with data.nerc_cip.cip_008.compliant as true
		with data.nerc_cip.cip_009.compliant as true
		with data.nerc_cip.cip_010.compliant as true
		with data.nerc_cip.cip_011.compliant as true
		with data.nerc_cip.cip_012.compliant as true
		with data.nerc_cip.cip_013.compliant as true
		with data.nerc_cip.cip_014.compliant as true
		with data.nerc_cip_cip015.cip_015_compliant as true
		with data.nerc_cip.cip_003.not_implemented as []
		with data.nerc_cip.cip_004.not_implemented as []
		with data.nerc_cip.cip_005.not_implemented as []
		with data.nerc_cip.cip_006.not_implemented as []
		with data.nerc_cip.cip_007.not_implemented as []
		with data.nerc_cip.cip_008.not_implemented as []
		with data.nerc_cip.cip_009.not_implemented as []
		with data.nerc_cip.cip_010.not_implemented as []
		with data.nerc_cip.cip_013.not_implemented as []
		with data.nerc_cip.cip_014.not_implemented as []
	r.overall_compliant == true
	r.requirement_parts_not_assessed == {}
}

# A section that reports itself not applicable makes the standard not applicable, never "not assessed".
test_section_not_applicable_wins_over_not_assessed if {
	r := data.nerc_cip_main.report with input as {} with data.nerc_cip.cip_007.report as {"applicable": false}
	"CIP-007" in r.standards_not_applicable
	not "CIP-007" in r.standards_not_assessed
}
