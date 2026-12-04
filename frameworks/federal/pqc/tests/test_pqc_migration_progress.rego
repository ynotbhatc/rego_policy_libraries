package pqc.main_test

import rego.v1

import data.pqc.main

# What `compliant` means next to how far the migration has gone: a classical inventory under a plan is
# permitted (compliant) and reads in_transition at 0 % migrated; only an inventory with no
# quantum-vulnerable row reads migrated.

_ok := {
	"assessment_date": "2026-12-04",
	"inventory": {"complete": true, "refreshed_within_year": true, "hndl_data_identified": true, "migration_plan_exists": true},
	"agility": {"algorithms_replaceable": true, "library_inventory_maintained": true, "vendor_roadmaps_tracked": true},
	"federal": {
		"key_establishment_migration_on_track": true, "signature_migration_on_track": true,
		"tls_endpoints_support_pqc_kem": true, "tls_1_3_supported": true, "contractor_fips_pqc_required": true,
	},
}

_report(profile, rows) := r if {
	r := main.compliance_report with input as {"pqc": object.union(_ok, {"profile": profile, "crypto_inventory": rows})}
}

_row(asset, alg, usage, planned) := {"asset": asset, "algorithm": alg, "usage": usage, "pqc_migration_planned": planned, "protocol": "tls", "criticality": "moderate"}

test_classical_planned_is_compliant_but_in_transition if {
	r := _report("federal", [_row("vpn", "RSA-2048", "key_establishment", true)])
	r.compliant == true
	r.readiness_state == "in_transition"
	r.migration_complete == false
	r.migration_progress.percent_migrated == 0
	r.migration_progress.planned == 1
	r.inventory_classification[0].migration_state == "planned"
}

test_fully_post_quantum_reads_migrated if {
	r := _report("federal", [
		_row("tls", "ML-KEM-768", "key_establishment", false),
		_row("sign", "ML-DSA-65", "signature", false),
		_row("disk", "AES-256", "symmetric", false),
	])
	r.compliant == true
	r.readiness_state == "migrated"
	r.migration_complete == true
	r.migration_progress.public_key_assets == 2
	r.migration_progress.percent_migrated == 100
}

test_hybrid_counts_as_migrated_progress if {
	r := _report("federal", [
		_row("tls", "X25519MLKEM768", "key_establishment", false),
		_row("ssh", "ECDSA-P256", "signature", true),
		_row("old", "RSA-2048", "signature", true),
	])
	r.readiness_state == "in_transition"
	r.migration_progress.hybrid_deployed == 1
	r.migration_progress.percent_migrated == 33.3
	r.migration_progress.by_usage.key_establishment.percent_migrated == 100
	r.migration_progress.by_usage.signature.percent_migrated == 0
	r.migration_progress.by_usage.signature.planned == 2
}

test_unplanned_row_is_not_compliant_and_counted if {
	r := _report("general", [_row("vpn", "RSA-2048", "key_establishment", false)])
	r.compliant == false
	r.readiness_state == "not_compliant"
	r.migration_progress.not_planned == 1
	r.inventory_classification[0].migration_state == "not_planned"
}

# A pre-standard or non-NIST post-quantum row is not credited as migrated.
test_pre_standard_is_not_credited if {
	r := _report("general", [
		_row("a", "Kyber768", "key_establishment", false),
		_row("b", "sntrup761x25519-sha512", "key_establishment", false),
	])
	r.migration_progress.post_quantum_not_nist_approved == 2
	r.migration_progress.migrated == 0
	r.migration_progress.percent_migrated == 0
	r.compliant == true
	r.migration_complete == false
	r.readiness_state == "in_transition"
}

test_no_public_key_rows_is_not_applicable if {
	r := _report("general", [_row("disk", "AES-256", "symmetric", false)])
	r.migration_progress.percent_migrated == "not applicable"
	r.migration_progress.by_usage.signature.public_key_assets == 0
	r.migration_complete == true
}

test_quantum_vulnerable_filed_under_other_usage_is_counted if {
	r := _report("general", [_row("x", "RSA-2048", "symmetric", true)])
	r.migration_progress.by_usage.other.planned == 1
}

# The report stays a populated object on empty input.
test_empty_input_report_is_defined if {
	r := main.compliance_report with input as {}
	r.readiness_state == "not_compliant"
	r.migration_complete == false
	r.migration_progress.public_key_assets == 0
	r.migration_progress.percent_migrated == "not applicable"
}

test_unrecognised_row_blocks_migration_complete if {
	r := _report("general", [_row("a", "ML-KEM-768", "key_establishment", false), _row("b", "FrodoKEM-976", "key_establishment", false)])
	r.migration_complete == false
	r.inventory_classification[1].migration_state == "unrecognised"
}
