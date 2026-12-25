# Tests for the 2026-12-09 citation and scope corrections of pqc.main: no EO 14412 / OMB M-26-15 label outside
# profile federal, the memorandum's locators, single-tree LMS and XMSS under CNSA 2.0, and Diffie-Hellman group
# numbers read from the IANA IKEv2 registry.
package pqc.citations_2026_12_test

import rego.v1

import data.pqc.main
import data.pqc.main_test.base
import data.pqc.main_test.federal_base
import data.pqc.main_test.general_base

_row(alg, usage) := {"asset": concat("", ["a-", alg]), "algorithm": alg, "usage": usage, "pqc_migration_planned": true, "protocol": "tls", "criticality": "hva"}

_with(fixture, rows) := json.patch(fixture, [{"op": "add", "path": "/pqc/crypto_inventory", "value": rows}])

_hits(vs, needle) := count([v | some v in vs; contains(v, needle)])

_federal_labels(vs) := _hits(vs, "EO 14412") + _hits(vs, "M-26-15")

_class_of(r, alg) := [c.class | some c in r.inventory_classification; c.algorithm == alg][0]

_bits_of(r, alg) := [c.public_key_bits | some c in r.inventory_classification; c.algorithm == alg][0]

# ── National security systems: neither federal document is cited ────────────

# OMB M-26-15 section 1 and EO 14412 Sec. 4(b)(i) exclude national security systems.
test_nss_passes_without_any_federal_fact if {
	object.get(base.pqc, "federal", null) == null
	r := main.compliance_report with input as base
	r.compliant == true
	r.total_controls == 20

	# and the federal facts are not read: all five false changes nothing
	not_on_track := {k: false | some k, _ in data.pqc.main_test.federal_facts}
	r2 := main.compliance_report with input as json.patch(base, [{"op": "add", "path": "/pqc/federal", "value": not_on_track}])
	r2.compliant == true
	r2.total_controls == 20
}

test_nss_never_carries_an_eo_or_omb_label if {
	worst := {"pqc": object.union(object.remove(base.pqc, {"federal", "inventory", "agility", "nss"}), {
		"assessment_date": "2036-06-01",
		"crypto_inventory": [
			{"asset": "vpn", "algorithm": "RSA-2048", "usage": "key_establishment", "pqc_migration_planned": false, "protocol": "tls", "criticality": "hva", "client_offered_pqc": true},
			{"asset": "signer", "algorithm": "ECDSA-P256", "usage": "signature", "pqc_migration_planned": false},
		],
	})}
	r := main.compliance_report with input as worst
	r.compliant == false
	count(r.violations) > 10
	_federal_labels(r.violations) == 0
	every d in r.deadlines {
		d.applies_to in {"all", "nss"}
	}
	every c in r.evaluated_control_ids {
		not startswith(c, "federal.")
	}
	not "data.inventory_context" in r.evaluated_control_ids
	"data.nist_approved_only" in r.evaluated_control_ids
	"data.cnsa_suite_algorithms" in r.evaluated_control_ids
}

test_federal_profile_keeps_the_eo_and_omb_checks if {
	r := main.compliance_report with input as {"pqc": {"profile": "federal"}}
	r.total_controls == 21
	_hits(r.violations, "PQC EO 14412 Sec. 4(b)(ii)") == 1
	_hits(r.violations, "PQC EO 14412 Sec. 4(b)(iii)") == 1
	_hits(r.violations, "PQC EO 14412 Sec. 4(b)(iv) / OMB M-26-15 §3.B") == 1
	_hits(r.violations, "PQC EO 14412 Sec. 6(c)") == 1
	_hits(r.violations, "PQC OMB M-26-15 Appendix A §4") == 1
	_hits(r.violations, "PQC OMB M-26-15 Appendix A §6") == 1
	_hits(r.violations, "PQC OMB M-26-15 Appendix A §7") == 1
	_hits(r.violations, "PQC OMB M-26-15 §3.C.5 and Appendix A §6") == 1
	{d.date | some d in r.deadlines; d.applies_to == "federal"} == {"2030-01-02", "2030-12-31", "2031-12-31"}
}

# The memorandum body has no section 5 and its section 4 is "Coordination and Support": the old locators are gone.
test_old_memorandum_locators_are_gone if {
	every p in ["general", "federal", "nss"] {
		v := main.violations with input as {"pqc": {"profile": p}}
		_hits(v, "M-26-15 §4") == 0
		_hits(v, "M-26-15 §5") == 0
		_hits(v, "M-26-15:") == 0
	}
}

# The order names no algorithm.
test_eo_messages_give_algorithms_as_examples if {
	v := main.violations with input as {"pqc": {"profile": "federal"}}
	_hits(v, "PQC key establishment (for example ML-KEM, FIPS 203)") == 1
	_hits(v, "PQC digital signatures (for example ML-DSA or SLH-DSA, FIPS 204/205)") == 1
	_hits(v, "migration to ML-KEM") == 0
}

# ── General profile: no federal label, automation not stated as a requirement ─

test_general_and_unstated_profiles_cite_no_federal_document if {
	every inp in [{}, {"pqc": {"profile": "general"}}, {"pqc": {"profile": "NSS"}}] {
		v := main.violations with input as inp
		_federal_labels(v) == 0
		_hits(v, "PQC NIST CSWP 39 §5: Cryptographic inventory") == 1
		_hits(v, "PQC NIST CSWP 39 §5 (steps continuously repeated)") == 1
		_hits(v, "PQC NIST CSWP 39 §5: No prioritized, milestoned PQC migration plan exists") == 1
		_hits(v, "Automated cryptographic inventory") == 0
	}
}

test_general_deadline_and_context_findings_cite_no_federal_document if {
	rows := [{"asset": "vpn", "algorithm": "RSA-2048", "usage": "key_establishment", "pqc_migration_planned": false}]
	r := main.compliance_report with input as json.patch(_with(general_base, rows), [{"op": "add", "path": "/pqc/assessment_date", "value": "2036-06-01"}])
	r.compliant == false
	_federal_labels(r.violations) == 0
}

# ── CNSA 2.0: single-tree LMS and XMSS only ─────────────────────────────────

test_multi_tree_hss_and_xmssmt_are_outside_cnsa if {
	every alg in ["HSS", "HSS_LMS_SHA256_M32_H10", "XMSSMT", "XMSS^MT", "XMSSMT-SHA2_20/2_256"] {
		r := main.compliance_report with input as _with(base, [_row(alg, "signature")])
		r.compliant == false
		_hits(r.violations, "PQC CNSA (CNSS Policy 15)") == 1
		r.failed_control_ids == ["data.cnsa_suite_algorithms"]

		# still a NIST-approved post-quantum scheme (SP 800-208)
		_class_of(r, alg) == "post_quantum"
	}
}

test_single_tree_lms_and_xmss_are_in_cnsa if {
	every alg in ["LMS", "LMS_SHA256_M32_H10", "LMOTS_SHA256_N32_W8", "XMSS", "XMSS-SHA2_10_256"] {
		r := main.compliance_report with input as _with(base, [_row(alg, "signature")])
		r.compliant == true
	}
}

test_multi_tree_is_not_a_finding_outside_nss if {
	rows := [_row("HSS", "signature"), _row("XMSSMT-SHA2_20/2_256", "signature"), _row("LMS", "signature"), _row("XMSS", "signature")]
	main.compliant with input as _with(federal_base, rows)
	main.compliant with input as _with(general_base, rows)
}

# ── Diffie-Hellman group numbers (IANA IKEv2 Transform Type 4) ──────────────

test_dh_group_number_is_not_a_modulus_size if {
	sizes := {
		"DH14": [2048], "DH-group14": [2048], "diffie-hellman-group14-sha256": [2048], "DHE15": [3072],
		"DH-group16": [4096], "DH-group18": [8192], "DH-group24": [2048],
		"DH-group19": [256], "DH-group20": [384], "DH-group21": [521], "DH19": [256],
		"DH-group26": [224], "DH-group28": [256], "DH-group31": [255], "DH-group32": [448],
		"DH-2048": [2048], "ffdhe3072": [3072], "DH-1024": [1024],
	}
	every alg, bits in sizes {
		r := main.compliance_report with input as _with(general_base, [_row(alg, "key_establishment")])
		_class_of(r, alg) == "quantum_vulnerable"
		_bits_of(r, alg) == bits
	}
}

test_dh_group_14_is_not_undersized_and_small_groups_are if {
	every alg in ["DH14", "DH-group14", "DH-group19", "DH-group26"] {
		main.compliant with input as _with(general_base, [_row(alg, "key_establishment")])
	}
	every alg in ["DH1", "DH2", "DH-group2", "DH-group5", "DH-group22", "DH-group25", "DH-1024"] {
		v := main.violations with input as _with(general_base, [_row(alg, "key_establishment")])
		_hits(v, "PQC NIST SP 800-131A Rev. 2") == 1
	}
}

# Unassigned, reserved, GOST and ML-KEM numbers are not Diffie-Hellman groups this module can size.
test_unknown_dh_group_number_is_unrecognised_never_compliant if {
	every alg in ["DH3", "DH-group6", "DH-group13", "DH33", "DH-group35", "DH-group99", "DH-group2048", "diffie-hellman-group99-sha256"] {
		r := main.compliance_report with input as _with(general_base, [_row(alg, "key_establishment")])
		r.compliant == false
		_class_of(r, alg) == "unrecognised"
		r.failed_control_ids == ["data.unrecognised_algorithm"]
	}
}

test_dh_groups_under_the_cnsa_suite_check if {
	# 3072-bit MODP and larger, and the 384-bit ECP group (P-384 only under CNSA 1.0: group 21 is reported)
	every alg in ["DH-group15", "DH-group16", "DH-group20", "DH20"] {
		_hits(main.violations, "PQC CNSA") == 0 with input as _with(base, [_row(alg, "key_establishment")])
	}
	every alg in ["DH-group14", "DH14", "DH-group19", "DH-group21", "DH21", "DH-group28", "DH-group31"] {
		_hits(main.violations, "PQC CNSA") == 1 with input as _with(base, [_row(alg, "key_establishment")])
	}
}
