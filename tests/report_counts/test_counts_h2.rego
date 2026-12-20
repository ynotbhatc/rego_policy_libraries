package report_counts_h2_test

import rego.v1

import data.fisma.all_pass_test as fisma_fx
import data.fisma.main as fisma
import data.gdpr.all_pass_test as gdpr_fx
import data.gdpr.main as gdpr
import data.iso27001.main as iso
import data.nist_800_171.main as nist
import data.pqc.classification_test as pqc_fx
import data.pqc.main as pqc

# ── fisma: the seven RMF steps are the controls ──────────────────────────────
test_fisma_pass_all_steps if {
	r := fisma.compliance_report with input as fisma_fx.fisma_all_pass
	r.total_controls == 7
	r.failed_controls == 0
	r.passed_controls == 7
}

test_fisma_partial_counts_steps if {
	inp := json.patch(fisma_fx.fisma_all_pass, [{"op": "remove", "path": "/fisma/authorize"}])
	r := fisma.compliance_report with input as inp
	r.compliant == false
	bad := count([s | some s in r.rmf_steps; s.compliant == false])
	bad >= 1
	r.failed_controls == bad
	r.passed_controls == 7 - bad
	r.total_controls == 7
}

test_fisma_empty if {
	r := fisma.compliance_report with input as {}
	r.compliant == false
	r.passed_controls == 0
	r.failed_controls == 7
	r.total_controls == 7
}

# ── gdpr: the four modules are the controls ──────────────────────────────────
test_gdpr_pass_all_modules if {
	r := gdpr.compliance_report with input as gdpr_fx.gdpr_all_pass
	r.total_controls == 4
	r.failed_controls == 0
	r.passed_controls == 4
}

test_gdpr_partial_counts_modules if {
	inp := json.patch(gdpr_fx.gdpr_all_pass, [{"op": "remove", "path": "/gdpr/transfers"}])
	r := gdpr.compliance_report with input as inp
	r.compliant == false
	r.failed_controls >= 1
	r.passed_controls == r.total_controls - r.failed_controls
	r.passed_controls < 4
}

test_gdpr_empty if {
	r := gdpr.compliance_report with input as {}
	r.compliant == false
	r.passed_controls == 0
	r.failed_controls == 4
	r.total_controls == 4
}

# ── pqc: evaluated control ids ───────────────────────────────────────────────
# Own copies of the fixture helpers: a policy file must not call another package's functions.
_with_inv(rows) := json.patch(pqc_fx.attested, [{"op": "add", "path": "/pqc/crypto_inventory", "value": rows}])

_row(asset, alg, usage, planned) := {"asset": asset, "algorithm": alg, "usage": usage, "pqc_migration_planned": planned, "protocol": "tls", "criticality": "moderate"}

test_pqc_pass if {
	r := pqc.compliance_report with input as _with_inv([_row("api-gw", "ML-KEM-768", "key_establishment", false)])
	r.compliant == true
	r.failed_controls == 0
	r.passed_controls == r.total_controls
	r.total_controls > 0
}

test_pqc_partial if {
	r := pqc.compliance_report with input as _with_inv([_row("signer", "Dilithium3", "signature", false)])
	r.failed_controls == count(r.failed_control_ids)
	r.passed_controls == r.total_controls - r.failed_controls
}

test_pqc_empty if {
	r := pqc.compliance_report with input as {}
	r.compliant == false
	r.passed_controls == 0
	r.failed_controls == r.total_controls
}

# ── iso27001 and nist_800_171: Annex A rows / requirements ───────────────────
test_iso_empty if {
	r := iso.compliance_report with input as {}
	r.compliant == false
	r.passed_controls == 0
	r.failed_controls == r.total_controls
	r.total_controls == 93
}

test_nist_empty if {
	r := nist.compliance_report with input as {}
	r.compliant == false
	r.passed_controls == 0
	r.failed_controls == r.total_controls
	r.total_controls == 97
}
