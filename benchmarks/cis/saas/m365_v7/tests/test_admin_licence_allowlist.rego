package cis_m365_v7.admin_licence_allowlist_test

import rego.v1

# Validation 2026-12-25: CIS 1.1.4 is an allowlist. An administrator with no licence or only Entra ID P1 / P2 passes;
# any other SKU fails, including the ones the old denylist missed.

_fx := data.cis_m365_v7.control_results_test.fixture_compliant

_with_admin_licences(skus) := json.patch(_fx, [{"op": "replace", "path": "/admin_center/global_admins/0/licenses", "value": [{"sku_part_number": s} | some s in skus]}])

_fails_114(inp) if {
	some v in data.cis_m365_v7.admin_center.violation with input as inp
	startswith(v, "CIS 1.1.4:")
}

test_reduced_footprint_licences_pass if {
	not _fails_114(_with_admin_licences([]))
	not _fails_114(_with_admin_licences(["AAD_PREMIUM"]))
	not _fails_114(_with_admin_licences(["AAD_PREMIUM_P2"]))
}

test_productivity_licences_fail if {
	_fails_114(_with_admin_licences(["SPB"]))
	_fails_114(_with_admin_licences(["STANDARDPACK"]))
	_fails_114(_with_admin_licences(["SPE_F1"]))
	_fails_114(_with_admin_licences(["ENTERPRISEPACK"]))
	_fails_114(_with_admin_licences(["AAD_PREMIUM_P2", "O365_BUSINESS"]))
}
