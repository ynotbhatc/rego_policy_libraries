package governance.oidc_framework_spelling_test

import rego.v1

# Regrade 2026-12-20, L3: the OT role check compared the framework name literally, so "NERC_CIP" or a list let a
# viewer read what "nerc_cip" refuses.
_authorized(role, resource) if {
	data.governance.oidc.authorized with input as {"token": data.governance.oidc_test.tok([role]), "resource": object.union({"type": "results"}, resource)}
}

test_spelling_of_an_ot_framework if {
	every name in ["nerc_cip", "NERC_CIP", "nerc-cip", " NERC CIP ", "IEC 62443", "iec-62443", ["nerc_cip"], null, "", {"a": "nerc_cip"}] {
		not _authorized("viewer", {"framework": name})
		_authorized("auditor", {"framework": name})
	}
}

test_other_frameworks_and_none if {
	_authorized("viewer", {"framework": "cis_rhel9"})
	_authorized("viewer", {})
}
