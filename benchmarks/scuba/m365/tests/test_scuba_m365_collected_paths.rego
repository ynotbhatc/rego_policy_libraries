# Pins what "collected" means in the SCuBA M365 section modules, which read every fact at its literal path
# (_collected: object.get against a default no collector sends, no path arithmetic). A fact is collected when
# its key is present in an object parent, null included; under a parent that is absent, null or not an object
# it is not collected. The wording per case is the modules' own.

package scuba_m365_collected_paths_test

import rego.v1

_green := data.scuba_m365_test.compliant_input

_set(path, value) := json.patch(_green, [{"op": "replace", "path": path, "value": value}])

_one(violations, id) := [v | some v in violations; startswith(v, id)]

test_green_sections_pass if {
	data.scuba_m365.aad.compliant with input as _green
	data.scuba_m365.powerplatform.compliant with input as _green
	data.scuba_m365.securitysuite.compliant with input as _green
}

# present as null: collected, and not a boolean
test_null_leaf_is_collected_and_invalid if {
	pp := data.scuba_m365.powerplatform.violations with input as _set("/scuba/powerplatform/tenant_isolation/enabled", null)
	pp == {"SCuBA MS.POWERPLATFORM.3.1v1 (SHALL): evidence invalid — input.scuba.powerplatform.tenant_isolation.enabled must be true or false, got null"}
	aad := data.scuba_m365.aad.violations with input as _set("/scuba/aad/legacy_auth_blocked", null)
	aad == {"SCuBA MS.AAD.1.1v1 (SHALL): evidence invalid — input.scuba.aad.legacy_auth_blocked must be true or false, got null"}
	ss := data.scuba_m365.securitysuite.violations with input as _set("/scuba/securitysuite/malware/click_to_run_blocked", null)
	ss == {"SCuBA MS.SECURITYSUITE.1.1v1 (SHALL): evidence invalid — input.scuba.securitysuite.malware.click_to_run_blocked must be true or false, got null"}
}

# the key removed, or its parent null, a string or a list: not collected
test_leaf_without_an_object_parent_is_not_collected if {
	want := "SCuBA MS.POWERPLATFORM.3.1v1 (SHALL): evidence missing — input.scuba.powerplatform.tenant_isolation.enabled not collected"
	gone := data.scuba_m365.powerplatform.violations with input as json.patch(_green, [{"op": "remove", "path": "/scuba/powerplatform/tenant_isolation/enabled"}])
	gone == {want}
	every parent in [null, "true", ["enabled"], true] {
		vs := data.scuba_m365.powerplatform.violations with input as _set("/scuba/powerplatform/tenant_isolation", parent)
		_one(vs, "SCuBA MS.POWERPLATFORM.3.1v1") == [want]
		_one(vs, "SCuBA MS.POWERPLATFORM.3.2v1") == ["SCuBA MS.POWERPLATFORM.3.2v1 (SHOULD): evidence missing — input.scuba.powerplatform.tenant_isolation.connection_allowlist not collected"]
		count(vs) == 2
	}
	ss := data.scuba_m365.securitysuite.violations with input as _set("/scuba/securitysuite/malware", "true")
	_one(ss, "SCuBA MS.SECURITYSUITE.1.1v1") == ["SCuBA MS.SECURITYSUITE.1.1v1 (SHALL): evidence missing — input.scuba.securitysuite.malware.click_to_run_blocked not collected"]
	aad := data.scuba_m365.aad.violations with input as json.patch(_green, [{"op": "remove", "path": "/scuba/aad/legacy_auth_blocked"}])
	aad == {"SCuBA MS.AAD.1.1v1 (SHALL): evidence missing — input.scuba.aad.legacy_auth_blocked not collected"}
}

# a section module reads only its own section: another section's facts change nothing in its report
test_a_section_does_not_read_its_siblings if {
	base := data.scuba_m365.securitysuite.compliance_report with input as _green
	other := data.scuba_m365.securitysuite.compliance_report with input as json.patch(_green, [
		{"op": "replace", "path": "/scuba/aad", "value": null},
		{"op": "replace", "path": "/scuba/powerplatform", "value": "true"},
	])
	base == other
}
