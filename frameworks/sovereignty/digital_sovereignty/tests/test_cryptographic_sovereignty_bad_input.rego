package digital_sovereignty.cryptographic_sovereignty_fixes_test

# Encryption inventories must be declared (issue #301, section scan of 2026-11-28). An absent or null
# encrypted_resources / encrypted_resources_in_transit used to read as "nothing to check" and passed; an empty
# list is how none is declared. Each case changes the all-pass input (good,
# test_cryptographic_sovereignty_fixes.rego).

import rego.v1

_cs_descriptions(vs) := {v.description | some v in vs}

test_encrypted_resources_absent_is_evidence_missing if {
	r := cs.report with input as json.remove(good, ["/encrypted_resources"])
	r.compliant == false
	_cs_descriptions(r.violations) == {"CS-001: evidence missing — encrypted_resources not declared"}
}

test_encrypted_resources_null_is_evidence_missing if {
	r := cs.report with input as object.union(good, {"encrypted_resources": null})
	r.compliant == false
	_cs_descriptions(r.violations) == {"CS-001: evidence missing — encrypted_resources not declared"}
}

test_in_transit_absent_is_evidence_missing if {
	r := cs.report with input as json.remove(good, ["/encrypted_resources_in_transit"])
	r.compliant == false
	_cs_descriptions(r.violations) == {"CS-010: evidence missing — encrypted_resources_in_transit not declared"}
}

test_in_transit_null_is_evidence_missing if {
	r := cs.report with input as object.union(good, {"encrypted_resources_in_transit": null})
	r.compliant == false
	_cs_descriptions(r.violations) == {"CS-010: evidence missing — encrypted_resources_in_transit not declared"}
}

test_cs_empty_inventories_declare_none if {
	good.encrypted_resources == []
	good.encrypted_resources_in_transit == []
	cs.compliant with input as good
}

test_cs_report_defined_on_null_sections_and_no_input if {
	r := cs.report with input as {k: null | some k, _ in good}
	r.compliant == false
	empty := cs.report with input as {}
	r.violation_count == empty.violation_count
	none := cs.report
	none.violations == empty.violations
}
