# Bad input never passes (issue #301, audit 2026-11-24): data-driven over the all-pass fixture of
# test_nist_ssdf.rego. Every yes/no fact is replaced by the strings "true", "false" and "no", by null, 0
# and 1, and removed, one at a time; the report must not be compliant, the score must drop below 100, and
# the counts must still add up.
package nist_ssdf.bad_input_test

import rego.v1

import data.nist_ssdf.main
import data.nist_ssdf.main_test.compliant_input as ok

_bool_paths := {path |
	walk(ok, [path, value])
	is_boolean(value)
}

# Documented in the PS input contract, not deciding a check by their value (see ps_protect_software.rego).
_supporting := {
	["source_control", "change_tracking"],
	["signing", "artifacts_signed"],
}

_replaced(path, value) := json.patch(ok, [{"op": "replace", "path": path, "value": value}])

_rejected(inp) if {
	report := main.compliance_report with input as inp
	report.compliant == false
	report.overall_compliance == "FAIL"
	report.compliance_percentage < 100
	report.failing_controls == 1
	report.passing_controls + report.failing_controls == report.total_controls
	report.total_controls == 42
}

test_fixture_passes if {
	report := main.compliance_report with input as ok
	report.compliant == true
	report.compliance_percentage == 100
	count(_bool_paths) == 48
}

test_empty_input_fails_every_control if {
	report := main.compliance_report with input as {}
	report.compliant == false
	report.failing_controls == 42
	report.passing_controls == 0
	report.compliance_percentage == 0
}

test_mistyped_fact_never_passes if {
	every path in _bool_paths {
		every value in ["true", "false", "no", null, 0, 1] {
			_rejected(_replaced(path, value))
		}
	}
}

test_removed_fact_fails_unless_supporting if {
	passing := {path |
		some path in _bool_paths
		main.compliant with input as json.patch(ok, [{"op": "remove", "path": path}])
	}
	passing == _supporting
}

test_false_supporting_fact_does_not_decide if {
	every path in _supporting {
		main.compliant with input as _replaced(path, false)
	}
}

test_mistyped_supporting_fact_names_the_problem if {
	vs := main.all_violations with input as _replaced(["signing", "artifacts_signed"], "true")
	vs == ["PS.2.1: Release integrity verification cannot be attested — evidence invalid: input.signing.artifacts_signed is not a boolean (got string)"]
}

# One finding per check: a mistyped supporting fact replaces the check's finding, it does not add a second.
test_mistyped_supporting_fact_does_not_double_count if {
	inp := {"source_control": {"change_tracking": "true"}, "signing": {"artifacts_signed": null}, "provenance": {"present": 1}}
	report := main.compliance_report with input as inp
	report.failing_controls == 42
	report.passing_controls == 0
}

# --- the supply-chain contract names (issue #447) ------------------------------------------------------------------

_retired := {
	"PS.2.1": {"old": ["provenance", "artifacts_signed"], "new": ["signing", "artifacts_signed"]},
	"PS.3.2": {"old": ["release_management", "provenance_recorded"], "new": ["provenance", "present"]},
}

# The retired name is a finding whatever its value, with or without the contract name beside it, and never passes.
test_retired_name_is_evidence_invalid if {
	every task, names in _retired {
		every value in [true, false, null, "true"] {
			with_both := json.patch(ok, [{"op": "add", "path": names.old, "value": value}])
			only_old := json.patch(with_both, [{"op": "remove", "path": names.new}])
			every inp in [with_both, only_old] {
				_rejected(inp)
				vs := main.all_violations with input as inp
				count(vs) == 1
				startswith(vs[0], concat("", [task, ": "]))
				contains(vs[0], sprintf("evidence invalid: input.%s was renamed input.%s", [concat(".", names.old), concat(".", names.new)]))
			}
		}
	}
}

# The facts that decide the two tasks fail when they are missing or false.
test_deciding_facts_of_the_two_tasks_fail_when_missing_or_false if {
	every path, task in {["provenance", "integrity_verification"]: "PS.2.1", ["release_management", "sbom_generated"]: "PS.3.2", ["provenance", "present"]: "PS.3.2"} {
		every inp in [json.patch(ok, [{"op": "remove", "path": path}]), _replaced(path, false)] {
			_rejected(inp)
			vs := main.all_violations with input as inp
			startswith(vs[0], concat("", [task, ": "]))
		}
	}
}

test_a_signing_section_that_is_not_an_object_never_passes if {
	every bad in [null, [], "signed", true] {
		_rejected(json.patch(ok, [{"op": "replace", "path": "/signing", "value": bad}]))
	}
}
