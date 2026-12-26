package nerc_cip.control_results_lib_test

import rego.v1

# Shared invariant checks for control_results / control_result_counts in the NERC CIP section reports. Each
# standard's test file evaluates its compliance_report on several inputs and asserts problems(...) is empty.
# Test code only: no policy package calls these functions.

failing_statuses := {"fail", "evidence_missing", "not_attested"}

statuses := {"pass", "fail", "evidence_missing", "not_attested", "not_applicable"}

# cr: the module's compliance_report; scored: the set of scored requirement keys; index: the module's CONTROL_INDEX.
problems(cr, scored, index) := problems_by(cr, scored, index, "requirement")

# field: the finding attribute a row's `requirement` labels match ("sub_requirement" in CIP-015).
problems_by(cr, scored, index, field) := (((_p_ids(cr) | _p_keys(cr, scored, index)) | _p_counts(cr)) | _p_rows(cr)) | _p_findings(cr, field)

_rows(cr) := cr.control_results

_p_ids(cr) := {"duplicate ids" | count(_rows(cr)) != count({r.id | some r in _rows(cr)})}

_p_keys(cr, scored, index) := {sprintf("keys differ from the scored requirements: extra %v missing %v", [{r.key | some r in _rows(cr)} - scored, scored - {r.key | some r in _rows(cr)}]) |
	{r.key | some r in _rows(cr)} != scored
} | {"CONTROL_INDEX keys differ from the scored requirements" | object.keys(index) != scored}

_p_counts(cr) := (({sprintf("row count %d != total_controls %d", [count(_rows(cr)), cr.total_controls]) |
	count(_rows(cr)) != cr.total_controls
} | {"in-scope rows != total_controls - not_applicable_controls" |
	count([r | some r in _rows(cr); r.in_scope]) != cr.total_controls - object.get(cr, "not_applicable_controls", 0)
}) | ({sprintf("failing rows %d != failed_controls %d", [_n_failing(cr), cr.failed_controls]) |
	_n_failing(cr) != cr.failed_controls
} | {"pass rows != passed_controls" |
	count([r | some r in _rows(cr); r.status == "pass"]) != cr.passed_controls
})) | {"control_result_counts disagree with the rows" |
	cr.control_result_counts != {s: n | some s in statuses; n := count([r | some r in _rows(cr); r.status == s])}
}

_p_rows(cr) := {sprintf("bad row %v", [r]) |
	some r in _rows(cr)
	not _row_ok(cr, r)
}

# every finding is filed under a label of a row that did not pass; every row that did not pass has a finding of its
# own; a row that passes or is not applicable has none
_p_findings(cr, field) := ({sprintf("finding %v belongs to no failing row", [v[field]]) |
	some v in cr.violations
	not _label_failing(cr, v[field])
} | {sprintf("failing row %s has no finding", [r.key]) |
	some r in _rows(cr)
	r.status in failing_statuses
	count(r.findings) == 0
}) | {sprintf("row %s passes or is not applicable and carries findings", [r.key]) |
	some r in _rows(cr)
	not r.status in failing_statuses
	count(r.findings) > 0
}

_n_failing(cr) := count([r | some r in _rows(cr); r.status in failing_statuses])

_label_failing(cr, label) if {
	some r in _rows(cr)
	r.status in failing_statuses
	label in r.requirement
}

_row_ok(cr, r) if {
	r.status in statuses
	r.in_scope == r.status != "not_applicable"
	r.standard == cr.standard
	r.id == sprintf("%s %s", [cr.standard, r.key])
	r.basis in {"evidence", "attestation"}
	is_array(r.requirement)
	count(r.requirement) > 0
	is_array(r.evidence)
	count(r.evidence) > 0
	is_array(r.profile)
	is_array(r.findings)
}

# fail closed: no row passes and none is not applicable
fail_closed(cr) if {
	count(cr.control_results) == cr.total_controls
	every r in cr.control_results {
		r.status in {"evidence_missing", "not_attested"}
	}
}

# JSON-patch one leaf; "remove" when value is the marker "<absent>"
set_leaf(doc, path, value) := json.patch(doc, [{"op": "remove", "path": path}]) if value == "<absent>"

else := json.patch(doc, [{"op": "replace", "path": path, "value": value}])

# JSON pointers of every boolean leaf of a fixture and of each of its top-level keys: the mutations a test without a
# hand-written fact table breaks one at a time.
boolean_leaves(doc) := {pointer |
	walk(doc, [path, value])
	is_boolean(value)
	count(path) > 0
	pointer := concat("", [sprintf("/%v", [p]) | some p in path])
}

top_level_keys(doc) := {sprintf("/%s", [k]) | some k, _ in doc}
