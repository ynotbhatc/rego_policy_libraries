package iso27701.main_test

import rego.v1

# ISO/IEC 27701:2025 module. Data-driven: the same rule decides every attestation control, so each group is
# tested through all of its ids at once; the technical controls are tested fact by fact.
# Helpers take a bound report; none of them uses `with` (the wasm build rejects it inside functions).

_controls := data.iso27701.main.controls

_index := data.iso27701.index.INDEX

_spec := data.iso27701.main.evidence_spec

_signed := {"attested": true, "by": "Privacy officer", "date": "2026-11-01"}

_refused := {"attested": false, "by": "Privacy officer", "date": "2026-11-01"}

_all_attestations := {id: _signed | some id, _ in _controls; not _spec[id]}

_good_evidence := {
	"accounts": {"shared_accounts": 0, "dormant_enabled_accounts": 0},
	"authentication": {"mfa_for_pii_systems": true, "failed_login_lockout": true},
	"encryption": {"pii_at_rest_encrypted": true},
	"crypto": {"weak_algorithms_permitted": false},
	"backup": {"configured": true, "encrypted": true, "last_success_age_days": 1},
	"logging": {"audit_daemon_active": true, "pii_access_logged": true, "central_forwarding": true, "log_access_restricted": true},
	"transport": {"tls_min_version": 1.3, "cleartext_services_enabled": 0},
}

_good := {"iso27701": {"role": "both", "evidence": _good_evidence, "attestations": _all_attestations}}

_with_role(role) := {"iso27701": {"role": role, "evidence": _good_evidence, "attestations": _all_attestations}}

_result(rep, id) := r if {
	some r in rep.control_results
	r.id == id
}

_status(rep, id) := _result(rep, id).status

_ids_of(group) := {id | some id, c in _controls; c.group == group; not _spec[id]}

_groups := ["clauses", "table_a1", "table_a2", "table_a3"]

# the attestation value every attestation control receives, chosen by name (string argument only)
_att_cases := {
	"refused": _refused,
	"unsigned": {"attested": true},
	"blank_signer": {"attested": true, "by": " ", "date": "2026-11-01"},
	"blank_date": {"attested": true, "by": "x", "date": ""},
	"string_true": {"attested": "true", "by": "x", "date": "2026-11-01"},
	"number_one": {"attested": 1, "by": "x", "date": "2026-11-01"},
	"null_attested": {"attested": null, "by": "x", "date": "2026-11-01"},
	"string_false": {"attested": "false", "by": "x", "date": "2026-11-01"},
	"bool_true": true,
	"string_true_bare": "true",
	"number_bare": 1,
}

_all_with(name) := {id: _att_cases[name] | some id, _ in _controls; not _spec[id]}

_in_with(atts) := {"iso27701": {"role": "both", "evidence": _good_evidence, "attestations": atts}}

_one_attestation(id, a) := _in_with(object.union(object.remove(_all_attestations, [id]), {id: a}))

_set_fact(path, value) := {"iso27701": {
	"role": "both",
	"evidence": _put(_good_evidence, split(path, "."), value),
	"attestations": _all_attestations,
}}

_drop_fact(path) := {"iso27701": {
	"role": "both",
	"evidence": object.union(object.remove(_good_evidence, [p[0]]), {p[0]: object.remove(_good_evidence[p[0]], [p[1]])}),
	"attestations": _all_attestations,
}} if p := split(path, ".")

_put(obj, p, value) := object.union(obj, {p[0]: object.union(obj[p[0]], {p[1]: value})})

_fact_paths(id) := [f.fact | some f in _spec[id]]

# ── Control list = generated index ───────────────────────────────────────────

test_control_ids_equal_generated_index if {
	object.keys(_controls) == object.keys(_index)
	count(_controls) == 108
	data.iso27701.main.standard_total == 108
	data.iso27701.index.expected_counts.total == 108
}

test_list_has_expected_groups if {
	count({id | some id, c in _controls; c.group == "clauses"}) == 30
	count({id | some id, c in _controls; c.group == "table_a1"}) == 31
	count({id | some id, c in _controls; c.group == "table_a2"}) == 18
	count({id | some id, c in _controls; c.group == "table_a3"}) == 29
	r := data.iso27701.main.compliance_report with input as {}
	r.standard_total == data.iso27701.main.standard_total
}

test_roles_follow_the_tables if {
	every id, c in _controls {
		_role_matches(c.group, _index[id].role)
	}
}

_role_matches("clauses", "both")

_role_matches("table_a3", "both")

_role_matches("table_a1", "controller")

_role_matches("table_a2", "processor")

test_ids_use_the_2025_scheme if {
	every id, _ in _controls {
		regex.match(`^(C\.[0-9]+(\.[0-9]+){0,2}|A\.[123](\.[0-9]+){1,2})$`, id)
	}
}

test_no_2019_id_equals_a_2025_id if {
	old := {o | some o, _ in data.iso27701.index.legacy_to_2025} | {o | some o, _ in data.iso27701.index.legacy_2019_dropped}
	count(old & object.keys(_controls)) == 0
	count(old) == 108
}

test_source_grades_counted if {
	r := data.iso27701.main.compliance_report with input as {}
	r.source_grade_counts == {"publisher_preview": 30, "corroborated": 78, "single_source": 0}
	every _, row in _index {
		row.source_grade in {"publisher_preview", "corroborated"}
	}
}

# ── 2019 correspondence ──────────────────────────────────────────────────────

test_legacy_mapping_rows if {
	_index["A.1.3.11"].legacy_id_2019 == ["7.3.10"]
	_index["A.1.4.6"].legacy_id_2019 == ["7.4.5"]
	_index["A.1.2.9"].legacy_id_2019 == ["7.2.8"]
	_index["A.2.2.7"].legacy_id_2019 == ["8.2.6"]
	_index["A.2.5.9"].legacy_id_2019 == ["8.5.8"]
	_index["A.1.2.2"].legacy_id_2019 == ["7.2.1"]
	_index["A.3.25"].legacy_id_2019 == ["6.9.4.1", "6.9.4.2"]
	_index["A.3.16"].legacy_id_2019 == ["6.15.2.2", "6.15.2.3"]
	_index["A.3.20"].legacy_id_2019 == ["6.5.3.1", "6.5.3.2", "6.5.3.3"]
	_index["C.7.5.2"].legacy_id_2019 == ["5.5.5"]
	_index["C.10.2"].legacy_id_2019 == ["5.8.1"]
	_index["C.10.1"].legacy_id_2019 == ["5.8.2"]
}

test_controller_and_processor_ids_shift_by_one if {
	every id, row in _index {
		_shift_ok(id, row)
	}
}

_shift_ok(_, row) if row.table in {"clauses", "A.3"}

_shift_ok(id, row) if {
	row.table == "A.1"
	_shifted(id, row.legacy_id_2019[0], "7")
}

_shift_ok(id, row) if {
	row.table == "A.2"
	_shifted(id, row.legacy_id_2019[0], "8")
}

_shifted(id, old, prefix) if {
	op := split(old, ".")
	np := split(id, ".")
	op[0] == prefix
	np[2] == op[1]
	to_number(np[3]) == to_number(op[2]) + 1
}

test_dropped_2019_ids if {
	data.iso27701.index.legacy_2019_dropped == {
		"6.3.2.2": "no 2025 counterpart in the UKAS F659 correspondence",
		"6.12.1.1": "no 2025 counterpart in the UKAS F659 correspondence",
		"6.14.2.1": "no 2025 counterpart in the UKAS F659 correspondence",
	}
}

test_report_rows_carry_index_fields if {
	r := data.iso27701.main.compliance_report with input as _good
	row := _result(r, "A.1.3.11")
	row.legacy_id_2019 == ["7.3.10"]
	row.source_grade == "corroborated"
	row.role == "controller"
	row.table == "A.1"
	_result(r, "C.4.1").source_grade == "publisher_preview"
}

# ── Attestation controls, by group ───────────────────────────────────────────

test_signed_attestation_passes_each_group if {
	r := data.iso27701.main.compliance_report with input as _good
	every g in _groups {
		every id in _ids_of(g) {
			_status(r, id) == "pass"
		}
	}
}

test_refused_attestation_fails_clauses if {
	r := data.iso27701.main.compliance_report with input as _in_with(_all_with("refused"))
	every id in _ids_of("clauses") {
		_status(r, id) == "fail"
	}
}

test_refused_attestation_fails_annex_tables if {
	r := data.iso27701.main.compliance_report with input as _in_with(_all_with("refused"))
	every g in ["table_a1", "table_a2", "table_a3"] {
		every id in _ids_of(g) {
			_status(r, id) == "fail"
		}
	}
}

test_missing_attestation_is_evidence_missing if {
	r := data.iso27701.main.compliance_report with input as _in_with({})
	every g in _groups {
		every id in _ids_of(g) {
			_status(r, id) == "evidence_missing"
		}
	}
}

_not_attested(name) if {
	r := data.iso27701.main.compliance_report with input as _in_with(_all_with(name))
	r.compliant == false
	every id in _ids_of("table_a1") {
		_status(r, id) == "not_attested"
	}
}

test_unsigned_attestation_is_not_attested if {
	_not_attested("unsigned")
	_not_attested("blank_signer")
	_not_attested("blank_date")
}

test_mistyped_attested_is_not_attested if {
	_not_attested("string_true")
	_not_attested("number_one")
	_not_attested("null_attested")
	_not_attested("string_false")
}

test_non_object_attestation_is_not_attested if {
	_not_attested("bool_true")
	_not_attested("string_true_bare")
	_not_attested("number_bare")
}

test_one_refused_control_named_in_violations if {
	inp := _one_attestation("A.1.2.6", _refused)
	r := data.iso27701.main.compliance_report with input as inp
	r.compliant == false
	r.failed_control_ids == ["A.1.2.6"]
	some v in r.violations
	startswith(v, "ISO 27701 A.1.2.6 (")
	contains(v, "input.iso27701.attestations[\"A.1.2.6\"]")
}

test_status_values_are_the_shared_vocabulary if {
	r1 := data.iso27701.main.compliance_report with input as {}
	r2 := data.iso27701.main.compliance_report with input as _good
	r3 := data.iso27701.main.compliance_report with input as _one_attestation("A.1.2.2", {"attested": true})
	r4 := data.iso27701.main.compliance_report with input as _one_attestation("A.1.2.6", _refused)
	every r in [r1, r2, r3, r4] {
		every row in r.control_results {
			row.status in {"pass", "fail", "evidence_missing", "not_attested"}
			not "reason" in object.keys(row)
		}
		object.keys(r.control_result_counts) == {"pass", "fail", "evidence_missing", "not_attested"}
	}
	r3.control_result_counts.not_attested == 1
	r4.control_result_counts.fail == 1
}

# ── Technical controls, fact by fact ─────────────────────────────────────────

_variants := ["true", null, {}]

# a typed fact replaced by a wrong-typed value never passes the control; a dropped fact is evidence_missing
_fact_ok(id, path) if {
	every v in _variants {
		r := data.iso27701.main.compliance_report with input as _set_fact(path, v)
		_status(r, id) in {"evidence_missing", "fail"}
	}
	r2 := data.iso27701.main.compliance_report with input as _drop_fact(path)
	_status(r2, id) == "evidence_missing"
}

test_A_3_8_shared_accounts if _fact_ok("A.3.8", "accounts.shared_accounts")

test_A_3_8_dormant_accounts if _fact_ok("A.3.8", "accounts.dormant_enabled_accounts")

test_A_3_23_mfa if _fact_ok("A.3.23", "authentication.mfa_for_pii_systems")

test_A_3_23_lockout if _fact_ok("A.3.23", "authentication.failed_login_lockout")

test_A_3_26_encrypted if _fact_ok("A.3.26", "encryption.pii_at_rest_encrypted")

test_A_3_26_weak_algorithms if _fact_ok("A.3.26", "crypto.weak_algorithms_permitted")

test_A_3_24_configured if _fact_ok("A.3.24", "backup.configured")

test_A_3_24_encrypted if _fact_ok("A.3.24", "backup.encrypted")

test_A_3_24_age if _fact_ok("A.3.24", "backup.last_success_age_days")

test_A_3_25_audit_daemon if _fact_ok("A.3.25", "logging.audit_daemon_active")

test_A_3_25_pii_access_logged if _fact_ok("A.3.25", "logging.pii_access_logged")

test_A_3_25_central_forwarding if _fact_ok("A.3.25", "logging.central_forwarding")

test_A_3_25_log_access_restricted if _fact_ok("A.3.25", "logging.log_access_restricted")

test_A_1_4_10_tls if _fact_ok("A.1.4.10", "transport.tls_min_version")

test_A_1_4_10_cleartext if _fact_ok("A.1.4.10", "transport.cleartext_services_enabled")

test_A_2_4_4_tls if _fact_ok("A.2.4.4", "transport.tls_min_version")

test_A_2_4_4_cleartext if _fact_ok("A.2.4.4", "transport.cleartext_services_enabled")

test_technical_fact_paths_are_all_covered if {
	covered := {"accounts.shared_accounts", "accounts.dormant_enabled_accounts", "authentication.mfa_for_pii_systems", "authentication.failed_login_lockout", "encryption.pii_at_rest_encrypted", "crypto.weak_algorithms_permitted", "backup.configured", "backup.encrypted", "backup.last_success_age_days", "logging.audit_daemon_active", "logging.pii_access_logged", "logging.central_forwarding", "logging.log_access_restricted", "transport.tls_min_version", "transport.cleartext_services_enabled"}
	{f.fact | some _, fs in _spec; some f in fs} == covered
}

test_seven_technical_controls if {
	count(_spec) == 7
	r := data.iso27701.main.compliance_report with input as _good
	count([x | some x in r.control_results; x.basis == "evidence"]) == 7
	count([x | some x in r.control_results; x.basis == "attestation"]) == 108 - 7
}

test_every_technical_control_passes_on_good_facts if {
	r := data.iso27701.main.compliance_report with input as _good
	every id, _ in _spec {
		_status(r, id) == "pass"
	}
}

_fails(id, path, v) if {
	r := data.iso27701.main.compliance_report with input as _set_fact(path, v)
	_status(r, id) == "fail"
	r.compliant == false
}

test_failing_facts_a3_8_a3_23 if {
	_fails("A.3.8", "accounts.shared_accounts", 2)
	_fails("A.3.8", "accounts.dormant_enabled_accounts", 1)
	_fails("A.3.23", "authentication.mfa_for_pii_systems", false)
	_fails("A.3.23", "authentication.failed_login_lockout", false)
}

test_failing_facts_a3_26_a3_24 if {
	_fails("A.3.26", "encryption.pii_at_rest_encrypted", false)
	_fails("A.3.26", "crypto.weak_algorithms_permitted", true)
	_fails("A.3.24", "backup.configured", false)
	_fails("A.3.24", "backup.last_success_age_days", 8)
}

test_failing_facts_a3_25 if {
	_fails("A.3.25", "logging.audit_daemon_active", false)
	_fails("A.3.25", "logging.pii_access_logged", false)
	_fails("A.3.25", "logging.central_forwarding", false)
	_fails("A.3.25", "logging.log_access_restricted", false)
}

test_failing_facts_transport if {
	_fails("A.1.4.10", "transport.cleartext_services_enabled", 3)
	_fails("A.2.4.4", "transport.tls_min_version", 1.1)
}

test_evidence_limits if {
	r1 := data.iso27701.main.compliance_report with input as _set_fact("transport.tls_min_version", 1.3)
	_status(r1, "A.1.4.10") == "pass"
	_status(r1, "A.2.4.4") == "pass"
	r2 := data.iso27701.main.compliance_report with input as _set_fact("transport.tls_min_version", 1.1)
	_status(r2, "A.1.4.10") == "fail"
	_status(r2, "A.2.4.4") == "fail"
	r3 := data.iso27701.main.compliance_report with input as _set_fact("backup.last_success_age_days", 7)
	_status(r3, "A.3.24") == "pass"
}

test_evidence_fail_beats_missing if {
	inp := {"iso27701": {
		"role": "both",
		"evidence": object.union(object.remove(_good_evidence, ["backup"]), {"backup": {"configured": false}}),
		"attestations": _all_attestations,
	}}
	r := data.iso27701.main.compliance_report with input as inp
	_status(r, "A.3.24") == "fail"
}

test_technical_control_ignores_attestation if {
	inp := {"iso27701": {"role": "both", "attestations": {"A.3.26": _signed}}}
	r := data.iso27701.main.compliance_report with input as inp
	_status(r, "A.3.26") == "evidence_missing"
}

# ── Role selector ────────────────────────────────────────────────────────────

test_role_both_assesses_everything if {
	r := data.iso27701.main.compliance_report with input as _good
	r.compliant == true
	r.total_controls == 108
	r.role_assessed == "both"
	r.role_valid == true
	r.groups_not_in_scope == []
}

test_role_controller_drops_table_a2 if {
	r := data.iso27701.main.compliance_report with input as _with_role("controller")
	r.compliant == true
	r.total_controls == 108 - 18
	r.groups_not_in_scope == ["table_a2"]
	r.modules.pii_processor.details.in_scope == false
	r.modules.pii_processor.compliant == false
	_status(r, "A.1.2.2") == "pass"
	not _has_row(r, "A.2.2.2")
}

test_role_processor_drops_table_a1 if {
	r := data.iso27701.main.compliance_report with input as _with_role("processor")
	r.compliant == true
	r.total_controls == 108 - 31
	r.groups_not_in_scope == ["table_a1"]
	r.modules.pii_controller.details.in_scope == false
	_status(r, "A.2.2.2") == "pass"
	_status(r, "A.3.3") == "pass"
	not _has_row(r, "A.1.2.2")
}

_has_row(rep, id) if {
	some r in rep.control_results
	r.id == id
}

test_role_is_trimmed_and_case_folded if {
	r := data.iso27701.main.compliance_report with input as _with_role(" Controller ")
	r.role_valid == true
	r.total_controls == 108 - 18
	r.compliant == true
}

test_missing_role_is_a_finding_and_never_compliant if {
	inp := {"iso27701": {"evidence": _good_evidence, "attestations": _all_attestations}}
	r := data.iso27701.main.compliance_report with input as inp
	r.compliant == false
	r.role_valid == false
	r.role_assessed == "both"
	r.total_controls == 108
	r.failed_controls == 1 # the role finding names no control, but a non-compliant report fails at least one
	r.passed_controls == r.total_controls - 1
	some v in r.violations
	contains(v, "input.iso27701.role is missing")
}

_role_rejected(bad) if {
	r := data.iso27701.main.compliance_report with input as _with_role(bad)
	r.compliant == false
	r.role_valid == false
	r.role_assessed == "both"
	r.total_controls == 108
	some v in r.violations
	contains(v, "input.iso27701.role is")
}

test_invalid_role_strings_are_findings if {
	_role_rejected("operator")
	_role_rejected("")
	_role_rejected("controllers")
	_role_rejected("both,controller")
}

test_invalid_role_types_are_findings if {
	_role_rejected(1)
	_role_rejected(true)
	_role_rejected([])
	_role_rejected({})
}

test_null_role_is_missing if {
	r := data.iso27701.main.compliance_report with input as _with_role(null)
	r.compliant == false
	some v in r.violations
	contains(v, "input.iso27701.role is missing")
}

test_old_scope_fields_are_not_read_and_named if {
	inp := {"iso27701": {
		"role": "controller",
		"scope": {"pii_processor": false},
		"evidence": _good_evidence,
		"attestations": _all_attestations,
	}}
	r := data.iso27701.main.compliance_report with input as inp
	r.compliant == false
	r.total_controls == 108 - 18
	some v in r.violations
	contains(v, "scope.pii_controller and scope.pii_processor are no longer read")
	inp2 := {"iso27701": {"role": "processor", "scope": {"pii_controller": false}, "evidence": _good_evidence, "attestations": _all_attestations}}
	r2 := data.iso27701.main.compliance_report with input as inp2
	r2.total_controls == 108 - 31
	r2.compliant == false
}

# ── Edition fields ───────────────────────────────────────────────────────────

test_edition_fields if {
	r := data.iso27701.main.compliance_report with input as _good
	r.edition == "2025"
	r.current_edition == "2025"
	r.edition_current == true
	r.legacy_edition == "2019"
	r.framework_key == "iso27701"
	startswith(r.standard, "ISO/IEC 27701:2025")
	r.legacy_attestation_ids_accepted == false
	r.legacy_fact_paths_accepted == true
	is_string(r.control_list_basis)
	count(r.unverified) > 0
}

test_module_reports_name_the_2025_edition if {
	r := data.iso27701.main.compliance_report with input as _good
	every _, v in r.modules {
		v.details.standard == "ISO/IEC 27701:2025"
	}
}

test_control_results_in_clause_then_annex_order if {
	r := data.iso27701.main.compliance_report with input as _good
	ids := [x.id | some x in r.control_results]
	ids[0] == "C.4.1"
	ids[29] == "C.10.2"
	ids[30] == "A.1.2.2"
	ids[count(ids) - 1] == "A.3.31"
	some i, j
	ids[i] == "A.1.3.9"
	ids[j] == "A.1.3.10"
	i < j
	some k, l
	ids[k] == "C.9.3.3"
	ids[l] == "C.10.1"
	k < l
}

# ── Everything supplied: compliant ───────────────────────────────────────────

test_full_evidence_and_attestations_compliant if {
	r := data.iso27701.main.compliance_report with input as _good
	r.compliant == true
	r.overall_compliant == true
	r.total_controls == 108
	r.failed_controls == 0
	r.violation_count == 0
	r.control_result_counts.pass == 108
	r.modules_passing == 4
	r.total_controls == count(r.control_results)
}

test_counts_add_up_and_failures_are_counted_not_clamped if {
	r := data.iso27701.main.compliance_report with input as _in_with(_all_with("refused"))
	r.total_controls == 108
	r.failed_controls == 108 - 7
	((r.control_result_counts.pass + r.control_result_counts.fail) + r.control_result_counts.evidence_missing) + r.control_result_counts.not_attested == r.total_controls
}

test_overall_compliant_rule if {
	data.iso27701.main.overall_compliant with input as _good
	not data.iso27701.main.overall_compliant with input as {}
}

# ── No data never passes ─────────────────────────────────────────────────────

test_empty_input_fails_closed if {
	r := data.iso27701.main.compliance_report with input as {}
	r.compliant == false
	r.total_controls == 108
	r.failed_controls == 108
	r.control_result_counts.evidence_missing == 108
	r.control_result_counts.not_attested == 0
	r.control_result_counts.pass == 0
}

test_non_object_input_reported if {
	r := data.iso27701.main.compliance_report with input as {"iso27701": "yes"}
	r.compliant == false
	some v in r.violations
	contains(v, "input.iso27701 is missing or not an object")
}

# ── Clean break on 2019 attestation ids ──────────────────────────────────────

test_2019_attestation_keys_do_not_pass_2025_rows if {
	old_keys := {o: _signed | some o, _ in data.iso27701.index.legacy_to_2025}
	inp := {"iso27701": {"role": "both", "evidence": _good_evidence, "attestations": old_keys}}
	r := data.iso27701.main.compliance_report with input as inp
	r.compliant == false
	r.control_result_counts.pass == 7
	r.control_result_counts.evidence_missing == 108 - 7
}

test_2019_key_names_its_2025_replacement if {
	r := data.iso27701.main.compliance_report with input as _in_with(object.union(_all_attestations, {"7.3.10": _signed}))
	r.compliant == false
	some v in r.violations
	contains(v, "\"7.3.10\" is an ISO/IEC 27701:2019 id and is not read")
	contains(v, "A.1.3.11")
}

test_2019_key_with_several_successors_names_all if {
	r := data.iso27701.main.compliance_report with input as _in_with(object.union(_all_attestations, {"5.7.3": _signed}))
	some v in r.violations
	contains(v, "C.9.3.1, C.9.3.2, C.9.3.3")
}

test_dropped_2019_key_is_named if {
	r := data.iso27701.main.compliance_report with input as _in_with(object.union(_all_attestations, {"6.3.2.2": _signed}))
	some v in r.violations
	contains(v, "\"6.3.2.2\" is an ISO/IEC 27701:2019 id with no 2025 counterpart")
}

test_unknown_attestation_key_reported if {
	r := data.iso27701.main.compliance_report with input as _in_with(object.union(_all_attestations, {"9.9.9": _signed}))
	r.compliant == false
	some v in r.violations
	contains(v, "\"9.9.9\" is not a control id")
}

# ── Legacy fact paths (still read, retargeted to the 2025 ids) ───────────────

test_legacy_true_passes_mapped_control if {
	inp := {"iso27701": {"role": "both", "pii_controller": {"collection_conditions": {"purposes_documented": true}}}}
	r := data.iso27701.main.compliance_report with input as inp
	_status(r, "A.1.2.2") == "pass"
	r.compliant == false
}

test_legacy_partial_is_not_a_pass if {
	inp := {"iso27701": {"role": "both", "pii_controller": {"collection_conditions": {"privacy_notices_provided": true}}}}
	r := data.iso27701.main.compliance_report with input as inp
	_status(r, "A.1.3.4") == "evidence_missing"
}

test_legacy_false_beats_signed_attestation if {
	inp := {"iso27701": {
		"role": "both",
		"evidence": _good_evidence,
		"attestations": _all_attestations,
		"pii_processor": {"pii_sharing": {"subprocessor_disclosures_documented": false}},
	}}
	r := data.iso27701.main.compliance_report with input as inp
	_status(r, "A.2.5.7") == "fail"
	r.compliant == false
}

_legacy_not_pass(v) if {
	inp := {"iso27701": {"role": "both", "pii_controller": {"collection_conditions": {"purposes_documented": v}}}}
	r := data.iso27701.main.compliance_report with input as inp
	_status(r, "A.1.2.2") != "pass"
}

test_legacy_string_is_not_a_pass if {
	_legacy_not_pass("true")
	_legacy_not_pass("false")
	_legacy_not_pass(1)
}

test_legacy_null_or_zero_is_not_a_pass if {
	_legacy_not_pass(0)
	_legacy_not_pass(null)
}

test_legacy_paths_target_existing_2025_ids if {
	every id, _ in data.iso27701.main.legacy_inputs {
		_controls[id]
	}
}

# ── Area packages ────────────────────────────────────────────────────────────

test_area_packages_still_answer if {
	r := data.iso27701.pii_controller.compliance_report with input as _good
	r.compliant == true
	data.iso27701.pims_requirements.compliant with input as _good
	data.iso27701.pii_processor.compliant with input as _good
	data.iso27701.data_subject_rights.compliant with input as _good
	not data.iso27701.data_subject_rights.compliant with input as {}
	v := data.iso27701.pii_processor.violations with input as {}
	count(v) == 18
}

test_data_subject_rights_view_ids if {
	r := data.iso27701.main.compliance_report with input as {}
	r.modules.data_subject_rights.details.total_controls == 11
	count(data.iso27701.data_subject_rights.violations) == 11 with input as {}
}
