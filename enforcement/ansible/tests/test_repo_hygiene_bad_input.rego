package aac.repo.hygiene_bad_input_test

import rego.v1

import data.aac.repo.hygiene

# A malformed request is refused (issue #301): the gate names what it could not evaluate instead of reporting a
# clean playbook.

playbook_pass := {
	"path": "playbooks/example.yml",
	"lab_addresses": ["192.0.2.62"],
	"plays": [{
		"name": "Example play",
		"hosts": "localhost",
		"pre_tasks": [{"name": "before", "debug": {"msg": "hi"}}],
		"tasks": [{"name": "loop", "debug": {"msg": "{{ item }}"}, "loop": [1, 2], "loop_control": {"loop_var": "item"}}],
		"handlers": [{"name": "after", "debug": {"msg": "bye"}}],
	}],
}

has(violations, prefix) if {
	some v in violations
	startswith(v, prefix)
}

test_playbook_pass_fixture if {
	r := hygiene.compliance_report with input as playbook_pass
	r.compliant == true
	r.violation_count == 0
	r.plays_evaluated == 1
}

# no `with input`: no input document at all
test_report_defined_without_input_document if {
	hygiene.compliance_report.compliant == false
	hygiene.compliance_report.plays_evaluated == 0
	has(hygiene.compliance_report.violations, "AAC-ANS-000: <playbook>: no plays evaluated")
}

test_plays_null_or_not_an_array_is_refused if {
	every bad in [null, "oops", 3, {"name": "x"}] {
		r := hygiene.compliance_report with input as json.patch(playbook_pass, [{"op": "replace", "path": "/plays", "value": bad}])
		r.compliant == false
		r.plays_evaluated == 0
		has(r.violations, "AAC-ANS-000: playbooks/example.yml: no plays evaluated")
	}
}

test_play_name_must_be_a_non_empty_string if {
	null_name := hygiene.compliance_report with input as json.patch(playbook_pass, [{"op": "replace", "path": "/plays/0/name", "value": null}])
	null_name.compliant == false
	null_name.violations["AAC-ANS-002: playbooks/example.yml: play 0 has no name"]
	absent := hygiene.compliance_report with input as json.remove(playbook_pass, ["/plays/0/name"])
	absent.violations["AAC-ANS-002: playbooks/example.yml: play 0 has no name"]
	every bad in ["", "   "] {
		r := hygiene.compliance_report with input as json.patch(playbook_pass, [{"op": "replace", "path": "/plays/0/name", "value": bad}])
		r.compliant == false
		r.violations["AAC-ANS-002: playbooks/example.yml: play 0 has an empty name"]
	}
	every bad in [true, false, 7, ["Example play"]] {
		r := hygiene.compliance_report with input as json.patch(playbook_pass, [{"op": "replace", "path": "/plays/0/name", "value": bad}])
		r.compliant == false
		r.violations[sprintf("AAC-ANS-002: playbooks/example.yml: play 0 has a name that is not a string (got %s)", [type_name(bad)])]
	}
}

test_import_playbook_entry_still_needs_no_name if {
	inp := json.patch(playbook_pass, [{"op": "add", "path": "/plays/-", "value": {"ansible.builtin.import_playbook": "other.yml"}}])
	hygiene.compliant with input as inp
}

test_play_or_task_block_of_the_wrong_shape_is_refused if {
	not_mapping := hygiene.compliance_report with input as json.patch(playbook_pass, [{"op": "add", "path": "/plays/-", "value": "site.yml"}])
	not_mapping.compliant == false
	not_mapping.violations["AAC-ANS-000: playbooks/example.yml: play 1 is not a mapping (got string) — it was not evaluated"]
	every block in ["tasks", "pre_tasks", "post_tasks", "handlers"] {
		r := hygiene.compliance_report with input as json.patch(playbook_pass, [{"op": "add", "path": sprintf("/plays/0/%s", [block]), "value": "include.yml"}])
		r.compliant == false
		r.violations[sprintf("AAC-ANS-000: playbooks/example.yml: play 0: %s is not a list (got string) — its tasks were not evaluated", [block])]
		t := hygiene.compliance_report with input as json.patch(playbook_pass, [{"op": "add", "path": sprintf("/plays/0/%s", [block]), "value": ["debug"]}])
		t.compliant == false
		t.violations[sprintf("AAC-ANS-000: playbooks/example.yml: play 0: %s[0] is not a mapping (got string) — it was not evaluated", [block])]
	}
}

test_task_level_loop_var_is_refused_whatever_its_value if {
	every v in ["item", null, false, ""] {
		inp := json.patch(playbook_pass, [{"op": "add", "path": "/plays/0/tasks/0/loop_var", "value": v}])
		has(hygiene.violation, "AAC-ANS-001: playbooks/example.yml: task 'loop' sets loop_var at task level") with input as inp
	}
}

test_denylist_entries_must_be_non_empty_strings if {
	every bad in [null, false, 7, "", "  "] {
		only := hygiene.compliance_report with input as json.patch(playbook_pass, [{"op": "replace", "path": "/lab_addresses", "value": [bad]}])
		only.compliant == false
		only.violations[sprintf("AAC-ANS-003: playbooks/example.yml: evidence invalid — address denylist entry 0 is not a non-empty string (got %s), so it was not checked", [type_name(bad)])]
		has(only.violations, "AAC-ANS-003: playbooks/example.yml: evidence missing — no address denylist supplied")
		beside := hygiene.compliance_report with input as json.patch(playbook_pass, [{"op": "replace", "path": "/lab_addresses", "value": ["192.0.2.62", bad]}])
		beside.compliant == false
	}
}

test_valid_address_is_still_found_beside_an_invalid_entry if {
	inp := json.patch(playbook_pass, [
		{"op": "replace", "path": "/lab_addresses", "value": [7, "192.0.2.62"]},
		{"op": "add", "path": "/plays/0/vars", "value": {"pg_host": "192.0.2.62"}},
	])
	has(hygiene.violation, "AAC-ANS-003: playbooks/example.yml: lab address 192.0.2.62 at") with input as inp
}

test_path_that_is_not_a_string_gets_the_default_label if {
	r := hygiene.compliance_report with input as json.patch(playbook_pass, [{"op": "replace", "path": "/path", "value": null}])
	r.path == "<playbook>"
	r.compliant == true
}
