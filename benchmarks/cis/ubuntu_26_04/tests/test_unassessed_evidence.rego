package cis_ubuntu_26_04.unassessed_evidence_test

import data.cis_ubuntu_26_04.all_pass_fixture_test.fixture_compliant as fixture
import rego.v1

# No control counts as passed without evidence (scripts/check_bad_input_fails.py, unassessed-pass).
# _all_null is the passing fixture with every leaf set to null: every scalar, and every list or object that holds nothing.

_ptr(p) := concat("/", array.concat([""], [replace(replace(sprintf("%v", [k]), "~", "~0"), "/", "~1") | some k in p]))

_all_null(doc) := json.patch(doc, [{"op": "replace", "path": _ptr(p), "value": null} |
	walk(doc, [p, v])
	count(p) > 0
	_is_leaf(v)
])

_is_leaf(v) if {
	not is_object(v)
	not is_array(v)
}

_is_leaf(v) if {
	is_object(v)
	count(v) == 0
}

_is_leaf(v) if {
	is_array(v)
	count(v) == 0
}

test_all_null_facts_leave_no_control_unfailed if {
	nulled := _all_null(fixture)
	unfailed := data.cis_ubuntu_26_04.applicable_ids - data.cis_ubuntu_26_04.failing_ids with input as nulled
	count(unfailed) == 0
}

test_all_null_facts_report_counts_no_control_as_passed if {
	r := data.cis_ubuntu_26_04.main.compliance_report with input as _all_null(fixture)
	r.compliant == false
	r.failed_controls >= 1
	r.passed_controls == 0
}

# a whole section missing: the number passed drops by every control that reads it, not by one
test_section_removed_drops_every_control_that_reads_it if {
	full := data.cis_ubuntu_26_04.main.compliance_report with input as fixture
	cut := data.cis_ubuntu_26_04.main.compliance_report with input as object.remove(fixture, ["ansible_facts"])
	full.passed_controls - cut.passed_controls == 26
}

# Ansible leaves out mounts whose device is not a path (a ZFS or overlay root): a mount table without a "/" row was
# collected, and no control reports it as missing
test_mount_table_without_a_root_row_is_collected if {
	rows := [m | some m in fixture.ansible_facts.ansible_mounts; m.mount != "/"]
	count(rows) > 0
	inp := json.patch(fixture, [{"op": "replace", "path": "/ansible_facts/ansible_mounts", "value": rows}])
	r := data.cis_ubuntu_26_04.main.compliance_report with input as inp
	every v in r.violations { not contains(v, "ansible_mounts not collected") }
}

test_mount_table_with_a_null_row_is_not_collected if {
	rows := array.concat(fixture.ansible_facts.ansible_mounts, [null])
	inp := json.patch(fixture, [{"op": "replace", "path": "/ansible_facts/ansible_mounts", "value": rows}])
	r := data.cis_ubuntu_26_04.main.compliance_report with input as inp
	some v in r.violations
	contains(v, "ansible_mounts not collected")
}

# the collector sends null for the last-change field of a locked system account (shadow(5): aging disabled)
test_locked_account_with_empty_last_change_is_readable if {
	entries := array.concat(fixture.user_group.shadow_entries, [{"user": "daemon", "has_password": false, "last_change": null}])
	inp := json.patch(fixture, [{"op": "replace", "path": "/user_group/shadow_entries", "value": entries}])
	r := data.cis_ubuntu_26_04.main.compliance_report with input as inp
	every v in r.violations { not startswith(v, "5.4.1.6:") }
}

test_account_with_a_password_and_no_last_change_fails if {
	entries := array.concat(fixture.user_group.shadow_entries, [{"user": "bob", "has_password": true}])
	inp := json.patch(fixture, [{"op": "replace", "path": "/user_group/shadow_entries", "value": entries}])
	r := data.cis_ubuntu_26_04.main.compliance_report with input as inp
	some v in r.violations
	startswith(v, "5.4.1.6:")
}

# the collector sends null for an empty last-change field: aging is off, and the benchmark's audit drops it ("never")
test_account_with_password_aging_off_passes if {
	entries := array.concat(fixture.user_group.shadow_entries, [{"user": "bob", "has_password": true, "last_change": null}])
	inp := json.patch(fixture, [{"op": "replace", "path": "/user_group/shadow_entries", "value": entries}])
	r := data.cis_ubuntu_26_04.main.compliance_report with input as inp
	every v in r.violations { not startswith(v, "5.4.1.6:") }
}

# every path whose option recommendations pass on `not mounted(path)` has a recommendation of its own that needs the
# row ("must be its own filesystem"), and it fails when the mount table has no row for the path
_own_filesystem := {
	"/dev/shm": "1.1.2.2.1",
	"/home": "1.1.2.3.1",
	"/tmp": "1.1.2.1.1",
	"/var": "1.1.2.4.1",
	"/var/log": "1.1.2.6.1",
	"/var/log/audit": "1.1.2.7.1",
	"/var/tmp": "1.1.2.5.1",
}

test_every_path_without_a_mount_row_fails_its_own_filesystem_recommendation if {
	count(_own_filesystem) > 0
	every path, id in _own_filesystem {
		rows := [m | some m in fixture.ansible_facts.ansible_mounts; m.mount != path]
		count(rows) < count(fixture.ansible_facts.ansible_mounts)
		inp := json.patch(fixture, [{"op": "replace", "path": "/ansible_facts/ansible_mounts", "value": rows}])
		r := data.cis_ubuntu_26_04.main.compliance_report with input as inp
		some v in r.violations
		startswith(v, concat("", [id, ": not met"]))
	}
}
