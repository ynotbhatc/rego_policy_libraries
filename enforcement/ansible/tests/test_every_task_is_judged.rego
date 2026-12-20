# Both Ansible gates read every task of a play (pre_tasks, post_tasks, handlers, and blocks at any depth), and
# sentinel.ansible reads the other spellings of "all hosts" and of a secret. Ordinary playbooks stay allowed.
package sentinel.ansible_every_task_test

import rego.v1

import data.aac.repo.hygiene
import data.sentinel.ansible as sentinel
import data.sentinel_ansible.main as bridge

_play(extra) := {"plays": [object.union({"name": "Deploy", "hosts": "webservers"}, extra)]}

_ids(doc) := ids if {
	found := sentinel.violations with input as doc
	ids := {split(v, ":")[0] | some v in found}
}

_in_block(task) := {"name": "outer", "block": [{"name": "inner", "tags": ["a"], "block": [{"name": "ok", "tags": ["a"]}], "rescue": [task]}]}

_places(task) := [
	{"tasks": [task]}, {"pre_tasks": [task]}, {"post_tasks": [task]},
	{"tasks": [{"name": "b", "block": [task]}]},
	{"tasks": [{"name": "b", "block": [], "always": [task]}]},
]

test_untagged_task_is_denied_wherever_it_is if {
	every place in _places({"name": "t"}) {
		_ids(_play(place)) == {"SENTINEL-ANS-004"}
	}
}

test_tags_are_inherited if {
	every place in _places({"name": "t"}) {
		_ids(_play(object.union(place, {"tags": ["web"]}))) == set()
	}
	_ids(_play({"tasks": [{"name": "b", "tags": "web", "block": [{"name": "t"}]}]})) == set()
	_ids(_play({"tasks": [_in_block({"name": "t"})]})) == set()
	_ids(_play({"handlers": [{"name": "restart"}]})) == set()
	_ids(_play({"tags": [], "tasks": [{"name": "t"}]})) == {"SENTINEL-ANS-004"}
}

test_secret_is_denied_wherever_it_is if {
	task := {"name": "t", "tags": ["a"], "vars": {"db_password": "hunter2"}}
	every place in array.concat(_places(task), [{"handlers": [task]}, {"tasks": [_in_block(task)]}]) {
		_ids(_play(place)) == {"SENTINEL-ANS-003"}
	}
	_ids(_play({"vars": {"db": {"users": [{"password": "hunter2"}]}}})) == {"SENTINEL-ANS-003"}
	_ids(_play({"vars": {"api_tokens": ["abc"]}})) == {"SENTINEL-ANS-003"}
	_ids(_play({"vars": {"db": {"password": "{{ vault_pw }}", "port": 5432}, "db_password": "$ANSIBLE_VAULT;1.1;AES256\n6162"}})) == set()
}

test_every_spelling_of_all_hosts_is_denied if {
	every hosts in ["all", "ALL", "*", ["all"], ["web", "all"], "web,all", "web:all", true, "{{ target | default('all') }}", "{{ target | d(\"all\") }}", ["web,all"], "{{ target }}:all", "all[0:]", "all[:]", "*[0:-1]", "~.*", "~^.+$", ["web", "all[0:]"], "~(.*)", "**", "{{ target or 'all' }}", "{{ x if y else 'all' }}", "{{ 'all' if y else x }}", "{{ 'all' }}", "{{ groups['all'] }}", "{{ x }},{{ y | d('*') }}", "{{ groups.all }}", "{{ groups['all'] | list }}", "{{ groups['all'] | sort | join(',') }}", "{{ (groups['all']) }}", "{{- groups.get('all') -}}", "{{ target | default(groups['all']) }}", "{{ target | default(groups['all'] | unique) | list }}", "{{ groups['all'] if y else 'web' }}", "{{ x or groups['all'] }}", "{{ groups['web'] + groups['all'] }}", "{{ groups['all'] + ['x'] }}", "{{ groups['all'][0:] }}", "{{ x | ternary('all','web') }}", "{{ x | ternary('web', 'all') }}", "{{ x | ternary(groups['all'], groups['web']) }}", "{{ groups['all'] | difference([]) }}", "{{ groups['all'] | difference( [] ) | list }}", "{{ groups['all'] | intersect(groups['all']) }}"] {
		_ids({"plays": [{"name": "p", "hosts": hosts}]}) == {"SENTINEL-ANS-002"}
	}
	every hosts in ["webservers", ["web", "db"], "all:&production", "all:!db", "*.example.com", "small", "{{ target }}", "{{ target | default('web') }}", "{{ target | d('web') }}", "all[0]", "all[0:5]", "all[1:]", "web[0:]", "~web.*", "~.*:!db", "{{ x | d('all') }}:!db", "{{ x or 'all' }}:&web", "{{ target or 'web' }}", "{{ grid('all') }}", "{{ groups['web'] }}", "{{ x if y == 'all' else 'web' }}", "~(web|db)", "{{ groups['all'] | first }}", "{{ groups['all'][0] }}", "{{ groups['all'] | difference(groups['db']) }}", "{{ groups['all'] | sort | first }}", "{{ (groups['all']) | random }}", "{{ groups['all'][0:5] }}", "{{ groups.all.0 }}", "{{ groups['all'] | select('match', 'web') | list }}", "{{ target | default(groups['all'] | first) }}", "{{ 'web' if 'x' in groups['all'] else 'db' }}", "{{ groups['allweb'] }}", "{{ x | ternary('db','web') }}", "{{ (x == 'all') | ternary('db', 'web') }}", "{{ groups['all'] | intersect(groups['web']) }}", "{{ groups['web'] | intersect(groups['all']) }}"] {
		_ids({"plays": [{"name": "p", "hosts": hosts}]}) == set()
	}
}

test_unknown_environment_is_production if {
	every environment in ["production", "Production", "prod", "PRD", "developmnt", "", null, 7, ["development"]] {
		_ids({"sentinel_environment": environment, "plays": [{"name": "p", "hosts": "all"}]}) == {"SENTINEL-ANS-002"}
	}
	every environment in ["development", "Staging", " lab ", "test"] {
		_ids({"sentinel_environment": environment, "plays": [{"name": "p", "hosts": "all"}]}) == set()
	}
}

test_import_playbook_needs_no_name if {
	_ids({"plays": [{"import_playbook": "site.yml"}, {"ansible.builtin.import_playbook": "db.yml"}]}) == set()
	_ids({"plays": [{"hosts": "web"}]}) == {"SENTINEL-ANS-001"}

	# an entry that imports nothing is no import
	every bad in [null, "", true] {
		_ids({"plays": [{"import_playbook": bad}]}) == {"SENTINEL-ANS-000", "SENTINEL-ANS-001"}
	}
}

# ── what cannot be read ──────────────────────────────────────────────────────
test_no_input_document_is_denied if {
	not sentinel.allow
	not sentinel.result.allow
	not bridge.compliant
	not bridge.compliance_report.allow
	not hygiene.compliant
	every bad in [null, [], "", true, 1, [{}], {}, {"plays": null}] {
		sentinel.allow == false with input as bad
		sentinel.result.allow == false with input as bad
		bridge.compliance_report.compliant == false with input as bad
		bridge.compliance_report.allow == false with input as bad
		hygiene.compliant == false with input as bad
	}
}

test_play_without_hosts_is_denied if {
	_ids({"plays": [{"name": "p"}]}) == {"SENTINEL-ANS-000"}
	every bad in [null, "", " ", [], [null], ["web", ""], false, 7, {"web": 1}] {
		_ids({"plays": [{"name": "p", "hosts": bad}]}) == {"SENTINEL-ANS-000"}
	}
}

test_play_without_tasks_is_allowed_and_an_unreadable_one_is_not if {
	every place in [{}, {"tasks": null}, {"tasks": []}, {"vars": null}, {"tags": null}, {"pre_tasks": null, "handlers": null}] {
		_ids(_play(place)) == set()
	}
	every bad in [{"tasks": [{}]}, {"handlers": [{}]}, {"tasks": {}}, {"tasks": false}, {"tasks": [_in_block({})]}, {"tasks": [{"name": "t", "tags": ["a"], "vars": "x"}]}] {
		"SENTINEL-ANS-000" in _ids(_play(bad))
	}
	every bad in [{"tasks": [{}]}, {"handlers": [{}]}, {"tasks": [_in_block({})]}] {
		some v in _hygiene(bad)
		startswith(v, "AAC-ANS-000")
	}
	_hygiene({"tasks": null, "handlers": []}) == set()
}

test_tags_that_are_no_tags if {
	every tags in ["web", "web,db", ["web"], ["", "web"], [7]] {
		_ids(_play({"tasks": [{"name": "t", "tags": tags}]})) == set()
		_ids(_play({"tags": tags, "tasks": [{"name": "t"}]})) == set()
	}
	every tags in ["", " ", ",", [], [""], [" "]] {
		_ids(_play({"tasks": [{"name": "t", "tags": tags}]})) == {"SENTINEL-ANS-004"}
		_ids(_play({"tags": tags, "tasks": [{"name": "t"}]})) == {"SENTINEL-ANS-004"}
	}
	every tags in [7, {"a": 1}, [null], [{}]] {
		"SENTINEL-ANS-000" in _ids(_play({"tasks": [{"name": "t", "tags": tags}]}))
		"SENTINEL-ANS-000" in _ids(_play({"tags": tags, "tasks": [{"name": "t"}]}))
	}

	# `tags: [on]`: YAML made a boolean of it
	every tags in [true, [true], ["web", false]] {
		_ids(_play({"tasks": [{"name": "t", "tags": tags}]})) == {"SENTINEL-ANS-004"}
		found := sentinel.violations with input as _play({"tags": tags, "tasks": [{"name": "t"}]})
		count(found) == 1
		some v in found
		contains(v, "write the tag in quotes")
	}
	_ids(_play({"tasks": [{"name": "t", "block": null}]})) == {"SENTINEL-ANS-004"}
}

test_malformed_task_lists_are_denied if {
	every bad in [
		{"pre_tasks": "x"}, {"handlers": {"a": 1}}, {"post_tasks": ["x"]},
		{"tasks": [{"name": "b", "block": "x"}]}, {"tasks": [{"name": "b", "tags": ["a"], "block": ["x"]}]},
		{"tasks": [{"name": "b", "block": [{"name": "t", "tags": 7}]}]},
	] {
		"SENTINEL-ANS-000" in _ids(_play(bad))
	}
}

# ── aac.repo.hygiene ─────────────────────────────────────────────────────────
_hygiene(place) := found if {
	found := hygiene.violation with input as object.union(_play(place), {"path": "p.yml", "lab_addresses": ["192.0.2.1"]})
}

test_hygiene_reads_tasks_inside_blocks if {
	every place in array.concat(_places({"name": "t", "loop_var": "x"}), [{"tasks": [_in_block({"name": "t", "loop_var": "x"})]}]) {
		found := _hygiene(place)
		count(found) == 1
		some v in found
		startswith(v, "AAC-ANS-001")
	}
	evidence := {"name": "t", "community.postgresql.postgresql_query": {"query": "INSERT INTO compliance_results (host) VALUES (1)"}}
	found := _hygiene({"tasks": [_in_block(evidence)]})
	some v in found
	startswith(v, "AAC-ANS-004")
	_hygiene({"tasks": [_in_block({"name": "t"})]}) == set()
}

test_hygiene_refuses_an_unreadable_block if {
	every bad in ["x", {"a": 1}, ["x"], [null]] {
		found := _hygiene({"tasks": [{"name": "b", "block": bad}]})
		some v in found
		startswith(v, "AAC-ANS-000")
	}
}
