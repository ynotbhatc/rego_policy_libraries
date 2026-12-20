# METADATA
# title: "Sentinel-equivalent policy for Ansible playbooks"
# custom:
#   class: enforcement
#   framework: enforcement_ansible
#   source: aac
#   domains: [ansible]
#   coverage:
#     checks: 7
#     cited: 5
#     density: gate
#     basis: role
#     tested: true
#     entrypoint: none
#     guard: n/a
#     as_of: v2.5.0
package sentinel.ansible

import rego.v1

# Sentinel-equivalent policy for Ansible playbooks
# Playbook YAML is converted to JSON before evaluation (via `from_yaml | to_json`)
# OPA endpoint: POST http://localhost:8181/v1/data/sentinel/ansible/result
#
# Input shape:
#   input.plays[].name          — play name (required)
#   input.plays[].hosts         — target hosts (must not be bare "all" in production)
#   input.plays[].vars          — play vars (checked for hardcoded secrets)
#   input.plays[].tasks[]       — task list
#   input.plays[].tasks[].name  — task name
#   input.plays[].tasks[].tags  — task tags (required for auditability)
#   input.plays[].pre_tasks, post_tasks, handlers, and block / rescue / always inside any task — judged like tasks
#   input.sentinel_environment  — one of non_production_environments (in any case); any other value, or none, is
#                                 judged as production
#
# Tags are inherited (https://docs.ansible.com/ansible/latest/playbook_guide/playbooks_tags.html): a task is tagged
# when it, a block around it or its play has tags. Handlers need none.
# A play whose hosts is a variable ("{{ target }}") is not resolved here: a playbook does not show its value.

#
# A document that is not a readable playbook is denied, never waved through (SENTINEL-ANS-000): the gate
# judges input.plays, so that list must be there and every play, task list, vars map and tag list must
# have the shape the rules below read.

# =============================================================================
# PLAYBOOK SHAPE (SENTINEL-ANS-000)
# =============================================================================

violations contains msg if {
	not is_array(object.get(input, "plays", null))
	msg := sprintf("SENTINEL-ANS-000: Malformed playbook: input.plays must be a list of plays, got %v; nothing was evaluated", [_type(object.get(input, "plays", null))])
}

violations contains msg if {
	some i, play in input.plays
	problem := _play_problems(play)[_]
	msg := sprintf("SENTINEL-ANS-000: Malformed playbook: play [%v] %v", [i, problem])
}

_type(v) := "nothing" if v == null

_type(v) := type_name(v) if v != null

_play_problems(play) := {"is not a mapping"} if not is_object(play)

_play_problems(play) := {p |
	some p, bad in {
		"has a name that is not a string": _set_and_not(play, "name", {"string"}),
		"has vars that are not a mapping": _set_and_not(play, "vars", {"object"}),
		"has tasks that are not a list": _bad_task_list(play),
		"has a task that is not a mapping": _bad_task(play),
		"has a task whose tags are not a string or a list": _bad_task_tags(play),
	}
	bad
} if {
	is_object(play)
}

# the key is set (present and not null) and its value is of none of the allowed types
_set_and_not(o, key, types) if {
	v := object.get(o, key, null)
	v != null
	not type_name(v) in types
} else := false

_sections := {"tasks", "pre_tasks", "post_tasks", "handlers"}

_block_keys := {"block", "rescue", "always"}

_bad_task_list(play) if {
	some section in _sections
	_set_and_not(play, section, {"array"})
} else if {
	some [_, _, task] in _tasks(play)
	some key in _block_keys
	_set_and_not(task, key, {"array"})
} else := false

_bad_task(play) if {
	some [_, _, task] in _tasks(play)
	not is_object(task)
} else := false

_bad_task_tags(play) if {
	some [_, _, task] in _tasks(play)
	_set_and_not(task, "tags", {"string", "array"})
} else := false

# Every task of a play as [section, path, task]: those of each section and, inside blocks, at any depth.
# A path is <section>, <n>, (block | rescue | always, <n>)*
_tasks(play) := {[path[0], path, task] |
	some section in _sections
	is_array(play[section])
	walk(play[section], [inner, task])
	path := array.concat([section], inner)
	count(path) % 2 == 0
	every i, step in path {
		_task_step(i, step)
	}
}

_task_step(0, _)

_task_step(i, step) if {
	i % 2 == 1
	is_number(step)
}

_task_step(i, step) if {
	i > 0
	i % 2 == 0
	step in _block_keys
}

# =============================================================================
# PLAYS MUST HAVE A NAME
# =============================================================================

violations contains msg if {
	some i, play in input.plays

	# a null name is no name (`not play.name` is false for null)
	not is_string(object.get(play, "name", null))
	not _is_import(play)
	msg := sprintf(
		"SENTINEL-ANS-001: Play [%v] has no 'name' field — all plays must be named for auditability",
		[i],
	)
}

violations contains msg if {
	some play in input.plays
	play.name == ""
	msg := sprintf(
		"SENTINEL-ANS-001: Play '%v' has an empty 'name' field",
		[object.get(play, "name", "(unnamed)")],
	)
}

# `- import_playbook: site.yml` is not a play: the plays of that file carry the names, and are judged with that file
_is_import(entry) if {
	some key in object.keys(entry)
	key in {"import_playbook", "ansible.builtin.import_playbook"}
}

# The environments the production rules do not apply to. A name that is not here ("prod", "Production", a typing
# error) is production.
non_production_environments := {"development", "dev", "test", "testing", "qa", "uat", "staging", "stage", "sandbox", "lab"}

_non_production if lower(trim_space(input.sentinel_environment)) in non_production_environments

# =============================================================================
# NO BARE 'all' HOSTS IN PRODUCTION
# =============================================================================

# Helper: "all" can arrive as string "all" (standard YAML) or as boolean true
# (some YAML 1.1 parsers). Handle both to be safe.
hosts_targets_all(hosts) if {
	is_string(hosts)
	_pattern_is_all(_patterns(hosts))
}

# a list of patterns is their union
hosts_targets_all(hosts) if {
	is_array(hosts)
	_pattern_is_all([p |
		some h in hosts
		is_string(h)
		some p in _patterns(h)
	])
}

# The patterns of one hosts text. A template counts as "all" when every host is one of its results, and as a pattern of
# its own otherwise. "all[0:]" is a slice that leaves nobody out, so it is read as "all".
_patterns(text) := split(replace(regex.replace(plain, `(all|ALL|\*)\[0?:(-1)?\]`, "all"), ":", ","), ",") if {
	plain := regex.replace(regex.replace(text, _template_of_every_host, "all"), `\{\{.*?\}\}`, "TEMPLATE")
}

# {{ x | default('all') }}, {{ x | d('all') }}, {{ x or 'all' }}, {{ x if y else 'all' }}, {{ 'all' if y else x }},
# {{ groups['all'] }}
_template_of_every_host := `(?i)\{\{-?(?:(?:[^}]|\}[^}])*?(?:\bor|\belse|\b(?:default|d)\s*\()[\s(]*['"](?:all|\*)['"]|[\s(]*['"](?:all|\*)['"]|(?:[^}]|\}[^}])*?\bgroups\s*(?:\.\s*all\b|\[\s*['"]all['"]|\.get\(\s*['"]all['"]))(?:[^}]|\}[^}])*\}\}`

# "all", "*" and the regular expression "~.*" are every host; an exclusion (!) or intersection (&) beside them is an explicit limit
_pattern_is_all(patterns) if {
	some p in patterns
	regex.match(`(?i)^(all|\*+|~\^?\(*\.[*+]?\)*\$?)$`, trim_space(p))
	every q in patterns {
		not startswith(trim_space(q), "!")
		not startswith(trim_space(q), "&")
	}
}

hosts_targets_all(hosts) if {
	hosts == true
}

violations contains msg if {
	some play in input.plays
	hosts_targets_all(play.hosts)

	# Use sentinel_environment (not 'environment' which is an Ansible reserved keyword)
	not _non_production
	msg := sprintf(
		"SENTINEL-ANS-002: Play '%v' targets all hosts — use an explicit group or limit in production",
		[object.get(play, "name", "(unnamed)")],
	)
}

# =============================================================================
# NO HARDCODED SECRETS IN VARS
# =============================================================================

secret_patterns := {"password", "secret", "api_key", "token", "private_key", "passwd", "credentials"}

# The vars of the play, of its blocks and of its tasks, with the values inside nested maps and lists.
_all_vars(play) := {play.vars | is_object(play.vars)} | {task.vars |
	some [_, _, task] in _tasks(play)
	is_object(task)
	is_object(task.vars)
}

violations contains msg if {
	some play in input.plays
	some vars in _all_vars(play)
	walk(vars, [path, var_value])
	is_string(var_value)
	names := [step | some step in path; is_string(step)]
	var_key := names[count(names) - 1]
	some pattern in secret_patterns
	contains(lower(var_key), pattern)
	not startswith(var_value, "{{") # vault references are allowed
	not startswith(var_value, "$ANSIBLE_VAULT;") # a value encrypted in place
	msg := sprintf(
		"SENTINEL-ANS-003: Play '%v' has potential hardcoded secret in var '%v' — use Ansible Vault",
		[object.get(play, "name", "(unnamed)"), var_key],
	)
}

# =============================================================================
# TASKS MUST HAVE TAGS
# =============================================================================

violations contains msg if {
	some play in input.plays
	_no_tags(object.get(play, "tags", null))
	some [section, path, task] in _tasks(play)
	section != "handlers"
	is_object(task)
	not _is_block(task) # its tasks are judged
	_no_tags(object.get(task, "tags", null))
	not _block_tagged(play, path)
	task_name := object.get(task, "name", "(unnamed task)")
	msg := sprintf(
		"SENTINEL-ANS-004: Task '%v' in play '%v' has no tags — tags required for selective execution and audit",
		[task_name, object.get(play, "name", "(unnamed)")],
	)
}

_is_block(task) if "block" in object.keys(task)

# a block around the task has tags
_block_tagged(play, path) if {
	some [_, outer, task] in _tasks(play)
	count(outer) < count(path)
	outer == array.slice(path, 0, count(outer))
	not _no_tags(object.get(task, "tags", null))
}

# no tags: the key is absent, null, or an empty string or list
_no_tags(tags) if tags == null

_no_tags(tags) if count(tags) == 0

# =============================================================================
# ALLOW / RESULT
# =============================================================================

default allow := false

allow if {
	count(violations) == 0
}

result := {
	"policy": "Sentinel — Ansible Playbook",
	"allow": allow,
	"violation_count": count(violations),
	"violations": [v | some v in violations],
}
