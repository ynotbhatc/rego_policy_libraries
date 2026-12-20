# AAC repository hygiene — policy the delivery layer is gated by
#
# The policy library has tests and CI gates. The playbooks a customer installs
# had none when this policy was written (221 playbooks at that time), and the
# cost was concrete: two documented entry points sat in main unable to run, and
# 32 files carried lab-specific addresses that reach a customer and read as
# "this was never meant for me".
#
# These rules express those checks as policy rather than as shell. Three
# reasons that is better than a grep:
#
#   1. Structure, not text. `walk` reaches every value at any depth, so a rule
#      reports "the login_host of task 0" rather than "line 116". A hardcoded
#      address in a connection parameter is not the same finding as one in a
#      comment, and only a structural check can tell them apart.
#   2. The rules are testable. Every rule below has unit tests, which is the
#      discipline the delivery layer has never had.
#   3. One rule, two enforcement points. The same policy gates CI and, through
#      AAP's Policy as Code, job launch.
#
# WHAT THIS DELIBERATELY DOES NOT DO
#   Parsing. Rego evaluates data, so YAML must be loaded first (`from_yaml` in
#   Ansible, `yaml.safe_load` in CI). Generic lint is `ansible-lint`'s job and
#   is not reimplemented here. Module and collection resolution needs Ansible
#   itself. This file covers only the rules that are specifically ours.
#
# Input shape (one playbook per evaluation):
#   input.path           string  — repo-relative path, for the message
#   input.plays[]        array   — the parsed playbook
#   input.lab_addresses  array   — the denylist for AAC-ANS-003: addresses that must not appear in a playbook.
#                                  The policy ships no addresses of its own. When input.lab_addresses is absent the
#                                  denylist is read from data.aac.hygiene.lab_addresses (the caller's bundle data);
#                                  when neither supplies a non-empty list the gate reports AAC-ANS-003 and is not
#                                  compliant, because a check with nothing to look for would otherwise pass.
#
# OPA query path: /v1/data/aac/repo/hygiene/violation

# METADATA
# title: "AAC repository hygiene — policy the delivery layer is gated by"
# custom:
#   class: enforcement
#   framework: enforcement_ansible
#   source: aac
#   domains: [ansible]
#   coverage:
#     checks: 14
#     cited: 5
#     density: gate
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: n/a
#     as_of: v2.8.0
package aac.repo.hygiene

import rego.v1

# The denylist is the caller's: input.lab_addresses, else data.aac.hygiene.lab_addresses. The addresses are
# deployment-specific (the lab's) and are deliberately not written in this repository.
#
# Only non-empty strings are addresses: contains(value, 7) is an error, so a denylist of numbers or nulls would
# silently look for nothing, and contains(value, "") is true for every string. A denylist that holds anything
# else is reported under AAC-ANS-003 as evidence invalid, and one with no usable entry is no denylist.
_denylist_source := input.lab_addresses if {
	is_array(input.lab_addresses)
	count(input.lab_addresses) > 0
} else := data.aac.hygiene.lab_addresses if {
	is_array(data.aac.hygiene.lab_addresses)
	count(data.aac.hygiene.lab_addresses) > 0
} else := []

lab_addresses := [a | some a in _denylist_source; _nonempty_string(a)]

_nonempty_string(v) if {
	is_string(v)
	trim_space(v) != ""
}

path_label := input.path if is_string(input.path)

default path_label := "<playbook>"

# the plays to evaluate: input.plays when it is an array, else none (and AAC-ANS-000 below)
default _plays := []

_plays := input.plays if is_array(input.plays)

# Tasks in every block a play can carry. `tasks` alone misses handlers and
# pre/post tasks, which is where a rule of this kind usually leaks. So are the
# tasks inside block / rescue / always, at any depth: a path in the play is
# <section>, <n>, (block | rescue | always, <n>)*
all_tasks(play) := [task |
	some section in _task_blocks
	is_array(play[section])
	walk(play[section], [path, task])
	count(path) % 2 == 1
	every i, step in path {
		_task_step(i, step)
	}
]

_task_step(i, step) if {
	i % 2 == 0
	is_number(step)
}

_task_step(i, step) if {
	i % 2 == 1
	step in {"block", "rescue", "always"}
}

task_name(task) := object.get(task, "name", "<unnamed>")

# ── AAC-ANS-001 — loop_var belongs under loop_control ────────────────────────
# Ansible rejects the play outright: "conflicting action statements". Found in
# cip_008_incident_response.yml, which is AAP template 117 and documented in
# CLAUDE.md — a named entry point that could not run.
violation contains msg if {
	some play in _plays
	some task in all_tasks(play)
	"loop_var" in object.keys(task)
	msg := sprintf(
		"AAC-ANS-001: %s: task '%s' sets loop_var at task level — it belongs under loop_control, and Ansible refuses the play as written",
		[path_label, task_name(task)],
	)
}

# ── AAC-ANS-002 — every play is named ────────────────────────────────────────
# An unnamed play produces unattributable output, which is the same
# evidence-quality problem the platform exists to solve.
# An `import_playbook` entry is not a play and carries no name of its own —
# the imported file names its own plays. Flagging it was a false positive
# found on the first run against the real repository.
is_import(entry) if {
	some k, _ in entry
	endswith(k, "import_playbook")
}

violation contains msg if {
	some i, play in _plays
	object.get(play, "name", null) == null
	not is_import(play)
	msg := sprintf("AAC-ANS-002: %s: play %d has no name", [path_label, i])
}

violation contains msg if {
	some i, play in _plays
	is_string(play.name)
	trim_space(play.name) == ""
	msg := sprintf("AAC-ANS-002: %s: play %d has an empty name", [path_label, i])
}

# a name that is present and is not a string (true, 7, a list) attributes nothing either
violation contains msg if {
	some i, play in _plays
	name := object.get(play, "name", null)
	name != null
	not is_string(name)
	msg := sprintf("AAC-ANS-002: %s: play %d has a name that is not a string (got %s)", [path_label, i, type_name(name)])
}

# ── AAC-ANS-000 — the playbook itself must be well formed ────────────────────
# A play that is not a mapping, or a task block that is not a list of mappings, was not evaluated by the rules
# here (object.get on a string is an error and the rule is silently skipped), so it is refused by name.
violation contains msg if {
	some i, play in _plays
	not is_object(play)
	msg := sprintf("AAC-ANS-000: %s: play %d is not a mapping (got %s) — it was not evaluated", [path_label, i, type_name(play)])
}

_task_blocks := ["tasks", "pre_tasks", "post_tasks", "handlers"]

violation contains msg if {
	some i, play in _plays
	some block in _task_blocks
	b := object.get(play, block, null)
	b != null
	not is_array(b)
	msg := sprintf("AAC-ANS-000: %s: play %d: %s is not a list (got %s) — its tasks were not evaluated", [path_label, i, block, type_name(b)])
}

violation contains msg if {
	some i, play in _plays
	some block in _task_blocks
	some j, task in object.get(play, block, [])
	not is_object(task)
	msg := sprintf("AAC-ANS-000: %s: play %d: %s[%d] is not a mapping (got %s) — it was not evaluated", [path_label, i, block, j, type_name(task)])
}

# `- {}` names no module: what the task does was lost. A play without tasks, or with `tasks:` left empty (null), is
# valid in Ansible and changes nothing.
violation contains msg if {
	some i, play in _plays
	some task in all_tasks(play)
	task == {}
	msg := sprintf("AAC-ANS-000: %s: play %d holds an empty task — it was not evaluated", [path_label, i])
}

violation contains msg if {
	some i, play in _plays
	some task in all_tasks(play)
	some key in ["block", "rescue", "always"]
	inner := object.get(task, key, null)
	inner != null
	problem := _block_problem(inner)
	msg := sprintf("AAC-ANS-000: %s: play %d: %s of task '%s' %s — its tasks were not evaluated", [path_label, i, key, task_name(task), problem])
}

_block_problem(inner) := sprintf("is not a list (got %s)", [type_name(inner)]) if {
	not is_array(inner)
} else := "holds a task that is not a mapping" if {
	some task in inner
	not is_object(task)
}

# ── AAC-ANS-003 — no environment-specific addresses ──────────────────────────
# The structural path is reported, not a line number, so the reader can see
# whether it is a connection parameter or an incidental string.
violation contains msg if {
	some play in _plays
	walk(play, [p, value])
	is_string(value)
	some addr in lab_addresses
	contains(value, addr)
	msg := sprintf(
		"AAC-ANS-003: %s: lab address %s at %v — resolve through site_config (opa_*_url, pg_host, grafana_url, aac_host)",
		[path_label, addr, p],
	)
}

# Fail closed: with no denylist the check above looks for nothing and would pass every playbook.
violation contains msg if {
	some i, a in _denylist_source
	not _nonempty_string(a)
	msg := sprintf(
		"AAC-ANS-003: %s: evidence invalid — address denylist entry %d is not a non-empty string (got %s), so it was not checked",
		[path_label, i, type_name(a)],
	)
}

violation contains msg if {
	count(lab_addresses) == 0
	msg := sprintf(
		"AAC-ANS-003: %s: evidence missing — no address denylist supplied (input.lab_addresses or data.aac.hygiene.lab_addresses), so lab addresses were not checked",
		[path_label],
	)
}

# ── AAC-ANS-004 — a task that writes evidence names its framework ────────────
# compliance_results.framework was nullable for seven months and 906 rows
# landed without it, so "which standard is this evidence for" was unanswerable.
# The column is NOT NULL now; this stops a playbook reaching the gate at all.
writes_evidence(task) if {
	some k, v in task
	endswith(k, "postgresql_query")
	contains(lower(query_text(v)), "insert into compliance_results")
}

# The module accepts both `postgresql_query: {query: "..."}` and the string
# shorthand `postgresql_query: "..."`.
query_text(v) := v if is_string(v)

query_text(v) := object.get(v, "query", "") if is_object(v)

violation contains msg if {
	some play in _plays
	some task in all_tasks(play)
	writes_evidence(task)
	some k, v in task
	endswith(k, "postgresql_query")
	not framework_supplied(v)
	msg := sprintf(
		"AAC-ANS-004: %s: task '%s' writes to compliance_results without naming a framework — evidence that cannot say which standard it is for is not evidence",
		[path_label, task_name(task)],
	)
}

# The framework must be a named column of the INSERT, not just mentioned
# somewhere in the text (a WHERE clause or a comment does not count).
framework_supplied(v) if {
	regex.match(`(?is)insert\s+into\s+compliance_results\s*\([^)]*\bframework\b`, query_text(v))
}

framework_supplied(v) if {
	some arg in object.get(v, "positional_args", [])
	is_string(arg)
	contains(lower(arg), "framework")
}

# ── Evidence gate ────────────────────────────────────────────────────────────
# Fail closed: a gate that evaluated nothing (wrong shape, unparsed YAML, empty
# playbook) must not report compliant.
violation contains msg if {
	not has_plays
	msg := sprintf("AAC-ANS-000: %s: no plays evaluated — input.plays is missing, not an array, or empty", [path_label])
}

has_plays if count(_plays) > 0

# ── Report ───────────────────────────────────────────────────────────────────

default compliant := false

compliant if count(violation) == 0

compliance_report := {
	"policy": "AAC repository hygiene",
	"path": path_label,
	"plays_evaluated": count(_plays),
	"violations": violation,
	"violation_count": count(violation),
	"compliant": compliant,
}
