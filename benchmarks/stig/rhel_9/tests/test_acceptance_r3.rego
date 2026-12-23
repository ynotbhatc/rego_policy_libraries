# Locked acceptance test (round 3). Do not edit; if a test is wrong, report it.
#
# Requirement (owner ruling, audit 2026-11-24 round 3): "Fix the STIG, do it right" - a STIG module takes a
# number as a JSON number only. A decimal string ("900"), a whitespace-padded decimal string (" 900 ") and a
# fraction (900.5) are not the number the check text asks for: the rule that reads the fact is Open and the
# report is not compliant. This supersedes the "number or decimal string" reading of `_num` in
# benchmarks/stig/LINUX_COLLECTOR_CONTRACT.md and tests that assert it (tests/test_num_contract.rego,
# test_decimal_string_passes_as_documented).
#
# The numeric facts are derived from the tree's own green fixture (every leaf that is a JSON number), so the
# test cannot drift from the fixture. The rule that reads a fact is not hard-coded either: it is whichever
# rule opens when the fact is removed from the fixture.

package stig.rhel_9.acceptance_r3

import rego.v1

fx := data.stig.rhel_9.green_test.green_fixture

# Numeric leaves that are NOT part of the sweep, each with the reason. Locked: additions go through the
# integrator, with the reason.
#  - yum_repos[].gpgcheck: a configuration-file token (1 / true / yes as written in the .repo file), which the
#    collector contract types as number/string; it is a switch, not a quantity.
#  - interactive_users[].uid: a record identifier; no rule compares it (the collector selects UID >= 1000).
excluded_leaf(p) if p[count(p) - 1] in {"gpgcheck", "uid"}

# [JSON pointer, fixture value, key name, true when the leaf sits directly under a top-level fact object]
num_leaves := [[ptr, v, sprintf("%v", [p[count(p) - 1]]), count(p) == 2] |
	walk(fx, [p, v])
	is_number(v)
	not excluded_leaf(p)
	ptr := sprintf("/%s", [concat("/", [sprintf("%v", [s]) | some s in p])])
]

# The sweeps read the section modules, not the report: a case evaluates the findings of the sections, and a mutation
# only the sections of the rules that read the leaf (test speed on OPA 1.10, 2026-12-23). Every finding of the report
# comes from these sections (stig_*_complete.rego), and the report is compliant only when every section is
# (test_green_fixture_passes and the main tests), so a section that is not compliant is a report that is not.
sections := [
	"account_auth", "audit_logging", "configuration_management", "file_permissions", "network",
	"pki_crypto", "services", "software_integrity", "ssh_config",
]

# [section, finding] of every Open finding on the input
open_of(inp) := {[s, f] |
	some s in sections
	some f in data.stig.rhel_9[s].findings with input as inp
	f.status == "Open"
}

# The sweeps run in `shards` ({N}) slices of num_leaves (leaf index modulo `shards`), so that no test runs long enough
# to meet the suite's per-test timeout on the oldest supported OPA. Every leaf is in exactly one slice; the
# slices are checked to cover num_leaves in test_the_shards_cover_every_numeric_fact.
shards := 27

shard(i) := [l | some j, l in num_leaves; j % shards == i]

# the rule(s) that read each leaf: those Open once the leaf is removed (for the leaves given)
readers_of(leaves) := {l[0]: ids |
	some l in leaves
	ids := {[o[0], o[1].stig_id] | some o in open_of(json.patch(fx, [{"op": "remove", "path": l[0]}]))}
}

# The rule that reads each leaf, as readers_of derives it: test_every_numeric_fact_is_read_by_a_rule_shard_<i>
# derives it again for its shard and fails when it differs, so the table cannot drift from the modules. The mutation
# tests read the table and evaluate only the section of the reading rule (test speed on OPA 1.10, 2026-12-23).
# After a change to the rules, print the new table with
#   opa eval -d benchmarks/stig/rhel_9 -f json 'data.stig.rhel_9.acceptance_r3.readers_of(data.stig.rhel_9.acceptance_r3.num_leaves)'
readers := {
	"/auditd_config/freq": {["audit_logging", "RHEL-09-653095"]},
	"/chrony_conf/sources/0/maxpoll": {["services", "RHEL-09-252020"]},
	"/crypto_policy_state/min_rsa_size": {["configuration_management", "RHEL-09-215105"]},
	"/faillock_conf/deny": {["account_auth", "RHEL-09-411075"]},
	"/faillock_conf/fail_interval": {["account_auth", "RHEL-09-411085"]},
	"/faillock_conf/unlock_time": {["account_auth", "RHEL-09-411090"]},
	"/interactive_users/0/home_gid": {["file_permissions", "RHEL-09-411070"]},
	"/interactive_users/0/primary_gid": {["file_permissions", "RHEL-09-411070"]},
	"/limits_maxlogins/0/value": {["account_auth", "RHEL-09-412040"]},
	"/login_defs/FAIL_DELAY": {["account_auth", "RHEL-09-412050"]},
	"/password_policy/dcredit": {["account_auth", "RHEL-09-611070"]},
	"/password_policy/dictcheck": {["account_auth", "RHEL-09-611105"]},
	"/password_policy/difok": {["account_auth", "RHEL-09-611115"]},
	"/password_policy/inactive_days": {["account_auth", "RHEL-09-411050"]},
	"/password_policy/lcredit": {["account_auth", "RHEL-09-611065"]},
	"/password_policy/maxclassrepeat": {["account_auth", "RHEL-09-611120"]},
	"/password_policy/maxdays": {["account_auth", "RHEL-09-411010"]},
	"/password_policy/maxrepeat": {["account_auth", "RHEL-09-611125"]},
	"/password_policy/minclass": {["account_auth", "RHEL-09-611130"]},
	"/password_policy/mindays": {["account_auth", "RHEL-09-611075"]},
	"/password_policy/minlen": {["account_auth", "RHEL-09-611090"]},
	"/password_policy/ocredit": {["account_auth", "RHEL-09-611100"]},
	"/password_policy/retry": {["account_auth", "RHEL-09-611010"]},
	"/password_policy/ucredit": {["account_auth", "RHEL-09-611110"]},
	"/profile_tmout/0/value": {["account_auth", "RHEL-09-412035"]},
	"/ssh_config/ClientAliveCountMax": {["ssh_config", "RHEL-09-255095"]},
	"/ssh_config/ClientAliveInterval": {["ssh_config", "RHEL-09-255100"]},
}

# `rd` is `readers` (or `readers_of` the shard). The mutated input fails every reader rule; `named` additionally requires a finding of a reader rule to name
# the fact (evidence rule: the finding names the field that is the problem)
rejected(l, rd, inp, named) if {
	count(rd[l[0]]) >= 1
	fs := [f |
		some s in {r[0] | some r in rd[l[0]]}
		some f in data.stig.rhel_9[s].findings with input as inp
		f.status == "Open"
	]
	every r in rd[l[0]] {
		not data.stig.rhel_9[r[0]].compliant with input as inp
	}
	every r in rd[l[0]] {
		some f in fs
		f.stig_id == r[1]
	}
	names_fact(l, rd, fs, named)
}

names_fact(_, _, _, false)

names_fact(l, _, _, true) if l[3] == false

names_fact(l, rd, fs, true) if {
	l[3] == true
	some f in fs
	some r in rd[l[0]]
	r[1] == f.stig_id
	contains(json.marshal(f), l[2])
}

# Requirement: the unmutated green fixture is compliant with no open finding (regression guard).
test_green_fixture_passes if {
	r := data.stig.rhel_9.main.compliance_report with input as fx
	r.compliant == true
	r.failed_controls == 0
	count(r.open_findings) == 0
}

# The shards partition num_leaves: each leaf is in exactly one, and together they are all of it.
test_the_shards_cover_every_numeric_fact if {
	count(num_leaves) >= 24
	every j, l in num_leaves {
		l in shard(j % shards)
	}
	sum([count(shard(i)) | some i in numbers.range(0, shards - 1)]) == count(num_leaves)
	count(readers) == count(num_leaves)
	every l in num_leaves { readers[l[0]] }
}

# Requirement: the sweep is not vacuous - the fixture has numeric facts and each is read by at least one rule
# (removing it opens a finding). Source: evidence rule, "a missing number must not default to a passing value".
test_every_numeric_fact_is_read_by_a_rule_shard_0 if {
	rd := readers_of(shard(0))
	every l in shard(0) {
		count(rd[l[0]]) >= 1
		rd[l[0]] == readers[l[0]]
	}
}

test_every_numeric_fact_is_read_by_a_rule_shard_1 if {
	rd := readers_of(shard(1))
	every l in shard(1) {
		count(rd[l[0]]) >= 1
		rd[l[0]] == readers[l[0]]
	}
}

test_every_numeric_fact_is_read_by_a_rule_shard_2 if {
	rd := readers_of(shard(2))
	every l in shard(2) {
		count(rd[l[0]]) >= 1
		rd[l[0]] == readers[l[0]]
	}
}

test_every_numeric_fact_is_read_by_a_rule_shard_3 if {
	rd := readers_of(shard(3))
	every l in shard(3) {
		count(rd[l[0]]) >= 1
		rd[l[0]] == readers[l[0]]
	}
}

test_every_numeric_fact_is_read_by_a_rule_shard_4 if {
	rd := readers_of(shard(4))
	every l in shard(4) {
		count(rd[l[0]]) >= 1
		rd[l[0]] == readers[l[0]]
	}
}

test_every_numeric_fact_is_read_by_a_rule_shard_5 if {
	rd := readers_of(shard(5))
	every l in shard(5) {
		count(rd[l[0]]) >= 1
		rd[l[0]] == readers[l[0]]
	}
}

test_every_numeric_fact_is_read_by_a_rule_shard_6 if {
	rd := readers_of(shard(6))
	every l in shard(6) {
		count(rd[l[0]]) >= 1
		rd[l[0]] == readers[l[0]]
	}
}

test_every_numeric_fact_is_read_by_a_rule_shard_7 if {
	rd := readers_of(shard(7))
	every l in shard(7) {
		count(rd[l[0]]) >= 1
		rd[l[0]] == readers[l[0]]
	}
}

test_every_numeric_fact_is_read_by_a_rule_shard_8 if {
	rd := readers_of(shard(8))
	every l in shard(8) {
		count(rd[l[0]]) >= 1
		rd[l[0]] == readers[l[0]]
	}
}

test_every_numeric_fact_is_read_by_a_rule_shard_9 if {
	rd := readers_of(shard(9))
	every l in shard(9) {
		count(rd[l[0]]) >= 1
		rd[l[0]] == readers[l[0]]
	}
}

test_every_numeric_fact_is_read_by_a_rule_shard_10 if {
	rd := readers_of(shard(10))
	every l in shard(10) {
		count(rd[l[0]]) >= 1
		rd[l[0]] == readers[l[0]]
	}
}

test_every_numeric_fact_is_read_by_a_rule_shard_11 if {
	rd := readers_of(shard(11))
	every l in shard(11) {
		count(rd[l[0]]) >= 1
		rd[l[0]] == readers[l[0]]
	}
}

test_every_numeric_fact_is_read_by_a_rule_shard_12 if {
	rd := readers_of(shard(12))
	every l in shard(12) {
		count(rd[l[0]]) >= 1
		rd[l[0]] == readers[l[0]]
	}
}

test_every_numeric_fact_is_read_by_a_rule_shard_13 if {
	rd := readers_of(shard(13))
	every l in shard(13) {
		count(rd[l[0]]) >= 1
		rd[l[0]] == readers[l[0]]
	}
}

test_every_numeric_fact_is_read_by_a_rule_shard_14 if {
	rd := readers_of(shard(14))
	every l in shard(14) {
		count(rd[l[0]]) >= 1
		rd[l[0]] == readers[l[0]]
	}
}

test_every_numeric_fact_is_read_by_a_rule_shard_15 if {
	rd := readers_of(shard(15))
	every l in shard(15) {
		count(rd[l[0]]) >= 1
		rd[l[0]] == readers[l[0]]
	}
}

test_every_numeric_fact_is_read_by_a_rule_shard_16 if {
	rd := readers_of(shard(16))
	every l in shard(16) {
		count(rd[l[0]]) >= 1
		rd[l[0]] == readers[l[0]]
	}
}

test_every_numeric_fact_is_read_by_a_rule_shard_17 if {
	rd := readers_of(shard(17))
	every l in shard(17) {
		count(rd[l[0]]) >= 1
		rd[l[0]] == readers[l[0]]
	}
}

test_every_numeric_fact_is_read_by_a_rule_shard_18 if {
	rd := readers_of(shard(18))
	every l in shard(18) {
		count(rd[l[0]]) >= 1
		rd[l[0]] == readers[l[0]]
	}
}

test_every_numeric_fact_is_read_by_a_rule_shard_19 if {
	rd := readers_of(shard(19))
	every l in shard(19) {
		count(rd[l[0]]) >= 1
		rd[l[0]] == readers[l[0]]
	}
}

test_every_numeric_fact_is_read_by_a_rule_shard_20 if {
	rd := readers_of(shard(20))
	every l in shard(20) {
		count(rd[l[0]]) >= 1
		rd[l[0]] == readers[l[0]]
	}
}

test_every_numeric_fact_is_read_by_a_rule_shard_21 if {
	rd := readers_of(shard(21))
	every l in shard(21) {
		count(rd[l[0]]) >= 1
		rd[l[0]] == readers[l[0]]
	}
}

test_every_numeric_fact_is_read_by_a_rule_shard_22 if {
	rd := readers_of(shard(22))
	every l in shard(22) {
		count(rd[l[0]]) >= 1
		rd[l[0]] == readers[l[0]]
	}
}

test_every_numeric_fact_is_read_by_a_rule_shard_23 if {
	rd := readers_of(shard(23))
	every l in shard(23) {
		count(rd[l[0]]) >= 1
		rd[l[0]] == readers[l[0]]
	}
}

test_every_numeric_fact_is_read_by_a_rule_shard_24 if {
	rd := readers_of(shard(24))
	every l in shard(24) {
		count(rd[l[0]]) >= 1
		rd[l[0]] == readers[l[0]]
	}
}

test_every_numeric_fact_is_read_by_a_rule_shard_25 if {
	rd := readers_of(shard(25))
	every l in shard(25) {
		count(rd[l[0]]) >= 1
		rd[l[0]] == readers[l[0]]
	}
}

test_every_numeric_fact_is_read_by_a_rule_shard_26 if {
	rd := readers_of(shard(26))
	every l in shard(26) {
		count(rd[l[0]]) >= 1
		rd[l[0]] == readers[l[0]]
	}
}

# Requirement: a decimal string is not a number (owner ruling "numbers are JSON numbers only"); the finding of
# the reading rule names the fact.
test_decimal_string_fails_the_reading_rule_shard_0 if {
	rd := readers
	every l in shard(0) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf("%d", [l[1]])}]), true)
	}
}

test_decimal_string_fails_the_reading_rule_shard_1 if {
	rd := readers
	every l in shard(1) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf("%d", [l[1]])}]), true)
	}
}

test_decimal_string_fails_the_reading_rule_shard_2 if {
	rd := readers
	every l in shard(2) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf("%d", [l[1]])}]), true)
	}
}

test_decimal_string_fails_the_reading_rule_shard_3 if {
	rd := readers
	every l in shard(3) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf("%d", [l[1]])}]), true)
	}
}

test_decimal_string_fails_the_reading_rule_shard_4 if {
	rd := readers
	every l in shard(4) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf("%d", [l[1]])}]), true)
	}
}

test_decimal_string_fails_the_reading_rule_shard_5 if {
	rd := readers
	every l in shard(5) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf("%d", [l[1]])}]), true)
	}
}

test_decimal_string_fails_the_reading_rule_shard_6 if {
	rd := readers
	every l in shard(6) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf("%d", [l[1]])}]), true)
	}
}

test_decimal_string_fails_the_reading_rule_shard_7 if {
	rd := readers
	every l in shard(7) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf("%d", [l[1]])}]), true)
	}
}

test_decimal_string_fails_the_reading_rule_shard_8 if {
	rd := readers
	every l in shard(8) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf("%d", [l[1]])}]), true)
	}
}

test_decimal_string_fails_the_reading_rule_shard_9 if {
	rd := readers
	every l in shard(9) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf("%d", [l[1]])}]), true)
	}
}

test_decimal_string_fails_the_reading_rule_shard_10 if {
	rd := readers
	every l in shard(10) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf("%d", [l[1]])}]), true)
	}
}

test_decimal_string_fails_the_reading_rule_shard_11 if {
	rd := readers
	every l in shard(11) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf("%d", [l[1]])}]), true)
	}
}

test_decimal_string_fails_the_reading_rule_shard_12 if {
	rd := readers
	every l in shard(12) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf("%d", [l[1]])}]), true)
	}
}

test_decimal_string_fails_the_reading_rule_shard_13 if {
	rd := readers
	every l in shard(13) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf("%d", [l[1]])}]), true)
	}
}

test_decimal_string_fails_the_reading_rule_shard_14 if {
	rd := readers
	every l in shard(14) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf("%d", [l[1]])}]), true)
	}
}

test_decimal_string_fails_the_reading_rule_shard_15 if {
	rd := readers
	every l in shard(15) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf("%d", [l[1]])}]), true)
	}
}

test_decimal_string_fails_the_reading_rule_shard_16 if {
	rd := readers
	every l in shard(16) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf("%d", [l[1]])}]), true)
	}
}

test_decimal_string_fails_the_reading_rule_shard_17 if {
	rd := readers
	every l in shard(17) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf("%d", [l[1]])}]), true)
	}
}

test_decimal_string_fails_the_reading_rule_shard_18 if {
	rd := readers
	every l in shard(18) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf("%d", [l[1]])}]), true)
	}
}

test_decimal_string_fails_the_reading_rule_shard_19 if {
	rd := readers
	every l in shard(19) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf("%d", [l[1]])}]), true)
	}
}

test_decimal_string_fails_the_reading_rule_shard_20 if {
	rd := readers
	every l in shard(20) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf("%d", [l[1]])}]), true)
	}
}

test_decimal_string_fails_the_reading_rule_shard_21 if {
	rd := readers
	every l in shard(21) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf("%d", [l[1]])}]), true)
	}
}

test_decimal_string_fails_the_reading_rule_shard_22 if {
	rd := readers
	every l in shard(22) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf("%d", [l[1]])}]), true)
	}
}

test_decimal_string_fails_the_reading_rule_shard_23 if {
	rd := readers
	every l in shard(23) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf("%d", [l[1]])}]), true)
	}
}

test_decimal_string_fails_the_reading_rule_shard_24 if {
	rd := readers
	every l in shard(24) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf("%d", [l[1]])}]), true)
	}
}

test_decimal_string_fails_the_reading_rule_shard_25 if {
	rd := readers
	every l in shard(25) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf("%d", [l[1]])}]), true)
	}
}

test_decimal_string_fails_the_reading_rule_shard_26 if {
	rd := readers
	every l in shard(26) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf("%d", [l[1]])}]), true)
	}
}

# Requirement: a whitespace-padded decimal string is not a number (same ruling).
test_padded_decimal_string_fails_the_reading_rule_shard_0 if {
	rd := readers
	every l in shard(0) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf(" %d ", [l[1]])}]), true)
	}
}

test_padded_decimal_string_fails_the_reading_rule_shard_1 if {
	rd := readers
	every l in shard(1) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf(" %d ", [l[1]])}]), true)
	}
}

test_padded_decimal_string_fails_the_reading_rule_shard_2 if {
	rd := readers
	every l in shard(2) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf(" %d ", [l[1]])}]), true)
	}
}

test_padded_decimal_string_fails_the_reading_rule_shard_3 if {
	rd := readers
	every l in shard(3) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf(" %d ", [l[1]])}]), true)
	}
}

test_padded_decimal_string_fails_the_reading_rule_shard_4 if {
	rd := readers
	every l in shard(4) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf(" %d ", [l[1]])}]), true)
	}
}

test_padded_decimal_string_fails_the_reading_rule_shard_5 if {
	rd := readers
	every l in shard(5) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf(" %d ", [l[1]])}]), true)
	}
}

test_padded_decimal_string_fails_the_reading_rule_shard_6 if {
	rd := readers
	every l in shard(6) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf(" %d ", [l[1]])}]), true)
	}
}

test_padded_decimal_string_fails_the_reading_rule_shard_7 if {
	rd := readers
	every l in shard(7) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf(" %d ", [l[1]])}]), true)
	}
}

test_padded_decimal_string_fails_the_reading_rule_shard_8 if {
	rd := readers
	every l in shard(8) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf(" %d ", [l[1]])}]), true)
	}
}

test_padded_decimal_string_fails_the_reading_rule_shard_9 if {
	rd := readers
	every l in shard(9) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf(" %d ", [l[1]])}]), true)
	}
}

test_padded_decimal_string_fails_the_reading_rule_shard_10 if {
	rd := readers
	every l in shard(10) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf(" %d ", [l[1]])}]), true)
	}
}

test_padded_decimal_string_fails_the_reading_rule_shard_11 if {
	rd := readers
	every l in shard(11) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf(" %d ", [l[1]])}]), true)
	}
}

test_padded_decimal_string_fails_the_reading_rule_shard_12 if {
	rd := readers
	every l in shard(12) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf(" %d ", [l[1]])}]), true)
	}
}

test_padded_decimal_string_fails_the_reading_rule_shard_13 if {
	rd := readers
	every l in shard(13) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf(" %d ", [l[1]])}]), true)
	}
}

test_padded_decimal_string_fails_the_reading_rule_shard_14 if {
	rd := readers
	every l in shard(14) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf(" %d ", [l[1]])}]), true)
	}
}

test_padded_decimal_string_fails_the_reading_rule_shard_15 if {
	rd := readers
	every l in shard(15) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf(" %d ", [l[1]])}]), true)
	}
}

test_padded_decimal_string_fails_the_reading_rule_shard_16 if {
	rd := readers
	every l in shard(16) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf(" %d ", [l[1]])}]), true)
	}
}

test_padded_decimal_string_fails_the_reading_rule_shard_17 if {
	rd := readers
	every l in shard(17) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf(" %d ", [l[1]])}]), true)
	}
}

test_padded_decimal_string_fails_the_reading_rule_shard_18 if {
	rd := readers
	every l in shard(18) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf(" %d ", [l[1]])}]), true)
	}
}

test_padded_decimal_string_fails_the_reading_rule_shard_19 if {
	rd := readers
	every l in shard(19) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf(" %d ", [l[1]])}]), true)
	}
}

test_padded_decimal_string_fails_the_reading_rule_shard_20 if {
	rd := readers
	every l in shard(20) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf(" %d ", [l[1]])}]), true)
	}
}

test_padded_decimal_string_fails_the_reading_rule_shard_21 if {
	rd := readers
	every l in shard(21) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf(" %d ", [l[1]])}]), true)
	}
}

test_padded_decimal_string_fails_the_reading_rule_shard_22 if {
	rd := readers
	every l in shard(22) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf(" %d ", [l[1]])}]), true)
	}
}

test_padded_decimal_string_fails_the_reading_rule_shard_23 if {
	rd := readers
	every l in shard(23) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf(" %d ", [l[1]])}]), true)
	}
}

test_padded_decimal_string_fails_the_reading_rule_shard_24 if {
	rd := readers
	every l in shard(24) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf(" %d ", [l[1]])}]), true)
	}
}

test_padded_decimal_string_fails_the_reading_rule_shard_25 if {
	rd := readers
	every l in shard(25) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf(" %d ", [l[1]])}]), true)
	}
}

test_padded_decimal_string_fails_the_reading_rule_shard_26 if {
	rd := readers
	every l in shard(26) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": sprintf(" %d ", [l[1]])}]), true)
	}
}

# Requirement: a fraction is not a valid value of a whole-number setting (every numeric fact of this STIG is a
# count, a size, a number of days/seconds or an id). Source: LINUX_COLLECTOR_CONTRACT.md `_num` "a whole number".
test_fraction_fails_the_reading_rule_shard_0 if {
	rd := readers
	every l in shard(0) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": l[1] + 0.5}]), false)
	}
}

test_fraction_fails_the_reading_rule_shard_1 if {
	rd := readers
	every l in shard(1) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": l[1] + 0.5}]), false)
	}
}

test_fraction_fails_the_reading_rule_shard_2 if {
	rd := readers
	every l in shard(2) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": l[1] + 0.5}]), false)
	}
}

test_fraction_fails_the_reading_rule_shard_3 if {
	rd := readers
	every l in shard(3) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": l[1] + 0.5}]), false)
	}
}

test_fraction_fails_the_reading_rule_shard_4 if {
	rd := readers
	every l in shard(4) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": l[1] + 0.5}]), false)
	}
}

test_fraction_fails_the_reading_rule_shard_5 if {
	rd := readers
	every l in shard(5) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": l[1] + 0.5}]), false)
	}
}

test_fraction_fails_the_reading_rule_shard_6 if {
	rd := readers
	every l in shard(6) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": l[1] + 0.5}]), false)
	}
}

test_fraction_fails_the_reading_rule_shard_7 if {
	rd := readers
	every l in shard(7) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": l[1] + 0.5}]), false)
	}
}

test_fraction_fails_the_reading_rule_shard_8 if {
	rd := readers
	every l in shard(8) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": l[1] + 0.5}]), false)
	}
}

test_fraction_fails_the_reading_rule_shard_9 if {
	rd := readers
	every l in shard(9) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": l[1] + 0.5}]), false)
	}
}

test_fraction_fails_the_reading_rule_shard_10 if {
	rd := readers
	every l in shard(10) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": l[1] + 0.5}]), false)
	}
}

test_fraction_fails_the_reading_rule_shard_11 if {
	rd := readers
	every l in shard(11) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": l[1] + 0.5}]), false)
	}
}

test_fraction_fails_the_reading_rule_shard_12 if {
	rd := readers
	every l in shard(12) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": l[1] + 0.5}]), false)
	}
}

test_fraction_fails_the_reading_rule_shard_13 if {
	rd := readers
	every l in shard(13) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": l[1] + 0.5}]), false)
	}
}

test_fraction_fails_the_reading_rule_shard_14 if {
	rd := readers
	every l in shard(14) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": l[1] + 0.5}]), false)
	}
}

test_fraction_fails_the_reading_rule_shard_15 if {
	rd := readers
	every l in shard(15) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": l[1] + 0.5}]), false)
	}
}

test_fraction_fails_the_reading_rule_shard_16 if {
	rd := readers
	every l in shard(16) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": l[1] + 0.5}]), false)
	}
}

test_fraction_fails_the_reading_rule_shard_17 if {
	rd := readers
	every l in shard(17) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": l[1] + 0.5}]), false)
	}
}

test_fraction_fails_the_reading_rule_shard_18 if {
	rd := readers
	every l in shard(18) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": l[1] + 0.5}]), false)
	}
}

test_fraction_fails_the_reading_rule_shard_19 if {
	rd := readers
	every l in shard(19) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": l[1] + 0.5}]), false)
	}
}

test_fraction_fails_the_reading_rule_shard_20 if {
	rd := readers
	every l in shard(20) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": l[1] + 0.5}]), false)
	}
}

test_fraction_fails_the_reading_rule_shard_21 if {
	rd := readers
	every l in shard(21) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": l[1] + 0.5}]), false)
	}
}

test_fraction_fails_the_reading_rule_shard_22 if {
	rd := readers
	every l in shard(22) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": l[1] + 0.5}]), false)
	}
}

test_fraction_fails_the_reading_rule_shard_23 if {
	rd := readers
	every l in shard(23) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": l[1] + 0.5}]), false)
	}
}

test_fraction_fails_the_reading_rule_shard_24 if {
	rd := readers
	every l in shard(24) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": l[1] + 0.5}]), false)
	}
}

test_fraction_fails_the_reading_rule_shard_25 if {
	rd := readers
	every l in shard(25) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": l[1] + 0.5}]), false)
	}
}

test_fraction_fails_the_reading_rule_shard_26 if {
	rd := readers
	every l in shard(26) {
		rejected(l, rd, json.patch(fx, [{"op": "replace", "path": l[0], "value": l[1] + 0.5}]), false)
	}
}
