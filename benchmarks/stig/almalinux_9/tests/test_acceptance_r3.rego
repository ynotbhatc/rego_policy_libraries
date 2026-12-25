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

package stig.almalinux_9.acceptance_r3

import rego.v1

fx := data.stig.almalinux_9.green_test.green_fixture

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
	some f in data.stig.almalinux_9[s].findings with input as inp
	f.status == "Open"
}

# The sweeps run in `shards` (18) slices of num_leaves (leaf index modulo `shards`), so that no test runs long enough
# to meet the suite's per-test timeout on the oldest supported OPA. Every leaf is in exactly one slice; the
# slices are checked to cover num_leaves in test_the_shards_cover_every_numeric_fact.
shards := 18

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
#   opa eval -d benchmarks/stig/almalinux_9 -f json --package stig.almalinux_9.acceptance_r3 'readers_of(num_leaves)'
readers := {
	"/auditd_config/freq": {["audit_logging", "ALMA-09-054690"]},
	"/auditd_config/num_logs": {["audit_logging", "ALMA-09-054580"]},
	"/chrony_conf/sources/0/maxpoll": {["services", "ALMA-09-055350"]},
	"/crypto_policy_state/min_rsa_size": {["configuration_management", "ALMA-09-040060"]},
	"/faillock_conf/deny": {["account_auth", "ALMA-09-007500"]},
	"/faillock_conf/fail_interval": {["account_auth", "ALMA-09-007720"]},
	"/faillock_conf/unlock_time": {["account_auth", "ALMA-09-008160"]},
	"/interactive_users/0/home_gid": {["file_permissions", "ALMA-09-014760"]},
	"/interactive_users/0/primary_gid": {["file_permissions", "ALMA-09-014760"]},
	"/limits_maxlogins/0/value": {["account_auth", "ALMA-09-001010"]},
	"/login_defs/FAIL_DELAY": {["account_auth", "ALMA-09-015640"]},
	"/password_policy/inactive_days": {["account_auth", "ALMA-09-035660"]},
	"/password_policy/maxclassrepeat": {["account_auth", "ALMA-09-036980"]},
	"/password_policy/maxdays": {["account_auth", "ALMA-09-038080"]},
	"/password_policy/maxrepeat": {["account_auth", "ALMA-09-036870"]},
	"/password_policy/minclass": {["account_auth", "ALMA-09-036760"]},
	"/password_policy/mindays": {["account_auth", "ALMA-09-038300"]},
	"/profile_tmout/0/value": {["account_auth", "ALMA-09-001890"]},
}

# `rd` is `readers` (or `readers_of` the shard). The mutated input fails every reader rule; `named` additionally requires a finding of a reader rule to name
# the fact (evidence rule: the finding names the field that is the problem)
rejected(l, rd, inp, named) if {
	count(rd[l[0]]) >= 1
	fs := [f |
		some s in {r[0] | some r in rd[l[0]]}
		some f in data.stig.almalinux_9[s].findings with input as inp
		f.status == "Open"
	]
	every r in rd[l[0]] {
		not data.stig.almalinux_9[r[0]].compliant with input as inp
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
	r := data.stig.almalinux_9.main.compliance_report with input as fx

	# every implemented rule passes; compliant stays false while 393 of the 439 rules are implemented (decision 1)
	r.compliant == false
	r.failed_controls == 0
	count(r.open_findings) == 0
}

# The shards partition num_leaves: each leaf is in exactly one, and together they are all of it.
test_the_shards_cover_every_numeric_fact if {
	count(num_leaves) >= 11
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
