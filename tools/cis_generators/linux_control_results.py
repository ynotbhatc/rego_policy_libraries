"""Per-control results for the Linux generators whose section rules are e_<id> / p_<id> (/ x_<id>).

Shared by gen_ubuntu_26_04.py (and through it gen_ubuntu_24_04.py, gen_ubuntu_22_04.py, gen_debian_12.py and
gen_debian_13.py), gen_suse_16.py and gen_amazon_linux_2023.py. It is the contract gen_rhel_9.py emits for RHEL 9,
Rocky Linux 9, RHEL 8 and Rocky Linux 8 (that generator keeps its own copy and is not changed):

  * each section package gets s_<id>, the recommendation's status read from the predicates its violation rules
    read, and a control_status map;
  * the roll-up gets CONTROL_INDEX (id, basis, the workbook profile names, the input paths the logic entry reads;
    no benchmark text), control_results and control_result_counts;
  * the main bridge reports control_results and control_result_counts;
  * a generated test file holds the list to its invariants.

Status, from the section's own rules:

  evidence_missing  not e_<id>            (the "<id>: evidence missing" message)
  fail              count(x_<id>) > 0     (the "<id>: evidence invalid" messages; only where x_<id> exists)
  pass              p_<id>
  fail              otherwise             (the "<id>: not met" message)
  Manual: pass when p_<id> (attested), else not_attested (the "manual review not attested" message).

The roll-up turns a recommendation outside the selected profile into not_applicable.
"""
import json


def idkey(rid):
    return rid.replace(".", "_")


def status_rule(rid, spec, has_x, extra_fail=None):
    """s_<id>. extra_fail: a Rego set whose members are findings that cite the id in place of the plain one."""
    k = idkey(rid)
    if spec.manual:
        return [f's_{k} := "pass" if {{', f"\tp_{k}", '} else := "not_attested"', ""]
    out = [f's_{k} := "evidence_missing" if {{', f"\tnot e_{k}"]
    if has_x:
        out += ['} else := "fail" if {', f"\tcount(x_{k}) > 0"]
    if extra_fail:
        out += ['} else := "fail" if {', f"\tcount({extra_fail}) > 0"]
    out += ['} else := "pass" if {', f"\tp_{k}", '} else := "fail"', ""]
    return out


def status_block(ids, specs, lines, extra_fail=None):
    """The status rules of one section package. lines: the package's emitted lines, scanned for x_<id> rules.
    extra_fail: {rid: rego set expression} for findings a helper reports in place of the plain one."""
    text = "\n".join(lines)
    out = ["# Per-recommendation status for the roll-up's control_results, read from the same predicates as the",
           "# violation rules: evidence_missing when not e_<id>, fail when an x_<id> finding (evidence invalid) stands,",
           "# pass when p_<id>, fail otherwise (the not-met message); a Manual recommendation is pass when attested,",
           "# not_attested otherwise. Profile scope is applied in the roll-up.", ""]
    for rid in ids:
        k = idkey(rid)
        out += status_rule(rid, specs[rid], f"\nx_{k} contains " in text, (extra_fail or {}).get(rid))
    out += ["control_status := {"] + [f'\t"{rid}": s_{idkey(rid)},' for rid in ids] + ["}", ""]
    return out


def evidence_paths(rid, spec):
    """The input paths the recommendation's decision reads (the logic entry's reads), dotted."""
    paths = sorted({".".join(str(x) for x in p) for p in spec.reads})
    if not paths:
        raise SystemExit(f"{rid}: the logic entry names no input path it reads")
    return paths


def control_index(recs, specs, sort_key):
    rows = [{"id": rid, "basis": "attestation" if specs[rid].manual else "evidence",
             "profile": recs[rid]["profiles"], "evidence": evidence_paths(rid, specs[rid])}
            for rid in sorted(recs, key=sort_key)]
    return "CONTROL_INDEX := [\n" + ",\n".join("\t" + json.dumps(r, sort_keys=True, ensure_ascii=False)
                                               for r in rows) + ",\n]\n"


ROLLUP_BLOCK = """
# =============================================================================
# PER-CONTROL RESULTS: one object per recommendation, natural id order
# =============================================================================
#
# control_results[i] = {{id, status, basis, in_scope, profile, evidence, findings}}. CONTROL_INDEX is the static half
# (written by the generator from the workbook's profiles and each logic entry's input paths; no benchmark text);
# the status is each section's control_status, or not_applicable outside the selected profile. It is read from
# the predicates the violation rules use, so it agrees with failed_controls and the violations by construction.

CONTROL_STATUSES := ["pass", "fail", "evidence_missing", "not_attested", "not_applicable"]

control_status := object.union_n([
{statuses}
])

{index}
_control_result_status(e) := "not_applicable" if not e.id in applicable_ids

_control_result_status(e) := s if {{
	e.id in applicable_ids
	s := control_status[e.id]
}}

# findings: the violation messages whose "<id>: " prefix cites the recommendation (the same split failing_ids
# uses), grouped once per message; object.get reads the grouped rule whole (a keyed lookup would re-evaluate it
# per id). Empty for a pass and for a recommendation outside the profile.
_findings_by_id[id] contains v if {{
	some v in all_violations
	id := split(v, ":")[0]
}}

_row_findings(s, _) := [] if s == "not_applicable"

_row_findings(s, id) := sort(object.get(_findings_by_id, id, set())) if s != "not_applicable"

control_results := [r |
	some e in CONTROL_INDEX
	s := _control_result_status(e)
	r := object.union(e, {{"status": s, "in_scope": s != "not_applicable", "findings": _row_findings(s, e.id)}})
]

_control_result_statuses := [r.status | some r in control_results]

control_result_counts := {{s: n |
	some s in CONTROL_STATUSES
	n := count([x | some x in _control_result_statuses; x == s])
}}
"""


def rollup_block(section_names, recs, specs, sort_key):
    statuses = ",\n".join(f"\t{n}.control_status" for n in section_names)
    return ROLLUP_BLOCK.format(statuses=statuses, index=control_index(recs, specs, sort_key))


# Defaulted helpers of the main bridge (an undefined field would collapse the report object to {}).
MAIN_HELPERS = """default _control_results := []

_control_results := bench.control_results

default _control_result_counts := {}

_control_result_counts := bench.control_result_counts

"""

MAIN_FIELDS = """\t"control_results": _control_results,
\t"control_result_counts": _control_result_counts,
"""

REPORT_KEYS = ["control_results", "control_result_counts"]


def emit_tests(pkg, gen, recs, specs, sort_key, profile_totals, fixture, mixed, extra_tests=""):
    """tests/test_<pkg>_control_results.rego.

    profile_totals: {profile name: recommendations in scope}; fixture: Rego reference to a compliant input at
    Level 2 - Server; mixed: (Rego input expression, profile it selects, {status: True} it must produce)."""
    ids = sorted(recs, key=sort_key)
    total = len(ids)
    rep = f"data.{pkg}.main.compliance_report"
    head = f'''package {pkg}.control_results_test

import rego.v1

# Generated by {gen}: the control_results contract of {pkg}.main.compliance_report
# (tools/cis_generators/linux_control_results.py). The compliant host is the all-pass fixture of this directory.

FAILING := {{"fail", "evidence_missing", "not_attested"}}

_kind(v) := "evidence_missing" if contains(v, ": evidence missing — ")

_kind(v) := "not_attested" if contains(v, ": manual review not attested")

_kind(v) := "fail" if {{
	not contains(v, ": evidence missing — ")
	not contains(v, ": manual review not attested")
}}

# [id, kind] of every violation that cites a recommendation id (not met and evidence invalid are both "fail")
cited(vs) := {{[id, k] |
	some v in vs
	is_string(v)
	ms := regex.find_all_string_submatch_n(`^([0-9]+(?:\\.[0-9]+)*): `, v, 1)
	count(ms) == 1
	id := ms[0][1]
	k := _kind(v)
}}

failing(rs) := {{[r.id, r.status] | some r in rs; r.status in FAILING}}

# the invariants every report holds (with a recognised profile, so no finding stands that cites no recommendation)
consistent(r) if {{
	count([c | some c in r.control_results; c.in_scope]) == r.total_controls
	count([c | some c in r.control_results; c.status in FAILING]) == r.failed_controls
	count([c | some c in r.control_results; c.status == "pass"]) == r.passed_controls
	sum([x | some x in r.control_result_counts]) == {total}
	cited(r.violations) == failing(r.control_results)
	_finding_pairs(r) == _cited_pairs(r)
}}

# every row's findings are exactly the violations whose "<id>: " prefix cites it (in-scope rows only)
_finding_pairs(r) := {{[c.id, v] | some c in r.control_results; some v in c.findings}}

_cited_pairs(r) := {{[id, v] |
	in_scope := {{c.id | some c in r.control_results; c.in_scope}}
	some v in r.violations
	id := split(v, ":")[0]
	id in in_scope
}}

test_control_results_are_exactly_the_benchmark_ids_in_order if {{
	r := {rep} with input as {{}}
	[c.id | some c in r.control_results] == {json.dumps(ids)}
	count({{c.id | some c in r.control_results}}) == {total}
}}

test_control_results_fields_and_statuses if {{
	r := {rep} with input as {{"profile": "level1_workstation"}}
	every c in r.control_results {{
		c.status in {{"pass", "fail", "evidence_missing", "not_attested", "not_applicable"}}
		c.basis in {{"evidence", "attestation"}}

		# in_scope is true exactly when the status is not "not_applicable"
		{{c.in_scope, c.status == "not_applicable"}} == {{true, false}}
		is_array(c.profile)
		count(c.profile) > 0
		every k in object.keys(c) {{ k in {{"id", "status", "basis", "in_scope", "profile", "evidence", "findings"}} }}
		count(c.evidence) > 0
	}}
	every s in {{"pass", "fail", "evidence_missing", "not_attested", "not_applicable"}} {{ s in object.keys(r.control_result_counts) }}
}}

# no facts at all: every recommendation is in scope and failing, none passes
test_control_results_empty_input_fails_closed if {{
	r := {rep} with input as {{}}
	r.total_controls == {total}
	r.failed_controls == {total}
	count([c | some c in r.control_results; c.in_scope]) == r.total_controls
	count([c | some c in r.control_results; c.status in FAILING]) == r.failed_controls
	r.control_result_counts.pass == 0
	r.control_result_counts.fail == 0
	every c in r.control_results {{ c.status in {{"evidence_missing", "not_attested"}} }}
	cited(r.violations) == failing(r.control_results)
}}
'''
    out = [head]
    for p, n in profile_totals.items():
        out.append(f'''
test_control_results_{p}_no_facts if {{
	r := {rep} with input as {{"profile": "{p}"}}
	r.total_controls == {n}
	consistent(r)
	r.control_result_counts.not_applicable == {total - n}
	every c in r.control_results {{ c.status in {{"evidence_missing", "not_attested", "not_applicable"}} }}
}}
''')
    mixed_input, mixed_profile, _ = mixed
    out.append(f'''
test_control_results_compliant_fixture_every_recommendation_passes if {{
	r := {rep} with input as {fixture}
	r.compliant == true
	r.total_controls == {total}
	consistent(r)
	r.control_result_counts.pass == {total}
	count(r.violations) == 0
}}

# the compliant host with its profile lost: every recommendation still passes, and the PROFILE NOT SELECTED finding
# is counted as one failed control beside them (total_controls is {total} + 1); it cites no recommendation, so no
# row carries it
test_control_results_compliant_fixture_without_profile_standing_finding if {{
	r := {rep} with input as json.remove({fixture}, ["/profile"])
	r.compliant == false
	r.total_controls == {total + 1}
	r.failed_controls == 1
	r.control_result_counts.pass == {total}
	count([c | some c in r.control_results; c.status in FAILING]) == 0
	cited(r.violations) == set()
}}

test_control_results_mixed_input_every_status if {{
	r := {rep} with input as {mixed_input}
	r.profile == "{mixed_profile}"
	consistent(r)
	r.control_result_counts.pass > 0
	r.control_result_counts.fail > 0
	r.control_result_counts.evidence_missing > 0
	r.control_result_counts.not_attested > 0
	r.control_result_counts.not_applicable > 0
}}
''')
    if extra_tests:
        out.append(extra_tests)
    return "".join(out).rstrip("\n") + "\n"


def profile_totals(recs, profiles, level):
    """{profile name: count in scope}; profiles: {name: (kind, level)} as the generators declare them."""
    return {p: sum(1 for r in recs.values() if (level(r["profiles"], kind) or 99) <= lv)
            for p, (kind, lv) in profiles.items()}
