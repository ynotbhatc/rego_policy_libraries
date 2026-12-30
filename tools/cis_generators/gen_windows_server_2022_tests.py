"""Tests for the generated CIS Windows Server 2022 module, built from the same check rows (imported by
gen_windows_server_2022.py).

For each server role a compliant fixture is synthesised from the rows: every recommendation in scope must pass on
it, and the report must count exactly the recommendations the workbook puts in that role's profiles. Then, per
recommendation, the fixture is changed in that recommendation's facts alone and the recommendation must fail. A
row whose logic accepted anything would pass the first test and fail the second; a row whose logic rejected
everything would fail the first.
"""
from __future__ import annotations

import json

USER_SID = "S-1-5-21-1004336348-1177238915-682003330-1001"
OUTSIDER = "S-1-1-0"  # Everyone: named by no recommendation


def _good(op, value):
    if op == "in":
        return value[-1]
    if op == "range":
        return value[0]
    if op == "nonempty":
        return "configured"
    if op == "has_all":
        return ", ".join(value)
    if op == "ne":
        return "renamed-" + value.lower()
    return value


def _bad(op, value):
    if op == "in":
        return max(value) + 1
    if op in ("eq", "eq_or_absent"):
        return value + 1 if isinstance(value, int) else "BROKEN"
    if op in ("ge", "ge_or_forever"):
        return value - 1
    if op == "le":
        return value + 1
    if op == "le_not0":
        return 0
    if op == "range":
        return value[1] + 1
    if op == "nonempty":
        return ""
    if op == "set":
        return ["BROKEN"]
    if op == "has_all":
        return value[0]
    if op == "ne":
        return value
    raise ValueError(op)


def _as_collected(v, vtype):
    """The value as the collector sends it: a number held in a REG_SZ (vtype "sz") arrives as a string."""
    if vtype == "sz" and isinstance(v, int) and not isinstance(v, bool):
        return str(v)
    return v


def _facts(c, good):
    """The facts one check reads, as a partial input document."""
    k = c["kind"]

    def pick(op, value):
        return _as_collected((_good if good else _bad)(op, value), c.get("vtype"))

    if k == "reg":
        return {"registry": {c["path"]: {c["name"]: pick(c["op"], c["value"])}}}
    if k == "reg_all":
        out = {}
        for n, item in enumerate(c["items"]):
            path, name, op, value = item[:4]
            v = _good(op, value) if (good or n > 0) else _bad(op, value)
            out.setdefault(path, {})[name] = _as_collected(v, item[4] if len(item) > 4 else None)
        return {"registry": out}
    if k == "reg_absent":
        # the key was looked up and does not hold the value
        return {"registry": {c["path"]: {} if good else {c["name"]: 1}}}
    if k == "ureg":
        return {"registry_users": {USER_SID: {c["path"]: {c["name"]: pick(c["op"], c["value"])}}}}
    if k == "secedit":
        return {"secedit": {"system_access": {c["key"]: pick(c["op"], c["value"])}}}
    if k == "rights":
        if good:
            held = list(c["sids"])
        else:
            held = {"none": [OUTSIDER], "only": list(c["sids"]) + [OUTSIDER], "include": []}[c["mode"]]
        return {"secedit": {"privilege_rights": {c["privilege"]: held}}}
    if k == "auditpol":
        return {"audit_policy": {c["guid"]: 3 if good else 0}}
    raise ValueError(k)


def _merge(dst, src, where, owner, owners):
    for key, val in src.items():
        path = where + (key,)
        if isinstance(val, dict):
            node = dst.setdefault(key, {})
            if not isinstance(node, dict):
                raise SystemExit(f"fixture conflict at {path}")
            _merge(node, val, path, owner, owners)
        else:
            if key in dst and dst[key] != val:
                raise SystemExit(f"fixture conflict at {'/'.join(path)}: {owners[path]} and {owner} need different values")
            dst[key] = val
            owners[path] = owner


def _applies(profiles, role):
    return any(p.endswith("_" + role) for p in profiles)


def _fixture(role, checks, recs, manual):
    fx = {"cis_profile": {"role": {"MS": "member_server", "DC": "domain_controller"}[role], "level": 2,
                          "next_generation": True},
          "registry": {}, "registry_users": {USER_SID: {}}, "audit_policy": {},
          "secedit": {"system_access": {}, "privilege_rights": {}}}
    owners = {}
    for rid, c in checks.items():
        if c["kind"] == "manual" or not _applies(recs[rid]["profiles"], role):
            continue
        _merge(fx, _facts(c, True), (), rid, owners)
    fx["attestations"] = [{"control_id": rid, "attested_by": "test", "attested_on": "2026-10-15",
                           "evidence_ref": "test"} for rid in sorted(manual) if _applies(recs[rid]["profiles"], role)]
    return fx


def tests(pkg, sections, recs, checks, manual):
    """{file name: content}: one test package per module, so each module is recorded as tested."""
    order = sorted(recs, key=lambda i: [int(p) for p in i.split(".")])
    fixtures = {role: _fixture(role, checks, recs, manual) for role in ("MS", "DC")}
    expected = {role: sum(1 for rid in recs if _applies(recs[rid]["profiles"], role)) for role in ("MS", "DC")}
    head = "# Generated by tools/cis_generators/gen_windows_server_2022.py -- do not edit.\n"
    fx = f"data.{pkg}.fixtures_test"
    files = {}

    body = [head + f"package {pkg}.fixtures_test\n\nimport rego.v1\n",
            "# A compliant host per role, synthesised from the check rows: every recommendation in scope passes.\n"]
    for role in ("MS", "DC"):
        body.append(f"fixture_{role.lower()} := {json.dumps(fixtures[role], indent=1, sort_keys=True)}\n")
    files["test_fixtures.rego"] = "\n".join(body)

    for sec_no, sec in sections.items():
        body = [head + f"package {pkg}.{sec}_test\n\nimport rego.v1\n"]
        for rid in order:
            c = checks[rid]
            if c["kind"] == "manual" or recs[rid]["section"] != sec_no:
                continue
            role = "MS" if _applies(recs[rid]["profiles"], "MS") else "DC"
            # object.union merges objects recursively and replaces arrays: only this recommendation's facts change.
            # lib.results is looked up by id, so only this row is evaluated.
            body.append(f"""test_{rid.replace(".", "_")}_fails_when_its_facts_do_not_comply if {{
	data.{pkg}.lib.results["{rid}"] == "fail" with input as object.union({fx}.fixture_{role.lower()}, {json.dumps(_facts(c, False))})
}}
""")
        files[f"test_{sec}.rego"] = "\n".join(body)

    ms_only = next(rid for rid in order if checks[rid]["kind"] != "manual" and recs[rid]["profiles"] == ["L1_MS"])
    l2_only = next(rid for rid in order if checks[rid]["kind"] != "manual"
                   and all(p.startswith("L2") for p in recs[rid]["profiles"]))
    ng_only = next(rid for rid in order if all(p.startswith("NG") for p in recs[rid]["profiles"]))
    sec = lambda rid: sections[rid.split(".")[0]]  # noqa: E731
    body = [head + f"package {pkg}.main_test\n\nimport rego.v1\n"]
    for role in ("MS", "DC"):
        body.append(f"""test_{role.lower()}_compliant_fixture_passes_every_recommendation if {{
	r := data.{pkg}.main.compliance_report with input as {fx}.fixture_{role.lower()}
	r.total_controls == {expected[role]}
	r.failed_controls == 0
	r.passed_controls == {expected[role]}
	r.compliant == true
	r.assessment_coverage_percentage == 100
	count(r.violations) == 0
}}
""")
    body.append(f"""test_empty_input_fails_closed if {{
	r := data.{pkg}.main.compliance_report with input as {{}}
	r.compliant == false
	r.passed_controls == 0
	r.failed_controls == r.total_controls
	r.total_controls > 0
	some v in r.violations
	startswith(v, "FAIL-CLOSED")
}}

test_no_input_document_fails_closed if {{
	r := data.{pkg}.main.compliance_report
	r.compliant == false
	r.passed_controls == 0
}}

test_coverage_accounting_partitions_the_benchmark if {{
	r := data.{pkg}.main.compliance_report with input as {{}}
	r.coverage_accounting.balanced == true
	r.coverage_accounting.accounted == {len(recs)}
}}

test_role_not_supplied_leaves_role_specific_recommendations_not_assessed if {{
	fx := json.remove({fx}.fixture_ms, ["cis_profile/role"])
	r := data.{pkg}.{sec(ms_only)}.compliance_report with input as fx
	r.results["{ms_only}"] == "not_assessed"
	m := data.{pkg}.main.compliance_report with input as fx
	m.compliant == false
}}

test_level_1_excludes_level_2_recommendations if {{
	fx := json.patch({fx}.fixture_ms, [{{"op": "replace", "path": "/cis_profile/level", "value": 1}}])
	r := data.{pkg}.{sec(l2_only)}.compliance_report with input as fx
	r.results["{l2_only}"] == "not_applicable"
}}

test_next_generation_is_opt_in if {{
	fx := json.patch({fx}.fixture_ms, [{{"op": "replace", "path": "/cis_profile/next_generation", "value": false}}])
	r := data.{pkg}.{sec(ng_only)}.compliance_report with input as fx
	r.results["{ng_only}"] == "not_applicable"
}}

# a selector the profile does not state is not an explicit false: the row stays in scope, not assessed, and the
# report says the selector was not stated (as a missing level is level_defaulted)
test_a_missing_next_generation_selector_is_not_assessed if {{
	fx := json.remove({fx}.fixture_ms, ["cis_profile/next_generation"])
	r := data.{pkg}.{sec(ng_only)}.compliance_report with input as fx
	r.results["{ng_only}"] == "not_assessed"
	m := data.{pkg}.main.compliance_report with input as fx
	m.profile.next_generation_defaulted == true
	m.profile.selectors_not_stated == ["next_generation"]
	m.compliant == false
}}

test_missing_audit_policy_is_reported_not_assessed if {{
	fx := json.remove({fx}.fixture_ms, ["audit_policy"])
	r := data.{pkg}.main.compliance_report with input as fx
	"Advanced Audit Policy Configuration" in r.sections_not_assessed
	r.missing_inputs["Advanced Audit Policy Configuration"] == ["audit_policy"]
	r.compliant == false
}}
""")
    files["test_main.rego"] = "\n".join(body)

    automated = sum(1 for c in checks.values() if c["kind"] != "manual")
    files["test_complete.rego"] = head + f"""package {pkg}_test

import rego.v1

test_every_automated_recommendation_has_a_row if {{
	count(data.{pkg}.evaluated_control_ids) == {automated}
}}

test_member_server_scope_matches_the_workbook if {{
	count(data.{pkg}.applicable_ids) == {expected["MS"]} with input as {fx}.fixture_ms
}}

test_domain_controller_scope_matches_the_workbook if {{
	count(data.{pkg}.applicable_ids) == {expected["DC"]} with input as {fx}.fixture_dc
}}
"""

    files["test_attestation.rego"] = head + f"""package {pkg}.attestation_test

import rego.v1

test_unattested_manual_recommendation_is_a_violation if {{
	fx := json.remove({fx}.fixture_ms, ["attestations"])
	r := data.{pkg}.main.compliance_report with input as fx
	r.compliant == false
	r.unattested_controls == {sum(1 for rid in manual if _applies(recs[rid]["profiles"], "MS"))}
}}

test_incomplete_attestation_is_not_evidence if {{
	fx := json.patch({fx}.fixture_ms, [{{"op": "replace", "path": "/attestations/0/evidence_ref", "value": null}}])
	r := data.{pkg}.attestation.compliance_report with input as fx
	some v in r.violations
	contains(v, "not admissible evidence")
}}

test_complete_attestation_passes if {{
	r := data.{pkg}.attestation.compliance_report with input as {fx}.fixture_ms
	r.compliant == true
}}
"""
    # control_results contract: invariants on empty input, mixed partial input, both compliant fixtures, and
    # every role x level x next_generation selection without facts
    first_reg = next(rid for rid in order if checks[rid]["kind"] == "reg" and _applies(recs[rid]["profiles"], "MS"))
    mixed = [("mixed_partial_input", f'object.union(json.remove({fx}.fixture_ms, ["audit_policy", "attestations"]), '
                                     f'{json.dumps(_facts(checks[first_reg], False))})'),
             ("role_not_supplied", f'json.remove({fx}.fixture_ms, ["cis_profile/role"])')]
    compliant = [("fixture_ms", f"{fx}.fixture_ms"), ("fixture_dc", f"{fx}.fixture_dc")]
    roles = {"MS": "member_server", "DC": "domain_controller"}
    scopes = []
    for role in ("MS", "DC"):
        for lv in (1, 2):
            for ng in (False, True):
                tiers = {"L1"} | ({"L2"} if lv == 2 else set()) | ({"NG"} if ng else set())
                n = sum(1 for rid in recs if any(p.split("_")[0] in tiers and p.split("_")[1] == role
                                                 for p in recs[rid]["profiles"]))
                prof = {"role": roles[role], "level": lv, "next_generation": ng}
                scopes.append((f"{role.lower()}_level{lv}{'_ng' if ng else ''}",
                               json.dumps({"cis_profile": prof}), n))
    files["test_control_results.rego"] = control_results_tests(pkg, recs, head, mixed, compliant, scopes)
    return files


def regression_tests(pkg, fx, recs, checks, deny_ids, not0_ids, head):
    """test_regressions.rego: pins the deny rights stated as an exact list (denying fewer principals fails,
    denying more passes) and the "or fewer" bounds that 0 does not meet. `fx` is the fixtures package path."""
    def role(rid):
        return "ms" if _applies(recs[rid]["profiles"], "MS") else "dc"

    out = [head + f"package {pkg}.regressions_test\n\nimport rego.v1\n"]
    for rid in sorted(deny_ids, key=lambda i: [int(p) for p in i.split(".")]):
        c = checks[rid]
        if c["kind"] != "rights" or c["mode"] != "include" or not c["privilege"].startswith("SeDeny") or len(c["sids"]) < 2:
            raise SystemExit(f"{rid}: expected a deny right of two or more principals evaluated as 'to include'")
        if OUTSIDER in c["sids"]:
            raise SystemExit(f"{rid}: the superset case needs a principal the recommendation does not name")
        cases = [("fail", []), ("fail", c["sids"][:1]), ("pass", list(c["sids"])), ("pass", list(c["sids"]) + [OUTSIDER])]
        lines = [f'\tdata.{pkg}.lib.results["{rid}"] == "{want}" with input as object.union({fx}.fixture_{role(rid)}, '
                 f'{json.dumps({"secedit": {"privilege_rights": {c["privilege"]: held}}})})' for want, held in cases]
        out.append(f"""
# {rid} is a deny right stated as an exact list: denying no one or fewer principals fails, every named principal
# passes, and denying more passes.
test_{rid.replace(".", "_")}_deny_right_needs_every_named_principal if {{
""" + "\n".join(lines) + "\n}\n")
    for rid in sorted(not0_ids, key=lambda i: [int(p) for p in i.split(".")]):
        c = checks[rid]
        if c["kind"] != "reg" or c["op"] != "le_not0" or not isinstance(c["value"], int) or c["value"] < 2:
            raise SystemExit(f"{rid}: expected a single registry value with an 'or fewer, but not 0' bound")
        cases = [("fail", 0), ("pass", 1), ("pass", c["value"]), ("fail", c["value"] + 1)]
        lines = [f'\tdata.{pkg}.lib.results["{rid}"] == "{want}" with input as object.union({fx}.fixture_{role(rid)}, '
                 f'{json.dumps({"registry": {c["path"]: {c["name"]: v}}})})' for want, v in cases]
        out.append(f"""
# {rid} is an upper bound that 0 does not meet: 0 is not a configured value for {c["name"]}.
test_{rid.replace(".", "_")}_zero_is_not_within_the_bound if {{
""" + "\n".join(lines) + "\n}\n")
    return "".join(out)


# ---------------------------------------------------------------------------------------------------------------
# control_results contract tests (shared by every Windows generator)
# ---------------------------------------------------------------------------------------------------------------

def natural(ids):
    return sorted(ids, key=lambda i: [int(p) for p in i.split(".")])


def control_results_tests(pkg, recs, head, mixed, compliant, scopes):
    """The invariants of compliance_report.control_results, one test each, for the module `pkg`.

    mixed: [(label, rego input expression)] evaluated for invariants 2 and 3 (empty input is always added);
    compliant: [(label, expression)] fully compliant fixtures (invariant 5);
    scopes: [(label, expression, expected in-scope count or None)] profile selections (invariant 2)."""
    m = f"data.{pkg}.main.compliance_report"
    ids = natural(recs)
    out = [head + f"package {pkg}.control_results_test\n\nimport rego.v1\n",
           "# control_results: one result per recommendation; statuses agree with total_controls, failed_controls and",
           "# the violation messages. Message kinds: '-- found:' and '-- evidence missing — <value> not collected",
           "# (counted as failed)' are a fail (the input was collected, the value is wrong or absent); '(NOT ASSESSED,",
           "# counted as failed)' is evidence missing (the input itself was not collected, or the profile cannot place the",
           "# row); the Manual attestation messages are not attested. Section-level NOT ASSESSED and FAIL-CLOSED lines",
           "# cite no id.\n",
           'FAILING := {"fail", "evidence_missing", "not_attested"}\n',
           "_missing(m) if contains(m, \"(NOT ASSESSED, counted as failed)\")\n",
           "_kind(m) := \"evidence_missing\" if _missing(m)\n",
           "_kind(m) := \"fail\" if {\n\tcontains(m, \" -- found: \")\n\tnot _missing(m)\n}\n",
           "_kind(m) := \"fail\" if {\n\tcontains(m, \" not collected (counted as failed)\")\n\tnot contains(m, \" -- found: \")\n\tnot _missing(m)\n}\n",
           "_kind(m) := \"not_attested\" if {\n\tcontains(m, \"(this is not a pass)\")\n\tnot contains(m, \" -- found: \")\n"
           "\tnot _missing(m)\n}\n",
           "# [id, kind] for every violation that cites a recommendation id",
           "cited(vs) := {[id, k] |\n\tsome v in vs\n\tis_string(v)\n"
           "\tms := regex.find_all_string_submatch_n(`^CIS ([0-9]+(?:\\.[0-9]+)*): `, v, 1)\n"
           "\tcount(ms) == 1\n\tid := ms[0][1]\n\tk := _kind(v)\n}\n",
           "failing(rs) := {[r.id, r.status] | some r in rs; r.status in FAILING}\n",
           f"test_control_results_are_exactly_the_benchmark_ids_in_order if {{\n\tr := {m} with input as {{}}\n"
           f"\t[c.id | some c in r.control_results] == {json.dumps(ids)}\n}}\n",
           f"test_control_results_fields_and_statuses if {{\n\tr := {m} with input as {{}}\n"
           "\tevery c in r.control_results {\n"
           '\t\tc.status in {"pass", "fail", "evidence_missing", "not_attested", "not_applicable"}\n'
           '\t\tc.basis in {"evidence", "attestation"}\n'
           '\n\t\t# in_scope is true exactly when the status is not "not_applicable"; a set, so no formatter can regroup it (#451)\n'
           '\t\t{c.in_scope, c.status == "not_applicable"} == {true, false}\n'
           "\t\tis_array(c.profile)\n\t\tcount(c.profile) > 0\n"
           '\t\tevery k in object.keys(c) { k in {"id", "status", "basis", "in_scope", "profile", "evidence", "findings"} }\n'
           "\t}\n}\n"]
    cases = [("empty_input", "{}")] + list(mixed) + list(compliant)
    for label, expr in cases:
        out.append(f"""test_control_results_agree_with_totals_{label} if {{
	r := {m} with input as {expr}
	count([c | some c in r.control_results; c.in_scope]) == r.total_controls
	count([c | some c in r.control_results; c.status in FAILING]) == r.failed_controls
	count([c | some c in r.control_results; c.status == "pass"]) == r.passed_controls
	sum([n | some n in r.control_result_counts]) == {len(ids)}
	every s, n in r.control_result_counts {{ n == count([c | some c in r.control_results; c.status == s]) }}
}}

test_control_results_agree_with_violations_{label} if {{
	r := {m} with input as {expr}
	cited(r.violations) == failing(r.control_results)
}}

test_control_results_evidence_known_{label} if {{
	r := {m} with input as {expr}
	every c in r.control_results {{ count(object.get(c, "evidence", [])) > 0 }}
}}
""")
    out.append(f"""test_control_results_empty_input_nothing_passes if {{
	r := {m} with input as {{}}
	every c in r.control_results {{ c.status in {{"evidence_missing", "not_attested", "not_applicable"}} }}
	r.control_result_counts.pass == 0
}}
""")
    for label, expr in compliant:
        out.append(f"""test_control_results_compliant_{label}_only_pass_or_not_applicable if {{
	r := {m} with input as {expr}
	every c in r.control_results {{ c.status in {{"pass", "not_applicable"}} }}
	r.control_result_counts.pass == r.total_controls
}}
""")
    for label, expr, n in scopes:
        want = f"\tr.total_controls == {n}\n" if n is not None else ""
        out.append(f"""test_control_results_scope_{label} if {{
	r := {m} with input as {expr}
{want}	count([c | some c in r.control_results; c.in_scope]) == r.total_controls
	count([c | some c in r.control_results; c.status in FAILING]) == r.failed_controls
}}
""")
    return "\n".join(out)
