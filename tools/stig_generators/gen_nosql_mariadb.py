#!/usr/bin/env python3
"""MongoDB Enterprise Advanced 7.x and MariaDB Enterprise 10.x STIG modules: every rule in each catalog.

    PATH=<dir with opa>:$PATH python3 tools/stig_generators/gen_nosql_mariadb.py [mongodb_enterprise_7] [mariadb_enterprise_10]

Each rule was written against its own full check text in the catalog (catalogs/<catalog key>.json). MariaDB
is NOT the MySQL 8 STIG: its audit rules read the MariaDB Enterprise Audit plugin (Server_audit_active and
the per-rule event class in mysql.server_audit_filters), password complexity reads simple_password_check,
FIPS reads the OS and the SSL library, and nothing is carried over from gen_oracle_db.py by title.

Shape (from gen_k8s.py, whose spec machinery is imported): every rule lists the evidence paths it needs; an
absent path makes it Open with "<STIG-ID>: evidence missing — <path> not collected". DISA checks that are
documentation, interview or procedure reviews are named attestations (input.attest.<key>, Open until
true). A check's Not Applicable clause is a named attestation too and reports Not_Applicable without
needing the machine evidence. Two-way catalog gate: a catalog rule with no entry, or an entry with no
catalog rule, aborts generation. Generated tests: pass, fail and evidence-missing (and N/A) per rule, the
empty-input and green-fixture tests, and differential probes for the traps in the check text.
"""
import json, os, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_k8s import R, allof, deep_merge, rego_lines, rego_ident, esc, MAIN_TMPL, key_main, key_main_tests
from evidence_guard import guard as guard_evidence  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.join(HERE, "..", "..", "benchmarks", "stig")
CATS = os.path.join(HERE, "catalogs")
SEV = {"high": "CAT I", "medium": "CAT II", "low": "CAT III"}


# ── spec helpers (R dicts from gen_k8s; "na" = attestation key of the check's Not Applicable clause) ──
def nest(dotted, val):
    d = val
    for p in reversed(dotted.split(".")):
        d = {p: d}
    return d


def attest(key, what):
    return R([[f"input.attest.{key} == true"]], [], {"attest": {key: True}}, {"attest": {key: False}},
             f"input.attest.{key} must be true ({what})", "attestation")


def fact(lines, ev, green, bad, expect):
    return R([lines], [tuple(e.split(".")) for e in ev], green, bad, expect)


def na(spec, key, what):
    spec = dict(spec)
    spec["na"] = (key, what)
    return spec


def anyalt(*specs, bad, expect):
    """OR of specs. Every alternative is gated on the union of evidence (each spec's own evidence is
    collected by the same collector run); the green fixture is the first alternative's."""
    ev = []
    for s in specs:
        ev += [e for e in s["ev"] if e not in ev]
    kinds = {s["kind"] for s in specs}
    return {"alts": [a for s in specs for a in s["alts"]], "ev": ev, "green": json.loads(json.dumps(specs[0]["green"])),
            "bad": bad, "expect": expect, "kind": "machine+attestation" if len(kinds) > 1 else kinds.pop()}


def ran(spec, root, name):              # a list counts (empty or not) only if the collector reports the query ran
    spec = dict(spec)
    spec["alts"] = [a + [f'input.{root}.collection_status["{name}"] == "ok"'] for a in spec["alts"]]
    spec["ev"] = spec["ev"] + [(root, "collection_status", name)]
    spec["green"] = deep_merge(json.loads(json.dumps(spec["green"])), {root: {"collection_status": {name: "ok"}}})
    return spec


COMMON_HELPERS = r'''
# ── shared helpers ─────────────────────────────────────────────────────────────────────────────
# evidence present: the value exists at the path (an explicit null counts as not collected)
_collected(path) if {
	v := object.get(input, path, null)
	v != null
	_entries_filled(v)
	_not_hollow(v)
}

# a non-empty object holds at least one value that is not null
_not_hollow(v) if not is_object(v)

_not_hollow(v) if count(v) == 0

_not_hollow(v) if {
	is_object(v)
	walk(v, [_, x])
	not is_object(x)
	not is_array(x)
	x != null
}

# a list holds no entry without a value: an entry whose every leaf is null (or that is empty) is a slot that was never filled
_entries_filled(v) if not _has_empty_entry(v)

_has_empty_entry(v) if {
	walk(v, [p, x])
	count(p) > 0
	is_number(p[count(p) - 1])
	not _has_leaf(x)
}

_has_leaf(x) if {
	walk(x, [_, y])
	not is_object(y)
	not is_array(y)
	y != null
}

_nonempty(s) if {
	is_string(s)
	trim_space(s) != ""
}

# a whole number: a JSON number with no fraction, or digits sent as text (SHOW VARIABLES returns text).
# Anything else (null, a boolean, "", "-1", "15 chars") is undefined: to_number(null) is 0 and
# to_number(true) is 1, so raw input never reaches to_number.
_int(v) := v if {
	is_number(v)
	round(v) == v
}

_int(v) := to_number(trim_space(v)) if {
	is_string(v)
	regex.match(`^[0-9]+$`, trim_space(v))
}

_on(v) if {
	is_string(v)
	upper(trim_space(v)) == "ON"
}

# octal mode string ("0600", "600", "2750") no more permissive than mx ("600"): no permission bit outside
# mx in any of user/group/other, and no setuid/setgid/sticky bit. Bitwise, so "0060" is more permissive
# than "600" although 60 < 600. A numeric mode (420) is not read: the collector sends the octal string.
_mode_le(m, mx) if {
	is_string(m)
	regex.match(`^0?[0-7]{3}$`, m)
	d := substring(m, count(m) - 3, 3)
	every i in [0, 1, 2] {
		bits.and(to_number(substring(d, i, 1)), 7 - to_number(substring(mx, i, 1))) == 0
	}
}

# a stat result {path, mode, owner, group} owned as required and no more permissive than mx
_file_ok(f, owners, groups, mx) if {
	is_object(f)
	f.owner in owners
	f.group in groups
	_mode_le(f.mode, mx)
}
'''


def run_opa_fmt(paths):
    subprocess.run(["opa", "fmt", "-w", *paths], check=True)


def emit(key, cfg):
    cat = json.load(open(os.path.join(CATS, f"{cfg['catalog']}.json")))
    by = {r["stig_id"]: r for r in cat["rules"]}
    rules = cfg["rules"]
    missing = [sid for sid in rules if sid not in by]
    if missing:
        raise SystemExit(f"{key}: rule IDs not in current XCCDF: {missing}")
    uncovered = [sid for sid in by if sid not in rules]
    if uncovered:
        raise SystemExit(f"{key}: catalog rules without logic: {uncovered}")
    bench, ver = cat["benchmark"], cat["version"]
    release = f"Release: {cat['release']} Benchmark Date: {cat['release_date']}"
    pkg = cfg["pkg"]
    outdir = os.path.join(REPO, key)
    os.makedirs(os.path.join(outdir, "tests"), exist_ok=True)
    n_att = sum(1 for s in rules.values() if s["kind"] == "attestation")
    n_mix = sum(1 for s in rules.values() if s["kind"] == "machine+attestation")
    n_mac = len(rules) - n_att - n_mix
    n_na = sum(1 for s in rules.values() if s.get("na"))
    cat1 = sum(1 for sid in rules if SEV[by[sid]["severity"]] == "CAT I")
    meta = ["# METADATA", f'# title: "DISA STIG — {esc(bench)}"', "# custom:", "#   class: security",
            f"#   framework: stig_{key}", "#   source: disa", f"#   domains: {cfg['domains']}"]
    lines = meta + [f"package stig.{pkg}.core", "",
                    f"# DISA STIG — {bench}", f"# {ver} | {release}",
                    f"# {len(rules)} rules — every rule in the catalog ({cat1} CAT I): {n_mac} machine-checked,",
                    f"# {n_mix} machine-checked plus an attestation, {n_att} attestation-only (DISA's check is a",
                    f"# documentation, interview or procedure review); {n_na} carry the check's Not Applicable clause",
                    "# as a named attestation (status Not_Applicable where DISA writes NA, Not_a_Finding where it writes",
                    "# \"this is not a finding\"). Generated from DISA's XCCDF by",
                    "# tools/stig_generators/gen_nosql_mariadb.py (2026-12-05); regenerate, don't hand-edit.",
                    "# FAIL-CLOSED: a rule whose evidence is absent is Open with detail",
                    '# "<STIG-ID>: evidence missing — <path> not collected"; attestations are Open until',
                    "# input.attest.<key> is true. Input contract (fact path : collecting module / command):"]
    lines += [f"#   {c}" for c in cfg["contract"]]
    lines += ["", "import rego.v1", COMMON_HELPERS.rstrip(), cfg["helpers"].rstrip(), ""]
    finds, green, tests = [], {}, []
    for sid in sorted(rules):
        spec, r = rules[sid], by[sid]
        ident, sev = rego_ident(sid), SEV[r["severity"]]
        deep_merge(green, spec["green"], sid)
        evs = ", ".join(json.dumps(list(e)) for e in spec["ev"])
        if spec["ev"]:
            miss = f"missing_{ident} := [concat(\".\", p) | some p in [{evs}]; not _collected(p)]"
        else:
            miss = f"missing_{ident} := []"
        lines += [f"# {sid} | {r['vuln_id']} | {sev} | {spec['kind']}", miss, "", f"default {ident} := false", ""]
        for alt in spec["alts"]:
            lines += [ident + " if {", f"\tcount(missing_{ident}) == 0"] + rego_lines(alt) + ["}", ""]
        fail_word = "not attested" if spec["kind"] == "attestation" else "check failed"
        title = esc(" ".join(r["title"].split())[:220])
        if spec.get("na"):
            nk, nwhat = spec["na"]
            # DISA writes some of these clauses as "this is not applicable (NA)" and others as "this is not a
            # finding": report the status the check text names
            na_word = "Not_Applicable" if "not applicable" in r["check"].lower() else "Not_a_Finding"
            lines += [f"default na_{ident} := false", "", f"na_{ident} if input.attest.{nk} == true", ""]
        guard = [f"\tnot na_{ident}"] if spec.get("na") else []
        lines += [f'default detail_{ident} := ""', "",
                  f'detail_{ident} := sprintf("%s: evidence missing — %s not collected", ["{sid}", concat(", ", missing_{ident})]) if {{',
                  f"\tcount(missing_{ident}) > 0"] + guard + ["}", "",
                  f"detail_{ident} := \"{sid}: {fail_word} — {esc(spec['expect'])}\" if {{",
                  f"\tcount(missing_{ident}) == 0", f"\tnot {ident}"] + guard + ["}", "",
                  f'detail_{ident} := "{sid}: Not_a_Finding" if {{', f"\t{ident}"] + guard + ["}", ""]
        if spec.get("na"):
            lines += [f'detail_{ident} := "{sid}: {na_word} — input.attest.{nk} ({esc(nwhat)})" if na_{ident}', ""]
            st = [f'status_{ident} := "{na_word}" if na_{ident}', "",
                  f'status_{ident} := "Not_a_Finding" if {{', f"\tnot na_{ident}", f"\t{ident}", "}", "",
                  f'status_{ident} := "Open" if {{', f"\tnot na_{ident}", f"\tnot {ident}", "}", ""]
        else:
            st = [f'status_{ident} := "Not_a_Finding" if {ident}', "", f'status_{ident} := "Open" if not {ident}', ""]
        lines += [f"finding_{ident} := {{",
                  f'\t"vuln_id": "{r["vuln_id"]}",', f'\t"stig_id": "{sid}",', f'\t"severity": "{sev}",',
                  f'\t"rule_title": "{title}",', f'\t"check_type": "{spec["kind"]}",',
                  f'\t"status": status_{ident},', f'\t"detail": detail_{ident},', "}", ""] + st
        finds.append(f"finding_{ident}")
        F = f"fs := {pkg}.core.findings with input as"
        tests += [f"test_{ident}_pass if {{", f"\t{F} green_fixture", "\tsome f in fs", f'\tf.stig_id == "{sid}"',
                  '\tf.status == "Not_a_Finding"', "}", "",
                  f"test_{ident}_fail if {{", f"\t{F} object.union(green_fixture, {json.dumps(spec['bad'])})",
                  "\tsome f in fs", f'\tf.stig_id == "{sid}"', '\tf.status == "Open"', f'\tcontains(f.detail, "{fail_word}")', "}", ""]
        if spec["ev"]:
            tests += [f"test_{ident}_evidence_missing if {{",
                      f"\t{F} json.remove(green_fixture, [\"{'/'.join(spec['ev'][0])}\"])", "\tsome f in fs",
                      f'\tf.stig_id == "{sid}"', '\tf.status == "Open"', '\tcontains(f.detail, "evidence missing")', "}", ""]
        if spec.get("na"):
            base = f"json.remove(green_fixture, [\"{'/'.join(spec['ev'][0])}\"])" if spec["ev"] else "green_fixture"
            tests += [f"test_{ident}_not_applicable if {{",
                      f"\t{F} object.union({base}, {json.dumps({'attest': {nk: True}})})", "\tsome f in fs",
                      f'\tf.stig_id == "{sid}"', f'\tf.status == "{na_word}"', f'\tcontains(f.detail, "{nk}")', "}", ""]
    lines += ["findings := ["] + [f"\t{f}," for f in finds] + ["]", "", "default compliant := false", "",
              'compliant if count([f | some f in findings; f.status == "Open"]) == 0']
    core = os.path.join(outdir, "core.rego")
    open(core, "w").write("\n".join(lines) + "\n")

    o = meta[:1] + [f'# title: "DISA STIG — {esc(bench)} — Master Aggregator"'] + meta[2:] + [
        f"package stig.{pkg}", "",
        f"# DISA STIG — {bench} — Master Aggregator", f"# {ver} | {release}",
        f"# Coverage: {len(rules)} of {len(cat['rules'])} rules ({cat1} CAT I): {n_mac} machine-checked,",
        f"# {n_mix} machine-checked plus an attestation, {n_att} attestation-only.",
        "# Rule IDs, severities and titles from DISA's XCCDF (tools/stig_generators/gen_nosql_mariadb.py).",
        "", "import rego.v1", "", f"import data.stig.{pkg}.core", "",
        "all_findings := core.findings", "",
        'open_findings := [f | some f in all_findings; f.status == "Open"]', "",
        'cat_i_open := [f | some f in open_findings; f.severity == "CAT I"]', "",
        "default overall_compliant := false", "", "overall_compliant if count(cat_i_open) == 0", "",
        "default fully_compliant := false", "", "fully_compliant if count(open_findings) == 0", "",
        "stig_assessment := {", '\t"metadata": {',
        f'\t\t"stig_title": "{esc(bench)}",', f'\t\t"version": "{ver}",', f'\t\t"release": "{esc(release)}",',
        f'\t\t"platform": "{esc(cfg["platform"])}",',
        '\t\t"assessed_host": object.get(input, ["system_info", "hostname"], "unknown"),', "\t},",
        '\t"summary": {', '\t\t"total_findings": count(all_findings),', '\t\t"open": count(open_findings),',
        '\t\t"not_a_finding": count(all_findings) - count(open_findings),', '\t\t"cat_i_open": count(cat_i_open),',
        '\t\t"overall_compliant": overall_compliant,', '\t\t"fully_compliant": fully_compliant,', "\t},",
        '\t"findings": all_findings,', "}", "",
        "# Uniform library entrypoint contract (consumed by the .main alias's fail-closed gate).",
        "compliance_report := {",
        "\t# every rule's DISA status (Not_a_Finding, Open, Not_Applicable), for rollups such as",
        "\t# crosswalk.correlation; open_findings stay the open findings",
        '\t"rule_results": [{"rule": f.stig_id, "status": f.status} | some f in all_findings],',
        '\t"total_controls": count(all_findings),', '\t"open_findings": open_findings,',
        '\t"passed_controls": count(all_findings) - count(open_findings),', '\t"failed_controls": count(open_findings),',
        '\t"compliant": fully_compliant,', "}"]
    agg = os.path.join(outdir, f"stig_{key}_complete.rego")
    open(agg, "w").write("\n".join(o) + "\n")

    gs = json.dumps(green, indent="\t").replace("\n", "\n\t")
    t = [f"package stig.{pkg}_test", "", "import rego.v1", "", f"import data.stig.{pkg}", "",
         "# Generated by tools/stig_generators/gen_nosql_mariadb.py: pass, fail and (where the rule reads collected",
         "# evidence) evidence-missing tests per rule, Not_Applicable tests for N/A clauses, empty-input and",
         "# green-fixture tests, and differential probes for the traps in DISA's check text.", "",
         f"green_fixture := {gs}", "",
         "test_report_wellformed_on_empty_input if {", f"\treport := {pkg}.stig_assessment with input as {{}}",
         "\tis_object(report)", f"\treport.summary.total_findings == {len(rules)}", "}", "",
         "test_every_finding_open_on_empty_input if {", f"\tfs := {pkg}.core.findings with input as {{}}",
         f"\tcount(fs) == {len(rules)}", '\tcount([f | some f in fs; f.status != "Open"]) == 0', "}", "",
         "test_fully_compliant_on_green_fixture if {", f"\treport := {pkg}.stig_assessment with input as green_fixture",
         f"\treport.summary.total_findings == {len(rules)}", "\treport.summary.fully_compliant == true", "}", "",
         "test_rule_results_cover_every_rule if {", f"\trep := {pkg}.compliance_report with input as green_fixture",
         f"\tcount(rep.rule_results) == {len(rules)}", "}", "",
         "test_main_fail_closed_on_empty_input if {", f"\trep := data.stig.{pkg}.main.compliance_report with input as {{}}",
         "\trep.compliant == false", "\trep.facts_supplied == false", f"\trep.failed_controls == {len(rules)}", "}", "",
         "test_main_compliant_on_green_fixture if {", f"\trep := data.stig.{pkg}.main.compliance_report with input as green_fixture",
         "\trep.compliant == true", "\trep.violation_count == 0", "}", ""] + key_main_tests(key) + [
         "test_main_partial_input_is_not_compliant if {",
         f"\trep := data.stig.{pkg}.main.compliance_report with input as {json.dumps(cfg['partial'])}",
         "\trep.compliant == false", "\trep.facts_supplied == true", "}", ""] + tests
    for n, (sid, patch, want, note) in enumerate(cfg.get("probes", []), 1):
        if sid not in rules:
            raise SystemExit(f"{key}: probe for unknown rule {sid}")
        expr = patch if isinstance(patch, str) else f"object.union(green_fixture, {json.dumps(patch)})"
        t += [f"# {note}", f"test_probe_{n:02d}_{rego_ident(sid)} if {{", f"\tfs := {pkg}.core.findings with input as {expr}",
              "\tsome f in fs", f'\tf.stig_id == "{sid}"', f'\tf.status == "{want}"', "}", ""]
    tst = os.path.join(outdir, "tests", f"test_stig_{key}.rego")
    open(tst, "w").write("\n".join(t).rstrip() + "\n")
    mmeta = "\n".join(meta[:1] + [f'# title: "Wrapper exposing the {cfg["platform"]} STIG compliance report at the package path"'] + meta[2:])
    main = os.path.join(outdir, f"stig_{key}_main.rego")
    open(main, "w").write(MAIN_TMPL.format(name=cfg["platform"], pkg=pkg, meta=mmeta).replace("gen_k8s.py", "gen_nosql_mariadb.py"))
    kmain = os.path.join(outdir, f"stig_{key}_key_main.rego")
    open(kmain, "w").write(key_main(meta, key, pkg, "gen_nosql_mariadb.py"))
    run_opa_fmt([core, agg, tst, main, kmain])
    guard_evidence(outdir)
    print(f"{key}: {len(rules)} of {len(cat['rules'])} rules ({cat1} CAT I): {n_mac} machine, {n_mix} machine+attestation, "
          f"{n_att} attestation-only, {n_na} with an N/A clause; {ver} {cat['release_date']}")


# ══ MongoDB Enterprise Advanced 7.x (MD7X, V1R2) ══════════════════════════════════════════════════
MONGO_CONTRACT = [
    "input.mongodb.config        : /etc/mongod.conf parsed as YAML (ansible.builtin.slurp + from_yaml): security.{authorization,",
    "                              ldap.servers, javascriptEnabled, kmip.*}, net.{maxIncomingConnections, tls.*}, auditLog.*, setParameter.*",
    "input.mongodb.cmdline_opts  : db.adminCommand({getCmdLineOpts: 1}).parsed (community.mongodb.mongodb_shell, or",
    "                              ansible.builtin.command: mongosh --quiet --eval 'EJSON.stringify(...)')",
    "input.mongodb.auth_schema_version : admin.system.version {_id: 'authSchema'}.currentVersion (mongosh --eval), a number",
    "input.mongodb.server_status.encryptionAtRest : db.serverStatus().encryptionAtRest {encryptionEnabled, encryptionCipherMode,",
    "                              encryptionKeyId} (community.mongodb.mongodb_shell / mongosh --eval)",
    "input.mongodb.where_js_rejected : true when db.col.find({$where: 'return true;'}) raised an error (mongosh --eval)",
    "input.mongodb.admin_db_users : admin.system.users documents [{user, db, roles: [{role, db}], authenticationRestrictions:",
    "                              [{clientSource: [], serverAddress: []}]}] (community.mongodb.mongodb_shell)",
    "input.mongodb.approved_admin_client_sources / approved_admin_server_addresses : the organization's management networks",
    "                              (lists); absent means DISA's default, 127.0.0.1 only. custom_admin_roles: extra admin role names",
    "input.mongodb.files.<name>  : ansible.builtin.stat {path, mode (octal string \"0600\"), owner, group} for config,",
    "                              audit_log_dir, tls_certificate_key_file, tls_ca_file, data_dir",
    "input.mongodb.files.data_dir_entries : every file and directory under the data directory, recursive",
    "                              (ansible.builtin.find + stat) [{path, type: file|directory, mode, owner, group}]",
    "input.mongodb.package.installed_via_package_manager : mongodb-enterprise-server is an RPM (ansible.builtin.package_facts)",
    "input.mongodb.collection_status.<query> : \"ok\" when the query ran to completion (admin_db_users, data_dir_entries)",
    "input.os.crypto_fips_enabled : sysctl crypto.fips_enabled (ansible.builtin.command), 1 or true",
    "input.attest.<key>          : organizational attestations (see each rule)",
]

MONGO_HELPERS = r'''
# ── MongoDB helpers ───────────────────────────────────────────────────────────────────────────
# a mongod.conf boolean that must not be true: absent, or the YAML boolean false. "true", "false" as text,
# 1 or null do not pass (the file is parsed as YAML, so a real boolean arrives as one).
_false_or_absent(obj, k) if {
	is_object(obj)
	not k in object.keys(obj)
}

_false_or_absent(obj, k) if {
	is_object(obj)
	obj[k] == false
}

_ldap_servers_set if _nonempty(input.mongodb.config.security.ldap.servers)

_ldap_servers_set if {
	is_array(input.mongodb.config.security.ldap.servers)
	count(input.mongodb.config.security.ldap.servers) > 0
	every s in input.mongodb.config.security.ldap.servers {
		_nonempty(s)
	}
}

_authz_enabled if input.mongodb.config.security.authorization == "enabled"

_js_disabled if input.mongodb.config.security.javascriptEnabled == false

_require_tls if input.mongodb.config.net.tls.mode == "requireTLS"

_redact_on if input.mongodb.cmdline_opts.security.redactClientLogData == true

_audit_dest_ok if {
	is_object(input.mongodb.config.auditLog)
	input.mongodb.config.auditLog.destination in {"file", "syslog"}
}

# FIPS mode in mongod.conf or in the running options (DISA accepts either source)
_mongo_fips if input.mongodb.config.net.tls.FIPSMode == true

_mongo_fips if input.mongodb.cmdline_opts.net.tls.FIPSMode == true

_os_fips if input.os.crypto_fips_enabled in {1, true, "1"}

# ── MD7X-00-003350: administrative users restricted to authorized addresses ──
_admin_roles := {"root", "clusterAdmin", "dbAdminAnyDatabase", "userAdminAnyDatabase", "dbAdmin", "userAdmin", "dbOwner"} | {r |
	some r in object.get(input.mongodb, "custom_admin_roles", [])
	is_string(r)
}

# DISA: "In the absence of approved documentation, assume localhost (127.0.0.1) is the only approved address."
_approved(field) := s if {
	s := input.mongodb[field]
	is_array(s)
	count(s) > 0
} else := ["127.0.0.1"]

_roles_wellformed(u) if {
	is_array(u.roles)
	every r in u.roles {
		is_string(r.role)
	}
}

_is_admin(u) if {
	some r in u.roles
	r.role in _admin_roles
}

# MongoDB treats each authenticationRestrictions document as an alternative: one document without the field
# leaves that side unrestricted, so EVERY document must carry a non-empty, fully approved list.
_restricted_to(u, field, approved) if {
	is_array(u.authenticationRestrictions)
	count(u.authenticationRestrictions) > 0
	every r in u.authenticationRestrictions {
		is_array(r[field])
		count(r[field]) > 0
		every s in r[field] {
			s in approved
		}
	}
}

_server_ok(_) if input.attest.mongodb_interface_isolation_not_required == true

_server_ok(u) if _restricted_to(u, "serverAddress", _approved("approved_admin_server_addresses"))

_admin_user_ok(u) if {
	_roles_wellformed(u)
	not _is_admin(u)
}

_admin_user_ok(u) if {
	_roles_wellformed(u)
	_is_admin(u)
	_restricted_to(u, "clientSource", _approved("approved_admin_client_sources"))
	_server_ok(u)
}

# ── MD7X-00-005500: data directory entries owned by mongod, files <= 600, sub-directories <= 700 ──
_data_entry_ok(e) if {
	e.type == "file"
	_file_ok(e, {"mongod"}, {"mongod"}, "600")
}

_data_entry_ok(e) if {
	e.type == "directory"
	_file_ok(e, {"mongod"}, {"mongod"}, "700")
}
'''

M = "mongodb.config"
G_CFG = {"mongodb": {"config": {
    "security": {"authorization": "enabled", "ldap": {"servers": "ldap.example.com"}, "javascriptEnabled": False,
                 "kmip": {"serverName": "kmip.example.com", "port": "5696", "serverCAFile": "/etc/ssl/kmip-ca.pem",
                          "clientCertificateFile": "/etc/ssl/kmip-client.pem"}},
    "net": {"maxIncomingConnections": 500,
            "tls": {"mode": "requireTLS", "certificateKeyFile": "/etc/ssl/mongodb.pem", "CAFile": "/etc/ssl/mongodbca.pem",
                    "allowInvalidCertificates": False, "allowConnectionsWithoutCertificates": False, "FIPSMode": True}},
    "auditLog": {"destination": "syslog"},
    "setParameter": {"auditAuthorizationSuccess": True, "authenticationMechanisms": "SCRAM-SHA-256"}}}}
G_CMD = {"mongodb": {"cmdline_opts": {"security": {"redactClientLogData": True}, "net": {"tls": {"FIPSMode": True}}}}}


def mfile(name, mx, owners=("mongod",), groups=("mongod",), green_owner="mongod"):
    o = "{" + ", ".join(f'"{x}"' for x in owners) + "}"
    g = "{" + ", ".join(f'"{x}"' for x in groups) + "}"
    path = {"config": "/etc/mongod.conf", "tls_certificate_key_file": "/etc/ssl/mongodb.pem", "tls_ca_file": "/etc/ssl/mongodbca.pem",
            "data_dir": "/var/lib/mongo", "audit_log_dir": "/var/log/mongodb/audit"}[name]
    return fact([f"_file_ok(input.mongodb.files.{name}, {o}, {g}, \"{mx}\")"], [f"mongodb.files.{name}"],
                {"mongodb": {"files": {name: {"path": path, "mode": "0" + mx if name != "config" else "0600", "owner": green_owner, "group": "mongod"}}}},
                {"mongodb": {"files": {name: {"path": path, "mode": "0640", "owner": green_owner, "group": "mongod"}}}},
                f"{path} must be owned by {'/'.join(owners)}:{'/'.join(groups)} and no more permissive than {mx}")


def cfg_rule(lines, bad, expect):
    return fact(lines, [M], G_CFG, {"mongodb": {"config": bad}}, expect)


AUTHZ = cfg_rule(["_authz_enabled"], {"security": {"authorization": "disabled"}}, 'security.authorization must be "enabled"')
JS_OFF = cfg_rule(["_js_disabled"], {"security": {"javascriptEnabled": True}}, "security.javascriptEnabled must be false")
REQ_TLS = cfg_rule(["_require_tls"], {"net": {"tls": {"mode": "preferTLS"}}}, 'net.tls.mode must be "requireTLS"')
REDACT = fact(["_redact_on"], ["mongodb.cmdline_opts"], G_CMD, {"mongodb": {"cmdline_opts": {"security": {"redactClientLogData": False}}}},
              "getCmdLineOpts parsed.security.redactClientLogData must be true")
CONF_FILE = mfile("config", "600")
AUDIT_PRESENT = cfg_rule(["_audit_dest_ok"], {"auditLog": {"destination": "console"}}, 'auditLog.destination must be "file" or "syslog"')


def A(key, what):
    return attest(key, what)


MONGO_RULES = {
    "MD7X-00-000200": allof(AUTHZ, anyalt(cfg_rule(["_ldap_servers_set"], {}, ""), A("mongodb_org_auth_without_ldap_mandate", "organization-mandated authorization is not LDAP"),
                                          bad={}, expect="security.ldap.servers must list the LDAP servers (organization-mandated authorization)")),
    "MD7X-00-000300": A("mongodb_role_privileges_match_documentation", "permissions in place match the documented protection levels"),
    "MD7X-00-000400": allof(AUDIT_PRESENT,
                            cfg_rule(["input.mongodb.config.setParameter.auditAuthorizationSuccess == true"], {"setParameter": {"auditAuthorizationSuccess": False}},
                                     "setParameter.auditAuthorizationSuccess must be true"),
                            A("mongodb_audit_filter_valid_and_meets_site_policy", "auditLog.filter, if any, is valid and meets the site auditing policy")),
    "MD7X-00-002000": R([["is_object(input.mongodb.config.auditLog)", "is_string(input.mongodb.config.auditLog.destination)",
                          'input.mongodb.config.auditLog.destination != "file"'],
                         ['input.mongodb.config.auditLog.destination == "file"',
                          '_file_ok(input.mongodb.files.audit_log_dir, {"mongod"}, {"mongod"}, "700")']],
                        [("mongodb", "config")], G_CFG, {"mongodb": {"config": {"auditLog": None}}},
                        "auditLog must exist; with destination file the auditLog directory must be mongod:mongod and no more permissive than 700"),
    "MD7X-00-002300": CONF_FILE,
    "MD7X-00-002600": A("mongodb_software_change_monitoring_in_place", "monitoring of MongoDB files, libraries and configuration is active and complete"),
    "MD7X-00-002700": CONF_FILE,
    "MD7X-00-002800": A("mongodb_directories_contain_only_mongodb_content", "no non-MongoDB application, data or directory under the MongoDB-created directories"),
    "MD7X-00-002900": A("mongodb_dbowner_holders_authorized", "every dbOwner role holder is authorized for the databases listed"),
    "MD7X-00-003000": A("mongodb_structure_modifying_roles_restricted", "no role or user has unauthorized access"),
    "MD7X-00-003200": JS_OFF,
    "MD7X-00-003600": allof(AUTHZ, A("mongodb_users_members_of_authorized_organizations", "each user is a member of an appropriate organization")),
    "MD7X-00-003800": fact(["_nonempty(input.mongodb.config.setParameter.authenticationMechanisms)",
                            "_int(input.mongodb.auth_schema_version) >= 5"],
                           [M, "mongodb.auth_schema_version"], deep_merge({"mongodb": {"auth_schema_version": 5}}, json.loads(json.dumps(G_CFG))),
                           {"mongodb": {"auth_schema_version": 3}},
                           "setParameter.authenticationMechanisms must be set and authSchema currentVersion must be 5 or more"),
    "MD7X-00-003900": cfg_rule(["is_object(input.mongodb.config.net.tls)",
                                "_nonempty(input.mongodb.config.net.tls.certificateKeyFile)", "_nonempty(input.mongodb.config.net.tls.CAFile)",
                                '_false_or_absent(input.mongodb.config.net.tls, "allowInvalidCertificates")',
                                '_false_or_absent(input.mongodb.config.net.tls, "allowConnectionsWithoutCertificates")'],
                               {"net": {"tls": {"allowInvalidCertificates": True}}},
                               "net.tls with certificateKeyFile and CAFile; allowInvalidCertificates and allowConnectionsWithoutCertificates not true"),
    # DISA names "mongodb" as owner here and "mongod" for the same /etc/mongod.conf in 002300/002700/005500: either account passes
    "MD7X-00-004100": allof(mfile("config", "600", ("mongodb", "mongod"), ("mongodb", "mongod")),
                            mfile("tls_certificate_key_file", "600", ("mongodb", "mongod"), ("mongodb", "mongod")),
                            mfile("tls_ca_file", "600", ("mongodb", "mongod"), ("mongodb", "mongod"))),
    "MD7X-00-004200": anyalt(cfg_rule(["_ldap_servers_set"], {}, ""), A("mongodb_x509_subject_maps_to_single_user", "each x.509 certificate's Subject maps to exactly one MongoDB user"),
                             bad={"mongodb": {"config": {"security": {"ldap": None}}}},
                             expect="LDAP authentication (N/A) or each x.509 Subject mapped to its user"),
    "MD7X-00-004300": A("mongodb_cli_password_tools_documented_approved_and_users_trained", "plain-text password CLI tools documented, AO-approved, users trained"),
    "MD7X-00-004400": fact(["_mongo_fips", "_os_fips"], [M, "os.crypto_fips_enabled"],
                           deep_merge(deep_merge({"os": {"crypto_fips_enabled": 1}}, json.loads(json.dumps(G_CFG))), json.loads(json.dumps(G_CMD))),
                           {"os": {"crypto_fips_enabled": 0}},
                           "net.tls.FIPSMode true (mongod.conf or running options) and FIPS enabled in the OS"),
    "MD7X-00-004500": A("mongodb_nonorganizational_user_roles_appropriate", "no user holds a role with inappropriate privileges"),
    "MD7X-00-004600": A("mongodb_user_and_admin_functionality_separated", "no user holds a role with inappropriate privileges"),
    "MD7X-00-004900": REQ_TLS,
    "MD7X-00-005200": fact(["input.mongodb.server_status.encryptionAtRest.encryptionEnabled == true",
                            'input.mongodb.server_status.encryptionAtRest.encryptionCipherMode == "AES256-GCM"',
                            "_nonempty(input.mongodb.server_status.encryptionAtRest.encryptionKeyId)",
                            'input.mongodb.server_status.encryptionAtRest.encryptionKeyId != "local"'],
                           ["mongodb.server_status.encryptionAtRest"],
                           {"mongodb": {"server_status": {"encryptionAtRest": {"encryptionEnabled": True, "encryptionCipherMode": "AES256-GCM", "encryptionKeyId": "kmip-key-01"}}}},
                           {"mongodb": {"server_status": {"encryptionAtRest": {"encryptionKeyId": "local"}}}},
                           "encryptionEnabled true, encryptionCipherMode AES256-GCM, encryptionKeyId from KMIP (not local)"),
    "MD7X-00-005400": A("mongodb_production_data_transfer_controlled", "data movement complies with the data-transfer policy, no unprotected copies"),
    "MD7X-00-005500": ran(allof(CONF_FILE, mfile("data_dir", "755"),
                                fact(["is_array(input.mongodb.files.data_dir_entries)", "every e in input.mongodb.files.data_dir_entries {\n\t\t_data_entry_ok(e)\n\t}"],
                                     ["mongodb.files.data_dir_entries"],
                                     {"mongodb": {"files": {"data_dir_entries": [
                                         {"path": "/var/lib/mongo/journal", "type": "directory", "mode": "0700", "owner": "mongod", "group": "mongod"},
                                         {"path": "/var/lib/mongo/WiredTiger", "type": "file", "mode": "0600", "owner": "mongod", "group": "mongod"}]}}},
                                     {}, "every entry under the data directory mongod:mongod, files <= 600, sub-directories <= 700")),
                          "mongodb", "data_dir_entries"),
    "MD7X-00-005700": fact(["input.mongodb.where_js_rejected == true"], ["mongodb.where_js_rejected"], {"mongodb": {"where_js_rejected": True}},
                           {"mongodb": {"where_js_rejected": False}}, "a $where query must return an error (server-side JavaScript disabled)"),
    "MD7X-00-005800": JS_OFF,
    "MD7X-00-006000": allof(REDACT, A("mongodb_application_error_messages_minimal", "custom application error messages reveal no PII, sensitive or structural data")),
    "MD7X-00-006100": allof(REDACT, A("mongodb_application_users_lack_getlog", "no application user is permitted the getLog action on the cluster resource")),
    "MD7X-00-006200": A("mongodb_session_termination_per_documentation", "documented session-termination circumstances are met (or documented as not required)"),
    "MD7X-00-006400": na(A("mongodb_security_labeling_implemented", "labeling role, labelled documents and $redact middleware per the labeling policy"),
                         "mongodb_security_labeling_not_required", "security labeling is not required"),
    "MD7X-00-006700": AUTHZ,
    "MD7X-00-006800": A("mongodb_nonadmin_user_roles_per_documentation", "no nonadministrative user holds a noncompliant role"),
    "MD7X-00-007200": A("mongodb_no_audit_storage_exhaustion_incidents", "no incident of the server running out of audit log space since the last allocation"),
    "MD7X-00-007300": allof(AUDIT_PRESENT, A("mongodb_audit_volume_75_percent_alert", "staff alerted when the audit log volume reaches 75 percent")),
    "MD7X-00-007400": A("mongodb_audit_volume_realtime_alert", "real-time alert on the audit log volume's remaining capacity"),
    "MD7X-00-007700": na(allof(JS_OFF, A("mongodb_nonadmin_user_roles_per_documentation", "no user holds a role that is not allowed")),
                         "mongodb_development_only_system", "MongoDB supports only development, experimentation or developer-level testing"),
    "MD7X-00-007800": A("mongodb_rbac_denial_test_passed", "a read-only test user's write attempt failed"),
    "MD7X-00-008000": A("mongodb_ppsm_prohibited_protocols_disabled", "no PPSM-prohibited protocol is enabled"),
    "MD7X-00-008300": na(fact(["input.mongodb.cmdline_opts.net.tls.FIPSMode == true"], ["mongodb.cmdline_opts"], G_CMD,
                              {"mongodb": {"cmdline_opts": {"net": {"tls": {"FIPSMode": False}}}}}, "getCmdLineOpts parsed.net.tls.FIPSMode must be true"),
                         "mongodb_deployed_unclassified", "MongoDB is deployed in an unclassified environment"),
    "MD7X-00-008400": A("mongodb_certificates_issued_by_dod_approved_ca", "every certificate in net.tls and security.kmip is issued by a DOD-approved CA"),
    "MD7X-00-008500": na(allof(A("mongodb_at_rest_encryption_method_documented", "the at-rest encryption method is documented"),
                               anyalt(cfg_rule(["is_object(input.mongodb.config.security.kmip)",
                                                "_nonempty(input.mongodb.config.security.kmip.serverName)",
                                                "_int(input.mongodb.config.security.kmip.port) > 0",
                                                "_nonempty(input.mongodb.config.security.kmip.serverCAFile)",
                                                "_kmip_client_cert"], {}, ""),
                                      A("mongodb_at_rest_encryption_outside_mongodb", "documented hardware, volume, filesystem or third-party encryption is in use"),
                                      bad={}, expect="native encryption: security.kmip serverName, port, serverCAFile and a client certificate")),
                         "mongodb_no_data_requiring_at_rest_protection", "no PII, classified or organization-designated data requires encryption at rest"),
    "MD7X-00-008800": na(REQ_TLS, "mongodb_no_strict_transmission_integrity_requirement", "the data owner has no strict transmission confidentiality/integrity requirement"),
    "MD7X-00-008900": na(REQ_TLS, "mongodb_no_strict_transmission_integrity_requirement", "the data owner has no strict transmission confidentiality/integrity requirement"),
    "MD7X-00-009000": na(A("mongodb_collection_validators_match_application_requirements", "required collections carry validators for the required fields and types"),
                         "mongodb_no_collection_schema_validation_requirement", "no collection-level schema validation is required"),
    "MD7X-00-009100": fact(["input.mongodb.package.installed_via_package_manager == true"], ["mongodb.package.installed_via_package_manager"],
                           {"mongodb": {"package": {"installed_via_package_manager": True}}}, {"mongodb": {"package": {"installed_via_package_manager": False}}},
                           "mongodb-enterprise-server must be installed with the package manager"),
    "MD7X-00-009200": A("mongodb_security_updates_within_policy", "updated to the required release within the policy's time frame"),
    "MD7X-00-009300": A("mongodb_version_not_end_of_life", "the running db version has not reached its End of Life Date"),
    "MD7X-00-012400": allof(AUDIT_PRESENT, A("mongodb_audit_offloaded_to_central_log_management", "the audit destination is the intended central log facility")),
    "MD7X-00-012500": A("mongodb_configured_per_dod_guidance", "configured per DOD STIGs, NSA guides, CTOs, DTMs and IAVMs"),
    # "not present, or the OS is not utilized to limit connections": either control satisfies it (reported as ambiguous)
    "MD7X-00-000150": anyalt(cfg_rule(["_int(input.mongodb.config.net.maxIncomingConnections) > 0"], {}, ""),
                             A("mongodb_os_limits_connections", "the OS limits connections to mongod"),
                             bad={"mongodb": {"config": {"net": {"maxIncomingConnections": "%int%"}}}},
                             expect="net.maxIncomingConnections a positive whole number, or OS connection limits attested"),
    "MD7X-00-003350": ran(fact(["is_array(input.mongodb.admin_db_users)", "every u in input.mongodb.admin_db_users {\n\t\t_admin_user_ok(u)\n\t}"],
                               ["mongodb.admin_db_users"],
                               {"mongodb": {"admin_db_users": [
                                   {"user": "admin0", "db": "admin", "roles": [{"role": "root", "db": "admin"}],
                                    "authenticationRestrictions": [{"clientSource": ["127.0.0.1"], "serverAddress": ["127.0.0.1"]}]},
                                   {"user": "app", "db": "admin", "roles": [{"role": "readWrite", "db": "app"}]}]}},
                               {"mongodb": {"admin_db_users": [{"user": "admin1", "db": "admin", "roles": [{"role": "root", "db": "admin"}]}]}},
                               "every user holding an administrative role has authenticationRestrictions clientSource (and serverAddress) within the approved addresses"),
                           "mongodb", "admin_db_users"),
}
MONGO_HELPERS += r'''
_kmip_client_cert if _nonempty(input.mongodb.config.security.kmip.clientCertificateFile)

_kmip_client_cert if _nonempty(input.mongodb.config.security.kmip.clientCertificateSelector)
'''


# ══ MariaDB Enterprise 10.x (MADB-10, V2R6) ═══════════════════════════════════════════════════════
MARIA_CONTRACT = [
    "input.mariadb.variables[<name>] : SHOW GLOBAL VARIABLES (community.mysql.mysql_info filter settings, or",
    "                              community.mysql.mysql_query); values as the server returns them (text); the policy converts",
    "input.mariadb.status[<name>]    : SHOW GLOBAL STATUS (Server_audit_active) (community.mysql.mysql_query)",
    "input.mariadb.session_status.Ssl_cipher : the collector's own session over TLS (SHOW SESSION STATUS; what STATUS shows as SSL:)",
    "input.mariadb.plugins[<name>]   : SHOW PLUGINS / INFORMATION_SCHEMA.PLUGINS status (ACTIVE)",
    "input.mariadb.users[]           : mysql.user rows {user, host, is_role (N/Y), plugin, max_user_connections, ssl_type}",
    "input.mariadb.audit_filters[]   : mysql.server_audit_filters {filtername, rule (the JSON rule parsed: connect_event,",
    "                              query_event, table_event, each \"ALL\" or a list; the plural spellings are read too)}",
    "input.mariadb.databases         : SHOW DATABASES (list of names)",
    "input.mariadb.files.my_cnf      : ansible.builtin.stat of /etc/my.cnf {path, mode (octal string), owner, group}",
    "input.mariadb.files.data_entries: every file and directory under datadir, the directories the my.cnf log/tmp/undo variables",
    "                              name and the backup directory, recursive (ansible.builtin.find + stat) [{path, mode, owner, group}]",
    "input.mariadb.files.ssl         : ansible.builtin.stat of the ssl_ca, ssl_cert, ssl_key and ssl_crlpath files (list)",
    "input.mariadb.packages          : ansible.builtin.package_facts entries whose name contains mariadb: {name: [versions]}",
    "input.mariadb.collection_status.<query> : \"ok\" when the query ran to completion (users, audit_filters, databases, ssl_files)",
    "input.os.crypto_fips_enabled    : sysctl crypto.fips_enabled; input.os.openssl_fips_provider_active : openssl list -providers",
    "                              shows a fips provider with status active; input.os.pam_mariadb_config_present : a PAM",
    "                              service file for MariaDB exists in /etc/pam.d or /etc/pam.conf (ansible.builtin.stat / find)",
    "input.attest.<key>              : organizational attestations (see each rule)",
]

MARIA_HELPERS = r'''
# ── MariaDB helpers ───────────────────────────────────────────────────────────────────────────
# a decimal number as text or JSON (max_statement_time is reported as "10.000000")
_dec(v) := v if is_number(v)

_dec(v) := to_number(trim_space(v)) if {
	is_string(v)
	regex.match(`^[0-9]+(\.[0-9]+)?$`, trim_space(v))
}

_yes(v) if {
	is_string(v)
	upper(trim_space(v)) == "YES"
}

_is_role(u) if upper(u.is_role) == "Y"

# login accounts: every mysql.user row that is not a role (a row without is_role counts as an account)
_accounts := [u | some u in input.mariadb.users; not _is_role(u)]

_users_ok if {
	is_array(input.mariadb.users)
	count(input.mariadb.users) > 0
}

_plugin_active(name) if upper(input.mariadb.plugins[name]) == "ACTIVE"

_audit_active if _on(input.mariadb.status.Server_audit_active)

_as_list(x) := x if is_array(x)

_as_list(x) := [x] if is_string(x)

# values of an event class in a filter rule ("query_event" or DISA's "query_events"), upper-cased
_event_vals(rule, base) := {upper(trim_space(v)) |
	some k in [base, concat("", [base, "s"])]
	some v in _as_list(rule[k])
	is_string(v)
}

# every audit filter (default and named) includes one of the accepted values for the event class
_every_filter_has(base, accepted) if {
	is_array(input.mariadb.audit_filters)
	count(input.mariadb.audit_filters) > 0
	every f in input.mariadb.audit_filters {
		is_object(f.rule)
		some v in _event_vals(f.rule, base)
		v in accepted
	}
}

_every_filter_logs_query_and_table if {
	is_array(input.mariadb.audit_filters)
	count(input.mariadb.audit_filters) > 0
	every f in input.mariadb.audit_filters {
		is_object(f.rule)
		count(_event_vals(f.rule, "query_event")) > 0
		count(_event_vals(f.rule, "table_event")) > 0
	}
}

# encryption at rest with a key-management plugin (DISA: "one possible way")
_native_at_rest_encryption if {
	_plugin_active("file_key_management")
	upper(input.mariadb.variables.innodb_encrypt_tables) in {"ON", "FORCE"}
	_on(input.mariadb.variables.innodb_encrypt_log)
	_on(input.mariadb.variables.aria_encrypt_tables)
	_on(input.mariadb.variables.encrypt_binlog)
	_on(input.mariadb.variables.encrypt_tmp_files)
	_on(input.mariadb.variables.encrypt_tmp_disk_tables)
}

# DISA: a FIPS OpenSSL 1.x build carries "fips" in its version; OpenSSL 3.x needs an active FIPS provider
_ssl_library_fips if {
	is_string(input.mariadb.variables.version_ssl_library)
	not startswith(input.mariadb.variables.version_ssl_library, "OpenSSL 3")
	contains(lower(input.mariadb.variables.version_ssl_library), "fips")
}

_ssl_library_fips if {
	startswith(input.mariadb.variables.version_ssl_library, "OpenSSL 3")
	input.os.openssl_fips_provider_active == true
}

_os_fips if input.os.crypto_fips_enabled in {1, true, "1"}

# owner has read and write ("-rw-r--r--" and stricter or looser for group/other are not this check)
_owner_rw(m) if {
	is_string(m)
	regex.match(`^0?[0-7]{3}$`, m)
	bits.and(to_number(substring(m, count(m) - 3, 1)), 6) == 6
}
'''

V = "mariadb.variables"
GV = {"mariadb": {
    "variables": {"simple_password_check_minimal_length": "15", "simple_password_check_letters_same_case": "1",
                  "simple_password_check_digits": "1", "simple_password_check_other_characters": "1",
                  "default_password_lifetime": "60", "tcp_keepalive_interval": "75", "tcp_keepalive_probes": "9",
                  "tcp_keepalive_time": "7200", "tcp_nodelay": "ON", "max_statement_time": "300.000000",
                  "require_secure_transport": "ON", "log_bin": "ON", "innodb_encrypt_tables": "ON", "innodb_encrypt_log": "ON",
                  "aria_encrypt_tables": "ON", "encrypt_binlog": "ON", "encrypt_tmp_files": "ON", "encrypt_tmp_disk_tables": "ON",
                  "have_openssl": "YES", "have_ssl": "YES", "version_ssl_library": "OpenSSL 3.2.2 4 Jun 2024",
                  "time_zone": "SYSTEM", "system_time_zone": "UTC", "idle_transaction_timeout": "600",
                  "ssl_ca": "/etc/my.cnf.d/certs/ca.pem", "ssl_cert": "/etc/my.cnf.d/certs/server-cert.pem",
                  "ssl_key": "/etc/my.cnf.d/certs/server-key.pem", "ssl_crlpath": "", "server_audit_output_type": "SYSLOG",
                  "version": "10.6.25-21-MariaDB-enterprise-log"},
    "status": {"Server_audit_active": "ON"},
    "plugins": {"pam": "ACTIVE", "file_key_management": "ACTIVE", "server_audit": "ACTIVE", "simple_password_check": "ACTIVE"}}}


def mvar(lines, bad, expect, ev=(V,), green=None):
    return fact(lines, list(ev), green or GV, {"mariadb": {"variables": bad}} if not isinstance(bad, dict) or "mariadb" not in bad else bad, expect)


ACTIVE = fact(["_audit_active"], ["mariadb.status"], GV, {"mariadb": {"status": {"Server_audit_active": "OFF"}}},
              "SHOW GLOBAL STATUS Server_audit_active must be ON (MariaDB Enterprise Audit loaded and logging)")
G_FILTERS = {"mariadb": {"audit_filters": [{"filtername": "default", "rule": {"connect_event": "ALL", "query_event": "ALL", "table_event": "ALL"}}]}}


def filt(base, accepted, label):
    s = ", ".join(f'"{a}"' for a in accepted)
    bad_rule = {"connect_event": ["DISCONNECT"], "query_event": ["DDL"], "table_event": ["READ"]}
    return ran(fact([f"_every_filter_has(\"{base}\", {{{s}}})"], ["mariadb.audit_filters"], G_FILTERS,
                    {"mariadb": {"audit_filters": [{"filtername": "default", "rule": bad_rule}]}},
                    f"every audit filter's {base}s must include {label}"), "mariadb", "audit_filters")


Q_ALL = filt("query_event", ["ALL"], "ALL")
Q_DCL = filt("query_event", ["DCL", "ALL"], "DCL or ALL")
C_CON = filt("connect_event", ["CONNECT", "ALL"], "connect")
ACCOUNTS = ran(fact(["_users_ok"], ["mariadb.users"],
                    {"mariadb": {"users": [{"user": "dba_jdoe", "host": "localhost", "is_role": "N", "plugin": "pam", "max_user_connections": 10, "ssl_type": "X509"},
                                           {"user": "app_role", "host": "", "is_role": "Y", "plugin": "", "max_user_connections": 0, "ssl_type": ""}]}},
                    {}, "mysql.user rows collected"), "mariadb", "users")


def users_rule(line, bad_user, expect):
    spec = allof(ACCOUNTS, fact([line], ["mariadb.users"], {}, {}, expect))
    spec["bad"] = {"mariadb": {"users": [bad_user]}}
    spec["expect"] = expect
    return spec


def A(key, what):
    return attest(key, what)


AT_REST = anyalt(fact(["_native_at_rest_encryption"], [V, "mariadb.plugins"], GV, {}, ""),
                 A("mariadb_at_rest_encryption_by_disk_or_filesystem", "disk-level or other approved encryption demonstrated by the system owner, DBA and SA"),
                 bad={"mariadb": {"variables": {"innodb_encrypt_tables": "OFF"}}},
                 expect="file_key_management ACTIVE and innodb_encrypt_tables (ON/FORCE), innodb_encrypt_log, aria_encrypt_tables, encrypt_binlog, encrypt_tmp_files, encrypt_tmp_disk_tables ON; or disk-level encryption attested")
SSL_ON = mvar(["_nonempty(input.mariadb.variables.ssl_ca)", "_nonempty(input.mariadb.variables.ssl_cert)", "_nonempty(input.mariadb.variables.ssl_key)"],
              {"ssl_key": ""}, "ssl_ca, ssl_cert and ssl_key must be set (SSL enabled)")
NO_TRANSMIT_REQ = ("mariadb_no_strict_transmission_integrity_requirement", "the data owner has no strict transmission confidentiality/integrity requirement")
CATEGORY_NA = ("mariadb_category_tracking_not_required", "category tracking is not required in the database")
AVAIL_NA = ("mariadb_availability_outweighs_complete_audit_trail", "the application owner determined availability outweighs a complete audit trail")
LABEL_NA = ("mariadb_security_labeling_not_required", "security labeling is not required")
SHARED = A("mariadb_shared_accounts_individually_authenticated", "shared accounts individually authenticated first, not directly accessible to end users, individual identity captured")
AUDIT_PERMS = A("mariadb_audit_log_permissions_meet_org_standard", "audit log file (or syslog) permissions and ownership meet the organization's standard")


def obs(key, what):
    return A(key, what)


def nax(spec, t):
    return na(spec, t[0], t[1])


MARIA_RULES = {
    "MADB-10-000100": allof(users_rule("every u in _accounts {\n\t\t_int(u.max_user_connections) > 0\n\t}",
                                       {"user": "jdoe", "host": "%", "is_role": "N", "plugin": "pam", "max_user_connections": 0},
                                       "every account's max_user_connections a positive whole number (0 is unlimited)"),
                            A("mariadb_max_user_connections_within_documented_limits", "no account allows more connections than documented")),
    "MADB-10-000200": R([["_users_ok", "every u in _accounts {\n\t\tu.plugin in {\"pam\", \"gssapi\"}\n\t}"],
                         ['_plugin_active("pam")', "input.os.pam_mariadb_config_present == true",
                          "input.attest.mariadb_dbms_managed_accounts_documented_and_approved == true"]],
                        [("mariadb", "users"), ("mariadb", "plugins")],
                        deep_merge(json.loads(json.dumps(ACCOUNTS["green"])), json.loads(json.dumps(GV))),
                        {"mariadb": {"users": [{"user": "root", "host": "localhost", "is_role": "N", "plugin": "unix_socket"}]}},
                        "every account authenticated by PAM/GSSAPI; or the pam plugin ACTIVE, a PAM service file present and DBMS-managed accounts documented and approved",
                        "machine+attestation"),
    "MADB-10-000300": allof(users_rule('every u in _accounts {\n\t\tu.plugin == "pam"\n\t}',
                                       {"user": "root", "host": "localhost", "is_role": "N", "plugin": "mysql_native_password"},
                                       "no account may use a plugin other than pam"),
                            A("mariadb_privileges_match_documented_permissions", "documented permissions exist and no user or role exceeds them")),
    "MADB-10-000400": SHARED,
    "MADB-10-000500": allof(ACTIVE, A("mariadb_audit_filters_meet_org_requirements", "audit filters match the organization-defined auditing requirements")),
    "MADB-10-000600": A("mariadb_audit_filter_modifiers_authorized", "only ISSM-appointed users can modify mysql.server_audit_filters / server_audit_users"),
    "MADB-10-000700": allof(ACTIVE, Q_ALL, obs("mariadb_audit_record_on_show_grants_observed", "an audit record was produced for SHOW GRANTS")),
    "MADB-10-000800": obs("mariadb_audit_record_on_denied_privilege_retrieval_observed", "an audit record was produced when retrieval of privileges was denied"),
    "MADB-10-000900": allof(ACTIVE, A("mariadb_user_audit_filters_in_place", "the corresponding named audit filters are assigned to users")),
    "MADB-10-001000": allof(ACTIVE, obs("mariadb_audit_records_contain_event_type", "a logged entry contained the event type information")),
    "MADB-10-001600": allof(ACTIVE, obs("mariadb_audit_records_contain_user_information", "a logged entry contained the event user information")),
    "MADB-10-001700": nax(A("mariadb_audit_space_procedures_exist_and_followed", "audit space monitoring and off-load procedures exist, are followed, and no unremedied exhaustion in two years"), AVAIL_NA),
    "MADB-10-001800": nax(A("mariadb_audit_disk_space_managed_fifo", "the audit directory is grown dynamically, or monitored with oldest logs removed/replaced first"), AVAIL_NA),
    "MADB-10-002000": AUDIT_PERMS, "MADB-10-002100": AUDIT_PERMS, "MADB-10-002200": AUDIT_PERMS,
    "MADB-10-002300": AUDIT_PERMS, "MADB-10-002400": AUDIT_PERMS, "MADB-10-002500": AUDIT_PERMS,
    "MADB-10-002600": A("mariadb_plugin_install_rights_authorized_and_changes_monitored", "only authorized users can modify binaries or install plugins, and monitoring is complete"),
    "MADB-10-002700": A("mariadb_install_account_restricted", "installation account use restricted to the minimum authorized personnel"),
    "MADB-10-002800": A("mariadb_software_directories_dedicated", "no other application's software in the MariaDB directories"),
    "MADB-10-002900": A("mariadb_object_privileges_and_definers_authorized", "user privileges and routine/trigger DEFINERs match the documentation"),
    "MADB-10-003000": A("mariadb_structure_privileges_and_datadir_restricted", "grants correct and the data directory limited to the authorized account"),
    "MADB-10-003100": ran(fact(["is_array(input.mariadb.databases)", 'not "test" in input.mariadb.databases'], ["mariadb.databases"],
                               {"mariadb": {"databases": ["information_schema", "mysql", "performance_schema", "sys", "app"]}},
                               {"mariadb": {"databases": ["mysql", "test"]}}, "the test database must not exist"), "mariadb", "databases"),
    "MADB-10-003200": A("mariadb_installed_plugins_documented_and_authorized", "every installed plugin is used, documented and authorized"),
    "MADB-10-003400": A("mariadb_local_infile_and_file_grant_privileges_per_security_guide", "local_infile set per the security guide; FILE and GRANT OPTION only where authorized"),
    "MADB-10-003500": A("mariadb_ports_permitted_by_ppsm", "the configured port is not prohibited"),
    "MADB-10-003600": SHARED,
    "MADB-10-003700": mvar(["_int(input.mariadb.variables.simple_password_check_minimal_length) >= 15",
                            "_int(input.mariadb.variables.simple_password_check_letters_same_case) >= 1",
                            "_int(input.mariadb.variables.simple_password_check_digits) >= 1",
                            "_int(input.mariadb.variables.simple_password_check_other_characters) >= 1"],
                           {"simple_password_check_minimal_length": "14"},
                           "simple_password_check: minimal_length >= 15, letters_same_case >= 1 (an upper and a lower case letter), digits >= 1, other_characters >= 1"),
    "MADB-10-003750": mvar(["d := _int(input.mariadb.variables.default_password_lifetime)", "d > 0", "d <= 180"],
                           {"default_password_lifetime": "0"}, "default_password_lifetime between 1 and 180 (0 never expires)"),
    "MADB-10-003800": A("mariadb_third_party_stored_passwords_encrypted", "no third-party application or script stores a database password in clear text"),
    "MADB-10-003900": R([["_users_ok", 'every u in _accounts {\n\t\tu.plugin != "pam"\n\t}'], ["_nonempty(input.mariadb.session_status.Ssl_cipher)"]],
                        [("mariadb", "users")],
                        deep_merge(json.loads(json.dumps(ACCOUNTS["green"])), {"mariadb": {"session_status": {"Ssl_cipher": "TLS_AES_256_GCM_SHA384"}}}),
                        {"mariadb": {"session_status": {"Ssl_cipher": ""}}}, "with PAM accounts, SSL must be in use (STATUS SSL: not \"Not in use\")"),
    "MADB-10-004000": A("mariadb_pki_certificate_path_validation_configured", "users' ssl_type and the server's SSL settings configured as expected"),
    "MADB-10-004100": ran(fact(["is_array(input.mariadb.files.ssl)", "count(input.mariadb.files.ssl) > 0",
                                'every f in input.mariadb.files.ssl {\n\t\t_ssl_entry_ok(f)\n\t}',
                                # every configured ssl_ca/ssl_cert/ssl_key/ssl_crlpath was stat'ed (no pass on a partial list)
                                'every n in ["ssl_ca", "ssl_cert", "ssl_key", "ssl_crlpath"] {\n\t\tis_string(input.mariadb.variables[n])\n\t\t_ssl_path_listed(input.mariadb.variables[n])\n\t}'],
                               ["mariadb.files.ssl", V],
                               {"mariadb": {"files": {"ssl": [{"path": p, "mode": "0400", "owner": "mysql", "group": "mysql"} for p in
                                                              ("/etc/my.cnf.d/certs/ca.pem", "/etc/my.cnf.d/certs/server-cert.pem", "/etc/my.cnf.d/certs/server-key.pem")]}}},
                               {"mariadb": {"files": {"ssl": [{"path": "/etc/my.cnf.d/certs/server-key.pem", "mode": "0644", "owner": "mysql", "group": "mysql"}]}}},
                               "ssl_ca, ssl_cert, ssl_key and ssl_crlpath files owned mysql:mysql with at most user and group read (440; a directory 550)"),
                          "mariadb", "ssl_files"),
    "MADB-10-004200": A("mariadb_pki_issuer_subject_mapped_to_users", "x509_issuer / x509_subject mapped correctly for each user"),
    "MADB-10-004300": A("mariadb_users_trained_on_password_prompt", "best practices documented and users trained not to pass passwords on the command line"),
    "MADB-10-004400": fact(["_os_fips", "_yes(input.mariadb.variables.have_openssl)", "_ssl_library_fips"], [V, "os.crypto_fips_enabled"],
                           deep_merge({"os": {"crypto_fips_enabled": 1, "openssl_fips_provider_active": True}}, json.loads(json.dumps(GV))),
                           {"os": {"openssl_fips_provider_active": False}},
                           "OS FIPS enabled, have_openssl YES, and version_ssl_library a FIPS build (1.x) or an active OpenSSL 3 FIPS provider"),
    "MADB-10-004500": SHARED,
    "MADB-10-004600": A("mariadb_nonadmin_roles_lack_admin_privileges", "no nonadministrative role holds Create user, Event, Process, Proxy, Reload, Replication, Show databases, Shutdown or Super"),
    "MADB-10-004700": mvar(["_int(input.mariadb.variables.tcp_keepalive_interval) > 0", "_int(input.mariadb.variables.tcp_keepalive_probes) > 0",
                            "_int(input.mariadb.variables.tcp_keepalive_time) > 0", "_nonempty(input.mariadb.variables.tcp_nodelay)",
                            "_dec(input.mariadb.variables.max_statement_time) > 0"],
                           {"max_statement_time": "0.000000"},
                           "tcp_keepalive_interval, tcp_keepalive_probes, tcp_keepalive_time and max_statement_time set (non-zero), tcp_nodelay set"),
    "MADB-10-004900": mvar(["_on(input.mariadb.variables.require_secure_transport)"], {"require_secure_transport": "OFF"}, "require_secure_transport must be ON"),
    "MADB-10-005000": mvar(["_on(input.mariadb.variables.log_bin)"], {"log_bin": "OFF"}, "log_bin must be ON"),
    "MADB-10-005100": mvar(["_on(input.mariadb.variables.log_bin)"], {"log_bin": "OFF"}, "log_bin must be ON"),
    "MADB-10-005200": na(AT_REST, "mariadb_at_rest_encryption_not_required", "the application owner and AO determined encryption at rest is not required"),
    "MADB-10-005400": A("mariadb_production_data_transfer_controlled", "data movement complies with the data-transfer policy, no unprotected copies"),
    "MADB-10-005500": A("mariadb_production_data_transfer_controlled", "data movement complies with the data-transfer policy, no unprotected copies"),
    "MADB-10-005600": allof(ran(fact(["is_array(input.mariadb.files.data_entries)", "count(input.mariadb.files.data_entries) > 0",
                                      'every e in input.mariadb.files.data_entries {\n\t\t_mode_le(e.mode, "700")\n\t}'],
                                     ["mariadb.files.data_entries"],
                                     {"mariadb": {"files": {"data_entries": [{"path": "/var/lib/mysql/ibdata1", "mode": "0600", "owner": "mysql", "group": "mysql"},
                                                                             {"path": "/var/lib/mysql/mysql", "mode": "0700", "owner": "mysql", "group": "mysql"}]}}},
                                     {"mariadb": {"files": {"data_entries": [{"path": "/var/lib/mysql/ibdata1", "mode": "0660", "owner": "mysql", "group": "mysql"}]}}},
                                     "no database, log or backup file or directory grants any permission to group or other"),
                                "mariadb", "data_entries"),
                            A("mariadb_database_file_owner_is_dba_and_readers_authorized", "the owning account is the database administrator/service account and only authorized need-to-know administrators can read the files")),
    "MADB-10-005700": A("mariadb_input_validation_implemented", "constraints, validity checks and prepared statements in place"),
    "MADB-10-005800": A("mariadb_dynamic_code_execution_justified", "dynamic code used only where static execution is impractical"),
    "MADB-10-005900": A("mariadb_dynamic_code_injection_protected", "dynamic code execution scans input for injection"),
    "MADB-10-006200": A("mariadb_session_timeouts_per_security_procedures", "timeout variables match the documented termination requirements (or none required)"),
    "MADB-10-006300": A("mariadb_session_timeouts_per_security_procedures", "timeout variables match the documented termination requirements (or none required)"),
    "MADB-10-006400": nax(A("mariadb_security_labels_in_storage_maintained", "labeling implemented and reliable for information in storage"), LABEL_NA),
    "MADB-10-006500": nax(A("mariadb_security_labels_in_process_maintained", "labeling implemented and reliable for information in process"), LABEL_NA),
    "MADB-10-006600": nax(A("mariadb_security_labels_in_transmission_maintained", "labeling implemented and reliable for information in transmission"), LABEL_NA),
    "MADB-10-006700": A("mariadb_discretionary_access_control_per_documentation", "user and role grants and admin_option match the documented DAC"),
    "MADB-10-006800": A("mariadb_privileged_functions_protected", "the configuration protects every action defined as privileged"),
    "MADB-10-006900": A("mariadb_definer_security_elevation_documented_and_bounded", "DEFINER-rights routines and triggers documented, implemented as documented, not invocable otherwise"),
    "MADB-10-007300": A("mariadb_audit_storage_capacity_meets_requirements", "no audit space exhaustion incidents and remaining storage meets requirements"),
    "MADB-10-007400": A("mariadb_audit_storage_75_percent_warning", "a warning is provided at 75 percent of audit log storage"),
    "MADB-10-007500": A("mariadb_audit_failure_realtime_alert", "real-time alert sent when auditing fails"),
    "MADB-10-007600": mvar(["_tz_utc"],
                           {"system_time_zone": "EST"}, "time_zone UTC, or SYSTEM with system_time_zone UTC"),
    "MADB-10-007800": nax(A("mariadb_logic_module_privileges_documented_and_approved", "nonadministrative create/alter of routines, triggers and views documented and approved"),
                          ("mariadb_development_only_system", "MariaDB supports only development, experimentation or developer-level testing")),
    "MADB-10-007900": A("mariadb_configuration_change_privileges_restricted", "no role with unwarranted admin_option, no unwarranted update/create privileges"),
    "MADB-10-008000": allof(fact(['input.mariadb.files.my_cnf.owner == "root"', "_owner_rw(input.mariadb.files.my_cnf.mode)"], ["mariadb.files.my_cnf"],
                                 {"mariadb": {"files": {"my_cnf": {"path": "/etc/my.cnf", "mode": "0644", "owner": "root", "group": "root"}}}},
                                 {"mariadb": {"files": {"my_cnf": {"path": "/etc/my.cnf", "mode": "0644", "owner": "mysql", "group": "root"}}}},
                                 "/etc/my.cnf owned by root with owner read and write"),
                            obs("mariadb_config_change_denial_audited", "an unprivileged ALTER TABLE denial was logged")),
    "MADB-10-008100": A("mariadb_ports_permitted_by_ppsm", "the configured port is not prohibited"),
    "MADB-10-008200": A("mariadb_reauthentication_enforced", "connections are killed to force reauthentication in the documented situations"),
    "MADB-10-008300": mvar(["_int(input.mariadb.variables.idle_transaction_timeout) > 0"], {"idle_transaction_timeout": "0"}, "idle_transaction_timeout must not be 0"),
    "MADB-10-008400": na(allof(mvar(["_yes(input.mariadb.variables.have_ssl)"], {"have_ssl": "DISABLED"}, "have_ssl must be YES"),
                               A("mariadb_nsa_approved_encryption_devices", "the server is protected by NSA-approved encrypting devices and cryptography")),
                         "mariadb_deployed_unclassified", "MariaDB is deployed in an unclassified environment"),
    "MADB-10-008500": A("mariadb_certificates_issued_by_dow_approved_pki", "ssl_ca and ssl_cert issuers are DoW-approved PKIs"),
    "MADB-10-008600": na(AT_REST, "mariadb_no_information_requiring_at_rest_protection", "no information is identified as requiring cryptographic protection at rest"),
    "MADB-10-008700": na(AT_REST, "mariadb_no_information_requiring_at_rest_protection", "no information is identified as requiring cryptographic protection at rest"),
    "MADB-10-008900": nax(allof(SSL_ON, A("mariadb_transmission_preparation_protected", "protective measures during preparation for transmission")), NO_TRANSMIT_REQ),
    "MADB-10-009000": nax(allof(SSL_ON, A("mariadb_reception_protected", "protective measures during reception")), NO_TRANSMIT_REQ),
    "MADB-10-009100": A("mariadb_invalid_input_handling_documented_and_logged", "syntax errors logged and handled as the security guide documents"),
    "MADB-10-009200": fact(["is_object(input.mariadb.packages)", "count(input.mariadb.packages) > 0",
                            "every _, vs in input.mariadb.packages {\n\t\tis_array(vs)\n\t\tcount(vs) == 1\n\t}"], ["mariadb.packages"],
                           {"mariadb": {"packages": {"MariaDB-server": ["10.6.25_21-1.el9"], "MariaDB-client": ["10.6.25_21-1.el9"]}}},
                           {"mariadb": {"packages": {"MariaDB-server": ["10.6.24_20-1.el9", "10.6.25_21-1.el9"]}}},
                           "no MariaDB package may have an older version still installed"),
    "MADB-10-009300": A("mariadb_at_latest_version", "MariaDB is at the latest version (with IAVA CVEs outstanding this is CAT I)"),
    "MADB-10-009400": allof(ACTIVE, Q_ALL), "MADB-10-009500": allof(ACTIVE, Q_ALL), "MADB-10-009600": allof(ACTIVE, Q_ALL),
    "MADB-10-009700": nax(allof(ACTIVE, Q_ALL), CATEGORY_NA),
    **{sid: allof(ACTIVE, Q_DCL, obs(k, w)) for sid, k, w in (
        ("MADB-10-009800", "mariadb_audit_record_on_privilege_add_observed", "records produced for successful GRANTs"),
        ("MADB-10-009900", "mariadb_audit_record_on_failed_privilege_add_observed", "records produced for unsuccessful GRANTs"),
        ("MADB-10-010000", "mariadb_audit_record_on_privilege_modify_observed", "records produced for successful privilege modification"),
        ("MADB-10-010100", "mariadb_audit_record_on_failed_privilege_modify_observed", "records produced for unsuccessful privilege modification"))},
    "MADB-10-010200": allof(ACTIVE, Q_ALL), "MADB-10-010300": allof(ACTIVE, Q_ALL),
    "MADB-10-010400": nax(allof(ACTIVE, Q_ALL), CATEGORY_NA), "MADB-10-010500": nax(allof(ACTIVE, Q_ALL), CATEGORY_NA),
    **{sid: allof(ACTIVE, obs(k, w)) for sid, k, w in (
        ("MADB-10-010600", "mariadb_audit_record_on_privilege_delete_observed", "records for REVOKE and the second GRANT produced"),
        ("MADB-10-010700", "mariadb_audit_record_on_failed_privilege_delete_observed", "records for the unsuccessful REVOKE and GRANT produced"),
        ("MADB-10-010800", "mariadb_audit_record_on_security_object_delete_observed", "record for DROP ROLE produced"),
        ("MADB-10-010900", "mariadb_audit_record_on_failed_security_object_delete_observed", "records for the unsuccessful REVOKE and GRANT produced"))},
    "MADB-10-011000": nax(Q_ALL, CATEGORY_NA),
    "MADB-10-011100": nax(allof(ACTIVE, Q_ALL), CATEGORY_NA),
    "MADB-10-011200": allof(C_CON, obs("mariadb_connect_logged_observed", "a login was logged")),
    "MADB-10-011300": allof(C_CON, obs("mariadb_connect_disconnect_and_invalid_login_logged_observed", "connect, disconnect and invalid logins were logged")),
    "MADB-10-011400": allof(ACTIVE, ran(fact(["_every_filter_logs_query_and_table"], ["mariadb.audit_filters"], G_FILTERS,
                                             {"mariadb": {"audit_filters": [{"filtername": "default", "rule": {"connect_event": "ALL", "query_event": "ALL"}}]}},
                                             "every audit filter includes QUERY and TABLE events"), "mariadb", "audit_filters"),
                            A("mariadb_audit_covers_privileged_actions", "audit logging covers every action the security plan defines as privileged")),
    "MADB-10-011500": A("mariadb_audit_filters_log_desired_actions_per_user", "audit filters log the desired actions per user"),
    "MADB-10-011600": obs("mariadb_connect_and_disconnect_logged_observed", "connect and disconnect were logged"),
    "MADB-10-011700": C_CON,
    "MADB-10-011800": allof(ACTIVE, A("mariadb_object_access_auditing_in_place", "the necessary default and named audit filters are in place")),
    "MADB-10-011900": allof(ACTIVE, A("mariadb_object_access_auditing_in_place", "the necessary default and named audit filters are in place")),
    "MADB-10-012000": C_CON,
    "MADB-10-012400": allof(mvar(['upper(input.mariadb.variables.server_audit_output_type) == "SYSLOG"'], {"server_audit_output_type": "FILE"},
                                 "server_audit_output_type must be SYSLOG"),
                            A("mariadb_os_centralized_syslog", "the OS forwards syslog to a centralized utility such as rsyslogd")),
    "MADB-10-012600": allof(mvar(['contains(lower(input.mariadb.variables.version), "-enterprise")'], {"version": "10.6.25-MariaDB"},
                                 'version must carry "-enterprise" (not MariaDB Community)'),
                            A("mariadb_enterprise_release_not_eol", "the Enterprise release has not reached end of life")),
}
MARIA_HELPERS += r'''
# MADB-10-007600: time_zone SYSTEM needs system_time_zone UTC; any other time_zone must itself be UTC
_tz_utc if {
	upper(input.mariadb.variables.time_zone) == "SYSTEM"
	upper(input.mariadb.variables.system_time_zone) == "UTC"
}

_tz_utc if upper(input.mariadb.variables.time_zone) == "UTC"

# MADB-10-004100: a configured SSL path has a stat entry (an absolute path exactly; a bare file name is relative to
# datadir, so it matches as the last path component); "" means the variable is not set
_ssl_path_listed(v) if not _nonempty(v)

_ssl_path_listed(v) if {
	_nonempty(v)
	startswith(trim_space(v), "/")
	some f in input.mariadb.files.ssl
	f.path == trim_space(v)
}

_ssl_path_listed(v) if {
	_nonempty(v)
	not startswith(trim_space(v), "/")
	some f in input.mariadb.files.ssl
	is_string(f.path)
	endswith(f.path, concat("/", ["", trim_space(v)]))
}

# MADB-10-004100: files user/group read only; a directory (ssl_crlpath) may also carry the search bit
_ssl_entry_ok(f) if {
	object.get(f, "type", "file") != "directory"
	_file_ok(f, {"mysql"}, {"mysql"}, "440")
}

_ssl_entry_ok(f) if {
	f.type == "directory"
	_file_ok(f, {"mysql"}, {"mysql"}, "550")
}
'''


def U(patch):
    return patch


def RM(paths, extra=None):                 # remove paths from the green fixture, then union an optional patch
    base = "json.remove(green_fixture, " + json.dumps(paths) + ")"
    return f"object.union({base}, {json.dumps(extra)})" if extra else base


_ADM = {"user": "admin2", "db": "admin", "roles": [{"role": "userAdminAnyDatabase", "db": "admin"}]}
MONGO_PROBES = [
    ("MD7X-00-004100", {"mongodb": {"files": {"config": {"owner": "mongodb", "group": "mongodb"}}}}, "Not_a_Finding", "004100 names owner mongodb"),
    ("MD7X-00-002300", {"mongodb": {"files": {"config": {"owner": "mongodb", "group": "mongodb"}}}}, "Open", "002300 names owner mongod"),
    ("MD7X-00-002300", {"mongodb": {"files": {"config": {"mode": "0060"}}}}, "Open", "bitwise: 0060 is more permissive than 600"),
    ("MD7X-00-002700", {"mongodb": {"files": {"config": {"mode": "0400"}}}}, "Not_a_Finding", "stricter than 600 passes"),
    ("MD7X-00-002700", {"mongodb": {"files": {"config": {"mode": 384}}}}, "Open", "a numeric mode is not read"),
    ("MD7X-00-002000", {"mongodb": {"config": {"auditLog": {"destination": "file", "path": "/var/log/mongodb/audit/auditLog.bson"}},
                                    "files": {"audit_log_dir": {"path": "/var/log/mongodb/audit", "mode": "0700", "owner": "mongod", "group": "mongod"}}}},
     "Not_a_Finding", "file destination with a mongod 0700 directory"),
    ("MD7X-00-002000", {"mongodb": {"config": {"auditLog": {"destination": "file"}},
                                    "files": {"audit_log_dir": {"path": "/var/log/mongodb/audit", "mode": "0750", "owner": "mongod", "group": "mongod"}}}},
     "Open", "file destination, directory 0750"),
    ("MD7X-00-002000", {"mongodb": {"config": {"auditLog": {"destination": "file"}}}}, "Open", "file destination, directory not collected"),
    ("MD7X-00-000400", {"mongodb": {"config": {"setParameter": {"auditAuthorizationSuccess": "true"}}}}, "Open", "text 'true' is not the YAML boolean"),
    ("MD7X-00-003900", RM(["mongodb/config/net/tls/allowInvalidCertificates", "mongodb/config/net/tls/allowConnectionsWithoutCertificates"]),
     "Not_a_Finding", "absent allow* flags pass"),
    ("MD7X-00-003900", {"mongodb": {"config": {"net": {"tls": {"allowConnectionsWithoutCertificates": "true"}}}}}, "Open", "text value fails closed"),
    ("MD7X-00-003900", {"mongodb": {"config": {"net": {"tls": {"mode": "preferTLS"}}}}}, "Not_a_Finding", "003900 does not read tls.mode (004900 does)"),
    ("MD7X-00-003900", RM(["mongodb/config/net/tls/CAFile"]), "Open", "CAFile required"),
    ("MD7X-00-004900", {"mongodb": {"config": {"net": {"tls": {"mode": "preferTLS"}}}}}, "Open", "requireTLS only"),
    ("MD7X-00-003800", {"mongodb": {"auth_schema_version": 4.5}}, "Open", "a fraction is not a version"),
    ("MD7X-00-003800", RM(["mongodb/config/setParameter/authenticationMechanisms"]), "Open", "authenticationMechanisms required"),
    ("MD7X-00-005200", RM(["mongodb/server_status/encryptionAtRest/encryptionKeyId"]), "Open", "no key id is a finding"),
    ("MD7X-00-005200", {"mongodb": {"server_status": {"encryptionAtRest": {"encryptionCipherMode": "AES256-CBC"}}}}, "Open", "CBC has no integrity"),
    ("MD7X-00-004400", {"mongodb": {"config": {"net": {"tls": {"FIPSMode": False}}}}}, "Not_a_Finding", "running options carry FIPSMode"),
    ("MD7X-00-004400", {"mongodb": {"config": {"net": {"tls": {"FIPSMode": False}}}, "cmdline_opts": {"net": {"tls": {"FIPSMode": False}}}}}, "Open", "neither source"),
    ("MD7X-00-000150", {"mongodb": {"config": {"net": {"maxIncomingConnections": 0}}}}, "Open", "0 is not a limit"),
    ("MD7X-00-000150", RM(["mongodb/config/net/maxIncomingConnections"], {"attest": {"mongodb_os_limits_connections": True}}), "Not_a_Finding", "OS limits"),
    ("MD7X-00-003350", {"mongodb": {"admin_db_users": [dict(_ADM, authenticationRestrictions=[{"clientSource": ["192.0.2.0/24"], "serverAddress": ["127.0.0.1"]}])]}},
     "Open", "without approved documentation only 127.0.0.1 is approved"),
    ("MD7X-00-003350", {"mongodb": {"approved_admin_client_sources": ["192.0.2.0/24"],
                                    "admin_db_users": [dict(_ADM, authenticationRestrictions=[{"clientSource": ["192.0.2.0/24"], "serverAddress": ["127.0.0.1"]}])]}},
     "Not_a_Finding", "approved management network"),
    ("MD7X-00-003350", {"mongodb": {"admin_db_users": [dict(_ADM, authenticationRestrictions=[{"clientSource": ["127.0.0.1"]}])]}},
     "Open", "serverAddress required unless interface isolation is attested as not required"),
    ("MD7X-00-003350", {"mongodb": {"admin_db_users": [dict(_ADM, authenticationRestrictions=[{"clientSource": ["127.0.0.1"]}])]},
                        "attest": {"mongodb_interface_isolation_not_required": True}}, "Not_a_Finding", "clientSource only"),
    ("MD7X-00-003350", {"mongodb": {"admin_db_users": [{"user": "x", "db": "admin", "roles": "root"}]}}, "Open", "malformed roles fail closed"),
    ("MD7X-00-003350", {"mongodb": {"custom_admin_roles": ["siteAdmin"],
                                    "admin_db_users": [{"user": "x", "db": "admin", "roles": [{"role": "siteAdmin", "db": "admin"}]}]}}, "Open", "custom admin role"),
    ("MD7X-00-003350", {"mongodb": {"approved_admin_server_addresses": ["192.0.2.10"],
                                    "admin_db_users": [dict(_ADM, authenticationRestrictions=[{"clientSource": ["127.0.0.1"], "serverAddress": ["192.0.2.10"]},
                                                                                             {"serverAddress": ["192.0.2.10"]}])]}},
     "Open", "a restriction document without clientSource admits any client"),
    ("MD7X-00-003350", RM(["mongodb/collection_status/admin_db_users"]), "Open", "users list without proof the query ran"),
    ("MD7X-00-005500", {"mongodb": {"files": {"data_dir_entries": [{"path": "/var/lib/mongo/journal", "type": "directory", "mode": "0750", "owner": "mongod", "group": "mongod"}]}}},
     "Open", "sub-directory more permissive than 700"),
    ("MD7X-00-005500", {"mongodb": {"files": {"data_dir_entries": [{"path": "/var/lib/mongo/x.wt", "type": "file", "mode": "0600", "owner": "root", "group": "mongod"}]}}},
     "Open", "file not owned by mongod"),
    ("MD7X-00-005500", {"mongodb": {"files": {"data_dir": {"mode": "0775"}}}}, "Open", "data directory more permissive than 755"),
    ("MD7X-00-000200", RM(["mongodb/config/security/ldap"], {"attest": {"mongodb_org_auth_without_ldap_mandate": True}}), "Not_a_Finding", "no LDAP mandate"),
    ("MD7X-00-000200", RM(["mongodb/config/security/ldap"]), "Open", "LDAP servers absent, not attested"),
    ("MD7X-00-008500", RM(["mongodb/config/security/kmip/serverCAFile"]), "Open", "kmip serverCAFile required"),
    ("MD7X-00-008500", RM(["mongodb/config/security/kmip"], {"attest": {"mongodb_at_rest_encryption_outside_mongodb": True}}), "Not_a_Finding", "volume encryption"),
    ("MD7X-00-006100", {"attest": {"mongodb_application_users_lack_getlog": False}}, "Open", "getLog not attested"),
]

_FX = lambda rules: {"mariadb": {"audit_filters": [{"filtername": "default", "rule": rules}]}}
MARIA_PROBES = [
    ("MADB-10-003750", {"mariadb": {"variables": {"default_password_lifetime": "181"}}}, "Open", "181 > 180"),
    ("MADB-10-003750", {"mariadb": {"variables": {"default_password_lifetime": "180"}}}, "Not_a_Finding", "180 or less"),
    ("MADB-10-003750", {"mariadb": {"variables": {"default_password_lifetime": "-1"}}}, "Open", "not a whole number"),
    ("MADB-10-003700", {"mariadb": {"variables": {"simple_password_check_letters_same_case": "0"}}}, "Open", "upper and lower case required"),
    ("MADB-10-003700", RM(["mariadb/variables/simple_password_check_other_characters"]), "Open", "plugin variable absent"),
    ("MADB-10-000100", {"mariadb": {"users": [{"user": "app_role", "host": "", "is_role": "Y", "max_user_connections": 0, "plugin": ""},
                                              {"user": "jdoe", "host": "%", "is_role": "N", "max_user_connections": 5, "plugin": "pam"}]}},
     "Not_a_Finding", "roles are not login accounts"),
    ("MADB-10-000100", {"mariadb": {"users": [{"user": "jdoe", "host": "%", "max_user_connections": 0, "plugin": "pam"}]}}, "Open", "row without is_role counts"),
    ("MADB-10-000100", {"mariadb": {"users": []}}, "Open", "no rows"),
    ("MADB-10-000200", {"mariadb": {"users": []}}, "Open", "empty users list does not pass vacuously"),
    ("MADB-10-000200", {"mariadb": {"users": [{"user": "root", "host": "localhost", "is_role": "N", "plugin": "unix_socket"}]},
                        "os": {"pam_mariadb_config_present": True}, "attest": {"mariadb_dbms_managed_accounts_documented_and_approved": True}},
     "Not_a_Finding", "PAM in place and DBMS-managed accounts approved"),
    ("MADB-10-003900", {"mariadb": {"users": [{"user": "app", "host": "%", "is_role": "N", "plugin": "ed25519"}]}}, "Not_a_Finding", "no PAM accounts"),
    ("MADB-10-007600", {"mariadb": {"variables": {"time_zone": "UTC", "system_time_zone": "EST"}}}, "Not_a_Finding", "time_zone UTC"),
    ("MADB-10-007600", {"mariadb": {"variables": {"time_zone": "-05:00"}}}, "Open", "not SYSTEM, not UTC"),
    ("MADB-10-004700", {"mariadb": {"variables": {"tcp_keepalive_time": "0"}}}, "Open", "0 is not set"),
    ("MADB-10-004700", RM(["mariadb/variables/tcp_nodelay"]), "Open", "tcp_nodelay absent"),
    ("MADB-10-009400", _FX({"query_event": ["DDL", "DCL"], "connect_event": "ALL", "table_event": "ALL"}), "Open", "ALL required"),
    ("MADB-10-009800", _FX({"query_event": ["DDL", "DCL"], "connect_event": "ALL", "table_event": "ALL"}), "Not_a_Finding", "DCL or ALL"),
    ("MADB-10-011700", _FX({"connect_events": ["CONNECT", "DISCONNECT"]}), "Not_a_Finding", "DISA's plural spelling read"),
    ("MADB-10-012000", {"mariadb": {"audit_filters": [{"filtername": "default", "rule": {"connect_event": "ALL"}},
                                                      {"filtername": "app", "rule": {"query_event": "ALL"}}]}}, "Open", "every filter"),
    ("MADB-10-011000", RM(["mariadb/status"]), "Not_a_Finding", "011000 does not read Server_audit_active"),
    ("MADB-10-009400", {"mariadb": {"status": {"Server_audit_active": "OFF"}}}, "Open", "audit plugin not active"),
    ("MADB-10-011400", _FX({"query_event": "ALL", "table_event": ["READ", "WRITE"]}), "Not_a_Finding", "QUERY and TABLE"),
    ("MADB-10-005200", {"mariadb": {"variables": {"innodb_encrypt_tables": "FORCE"}}}, "Not_a_Finding", "FORCE encrypts every table"),
    ("MADB-10-008600", RM(["mariadb/plugins/file_key_management"]), "Open", "key management plugin required"),
    ("MADB-10-004400", {"mariadb": {"variables": {"version_ssl_library": "OpenSSL 3.0.7 FIPS 1 Nov 2022"}}, "os": {"openssl_fips_provider_active": False}},
     "Open", "OpenSSL 3 needs an active FIPS provider, a fips version string is not enough"),
    ("MADB-10-004400", {"mariadb": {"variables": {"version_ssl_library": "OpenSSL 1.1.1k  FIPS 25 Mar 2021"}}, "os": {"openssl_fips_provider_active": False}},
     "Not_a_Finding", "1.x FIPS build"),
    ("MADB-10-004400", {"os": {"crypto_fips_enabled": "0"}}, "Open", "OS FIPS off"),
    ("MADB-10-008000", {"mariadb": {"files": {"my_cnf": {"mode": "0400"}}}}, "Open", "owner must have read and write"),
    ("MADB-10-008000", {"mariadb": {"files": {"my_cnf": {"mode": "0600"}}}}, "Not_a_Finding", "0600 root"),
    ("MADB-10-004100", {"mariadb": {"files": {"ssl": [{"path": "/etc/my.cnf.d/certs/ca.pem", "mode": "0440", "owner": "mysql", "group": "mysql"}]}}},
     "Open", "ssl_key configured but its file was not stat'ed"),
    ("MADB-10-004100", {"mariadb": {"files": {"ssl": [{"path": f"/etc/my.cnf.d/certs/{n}.pem", "mode": "0440", "owner": "mysql", "group": "mysql"}
                                                      for n in ("ca", "server-cert", "server-key")]}}},
     "Not_a_Finding", "user and group read"),
    ("MADB-10-004100", {"mariadb": {"files": {"ssl": [{"path": "/etc/my.cnf.d/certs/server-key.pem", "mode": "0460", "owner": "mysql", "group": "mysql"}]}}},
     "Open", "group write"),
    ("MADB-10-004100", {"mariadb": {"variables": {**GV["mariadb"]["variables"], "ssl_crlpath": "/etc/my.cnf.d/crl"},
                                    "files": {"ssl": [{"path": f"/etc/my.cnf.d/certs/{n}.pem", "mode": "0400", "owner": "mysql", "group": "mysql"}
                                                      for n in ("ca", "server-cert", "server-key")] +
                                                     [{"path": "/etc/my.cnf.d/crl", "type": "directory", "mode": "0550", "owner": "mysql", "group": "mysql"}]}}},
     "Not_a_Finding", "ssl_crlpath directory 550"),
    ("MADB-10-004100", {"mariadb": {"variables": {**GV["mariadb"]["variables"], "ssl_key": "server-key.pem"},
                                    "files": {"ssl": [{"path": f"/var/lib/mysql/{n}.pem", "mode": "0400", "owner": "mysql", "group": "mysql"}
                                                      for n in ("server-key",)] +
                                                     [{"path": f"/etc/my.cnf.d/certs/{n}.pem", "mode": "0400", "owner": "mysql", "group": "mysql"}
                                                      for n in ("ca", "server-cert")]}}},
     "Not_a_Finding", "ssl_key relative to datadir"),
    ("MADB-10-004100", RM(["mariadb/variables/ssl_crlpath"]), "Open", "ssl_crlpath variable not collected"),
    ("MADB-10-004100", {"mariadb": {"variables": {**GV["mariadb"]["variables"], "ssl_key": "key.pem"}}}, "Open",
     "a relative ssl_key matches only a whole file name (server-key.pem is not key.pem)"),
    ("MADB-10-004100", {"mariadb": {"files": {"ssl": [{"path": "/etc/my.cnf.d/certs/ca.pem", "mode": "0550", "owner": "mysql", "group": "mysql"}]}}},
     "Open", "a file may not carry execute"),
    ("MADB-10-009200", RM(["mariadb/packages"], {"mariadb": {"packages": {}}}), "Open", "no MariaDB packages collected"),
    ("MADB-10-012600", {"mariadb": {"variables": {"version": "10.6.25-MariaDB-log"}}}, "Open", "Community build"),
    ("MADB-10-008300", {"mariadb": {"variables": {"idle_transaction_timeout": 600}}}, "Not_a_Finding", "a JSON number is read too"),
]

PLATFORMS = {
    "mongodb_enterprise_7": {"catalog": "mongodb_enterprise_advanced_7_x", "pkg": "mongodb_enterprise_7",
                             "platform": "MongoDB Enterprise Advanced 7.x", "domains": "[database]",
                             "contract": MONGO_CONTRACT, "helpers": MONGO_HELPERS, "rules": MONGO_RULES,
                             "partial": {"mongodb": {"auth_schema_version": 5}}, "probes": MONGO_PROBES},
    "mariadb_enterprise_10": {"catalog": "mariadb_enterprise_10_x", "pkg": "mariadb_enterprise_10",
                              "platform": "MariaDB Enterprise 10.x", "domains": "[database]",
                              "contract": MARIA_CONTRACT, "helpers": MARIA_HELPERS, "rules": MARIA_RULES,
                              "partial": {"mariadb": {"variables": {"log_bin": "ON"}}}, "probes": MARIA_PROBES},
}

if __name__ == "__main__":
    for key in (sys.argv[1:] or list(PLATFORMS)):
        if key not in PLATFORMS:
            raise SystemExit(f"unknown platform {key}; known: {', '.join(PLATFORMS)}")
        emit(key, PLATFORMS[key])
