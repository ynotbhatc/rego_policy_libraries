# CIS module generators

Generators that build a CIS benchmark module from a workbook or text extraction the
operator supplies locally. Those files are CIS-licensed and are not committed.
Each script checks recommendation ids (and, where noted, a keyword of the
workbook title) against its hand-authored logic table, then emits the module
and its tests.

Emitted wording is original. `neutralize.py` rewrites a workbook title into a
short description of the check before anything is written. The benchmark
sentence is not copied into the module, the tests, or the committed keyword
digest. See CONTRIBUTING.md, "No verbatim CIS benchmark text."

File modes in the Linux generators (2026-12-17). A file mode is read from a string of octal digits only
("0644", "644", "600"): `octal()` in the `HELPERS` of `gen_rhel_9.py`, `gen_ubuntu_26_04.py` and `gen_suse_16.py`
no longer formats its argument, because the JSON number 644 and the number 420 (the same file, sent as the stat
mode) cannot be told apart. `file_mode_evidence.py` writes the `x_<id>` rules for every control whose pass rule
reads a file mode, directly or through a helper: a mode that was sent as anything else fails the control with
`<id>: evidence invalid — <fact> cannot be read as a file mode (got <type> <value>): ...` in place of the plain
"not met" finding. Nothing is declared per control; a `mode_within(...)` call that cannot be followed back to an
input path aborts the run. A umask follows the same rule (`umask_facts` on the Spec).

File modes in the non-Linux generators (2026-12-18). `gen_nginx.py`, `gen_apache.py` and `gen_docker.py` declare the
file modes a control reads with the `modes` key of `cis_genlib.emit_control`: `[{"label", "iter", "expr"}]`, written by
hand per control (a label with `%v` takes the key of the iterated entry). Each entry becomes an `x_<id>` rule that
fires when the control does not pass and the mode was sent as anything but a string of octal digits
(`<id>: evidence invalid — <fact> cannot be read as a file mode (got <type> <value>): ...`), forwarded into the
section set, and the plain finding is suppressed while it fires. `gen_postgresql.py` does the same with the `modes`
argument of `postgresql_17_spec.A` (shared by 16, 17 and 18). The modules that are not generated (Oracle, EKS,
MySQL server, Kubernetes master node) carry the same rule by hand.

Unreadable rows in the Linux generators (2026-12-20). A row a check cannot read is missing evidence, never a row to
leave out: `crit()` (critical_files.analysis) needs a file name in every row, the firewalld checks need the interface
list of every zone (`zone_out_of_scope`: an ACCEPT zone is exempt only with an empty `sources` list and a `default_zone` fact that names another zone), and 22.04's 1.6.1 the path of every motd file. An either-or pair falls back to its second source
only when the first was not sent at all (`kernel_args_absent`); a unit entry needs `status` and `state`
(`unit_reported`); a numeric field is a whole number or its plain decimal text (`fnum`), and
`tests/test_numbers_as_text.rego` of every Linux module checks that the number and its text give the same findings at
-1, 0, 1 and at the all-pass value and beside it (the hand-written modules: `number_of`, and `count_of` for counts); a zone
that fails 4.1.4 is a finding of its own that names the zone (`zone_failures`, spec `named_fails`); and 7.2.2 of the Debian, Ubuntu and SUSE modules reads `password_empty` or the has_password / locked
pair (`password_set`). The same run brought the generators back in step with guards that had been added to their
output by hand (`pam_arg_in_range`, the `is_number` lines). `gen_rhel_8.py` and `gen_rocky_linux_8.py` still emit a
`findings` field that the committed roll-ups do not have, and the profile tests split by hand into slices are not
emitted: merge a regeneration, do not copy it.

Typed evidence (2026-11-24). `cis_genlib.emit_control` takes two optional keys on a control: `typed`, a list of
Rego set expressions that name wrong-typed facts the check reads (each becomes `<id>: evidence invalid — <path>
must be <type>, got <value>` and fails the recommendation in place of the plain finding), and `empty`, a
`(list expression, wording)` pair for a list that was collected and holds nothing (a failed recommendation with
its own wording, where an absent key stays "evidence missing"). `cis_genlib.LEVEL_HELPERS` is the shared
Level 1 / Level 2 selection: `input.cis_profile.level` must be the number 1 or 2; any other value is an evidence
finding, the report is scoped at Level 2 and every Level 2 recommendation fails with it. `gen_palo_alto.py`,
`gen_esxi.py` and `gen_cisco_ios_xe_17.py` use it (the first two use all three keys); `gen_ios_27.py` carries the same selector rule for level and ownership. The other
generators that select a level still default a bad value to Level 2 and should move to `LEVEL_HELPERS` when they
are next run.

- `gen_oracle_db_23ai.py <23ai.txt>` — CIS Oracle Database 23ai Benchmark v1.0.0,
  all 87 recommendations. Logic is written from each recommendation's audit SQL:
  parameter and profile checks read the queried value, privilege checks read the
  rows the query returns, audit checks read the enabled unified-audit options; the
  nine Manual recommendations are attestation booleans. The input contract is the
  Oracle Database 19c STIG module's, so one collector feeds both. Deprecated:
  CIS renamed the benchmark to 26ai (below).

- `gen_oracle_db_26ai.py <workbook.xlsx>` — CIS Oracle Database 26ai Benchmark v1.0.0,
  all 94 recommendations (81 Automated, 13 Manual), from the CIS workbook (needs
  openpyxl). Ids, Automated/Manual status and the three Level 1 profiles
  (RDBMS; RDBMS on Linux / Windows host) are read from the workbook; the logic table
  carries over the 23ai logic plus the seven new recommendations. Automated checks
  fail closed with an "evidence missing" message per recommendation, and the
  generated tests give every recommendation a pass, a fail and (Automated) an
  evidence-missing case. Same input contract as 23ai.

- `gen_windows_server_2022.py <workbook.xlsx>` — CIS Microsoft Windows Server 2022 Benchmark v5.1.0, all
  408 recommendations, from the benchmark's Excel workbook (Combined Profiles sheet, read with the standard
  library). Registry checks are derived from each audit procedure, with the operator taken from the title;
  account policy, user rights and the Manual recommendations come from hand-written tables in the script.
  The evaluator and its unit tests are templates beside it (`windows_lib.rego.tmpl`,
  `windows_lib_test.rego.tmpl`); the per-recommendation tests are generated by
  `gen_windows_server_2022_tests.py`. Run `python3 scripts/coverage_stamp.py` afterwards.

- `gen_windows_server_2019.py <workbook.xlsx>`: CIS Microsoft Windows Server 2019 Benchmark v5.0.0,
  400 recommendations (393 in the L1/L2 x DC/MS profiles plus 7 opt-in Next Generation). Reuses the
  2022 generator's reader, check derivation and test builder; holds only the 2019 tables.

- `gen_windows_server_2016.py <workbook.xlsx>`: CIS Microsoft Windows Server 2016 Benchmark v4.0.0,
  422 recommendations (420 Automated, 2 Manual; 415 in the L1/L2 x DC/MS profiles plus 7 opt-in Next
  Generation). The 2019 generator pointed at the 2016 workbook: same reader, derivation, evaluator template,
  report contract and test builder. Holds only what differs: the folding of a sheet that lists each
  recommendation once per profile with a tier prefix on the title, the 2016 tables (account policy, the older
  2.3.1.x numbering, the time-zone right, registry overrides restated per id with a title keyword), a minimum
  inside a several-value row (18.10.93.4.2) and a conditionally allowed principal (2.2.33). Writes
  `benchmarks/cis/windows_server_2016_modular/` including its README, and formats it with `opa fmt` when
  `opa` is on the path.

- `gen_windows_server_2025.py <workbook.xlsx>`: CIS Microsoft Windows Server 2025 Benchmark v2.1.1,
  428 recommendations (426 Automated, 2 Manual: 1.2.3, 2.3.11.5; 420 in the L1/L2 x DC/MS profiles plus 8
  opt-in Next Generation). The 2019 generator pointed at the 2025 workbook, as the 2016 generator does, and it
  reuses the 2016 generator's evaluator text and report entrypoint. It holds only what differs: folding a sheet
  that lists each recommendation once per profile (no tier prefix on the title, and a "(DC only)" / "(MS only)"
  suffix must agree with the profile column), the 2025 tables (the 2022 ones restated with a title keyword per
  id, the PrintSpooler restricted SID, the new Manual id), an abort when a user-rights title continues past its
  principal list, and tests for the per-role pairs that read one value (18.9.41.1/2, 18.9.5.5/6) and for both
  registry views of 18.4.4. Writes `benchmarks/cis/windows_server_2025_modular/` (key `cis_windows_server_2025`)
  including its README, and formats it with `opa fmt` when `opa` is on the path.

  The Windows generators (2025, 2022, 2019, 2016, 10, 11) remove and overwrite only their own output, recognised by
  the "Generated by" / "Copied into" / "Written into ... tools/cis_generators/<script>" comment that opens
  every file they write (`remove_generated` and `write_generated` in `gen_windows_server_2022.py`).
  Hand-written files in a module directory, such as the framework-key bridges `cis_windows_2019_key_main.rego`
  and `cis_windows_2022_key_main.rego`, are left in place, and a generator aborts rather than overwrite one.

  Value types (all six Windows generators, 2026-11-24): the type the audit procedure states for a registry value
  is part of the check. A row with no `vtype` reads a `REG_DWORD` and accepts a JSON number only; `"vtype": "sz"`
  (a fifth element on a `reg_all` item) is a number held in a `REG_SZ` and accepts the string only;
  `"vtype": "any"` is a row whose audit procedure states both types or none, where either is read. Numeric
  `secedit` keys and `auditpol` setting values are numbers; a user right is a list of SID strings. A value of the
  wrong type fails the row and its finding ends `-- evidence: <input path> is not a number (got string)`.
  `stated_types`, `vtype` and `typed` in `gen_windows_server_2022.py` derive it; the evaluator side is `_as`,
  `_reads` and `_type_problem` in `windows_lib.rego.tmpl`. A tier selector (`next_generation`, `bitlocker`) that
  is supplied but is not a boolean puts its tier's rows in scope as not assessed
  (`windows_lib_selector.rego.tmpl`, shared by the server template and the Windows 10/11 profile block). The
  generated fixtures hold each value as the collector sends it, and `test_lib.rego` retypes every number of the
  all-pass fixture and requires every typed row to fail.

  Regenerating: the committed modules are the generator output plus three things a plain run does not
  reproduce: the `custom.coverage` stamps (`python3 scripts/coverage_stamp.py`), `opa fmt`, and hand edits
  made after generation by #337/#338 (`is_number` guards in the `*_main.rego` and 2025 `*_complete.rego`
  files, the "#300 type traps" tests appended to the lib tests, and `findings` in `control_results`, which the
  generator emits for every module but only the 2022 module was regenerated with). Diff a regeneration against
  the tree before committing it.

  Per-control results (all six Windows generators): `compliance_report.control_results` holds one object per
  recommendation in natural id order, `{id, status, basis, in_scope, profile, evidence}`, and
  `control_result_counts` the count per status. Status is one of `pass`, `fail`, `evidence_missing` (the row's
  `not_assessed`: facts not collected, or no server role for a role-specific row), `not_attested` (a Manual
  recommendation in scope without an admissible attestation) and `not_applicable` (outside `input.cis_profile`).
  `profile` is the row's tier/role tags (`L1_MS`, `L2_DC`, `NG_MS`; `L1`, `L2`, `BL`, `NG` on Windows 10/11) and
  `evidence` the input paths the row reads (`secedit.privilege_rights.<right>`, `registry.<HKLM path>.<value>`,
  `audit_policy.<GUID>`, `attestations`). The static part is the `CONTROL_INDEX` literal that
  `gen_windows_server_2022.control_index` appends to the aggregation module; only the status is computed at
  evaluation time, from the section rows' statuses and the attestation ledger. `test_control_results.rego`
  (`gen_windows_server_2022_tests.control_results_tests`) checks the invariants: exactly the benchmark ids in order;
  in-scope count = `total_controls`; fail + evidence_missing + not_attested = `failed_controls`; a control is
  failing exactly when a violation message cites its id, with the matching kind; nothing passes on empty input;
  the compliant fixtures yield only pass and not_applicable.

  User rights are derived once, in `gen_windows_server_2022.derive_rights`, for every Windows generator. A deny
  right (`SeDeny*`) that a workbook states with "is set to" is evaluated as "to include": every named principal
  must be denied and denying more is allowed, since a shorter deny list is the weaker state. Each generator lists
  the ids it expects in `DENY_IS_SET_TO` (2016: 2.2.27; 2019, 2022, 2025: 2.2.26; Windows 10/11: none) and aborts
  if any other id is affected or a listed one is not.

- `gen_windows_10.py <workbook.xlsx>`: CIS Microsoft Windows 10 Enterprise Benchmark v5.0.0, 501
  recommendations (499 Automated, 2 Manual) -- 337 Level 1, 102 Level 2, 49 BitLocker and 13 Next Generation
  Windows Security, the last two opt-in. The 2022 generator's reader, derivation and fixture builder with the
  workstation profile model in place of the server roles (`input.cis_profile`: level, bitlocker,
  next_generation); folds the Combined Profiles rows CIS repeats per combined profile into one recommendation.
  Adds a numeric must-not-equal comparison and a `reg_key_values` kind (numbered values under one key).
  Writes `benchmarks/cis/windows_10_modular/`; run `python3 scripts/coverage_stamp.py` afterwards.

- `gen_windows_11.py <workbook.xlsx>`: CIS Microsoft Windows 11 Enterprise Benchmark v5.1.0, 535
  recommendations (533 Automated, 2 Manual) -- 373 Level 1, 117 Level 2, 45 BitLocker; no Next Generation
  profile in this release. The Windows 10 generator pointed at the Windows 11 workbook; holds only the ids that
  shift (2.3.1.x, 2.3.11.5, 18.9.7.1.2) and the entries Windows 11 lacks. Writes `benchmarks/cis/windows_11_modular/`.

- `gen_suse_16.py <workbook.xlsx> [fields.json]`: CIS SUSE Linux Enterprise 16 Benchmark v1.0.0,
  336 recommendations across 22 section packages in the rhel_9 layout. Aborts on any count, status
  or logic mismatch with the workbook. Audit rules (6.2.3.1-6.2.3.32) are required in the on-disk rules
  (`auditd.rules`) AND the running rules (`auditd.active_rules`); `arch=b64` for 6.2.3.16-6.2.3.18, the
  architectures the verify text names, any architecture elsewhere.

- `gen_ubuntu_26_04.py <workbook.xlsx> [fields.json]`: CIS Ubuntu Linux 26.04 LTS Benchmark v1.0.0,
  350 recommendations across 21 section packages, adapted from `gen_suse_16.py` (apt/dpkg, AppArmor,
  ufw, Ubuntu unit names). Each logic entry carries a title keyword; the run aborts on any count, status,
  logic or keyword mismatch with the workbook. Audit rules (6.2.3.1-6.2.3.33) are required in the on-disk
  rules (`auditd.rules`) AND the running rules (`auditd.active_rules`); `audit(..., arches=)` takes the
  architectures per entry (False any, True both, a tuple, or one tuple per rule source), set from the
  procedure's verify text: both for 6.2.3.2 and 6.2.3.32, `arch=b64` for 6.2.3.18-6.2.3.21. The ids whose only
  `arch=b32` line is in the example output are listed in `EXAMPLE_ONLY_B32` and not required. The 24.04,
  Debian 12 and Debian 13 generators use the same builder and `audit_src_*` helpers.

- `gen_ubuntu_24_04.py <workbook.xlsx> [fields.json]`: CIS Ubuntu Linux 24.04 LTS Benchmark v2.0.1,
  332 recommendations (317 Automated, 15 Manual) into `benchmarks/cis/ubuntu_24_04/`, in the ubuntu_26_04
  layout and on its input contract. Imports `gen_ubuntu_26_04.py` for the reader, builders, helpers and
  emitters and holds only the 24.04 differences: the renumbering table, the 26.04 entries 24.04 lacks, and the
  entries written from the 24.04 audit procedures (both-architecture audit rules, Automated post-quantum key
  exchange, ListenAddress and so on). Same abort rules as the 26.04 generator. Writes only generated files:
  the hand-written `cis_ubuntu_2404_key_main.rego` bridge and README stay. Run `opa fmt -w` afterwards.
- `gen_ubuntu_22_04.py <workbook.xlsx> [fields.json]`: CIS Ubuntu Linux 22.04 LTS Benchmark v3.0.0, 306
  recommendations (290 Automated, 16 Manual), replacing the earlier hand-written `benchmarks/cis/ubuntu_22_04/`
  under the same `cis_ubuntu_22_04.main` entrypoint and `cis_ubuntu_2204` framework key. Imports
  `gen_ubuntu_26_04.py` (reader, builders, helpers, emitters) and `gen_ubuntu_24_04.py` (logic table), both
  unmodified. Recommendations whose 22.04 audit procedure matches the 24.04 one take its logic by id or through a
  renumbering table. The rest are written from the 22.04 audits: audit rules required on disk and running with a
  key, a declared `logging_method` for the journald/rsyslog pair, separate GDM settings and lock checks, and the
  pam_pwhistory arguments. Same abort rules as the 24.04 generator. Formats its own output with `opa fmt`; the
  key bridge and the README are kept by hand.
- `gen_debian_12.py <workbook.xlsx> [fields.json]`: CIS Debian Linux 12 Benchmark v2.0.1, 331 recommendations
  (316 Automated, 15 Manual) across the same 21 section packages, into the new `benchmarks/cis/debian_12/`
  (key `cis_debian_12`). Imports `gen_ubuntu_26_04.py`'s reader, builders, helpers and emitters without changing
  it: recommendations whose Debian 12 audit matches the Ubuntu one reuse its logic, by id or through a renumbering
  table, and the rest (Debian audit wording, both-architecture syscall rules, 6 new recommendations) are written
  in the script. Same input contract as ubuntu_26_04 plus five facts listed in the module README. Aborts on any
  count, id, status or title-keyword mismatch; formats its own output with `opa fmt`.
- `gen_debian_13.py <workbook.xlsx> [fields.json]`: CIS Debian Linux 13 Benchmark v1.1.1, 350
  recommendations (333 Automated, 17 Manual) across 21 section packages, into `benchmarks/cis/debian_13/`
  (key `cis_debian_13`). The workbook has the ids, statuses and profiles of Ubuntu 26.04 LTS v1.0.0, so the
  script imports `gen_ubuntu_26_04.py` unmodified (reader, builders, logic table, emitters) and holds only
  what differs: 6.2.3.2 (`execve` and `execveat`, both architectures), the os-release ID in the banner
  checks, `violation_count` in the report, and Debian test fixtures. Every workbook check runs again against
  the Debian workbook (count, status, per-profile counts, a title keyword per logic entry); any mismatch
  aborts. Same input contract as ubuntu_26_04. Needs `opa` on the PATH: the output is passed through `opa fmt`.

- `gen_sql_server_2025.py <workbook.xlsx> <repo root>`: CIS Microsoft SQL Server 2025 Benchmark v1.0.0,
  49 recommendations; Database Engine and AWS RDS profiles (`input.cis_profile.platform`).

- `gen_sql_server_2022.py <workbook.xlsx> <repo root>`: CIS Microsoft SQL Server 2022 Benchmark v1.3.0,
  48 recommendations (key `cis_sql_server_2022`). The workbook matches SQL Server 2025 v1.0.0 minus 3.15, so the
  script imports `gen_sql_server_2025.py` unmodified (reader, logic table, helpers) and holds only what differs:
  no 3.15, a title keyword per logic entry, per-profile counts, and the report bridge (`failed_controls`).
  Any count, id, status, profile or keyword mismatch aborts. Same input contract as sql_server_2025;
  needs `opa` on the PATH for `opa fmt`.

- `gen_intune_defender_antivirus.py <workbook.xlsx> <repo root>`: CIS Microsoft Intune for Microsoft
  Defender Antivirus Benchmark v1.0.0, 55 recommendations keyed by CSP setting name.

- `gen_postgresql_17.py <workbook.xlsx> <benchmarks/cis/postgresql>`: CIS PostgreSQL 17 Benchmark v1.1.0,
  72 recommendations; per-control logic lives in `postgresql_17_spec.py`. Run `opa fmt -w` afterwards.
  The three PostgreSQL generators (`gen_postgresql_16.py`, `_17.py`, `_18.py`) are one-line wrappers over
  `gen_postgresql.py <version> <workbook.xlsx> <out_dir>`. The 17 logic table is the shared base;
  `postgresql_versions.py` records, per version, the recommendations that are dropped or decided differently
  (16: no 4.10, 4.8/6.8/6.10 diverge; 18: 3.1.20, 4.8, 6.2, 6.8, 6.10 diverge) and the install paths. 16 (71
  recommendations, CIS PostgreSQL 16 Benchmark v1.1.0) and 18 (72, v1.0.0) are written into their own
  directories `benchmarks/cis/postgresql_16` and `postgresql_18` (module, `cis_postgresql_<v>_main.rego`
  bridge under the key `cis_postgresql_<v>`, generated tests, README); 17 keeps its place in
  `benchmarks/cis/postgresql` and has its pinned bridge there (`cis_postgresql_17`). The version-agnostic key
  `cis_postgresql` resolves to the latest version carried: the run of the version flagged `default_key` in
  `postgresql_versions.py` (18 today) also writes `benchmarks/cis/postgresql/cis_postgresql_main.rego` and its
  test, so adding a newer version means moving that flag. Same `input.postgresql` fact contract; the new facts are listed in each
  module's README and header. Ids and Automated/Manual status are checked against the workbook, and the run
  aborts on any difference. Run `opa fmt -w` afterwards.

- `dump_workbook.py <workbook.xlsx> <out.json>`, then `gen_nginx.py <out.json> benchmarks/cis/nginx` or
  `gen_fortigate.py <out.json> benchmarks/cis/network_devices/fortinet`: CIS NGINX Benchmark v3.1.0
  (44 recommendations) and CIS FortiGate 7.4.x Benchmark v1.0.1 (64). Shared emitter: `cis_genlib.py`.

- `dump_workbook.py <workbook.xlsx> <out.json>`, then `gen_apache.py <out.json> benchmarks/cis/apache`: CIS Apache HTTP
  Server 2.4 Benchmark v2.4.0, all 86 recommendations (57 Level 1, 29 Level 2) into the existing `cis.apache_2_4`
  package. 6 judgement recommendations are attestations; the other 80 are decided from collected facts (directives,
  `<Directory>` blocks, modules, permissions, probes) and fail closed with an evidence-missing message. Sections 11
  (SELinux) and 12 (AppArmor) are selected by `input.apache.platform.mac`. Run `opa fmt -w` afterwards.

- `dump_workbook.py <workbook.xlsx> <out.json>`, then `gen_kubernetes.py <out.json> benchmarks/cis/kubernetes`: CIS
  Kubernetes Benchmark v2.1.0, all 134 recommendations (65 Automated, 69 Manual) across the Level 1/Level 2 Master
  Node and Worker Node profiles, which `input.cis_profile` (`level`, `role`) selects. Replaces the earlier hand-written
  module in place and keeps the `cis_kubernetes.main` entrypoint. 97 are decided from facts on the DISA Kubernetes
  STIG module's input contract (flag maps, kubelet configuration, `files.<group>` with octal bit-mask modes) and fail
  closed; 37 judgement items are attestations. Aborts on any id, count, status, profile or title-keyword mismatch
  with the workbook. Run `opa fmt -w` afterwards.
- `dump_workbook.py <workbook.xlsx> <out.json>`, then `gen_docker.py <out.json> benchmarks/cis/docker`: CIS Docker Benchmark
  v1.9.0, all 117 recommendations (23 Automated, 94 Manual; 78 Level 1 and 30 Level 2 Docker on Linux, 9 Docker Swarm),
  replacing the old v1.8.0 module under the same `cis_docker` package and `cis_docker.main` entrypoint. 103 are decided
  from collected facts (`docker info`/`version`, effective daemon settings, `docker inspect` per container, image and
  network, octal modes and ownership of the daemon files, `auditctl -l` rules shared with the Linux modules, swarm
  listeners) and fail closed; 14 judgement recommendations are attestations. `input.cis_profile` selects the level, and
  the Swarm recommendations apply from the collected swarm state, which the report states in `swarm_profile`. The
  generator has its own loader (this workbook has no Combined Profiles sheet) and owns `docker_helpers.rego.tmpl`, the
  helper block it emits. Every logic entry carries a title keyword; the run aborts on any count, id, status, profile
  or keyword mismatch. Run `opa fmt -w` afterwards.
- `dump_workbook.py <workbook.xlsx> <out.json>`, then `gen_palo_alto.py <out.json> benchmarks/cis/network_devices/palo_alto`
  and `opa fmt -w benchmarks/cis/network_devices/palo_alto`: CIS Palo Alto Firewall 11 Benchmark v1.2.1, all 79
  recommendations (69 Level 1, 10 Level 2, selected by `input.cis_profile.level`), replacing the earlier hand-written
  module in place under the same package `cis_palo_alto_panos` and adding the `cis_palo_alto_panos.main` entrypoint.
  The FortiGate pattern on the shared emitter: 66 checks read the running configuration converted to JSON
  (`input.panos_config`) and fail closed with an evidence-missing message; 13 judgement items are attestations.
  Each logic entry carries a title keyword and the script's own wording replaces the workbook title; the run aborts
  on any count, id, status, level or keyword mismatch.

- `dump_workbook.py <workbook.xlsx> <out.json>`, then `gen_openshift.py <out.json> benchmarks/cis/openshift`: CIS Red Hat
  OpenShift Container Platform Benchmark v2.0.0, all 115 recommendations (13 Automated, 102 Manual; 99 Level 1, 16
  Level 2, selected by `input.cis_profile.level`), replacing the earlier hand-written module in place under the same
  `cis_openshift_4` package and `cis_openshift.main` entrypoint. The gen_kubernetes.py pattern on the `cis_genlib.py`
  emitter; the logic table, helper block, green fixture and extra tests live in `openshift_spec.py` (the file-mode and
  flag helpers are copied from gen_kubernetes.py, which cannot be imported because it reads its workbook at import
  time). 101 are decided from facts read the way each audit reads them (configmap `config.yaml` argument lists, operator
  and config CRs, kubelet configz per node, etcd command lines per member, file stats per node or pod, SCCs, metrics
  probes) and fail closed; 14 judgement items are attestations. Every logic entry carries a title keyword; the run
  aborts on any count, id, status, profile or keyword mismatch, writes only files that carry its "Generated by" line,
  and formats its output with `opa fmt` when `opa` is on the PATH.
- `gen_rhel_9.py <workbook.xlsx> [fields.json]`: CIS Red Hat Enterprise Linux 9 Benchmark v3.0.0,
  352 recommendations, written into the existing rhel_9 package paths (14 section packages, roll-up
  `cis_rhel9`, bridge `cis_rhel9.main`, Level 2 view `cis_rhel9.l2`) on the shared Linux mapper
  contract. Aborts on any count, status, logic or title-keyword mismatch with the workbook. Audit rules
  (6.2.3.1-6.2.3.33) are required in the on-disk rules (`auditd.rules`, /etc/audit/rules.d/*.rules) AND the
  running rules (`auditd.active_rules`, `auditctl -l`), syscall rules for the architectures the audit lists
  (`audit()` takes them explicitly per syscall entry); 6.1.3.1 judges `log_file_permissions.analysis` by the
  benchmark's class table, with the per-entry `owner_has_login_shell` and `owner_primary_group` for
  service-account logs. `gen_amazon_linux_2023.py` uses the same `audit()` builder.

  Per-control results (rhel_9, rocky_linux_9, rhel_8, rocky_linux_8): `emit_module` writes, beside each
  section's violation rules, a status rule per recommendation read from the same predicates (`evidence_missing`
  when `not e_<id>`, `pass` when `p_<id>`, `fail` otherwise; Manual: `pass` when attested, else `not_attested`) and a
  `control_status` map; the roll-up adds `CONTROL_INDEX` (id, basis, the workbook profile names, the logic entry's
  `reads` as dotted input paths) and applies profile scope (`not_applicable` outside `applicable_ids`); the main
  report carries `control_results` and `control_result_counts`. `test_<pkg>_control_results.rego` checks the same
  invariants as the Windows modules (ids and order, totals, failing iff cited with the matching message kind, empty
  input, a compliant fixture merged from every logic entry's passing input, a mixed input with every status).
  `emit_control` is unchanged, so `gen_amazon_linux_2023.py` output does not change.

  The same contract for the other generated Linux modules (Ubuntu 22.04, 24.04, 26.04, Debian 12, 13, SUSE 16, Amazon
  Linux 2023, 2026-12-26) comes from `linux_control_results.py`, called by the emitters of `gen_ubuntu_26_04.py`
  (which the 24.04, 22.04 and Debian generators reuse), `gen_suse_16.py` and `gen_amazon_linux_2023.py`: `status_block`
  after a section's controls (it also reads `x_<id>`, the evidence-invalid findings, where the section has them),
  `rollup_block` (CONTROL_INDEX from each logic entry's `reads`; aborts on an entry that names none), `MAIN_HELPERS` /
  `MAIN_FIELDS` for the bridge, and `emit_tests` for `tests/test_<pkg>_control_results.rego`, whose compliant host is
  the module's hand-kept all-pass fixture (`data.<pkg>.all_pass_fixture_test.fixture_compliant`). The generated main
  smoke tests are hand-edited after generation (timeout slices) and `test_pam.rego` carries hand-added regressions:
  after a regeneration restore those from the tree and keep only the new key names in the key-set test.

  Profile selection and number typing (rhel_9, rocky_linux_9, rhel_8, rocky_linux_8, 2026-11-24): there is no
  default profile. `input.profile` that is absent, null, not a string or not a recognised name evaluates every
  recommendation, reports `"profile": "unrecognised"` and one `PROFILE NOT SELECTED` violation, is never compliant,
  and reports `compliance_percentage` as null with `compliance_percentage_reason` (no 99.999 cap). Numeric facts the
  collector sends in their own field (`pam.pass_max_days`, `chronyd.servers_configured`, the shadow aging fields, ...)
  are whole JSON numbers; a decimal string, a fraction, null or a boolean fails the recommendation with an evidence
  finding. The generator's compliant fixture states `profile: level2_server` so that every recommendation is in scope.
- `gen_rocky_linux_9.py <workbook.xlsx> [fields.json]`: CIS Rocky Linux 9 Benchmark v3.0.0, 352
  recommendations (329 Automated, 23 Manual) into `benchmarks/cis/rocky_linux_9/`, package
  `cis_rocky_linux_9`. Holds no logic of its own: it configures `gen_rhel_9.py` (`configure()`: output
  directory, package, METADATA framework and domains, no extended-hardening modules, a `violation_count`
  report field) and runs its reader, logic table and emitter against the Rocky workbook. On top of the
  count, status, logic and title-keyword checks it aborts unless a digest of every id, status, profile and
  audit procedure equals the one the logic table was written from, so the shared logic is verified against
  the Rocky workbook, not assumed.
- `gen_rhel_8.py <workbook.xlsx> [fields.json]`: CIS Red Hat Enterprise Linux 8 Benchmark v4.0.0, all 322
  recommendations (299 Automated, 23 Manual), replacing the earlier hand-written module in `benchmarks/cis/rhel_8/`
  under the same packages (`cis_rhel8.<section>`, roll-up `cis_rhel8`, bridge `cis_rhel8.main`, Level 2 view
  `cis_rhel8.l2`) and section keys. Imports `gen_rhel_9.py` (reader, builders, helpers, emitters) without changing
  it; a RHEL 9 logic entry is reused through `same(<rhel 8 id>, <rhel 9 id>)` only where the audit procedures check
  the same thing, and the rest (crypto policy, sshd crypto policy, journald/rsyslog method, both-source and
  both-architecture audit rules, ...) is written from the RHEL 8 audit procedures. Aborts on any count, status,
  logic or title-keyword mismatch, and unless a digest of every id, status, profile and audit procedure equals the
  one the table was written from. Run `opa fmt -w benchmarks/cis/rhel_8` afterwards.
- `gen_rocky_linux_8.py <workbook.xlsx> [fields.json]`: CIS Rocky Linux 8 Benchmark v3.0.0, 322 recommendations
  (299 Automated, 23 Manual) into `benchmarks/cis/rocky_linux_8/`, package `cis_rocky_linux_8`, replacing the
  earlier hand-written module. Holds no logic of its own: it configures `gen_rhel_8.py` (output directory, package,
  METADATA framework and domains); the Rocky workbook has the same ids, titles, statuses, profiles and audit
  procedures as RHEL 8 v4.0.0, which the run verifies through the RHEL 8 audit digest. Run
  `opa fmt -w benchmarks/cis/rocky_linux_8` afterwards.
- `gen_amazon_linux_2023.py <workbook.xlsx> [fields.json]`: CIS Amazon Linux 2023 Benchmark v1.0.0,
  all 243 recommendations (217 Automated, 26 Manual; 179 Level 1, 64 Level 2 Server), replacing the earlier
  hand-written sample in `benchmarks/cis/amazon_linux_2023/` (14 section packages, roll-up
  `cis_amazon_linux_2023`, bridge `cis_amazon_linux_2023.main`, deprecated view `cis.amazon_linux_2023`).
  Imports `gen_rhel_9.py` (reader, builders, helpers, per-control emitter) without changing it. Where an audit
  procedure checks the same thing as a RHEL 9 v3.0.0 recommendation, that logic entry is reused through
  `rh(<rhel id>, <keyword>)`, which checks the RHEL 9 keyword too; the mapping is by audit procedure, not by
  id. Same Linux fact contract as rhel_9. Aborts on any count, status, profile, logic or title-keyword
  mismatch with the workbook. Run `opa fmt -w benchmarks/cis/amazon_linux_2023` afterwards.
- `gen_azure.py <workbook.xlsx | dump.json> benchmarks/cis/azure`: CIS Microsoft Azure Foundations Benchmark v7.0.0,
  all 128 recommendations (100 Automated, 28 Manual; 73 Level 1, 55 Level 2), replacing the v3.0.0 module in place
  (engine `cis_azure`, entrypoint `cis_azure.main`, Level 2 view `cis_azure.l2`). Reads the workbook through
  `dump_workbook.py` and the `cis_genlib.py` reader; helper rules are in `azure_lib.rego.tmpl`. The input is one list
  per Azure service (storage accounts, key vaults, NSGs, Defender plans, diagnostic settings, Entra settings, ...):
  an empty list passes, an absent list is evidence missing, a resource without the audited property is a finding.
  The 28 Manual recommendations are attestations. `input.cis_profile.level` selects Level 1 or Level 1 + 2. Each logic
  entry carries a title keyword; the run aborts on any count, id, status or keyword mismatch, and runs `opa fmt -w`.

- `gen_aws.py <workbook.xlsx | dump.json> benchmarks/cis/aws`: CIS Amazon Web Services Foundations Benchmark v7.1.0,
  all 94 recommendations (44 Automated, 50 Manual; 49 Level 1, 45 Level 2), replacing the earlier hand-written module in
  place (engine `cis_aws`, entrypoint `cis_aws.main`, Level 2 view `cis_aws.l2`). Built on the `gen_azure.py` layout with
  its own helper template `aws_lib.rego.tmpl` and its own short titles. The input is one inventory per AWS service in CLI
  output shapes (credential report rows, IAM policy documents, security groups, network ACLs, trails and event selectors,
  Bedrock guardrails and logging, ...); regional resources carry a `region`, "every region" checks read `input.regions`,
  and a missing fact is "evidence missing", never a pass. The 50 Manual recommendations are attestations. Each logic entry
  carries a title keyword; the run aborts on any count, id, status, profile or keyword mismatch, and runs `opa fmt -w`.
- `gen_ios_27.py <workbook.xlsx> <repo root>`: CIS Apple iOS 27 Benchmark v1.0.0, all 105 recommendations
  (122 id-profile rows: Level 1/2 x end-user / institutionally owned; some ids sit in both ownerships), replacing the
  earlier hand-written module in place under `cis.mobile.ios` (entrypoint `cis.mobile.ios.main`). 80 are decided from
  configuration-profile payload keys under `input.ios_profile` and fail closed; 25 on-device or judgement items are
  attestations. `input.cis_profile.ownership` and `level` select the profile. Every logic entry carries a title
  keyword; the run aborts on any count, id, status, profile or keyword mismatch. Needs openpyxl
  (`/usr/bin/python3` on the Mac); run `opa fmt -w benchmarks/cis/mobile_devices/ios` afterwards.

- `gen_m365_v7_control_index.py` (no arguments): writes `benchmarks/cis/saas/m365_v7/control_index.rego`, the 160
  recommendation ids of CIS Microsoft 365 Foundations v7.0.0 in natural order with their E3/E5 level tags, from the
  module's committed keyword digest `data/cis_m365_v7_index.json`, for the per-control results of that hand-written
  module (see its README). Aborts unless the digest lists 160 distinct ids, each with a known tag.

The CIS OCI Foundations module (`benchmarks/cis/oci/`) is hand-written from the
public Prowler mapping of v3.1.0 and needs no generator.

- `dump_workbook.py <workbook.xlsx> <out.json>`, then `gen_aks.py aks|automatic <out.json> <module dir>`: CIS Azure
  Kubernetes Service (AKS) Benchmark v2.1.0 (50 recommendations, 25 Automated / 25 Manual; `benchmarks/cis/aks`, replacing
  the old v1.8.0 module under the same `cis_aks` key) and CIS AKS Automatic Benchmark v1.0.0 (33 recommendations, 12 / 21;
  `benchmarks/cis/aks_automatic`, key `cis_aks_automatic`). One logic table with a per-benchmark id map, because the
  workbooks number a few checks differently (HTTPS 5.4.5 vs 5.4.4, Entra authorization 5.5.2 vs 5.5.1) and Automatic
  drops the node and network-plugin sections. Cluster checks read the `az aks show` object (`aks.cluster`); node checks
  reuse the Kubernetes module's kubelet and `files.<group>` contract; `input.cis_profile.level` selects Level 1 or 2.
  Aborts on any id, count, status, profile or title-keyword mismatch. Run `opa fmt -w` afterwards.
- `gen_esxi.py <8|9> <workbook.json> <out dir>`: CIS VMware ESXi 8.0 Benchmark v1.4.0 (`benchmarks/cis/vmware/esxi`, key
  `cis_vmware_esxi`, replacing the hand-written `cis_esxi_8` module) and CIS VMware ESXi 9.0 Benchmark v1.0.0
  (`benchmarks/cis/vmware/esxi_9`, key `cis_vmware_esxi_9`), 134 recommendations each (38 Automated, 96 Manual; 116
  Level 1, 18 Level 2), from the workbook JSON made by `dump_workbook.py`. The two workbooks carry the same ids, status,
  profiles and audit procedures, so one logic table serves both and only the key, package and label differ. Checks read
  the advanced-setting, service, lockdown, firewall, vSwitch, sshd and per-VM facts the audit procedures query (contract
  in the module header); 94 are decided from facts and 40 judgement items are attestation booleans. Aborts on any
  count, id, status, profile or title-keyword mismatch.
- `gen_cisco_ios_xe_17.py <workbook.json> <out dir>`: CIS Cisco IOS XE 17.x Benchmark v2.2.2, all 84
  recommendations (51 Automated, 33 Manual; 75 Level 1, 9 Level 2), from `dump_workbook.py` output of the CIS
  workbook. Same single-roll-up layout, keyword-per-id abort checks, evidence-missing messages and generated
  tests as `gen_palo_alto.py`. The audits are `show running-config` matches, so the fact contract is the parsed
  running configuration (`input.ios_xe_config.{lines,sections,banners}`); every pattern is anchored on a command
  word so comments, `no` forms and longer commands never match. 20 judgement items are attestations. Writes
  `benchmarks/cis/network_devices/cisco_ios_xe_17/` (the existing generic-IOS Cisco modules are untouched).
