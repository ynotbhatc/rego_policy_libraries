# Changelog

All notable changes to this library will be documented in this file.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

---

## [Unreleased]

### Fixed — Windows: the profile of a Microsoft Entra ID account is checked

- **A result that passed can now report Open or a failure.** The per-user rules looked only at hives whose SID starts
  `S-1-5-21-`. The hive of a Microsoft Entra ID account (`S-1-12-1-…`) was skipped, so one that did not comply was hidden by
  another profile that did.
- **Every hive in `input.registry_users` is now a user profile**, whatever the form of its SID, except `.DEFAULT`, the service
  accounts `S-1-5-18`, `S-1-5-19` and `S-1-5-20`, the virtual accounts of services (`S-1-5-80-…`) and IIS application pools
  (`S-1-5-82-…`), and the `*_Classes` hives. This holds in the five Windows STIG modules, the six CIS Windows modules and the
  golden Windows block.
- **Collector:** send the hives of all user profiles. One that keeps only `S-1-5-21-…` still leaves an Entra ID profile out,
  and the library cannot see what was not sent.

### Changed — the oldest supported OPA is 1.20.2 (was 1.10.0)

- CI's compatibility leg moves from OPA 1.10.0 to 1.20.2. On 1.10.0 `opa test` ran each test far slower, and the
  runner was shut down mid-run on pushes to main, so main's runs had been failing without any policy test failing.
  1.20.2 is the release the AAC bundle role deploys. Releases older than 1.20.2 are no longer tested; the library may
  still load on them, but nothing checks it. `docs/ENGINE_COMPATIBILITY.md` v1.7.

### Changed — the spine is joined from the STIG release each module implements

- **Seven platforms were behind** and are re-joined from DISA's October 2026 compilation: Amazon Linux 2023 V1R4 → V1R5,
  OpenShift 4 V2R6 → V2R7, SLES 15 V2R8 → V2R9, Ubuntu 22.04 V2R9 → V2R10, vSphere 8 V2R4 → V2R5, Windows 11
  V2R8 → V2R11, Windows Server 2025 V1R2 → V1R4. The CCI list is the same (2026-12-14).
- **9 rules added:** AZLX-23-001260, SLES-15-010290, SLES-15-030505, UBTU-22-412040, UBTU-22-654126, UBTU-22-654240,
  WN11-00-000400, WN11-CC-000366, WN25-00-000480.
- **4 rules dropped** by the new release: AZLX-23-002265, WN11-SO-000080, WN25-DC-000405, WN25-SO-000140.
- **SLES-15-020220 and -020230 leave the spine** (they were IA-5): V2R9 cites only CCI-000199, which has no Rev 5
  reference. **WN11-00-000065 loses AU-12**: V2R11 cites other CCIs.
- 6,797 → 6,800 rules; still 74 base controls in 10 families; CA-3 and IA-4 still have no STIG rule.
- **New check:** `make check-spine-releases`, part of `make check-generated`, fails when the release a module implements
  (`standards.yaml`) is not the one the spine was joined from (`meta.joined_from`, written by `gen_crosswalk.py` on a
  join). Windows Server 2016 and 2019 have modules and no rule on the spine; the check names them.

### Fixed — Windows: a registry key nobody read, a name in other letter case and a second user profile no longer pass

- **Read this first: some results that passed now report Open, a failure or missing evidence. That is correct.** The old
  pass was not evidence: nothing in the facts showed that the key had been read, or the facts held a wrong value that the
  rule did not look at. The host did not change. Send `{}` for every registry key the collector looks up that holds none
  of the values, or that the host does not have, and the rules that accept an absent value pass again. Update the
  collector before this version of the library.
- **DISA STIG for Windows 11, Windows Server 2016, 2019 and 2025** (Windows Server 2022 had this already): a rule that
  accepts an absent value passes only when its key is in the facts, and finds a wrong value under any spelling of the key
  or value name. Eight rules on Windows 11 and seven on each server.
- **HKEY_CURRENT_USER rules** on the same platforms read every loaded profile in `input.registry_users`, and the one `HKCU`
  hive too when it is sent. One profile that does not comply is a finding. This includes three rules that need a value:
  WN11-CC-000390, WN11-UC-000015 and WN16-CC-000421.
- **CIS Windows 10, 11, Server 2016, 2019, 2022 and 2025** (one shared evaluator): values that must not exist and services
  "or Not Installed" follow the same two rules, and an explicit `null` is not an absent value. A user right sent in other
  letter case is read, where it used to count as held by nobody. A key that was not read fails with "evidence missing —
  registry key … not collected".
- **Golden benchmark for Windows Server 2022:** a registry key that is not in the facts is `evidence_missing` for every kind
  of check, in user profiles too. A required value used to report `fail`. `{}` is still a `fail` for a required value.
- **Collector contract:** the six `collector_manifest.json` files, `golden/CONTRACT.md` and the READMEs state the `{}` rule.

### Changed — the spine is joined with DISA's CCI list of 2026-12-14 (was 2025-01-23)

- **21 STIG rules lost an 800-53 control** and none gained one: apache_2_4_unix 1, openshift_4 2, postgresql_16 4,
  sles_15 3, ubuntu_22_04 4, vmware_vsphere_8 2, windows_11 2, windows_server_2022 3. The controls lost are AU-8, CM-5,
  IA-4, IA-5, AU-3, CA-3 and CM-11. The four PostgreSQL rules (CD16-00-003800, -007000, -007700, -007900) have no
  Rev 5 control left and are no longer on the spine (6,797 rules, 74 base controls, 10 families).
- **CA-3 and IA-4 now have no STIG rule**, so no STIG result gives them a verdict.
- **Why they changed:** not because DISA's list did. All 21 still carried the values of the first join (2026-09-03),
  which read a CCI's Rev 4 reference where it has no Rev 5 one: that rule reproduces all 2,767 rows of that join. The
  generator reads Rev 5 only, and these rows had not been joined again since. WN22-00-000190 also cites other CCIs in
  V2R11 than in V2R9. No spine rule was found whose controls differ because of the new list.
- **Pin:** `crosswalk/stig_800_53/data.json` now records the list's date, DISA address and the sha256 of
  `U_CCI_List.xml`, written by `tools/stig_generators/gen_crosswalk.py`, which also keeps one `meta.platforms` key per
  STIG.

### Changed — DISA STIG for Windows Server 2022 V2R11: every rule has a check, and the golden defaults use its values

- **STIG module:** 277 of 277 rules (103 before). The 103 were all the rules with a registry block. Of the other 174, 113
  are decided from facts and 61 by an attested review (`input.attest.<rule>_met`), listed with the reason and the Ansible module that
  reads the evidence in `benchmarks/stig/windows_server_2022/README.md`. `compliant` can now be true.
- **Read this first:** reports open more rules than before until the new facts are collected: `secedit`, `audit_policy`, `windows_features`,
  `system_info.domain_role`, `tpm`, `volumes`, `accounts`, `firmware`, `directory_service` and `krbtgt`.
- **Absent values:** the seven rules that accept an absent registry value now need its key in the facts (`{}` when it holds
  none of the values asked for). WN22-UC-000010 reads every loaded user profile. Names match in any letter case.
- **Golden benchmark, stricter defaults:** `lockout_threshold` 5 → 3, `password_max_age` 365 → 180, `audit_directory_access`,
  `audit_audit_policy_change` and `audit_sensitive_privilege_use` → success and failure, `unused_functions` + `ftp_server`. AU-12.08
  applies to every server. 13 new checks. 95 STIG rules are cited (33 before). See `docs/GOLDEN_BENCHMARK.md` v1.2.
- **Golden benchmark, contract:** a row can name a `feature` or a `fact`; `collected_by` is gone, and the six values it marked fail when
  they are not set.
- **Collector:** the Windows Server 2022 `collector_manifest.json` also lists the registry values, audit subcategories, `secedit` keys, user
  rights and features that the STIG and golden modules read. Its `contract` describes the facts that no list names, which a collector
  must add itself: `system_info`, `device_guard`, `tpm`, `volumes`, `firmware`, `accounts`, `directory_service` and `krbtgt`.
- **Spine:** WN22-DC-000405 and WN22-SO-000140, which V2R11 no longer holds, are gone (6,801 rules).

### Added — the golden benchmark for Windows Server 2022 (`golden/windows_server_2022/`)

The second platform: 184 checks (197 with the entry above) on the ten controls RHEL 9 has. Entry point:
`golden_windows_server_2022.main.compliance_report`. It compares the library's DISA STIG (V2R11) and CIS (v5.1.0) modules
and reads the facts they read.

- **Loading:** load `golden/parameters/windows_server_2022/data.json` at `data.golden.parameters.windows_server_2022`.
- **Input:** a server role is needed (`cis_profile.role` or `system_info.domain_role`).
- **Contract:** a new shared block, `windows`; `scripts/gen_golden_index.py` follows a parameter that a row hands to it.

### Added — the golden benchmark, RHEL 9 first (`golden/`)

Executable checks organised by NIST SP 800-53 control instead of by one publisher's benchmark. Each check takes the
stricter of the values the library's DISA STIG (V2R10) and CIS (v3.0.0) RHEL 9 modules enforce. Entry point:
`golden_rhel_9.main.compliance_report`; description: `docs/GOLDEN_BENCHMARK.md`; how to add a control or a platform:
`golden/CONTRACT.md`.

- **Controls:** AC-7, AC-8, AC-11, AC-12, AC-17, AU-12, CM-7, IA-5, SC-8, SC-13. Every STIG rule the spine puts on them
  is cited by a check or listed with the reason it is not.
- **Parameters:** `golden/parameters/rhel_9/data.json` records the golden default, the STIG value, the CIS value and why
  one wins. `input.parameters.<name>` replaces a default; an override that is looser, replaces a text or cannot be used
  is listed in `parameter_exceptions`, and `baseline` reads `tailored`.
- **Loading:** the policies read `data.golden.parameters.rhel_9`. A loader that sends only `.rego` files must also send
  that document; until it does, every check that uses a parameter reports `evidence_missing`.
- **Input:** the facts of the STIG and CIS RHEL 9 modules, in either shape. No new fact.
- **Checks:** `scripts/gen_golden_index.py` (in `make check-generated`) fails on a STIG rule that does not map to the
  control on the spine, a spine rule left out without a reason, an undeclared parameter, a default looser than either
  benchmark, an edited shared block or a stale index. `make golden` regenerates.
- The published bundle now has a second data root, `golden`.

### Added — six more reference policies (`policy_documents/`)
- **Awareness and Training (AT), Assessment, Authorization and Monitoring (CA), Maintenance (MA), Media Protection (MP),
  Physical and Environmental Protection (PE) and Personnel Security (PS)**, in the library's own words and in the same
  form as the first eight. Every control of the six families that the NIST SP 800-53 Moderate baseline selects is
  referenced by at least one statement; CA-8 and PE-18 (High baseline only) are included as common practice.
- Where a library check fixes a value the Parameters table cites it; most of these controls are procedural or physical,
  so most values are marked as conventions.
- `information-security.md` is version 1.1: its list of topic policies is brought up to date.

### Added — five more reference policy documents: PT, RA, SA, SC and SR (`policy_documents/`, 2026-12-29)
- **Personally Identifiable Information Processing and Transparency, Risk Assessment, System and Services Acquisition,
  System and Communications Protection, and Supply Chain Risk Management** are published as version 1.0. Every
  Moderate-baseline control of RA, SA, SC and SR is referenced by a statement. The PT family is selected by the privacy
  baseline only and is not in the spine: the policy lists by hand which statements carry out PT-1 to PT-8, and its
  statements trace to the nearest spine controls.
- Parameter values come from the library's checks where one exists; the rest are marked "convention, no library check".
  Post-quantum cryptography is a planned transition with target dates taken from the federal profile of `pqc.main`.
- The Information Security Policy is version 1.1: its list of topic policies is updated, no statement changed.

### Added — per-control results for every DISA STIG module (61 platforms)

Every STIG `compliance_report` (and so `stig.<platform>.main` and the framework-key bridges, which pass it through)
now carries `control_results` and `control_result_counts`: one row per rule of the module, passes included, the same
shape the CIS, NIST 800-53 and SOC 2 modules return. The AAC playbooks read it at
`/v1/data/stig/<platform>/main/compliance_report`.

- **Row:** `{id, vuln_id, status, basis, in_scope, profile, findings}`. `id` is the STIG id the module already
  reports; `findings` holds the library's own detail message for a failing row. No DISA text (rule title, check or
  fix text) is copied into rows.
- **Status**, read from the finding each rule's own predicates produce: `pass` (Not_a_Finding), `not_applicable`
  (Not_Applicable), `not_attested` (Not_Reviewed, or Open with a "not attested" detail), `evidence_missing` (Open with
  an "evidence missing / invalid / incomplete" detail, and every row when no input at all is supplied), `fail`
  (every other Open).
- **Known limit:** 17 modules emit no detail on their findings, so absent evidence and a failed check are both `fail`
  there (Amazon Linux 2023, Apache 2.4, Cisco IOS XE, SQL Server 2016, Oracle Database 19c, MySQL 8, PostgreSQL 16,
  SLES 15, Ubuntu 22.04 and 24.04, vSphere 8, Windows 11, Windows Server 2016/2019/2022/2025, and 53 of the 59 RHEL 8
  rules). Neither is ever a pass.
- **Counts:** `in_scope` is true on every row, because the STIG `total_controls` counts every rule, Not_Applicable
  included; `pass + not_applicable == passed_controls` and `fail + evidence_missing + not_attested ==
  failed_controls`. Ubuntu 20.04 (sunset stub, no entrypoint) is not included.
- **Additive:** no existing report field changes (all 61 `.main` and aggregator reports compared with the previous
  release on `{}`, the green fixture and a mutated fixture: identical apart from the two new keys). The `.main` tests
  that pin the exact key set (RHEL 8/9/10, Oracle Linux 8/9, AlmaLinux 9) list the two new keys.
- **Tests:** `tests/test_control_results.rego` in each module checks, through `.main`, on the green fixture, a mutated
  copy and `{}`: the ids are the module's enumeration (`rule_results`) with no duplicate, in-scope rows equal
  `total_controls`, the failing rows are exactly the open findings and number `failed_controls`, the counts add up,
  rows carry no rule text, and an empty input has no pass.
- **Exports (SARIF, OSCAL assessment-results):** a STIG row and its open finding stay one result per control. The
  violation text is the message, verbatim as before, and the row's detail goes with it: `properties.detail` in
  SARIF, a second observation in OSCAL. An OSCAL finding built from a row now quotes its first message in its
  description (it used to say only "N finding(s)"), so the Oracle 19c REMOTE_OS_ROLES finding still names its
  object. Failing and evidence-missing rows still export as not satisfied.
- **Mechanism:** `tools/stig_generators/control_results.py` stamps the same block into every aggregator and writes
  the tests; run it after any STIG generator. `make check-generated` runs its `--check`.

### Added — per-control results for CIS pfSense, CIS VyOS and IEC 62443

`compliance_report` gains `control_results` (one row per control, passes included: `id`, `status`, `basis`,
`in_scope`, `profile`, `findings`, plus `evidence` for the CIS modules and `group` for IEC 62443) and
`control_result_counts`. Additive: no existing field, total or violation changes (compared against main at
2d69e326 on empty, all-pass and mixed inputs).

| Module | Controls | Where | Status read from |
|---|---|---|---|
| CIS pfSense v1.1.1 | 33 (profile `Level 1` / `Level 2`; 7 by attestation) | `cis_pfsense/compliance_assessment` (the document the AAC playbook reads) and `cis_pfsense/main/compliance_report` | the violation prefix: `evidence missing` / `evidence invalid` → evidence_missing, `not attested` → not_attested, any other → fail (fail wins), none → pass |
| CIS VyOS | 23 (`total_controls`; profile `all`: the module assigns no levels) | `cis_vyos/compliance_assessment` and `cis_vyos/main/compliance_report` | the same, plus: a finding on a control whose top-level section (`system`, `service`, `firewall`, `interfaces`) was not collected is evidence_missing, not fail |
| IEC 62443 | 55: SR 1.1 to SR 7.8 and the four process modules (`IEC 62443-2-1`, `-2-3`, `-2-4`, `-3-2`); profile SL 1 to SL 4 | `iec_62443/main/compliance_report` (the orchestrator's `iec_62443_main` report is unchanged) | each FR's new `sr_findings` map, which its `passing_srs` now counts; a process module's `partN_compliant` flag; a non-pass row is evidence_missing when every finding is an evidence gap |

- Invariants under test in each module: the ids are the module's enumeration with no duplicates; the in-scope
  count equals `total_controls`; the failing rows equal `failed_controls` and the controls the violations cite;
  empty, irrelevant or (IEC) absent input yields no pass.
- **Exports:** the OSCAL catalog for IEC 62443 gains the 53 index ids its findings do not spell alone (SR 1.1 to
  SR 7.8, `IEC 62443-2-1`, `IEC 62443-2-4`), each under its own FR or Part module, so a row has a catalog target.
  A pass row exports as satisfied, every other row as not-satisfied with its status as the reason.
- The evidence-invalid findings (a value of the wrong type) are evidence_missing in the list; they still count as
  failed controls, as before.

### Added — per-control results for CIS Ubuntu 22.04 / 24.04 / 26.04, Amazon Linux 2023, Debian 12 / 13 and SUSE 16

`<key>.main.compliance_report` of these seven modules now carries `control_results` (one row per recommendation of
the benchmark, natural id order: `id`, `status`, `basis`, `in_scope`, `profile`, `evidence`, `findings`) and
`control_result_counts`, the contract the RHEL 8/9 and Rocky 8/9 modules already return. Status is `pass`, `fail`,
`evidence_missing`, `not_attested` or `not_applicable` (outside the selected profile).

| Module (entrypoint) | Rows |
|---|---|
| `cis_ubuntu_22_04.main` (key `cis_ubuntu_2204`) | 306 |
| `cis_ubuntu_24_04.main` (key `cis_ubuntu_2404`) | 332 |
| `cis_ubuntu_26_04.main` | 350 |
| `cis_amazon_linux_2023.main` | 243 |
| `cis_debian_12.main` | 331 |
| `cis_debian_13.main` | 350 |
| `cis_suse16.main` | 336 |

- **Same predicates:** each section package gains `s_<id>`, read from the `e_<id>` / `p_<id>` / `x_<id>` rules its
  violations are built from (`evidence_missing` when the facts were not collected, `fail` when an evidence-invalid
  finding stands or the requirement is not met, `pass` only when it is met; Manual: `pass` when attested, else
  `not_attested`), and a `control_status` map. No benchmark text is emitted: ids, profile names and input paths.
- **Generated:** `tools/cis_generators/linux_control_results.py`, used by `gen_ubuntu_26_04.py` (and so by the 24.04,
  22.04, Debian 12 and Debian 13 generators), `gen_suse_16.py` and `gen_amazon_linux_2023.py`. The modules were
  regenerated from the workbooks; no line of an existing policy file changed.
- **Tests:** a generated `tests/test_<pkg>_control_results.rego` per module holds the list to the benchmark's ids (no
  id missing or repeated), in-scope rows = `total_controls`, failing rows = `failed_controls`, the failing rows = the
  ids the violations cite (on the test inputs also with the matching kind; one exception by design: SUSE 16's 4.1.4
  with one zone failing and another missing facts is `fail` with both findings, as in RHEL 9), each row's `findings`
  = the violations that cite it, no `pass` on
  empty input or with no facts at any profile, every row `pass` on the module's all-pass fixture, and every status on
  a mixed input (including an evidence-invalid umask). With the profile lost, the PROFILE NOT SELECTED finding stays
  the one failed control beside the rows (`total_controls` = rows + 1), as before.
- **Additive:** existing report fields keep their values. The only existing tests touched are the smoke tests that pin
  the report's key set, which now name the two new keys.
- **Not yet:** CIS Ubuntu 20.04, Debian 11 and RHEL 10 are hand-written (20.04 and Debian 11 use an earlier numbering,
  RHEL 10 is a 25-check subset of a draft) and have no per-recommendation evidence/pass predicates to read a status
  from; they need a generator run from the workbook first. The deprecated `cis.amazon_linux_2023` view does not carry
  the list; query `cis_amazon_linux_2023.main`.

### Added — NERC CIP: per-requirement results, passes included (`control_results`) (2026-12-26)

Every NERC CIP section report and the roll-up now carry `control_results` and `control_result_counts`, the contract of
NIST SP 800-53, SOC 2 and the CIS modules: one row per requirement part, with `id`, `key`, `standard`, `requirement`,
`status`, `basis`, `in_scope`, `profile`, `evidence` and `findings`. Additive: no existing report field changes value
(the existing 630 nerc_cip tests pass unchanged).

| Report (what to query) | Standard | Rows |
|---|---|---|
| `nerc_cip/cip_002/compliance_report` | CIP-002-5.1a | 11 |
| `nerc_cip/cip_003/compliance_report` | CIP-003-9 | 12 |
| `nerc_cip/cip_004/compliance_report` | CIP-004-7 | 16 |
| `nerc_cip/cip_005/compliance_report` | CIP-005-7 | 8 |
| `nerc_cip/cip_006/compliance_report` | CIP-006-6 | 12 |
| `nerc_cip/cip_007/compliance_report` | CIP-007-6 | 16 |
| `nerc_cip/cip_008/compliance_report` | CIP-008-6 | 14 |
| `nerc_cip/cip_009/compliance_report` | CIP-009-6 | 12 |
| `nerc_cip/cip_010/compliance_report` | CIP-010-4 | 11 |
| `nerc_cip/cip_011/compliance_report` | CIP-011-3 | 14 |
| `nerc_cip/cip_012/compliance_report` | CIP-012-2 | 10 |
| `nerc_cip/cip_013/compliance_report` | CIP-013-2 | 14 |
| `nerc_cip/cip_014/compliance_report` | CIP-014-3 | 13 |
| `nerc_cip_cip015/cip_015_compliance_report` | CIP-015-1 | 7 |
| `nerc_cip_main` (package document; also `report`) and `nerc_cip/main/compliance_report` | all fourteen | 170 |

- **Rows are the module's own enumeration:** the scored entries of `report.requirements`, the set `total_controls`
  counts (keys that say "advisory" are not rows). `id` is `"<standard version> <key>"`, for example
  `"CIP-007-6 R2_3_patches_applied"`, so the roll-up's union has no duplicate and two versions of a standard never share
  an id. CIP-015: the five R1 parts of `sub_requirements` plus R2 and R3 (R1 is their conjunction).
- **Status** (`pass`, `fail`, `evidence_missing`, `not_attested`, `not_applicable`) is read from the same booleans that
  gate the findings. `not_applicable` follows each module's own `not_applicable_controls` (every row when the
  standard's exemption applies, such as CIP-004 to CIP-011 and CIP-013 with every system rated low; CIP-007 R4.4 and
  CIP-010 R2.1 without a high impact system; CIP-003 R1.1 or the low impact parts by inventory; CIP-006 R1.2 EACMS / R1.6
  PACS declared none). A part not met is `fail` when every input path it reads was supplied, otherwise
  `evidence_missing` (basis `evidence`) or `not_attested` (basis `attestation`: a documented process, plan or approval).
  With no facts no row passes. `findings` lists the violations filed under the row's labels (CIP-015: by
  `sub_requirement`); rows that pass or do not apply list none.
- **Counts:** rows = `total_controls`; rows in scope = `total_controls - not_applicable_controls` (in NERC CIP
  `total_controls` includes the parts that do not apply); `pass` rows = `passed_controls`; `fail` + `evidence_missing` +
  `not_attested` = `failed_controls`.
- **Roll-up:** the union of the fourteen lists in standard order. A standard the roll-up finds not applicable has every
  row `not_applicable`; one it finds not assessed (none of its facts supplied) has no row that passes and each row lists
  the not-assessed finding. `total_controls` of `nerc_cip.main` still counts standards (14), not rows.
- **CIP-015:** the package `nerc_cip_cip015` gains the rules `total_controls` (7), `failed_controls`,
  `not_applicable_controls` and `passed_controls`, with the meaning the other section reports use; they are not added
  to `cip_015_compliance_report` (a report with `failed_controls` is judged by the bad-input harness as a scored
  entrypoint, which needs its own fixture work). The rows agree with these rules.
- **`profile`:** the BES Cyber System impact ratings the module judges the part for (`high`, `medium`, `low`); CIP-012
  rows say `control_center` and CIP-014 rows `transmission_station`, since those standards do not apply by rating.
- **Fixed, CIP-014:** R1 methodology, R1 station identification (a listed station without its id, name, assessment
  reference or impact level) and R2.2 (timely flag false, or a verification older than the assessment cycle) failed
  their part with no finding: the report was not compliant with `violation_count` 0. Each now has its own finding (three
  more control-level checks).
- Tests: shared invariant checks in `nerc_cip/tests/test_control_results_lib.rego` (unique ids equal to the scored keys,
  row and status counts against the report's counts, every finding on a failing row and every failing row with a
  finding, no pass on empty input) run per standard on empty, unrelated and all-pass input, on each fact of the all-pass
  fixture broken in turn (false and absent), and on the exemption inputs; the roll-up test adds each standard not
  assessed in turn.
- **Fixed, CIP-015:** Parts 1.1 to 1.3 judged only rows rated high or medium with External Routable Connectivity
  exactly true, so a row whose rating could not be read, or whose ERC was not stated, was skipped and the parts passed
  over it. A row is now in scope unless it is rated low or is medium with ERC false, as R1 scope and the section
  4.2.3.6 exemption read it (decision 6). Collectors that send unrated INSM rows will see Parts 1.1 to 1.3 fail.
- `nerc.cip.simplified` (`nerc_cip_simplified.rego`) is unchanged and carries no list.

### Changed — read first: NIST 800-53 -1 controls and ODP periods, SSDF task keys, ISO 27001 and COBIT partial coverage (validation 2026-12-25, mediums: federal and management)

**Facts no longer read** (callers lose them silently; send the replacement):

| Retired fact | Replaced by |
|---|---|
| `au_controls.review_and_analysis.regular` | `review_and_analysis.days_since_last` + `.odp.frequency_days`, `.findings_reported` (AU-6) |
| `ir_controls.reporting.timely` | `reporting.max_hours_to_report` + `.odp.max_hours_to_report`, `.reported_to_authorities` (IR-6) |
| `sc_controls.network_disconnect.timeout_configured` | `network_disconnect.inactivity_seconds` + `.odp.max_inactivity_seconds` (SC-10) |
| `sc_controls.secure_dns.dnssec_enforced` | `secure_dns.authoritative_signed`, `.chain_of_trust_indicated` (SC-20); `secure_dns.resolver_validates` (SC-21) |
| `toolchain.security_integrated` (SSDF PO.3.2) | `toolchain.tools_securely_operated` |
| `build.integrity_verified` (SSDF PW.6.2) | `build.tool_configurations_approved` |

**What callers must send now (new required facts):**

- **AU-1, CM-1, IA-1, IR-1** (the MA-1 shape; `policy.documented` stays): `procedures.documented`,
  `policy.official_designated`, `policy.review.{days_since_last, odp.frequency_days}`,
  `procedures.review.{days_since_last, odp.frequency_days}` under `input.<family>_controls`.
- **AU-2(e):** `au_controls.event_logging.review.{days_since_last, odp.frequency_days}`. **AU-8(b):**
  `au_controls.time_stamps.granularity_ms` + `.odp.granularity_ms`.
- **CM-2:** `cm_controls.baseline_config.updated_on_install_or_upgrade`, `baseline_config.review.{days_since_last,
  odp.frequency_days}`. **CM-6:** `configuration_settings.implemented`, `.deviations_approved`, `.changes_monitored`
  (the message no longer says "documented or applied" for a documented-only setting). **CM-11:**
  `user_installed_software.monitoring.{days_since_last, odp.frequency_days}`.
- **IR-2** (the CP-3 shape): `ir_controls.training.training_on_system_changes`, `training.max_days_to_initial_training` +
  `training.odp.initial_training_days`, `training.content_update.{days_since_last, odp.frequency_days}` (the refresher
  pair `training.days_since_last` + `training.odp.frequency_days` is unchanged). **IR-8:** `plan.distributed`,
  `plan.review.{days_since_last, odp.frequency_days}`.
- **SC-28(1):** `sc_controls.protection_of_info_at_rest.cryptographic_integrity` (disclosure AND modification).
  **SC-45(1):** `time_synchronization.max_offset_ms` + `.odp.max_offset_ms`.
- **RA-3:** `ra_controls.risk_assessment.integrated_with_organizational_risk`, `.update_on_significant_change`.
  **RA-5:** `vulnerability_scanning.scan_on_new_vulnerability`.
- **SSDF:** `vulnerability_management.code_reviewed_for_vulnerabilities` (RV.1.2). RV.1.3 now needs both
  `disclosure_program` and `response_process`. PO.1.2 reads `organization.requirements_maintained`, PO.1.3
  `organization.third_party_requirements_communicated` (the two checks were attached to each other's ids).
- **CISA CPG 2.0:** `cpg.protect.mfa_all_it_accounts` (3.F: all IT accounts, not remote access alone),
  `cpg.identify.other_assets_inventoried` (2.A: data, systems, facilities, personnel),
  `cpg.identify.vulnerability_management_program` (2.B).

**Partial coverage (decision 1). Stored scores fall:**

- **ISO/IEC 27001:2022:** `compliance_report.compliant`, `overall_compliant`, `iso27001.main.compliance_report.compliant`
  and `iso27001_assessment.compliant` are false: the ISMS clauses 4 to 10 are not evaluated. The Annex A verdict moves to
  `annex_a_compliant` / `assessed_controls_compliant` (`technical_domains_compliant` on `iso27001_assessment`). The
  report adds `clauses_not_evaluated`, `scope_note`, `assessed_controls`, `not_applicable_controls`, `not_applicable`.
  **Statement of Applicability:** optional `input.iso27001.not_applicable` = `{"A.x.y": "<justification>"}` excludes a
  control (clause 6.1.3 d); an entry without a justification, with an unknown id, or also attested true is an
  input-contract finding and is not applied. The cryptography report states its `algorithm_basis` (A.8.24 is judged on
  the organisation's approved list; the library's weak list stays advisory).
- **COBIT 2019:** `compliant` is false (18 of the 40 governance and management objectives are attested);
  `assessed_controls_compliant`, `assessed_controls` 18, `standard_total` 40 and `objectives_not_assessed` are added.

**Other changes:**

- **NIST SP 800-172 Rev 3:** optional `input.nist_sp_800_172.selected_requirements` (active requirement ids such as
  `03.01.08E`): statements of requirements not selected are `not_applicable_controls`; an empty, malformed or unknown
  selection is an input-contract finding and the full set stays in scope. `input_contract_findings` counts findings
  that name no statement. The report adds `scope`, `selected_requirements`, `assessed_controls`, `standard_total`.
- **CJIS:** the report names the layout it checks (`edition`: v5.9.x areas 5.1 to 5.13) and says v6.0 is not modelled
  (`edition_note`).
- **CISA CPG 6.A** carries its published title, "Incident Planning and Preparedness". **CISA SSDAF:** a CEO or designee
  signature needs a non-blank name and date.
- **Technical debt:** ISO 27001 findings as the iso27001 module writes them ("ISO/IEC 27001:2022 A.8.24 ...") are keyed
  to the 2022 themes A.5-A.8; the 2013 groups A.9-A.18 are no longer catalogue keys.
- **HITRUST-style module:** title and report no longer name a HITRUST CSF version (`version` null,
  `written_with_reference_to`); HC-12.c no longer calls 6-year log retention a HIPAA requirement; HC-17.a/b state that
  HIPAA treats encryption as addressable.
- **Essential Eight:** optional `input.essential_eight.target_level` (1-3) and `target_level_met`; `compliant_note`
  says `compliant` means Maturity Level Three.
- **UK Cyber Essentials:** UA-6 is password quality (MFA, 12 characters, or 8 with a deny list); brute-force protection
  is the new UA-8 (MFA, throttling, or lockout after at most 10 attempts). MW-2 and MW-3 apply where anti-malware is
  the mechanism used (as MW-4 does for allow-listing). Callers attest `UA-8`.
- **METI CSM:** D6-03 cites NIST CSF `PR.PT-1` (was the non-existent `RP.PT-1`).
- **BSI C5:2026:** source pinned to the cover version 1.0.2 (sha256 09c1a491..., 228 pages); criteria unchanged.
- **TISAX:** optional `input.tisax.org_defined["<fact>"]` replaces the library default limit of a numeric fact
  (idle timeout, password length, TLS version, signature/scan/test/backup ages); `limits` lists each limit and its
  source. A value that is not a number above zero never passes.

### Changed — read first: partial-coverage reports and applicability gates in the other frameworks, governance and privacy modules (validation 2026-12-25)

- **Reports on partial coverage (decision 1).** These reports are compliant only when the whole standard is assessed,
  and say how much was: **NERC CIP** (`nerc_cip.main`; each section module lists `not_implemented` requirement parts,
  24 in all, and the entry point reports `requirement_parts_not_assessed`, `standards[].parts_not_assessed` and
  `assessed_parts_compliant`), **CSA CCM** (`assessed_controls` 126, `standard_total` 197, `assessed_controls_compliant`;
  `overall_compliant` follows `compliant`), **NCSC CAF** (`contributing_outcomes_not_assessed`,
  `assessed_outcomes_compliant`, `standard_total` null, no CAF profile), **ISO/IEC 42001** (`scope` partial,
  `assessed_checks_compliant`; the 38 checks are 21 clause themes and 17 Annex A items, not the 38 Annex A controls)
  and **NISTIR 7628** (`ami_nist_ir7628.main` and `ami.nist_ir7628.complete`: six of 19 families, `families_not_assessed`,
  `assessed_controls_compliant`; `compliance_level` at 100 % is `compliant_for_assessed_families`). **Stored
  scores and verdicts of these frameworks fall to not compliant.** The `assessed_*_compliant` field carries the
  former verdict.
- **CRA:** Art.13(13), 18(3)(a) and 19(6) retention is "at least 10 years or the support period, whichever is
  longer". BREAKING: the booleans `technical_documentation.retention.maintained_10_years`,
  `authorised_representative.tasks.retention_10_years` and `importer.cooperation.documentation_available_10_years`
  are replaced by numbers of years. Art.32(4)(b): a critical product may use module B+C, H or a scheme when no
  Art.8(1) certification is mandatory. Art.14: a report sent after its deadline is a finding.
- **NIS2 Art.23(4):** the three reporting checks apply only when a significant incident occurred (3 controls not
  applicable otherwise). **DORA:** the Level-1 Art.26 TLPT check and RTS 2025/1190 (TLPT, 31 rows) are not applicable on
  `resilience_testing.tlpt.designated: false`, RTS 2025/532 (subcontracting, 30 rows) on its own `false` gate; `dora.main` counts them in `not_applicable_controls`.
- **PCI DSS:** 10.3 accepts a central log server or media that is difficult to modify, and FIM or change detection
  (immutable storage and a write-only path are no longer required); 12.2.1 no longer needs an annual AUP update;
  12.4.1 / 12.4.2 are service-provider requirements; new checks 12.5.2.1 and 12.9.1-12.9.2 (service providers) and
  6.4.3 (payment page scripts). The check labelled 12.9 is 12.8.1 / 12.8.4 / 12.8.5 and still applies to everyone.
- **CCPA:** sensitive personal information is judged on §1798.100(a)(2) notice, the §1798.121 right to limit, the
  §1798.135(a)(2) link and 11 CCR §7027; the per-category safeguards are `library_practices` (not scored); the
  precise-geolocation radius is 1,850 feet. 11 CCR §7102 metrics apply only at the 10,000,000-consumer threshold;
  record retention cites §7101. **COPPA:** review is §312.6(a)(3) and refusal (a)(2); the two §312.2 checks are
  library practices (19 controls).
- **Governance:** AI authorization reads `approval.approver_roles` and counts only approvers whose role is allowed for
  the risk level (`qualified_approvals`). A waiver for a base id no longer waives an id that continues with a parenthesis: `AC-2` does not waive
  `AC-2(1)`, `164.312` does not waive `164.312(e)`, `SC-7` does not waive `SC-7(OT)`. Existing waivers that relied on
  the wider match stop applying (the finding comes back as active): name the full id, e.g. `SC-7(OT)`. S3 bucket names may start
  with a digit; GCE names follow RFC 1035. A host named after the stratum protocol is a mining-pool finding.
- **Citations:** NIST 800-82 wireless AC-18 (was SC-8), monitoring SI-4 (was AU-2), counterfeit hardware SR-11 (was
  SR-4); EU AI Act registration Art.49(1), post-market monitoring Art.72(1), serious incidents Art.73(1), biometric
  log retention Art.19(1); digital-sovereignty AI checks cite AI Act Art.9 and 10(2)(f)-(g). AMI HEADEND-NET-2 asks for
  a DMZ only when the head-end is internet-facing. HIPAA weak TLS stays advisory and says why. SOX, CAF B3 and CIS
  Controls headers corrected.
- **What callers must send now:**
  `nerc_cip`, `csa_ccm`, `ncsc_caf`, `iso_42001`, `ami_nist_ir7628`: nothing new; read `assessed_*_compliant` for the
  assessed-part verdict.
  CRA: `technical_documentation.retention.{years,support_period_years}`, `authorised_representative.tasks.{retention_years,support_period_years}`,
  `importer.cooperation.{declaration_retention_years,support_period_years}` (numbers); for a critical product
  `conformity_assessment.art8_1_certification_mandatory` (boolean); once a clock is past its deadline and the report
  was sent, `incident_reporting.{early_warning_hours_after_awareness, vulnerability_notification_hours_after_awareness,
  final_vuln_report_days_after_measure_available, incident_early_warning_hours_after_awareness,
  incident_notification_hours_after_awareness, incident_final_report_days_after_notification}` (numbers).
  NIS2: `incident_handling.significant_incident_occurred` (boolean). DORA (optional gates):
  `resilience_testing.tlpt.designated`, `third_party_risk.subcontracting.cif_services_subcontracted`.
  PCI DSS: `pci.entity.service_provider` (boolean; absent fails 12.4, 12.5.2.1 and 12.9 closed), `pci.audit_logs.protection.integrity.fim_or_change_detection`
  (alternative), `pci.scope.validation.{every_six_months,after_organizational_changes}` and
  `pci.tpsp_customer_support.{written_acknowledgment_to_customers,information_provided_on_request}` (service
  providers), `pci.ecommerce.payment_pages.scripts.{authorized,integrity_assured,inventory_with_justification}`.
  CCPA: `ccpa.sensitive_data.{collected,use_limited_to_permitted_purposes}`, `ccpa.sensitive_data.notice_at_collection.spi_categories_and_purposes_listed`,
  `ccpa.sensitive_data.right_to_limit.{link_or_alternative_provided,requests_honored}`,
  `ccpa.business_obligations.record_keeping.ten_million_consumers_threshold_met`. AI governance:
  `approval.approver_roles` (one role per approver).

### Changed — CIS and STIG Medium findings of the validation (2026-12-25)

**Stored scores will fall** for CIS Cisco IOS, Juniper JunOS and RHEL 10: their roll-ups no longer count checks nobody
ran as passed (a Juniper device failing every check reported about 88%, now 0%).

- **CIS Linux, sshd (RHEL 8/9, Rocky 8/9, Amazon Linux 2023, SUSE 16, Ubuntu 22.04/24.04/26.04, Debian 12/13):** in a
  raw `ssh.sshd_config_raw` the lines after the first `Match` belong to that block and are no longer read as the
  host's global settings (`sshd -T` output has no Match block and is read as before). sshd time values take the full
  sshd_config(5) grammar (`1m30s`, `1h`, `2d`, `1w`, upper case too); before, only `60`, `60s` and `1m` were read.
  Generators `gen_rhel_9.py`, `gen_suse_16.py` and `gen_ubuntu_26_04.py` changed with them.
- **CIS RHEL 8/9 and Rocky 8/9, 5.3.3.2.6:** a pwquality configuration that does not set `dictcheck` passes
  (pwquality checks the dictionary by default; the audit rejects only an explicit `dictcheck=0`), as the Ubuntu,
  Debian and SUSE modules already did. Any `dictcheck = 0` line or module argument, or a value that is not a number,
  still fails.
- **CIS RHEL 10:** `compliance_summary` counts failing control ids, not messages, so one control that raises a finding
  per file (6.1.1) no longer drives `passing_controls` and `compliance_percentage` negative. It adds `findings`
  (the message count) and a `failing_controls` per section. The bridge (`cis.rhel_10.main`) counts the
  `UNMAPPED-RHEL10-*` ids once each too.
- **CIS Cisco IOS (`cis_cisco_ios`):** the roll-up counts the 47 checks the module runs (it said 72, so 25 checks
  nobody ran counted as passed); without `cisco_config` every check fails. `transport input ssh` (1.13), `logging
  synchronous` (1.15) and an inbound `access-class` (1.16) are judged in every `line vty` block, as exec-timeout
  already was; any `transport input` line in a block other than `ssh` fails. 1.8 needs `enable secret` with hash
  type 5, 8 or 9 (as IOS XE 17 v2.2.2 1.4.1). Messages for 1.8, 1.13, 1.15 and 1.16 are reworded.
- **CIS Juniper JunOS (`cis_juniper_junos`):** the roll-up counts the ten checks the module runs (it said 78) and a
  check with a finding per interface counts once; sections report `failing_controls`.
- **CIS Cisco, legacy `cis.network.cisco`:** vty access-class, exec-timeout and transport are judged in every
  `line vty` block; exec-timeout must be above zero and 10 minutes or less (any value but `0 0` passed).
- **Deprecated (decision 3), ids are not the benchmark's:** `cis_m365.identity`, `.defender`, `.exchange`, `.fabric`,
  `.purview`, `.sharepoint`, `.teams` (replacement `cis_m365_v7.main`; still called from the compliance repo, kept in
  the OSCAL export); `cis_oracle` and its four section modules (replacement `cis.oracle_19c`; still loaded by the
  compliance repo, kept in the OSCAL export); `cis_rhel9.ssh_validation`, `.pam_validation`,
  `.user_accounts_validation` in `benchmarks/cis/os/linux/rhel_9_legacy` (replacement `cis_rhel9.main`; no caller
  found: `oscal_export: false`). METADATA, module header and a README say so. Ids unchanged.
- **STIG RHEL 8:** RHEL-08-030000 needs all four execve rules of the check text (b32 and b64, `-C uid!=euid -F
  euid=0` and `-C gid!=egid -F egid=0`); -030480 and -030490 need the full chown/chmod syscall lists for b32 and b64
  with `-F auid>=1000 -F auid!=unset`; -030171 and -030150 need `-w <file> -p wa`; -030550 needs `-F perm=x -F
  auid>=1000 -F auid!=unset` on the sudo rule. A rule narrowed by another field (uid=, exe=) or commented out does
  not count. Before, a substring of one b64 rule passed.
- **STIG Oracle Database 19c:** O19C-00-009900 reads the lsnrctl `Security` value of every running listener; only
  `ON: Local OS Authentication` passes (`OFF` and `ON: Password or Local OS Authentication` are findings) and an
  empty list (no listener runs) is not a finding, as the check text says. O19C-00-014800 also needs the attestation
  of the review DISA asks for (files, scripts, environment and password stores hold no clear-text or reversibly
  encrypted password). Generator `gen_oracle_db.py` changed with it.
- **Documented, no logic change:** SCuBA MS.AAD.3.2v2 is its own fact (a collector that finds 3.1 met sends
  `mfa_enforced_all_users` true as well); CIS Intune Defender Antivirus "Audit or higher" ASR rows accept 1 and 2
  only, as the audit lists them (Warn, 6, does not pass).

What callers must send:
- Oracle Database 19c STIG: `oracle.listener.security_modes`, a list with the `Security` value lsnrctl status prints
  for every running listener (`[]` when none runs). `oracle.listener.admin_authentication_required` is no longer read.
  `oracle.attest.stored_passwords_not_clear_or_reversible` (boolean) for O19C-00-014800.
- STIG RHEL 8: `audit_rules` as the full rule lines (`/etc/audit/audit.rules` or `auditctl -l`); the rules the check
  text lists must be present in full.

### Changed — read first: NERC CIP entry point takes the section verdicts; OT, TSA and EU AI Act corrections (validation 2026-12-25)

- **`nerc_cip.main` / `nerc_cip_main` judges every standard with its section module** (decision 2): CIP-002 to CIP-014
  from `nerc_cip.cip_002` ... `cip_014`, CIP-015 from `nerc_cip_cip015`. Each standard has a `status`: `not_applicable`,
  `not_assessed` (none of its own input keys was sent; counted as failed, one finding), `compliant` or `non_compliant`.
  The report adds `standards_not_assessed`, `assessed_controls` and `standard_total`. Findings are objects now, not
  strings. A low system's records are no longer judged under CIP-007 in a mixed inventory; an unrated system keeps
  every standard in scope (decision 6). **Stored NERC scores will fall** for callers that sent only the old reduced facts.
- **CIP-015-1:** the verdict needs R1 Part 1.1 (network data feeds with a risk-based rationale), R1.2, R1.3, R2
  (retention) and R3 (protection). Network baseline, malicious-communication tools and the 365-day / 15-month reviews are
  supporting checks (`supporting_checks`, `supporting_findings`). Section 4.2.3.6: not applicable with no high system and
  no medium system with External Routable Connectivity. The rules `r1_compliant`, `r2_compliant`, `r3_compliant`,
  `r2_1_compliant`, `r2_3_compliant` are renamed `supporting_r1_scope_checks`, `supporting_r1_implementation_checks`,
  `supporting_r1_documentation_checks`, `supporting_network_baseline`, `supporting_malicious_comm_detection`.
- **CIP-014-3:** a documented "no stations" result is no longer compliant on its own; R1, its 60-month cycle and the R2
  verification are required. R3 (notify the Transmission Operator within seven days of R2) is checked. The RC notice,
  plan-review interval and topology updates are advisory (`advisory_findings`).
- **CIP-002:** a record that rates a system high or medium which the inventory does not hold as high or medium is an R1
  finding (moved here from the old main). **CIP-005:** unused ports, access logging, idle timeout and session monitoring
  are advisory. **CIP-012:** monitoring, log review, plan review and testing are supporting checks
  (`supporting_findings`) and do not decide compliance.
- **CIP-007 R5:** Part 5.5 no longer requires an account lockout or a threshold of 1 to 5; Part 5.7 accepts a limit
  (`system_access_controls[id].account_lockout_configured`) or alerts after a threshold (`.unsuccessful_attempt_alerting`).
  **CIP-013 R1.1:** an assessment needs a real completion date but no age limit; the 3-year reassessment is the advisory
  `R1_1_advisory_reassessed_within_3_years`. **CIP-004 R1.1:** the reinforcement must fall in the current or the previous
  calendar quarter (it was "within 92 days").
- **Exemptions:** a CIP-014 station row (`applicable_transmission_stations[].impact_level` and the other CIP-014 records)
  no longer counts as a BES Cyber System rating in the cross-record checks, so it does not end the 4.2.3.5 / 4.2.3.6
  exemptions. **CIP-006** reads `electronic_access_control_systems: false` and `physical_access_control_systems: false`
  as "none", as CIP-002 does: R1.2 / R1.6 are then not applicable; absent or any other value is still a finding.
  **CIP-012 and CIP-014** honour the declared `false` not-applicable facts themselves (`applicable: false`, every control
  not applicable), and `nerc_cip_main` takes that verdict from them.
- **TSA SD Pipeline-2021-02G VI.C/VI.D:** an unfiled permanent change is a finding only after the 50-day window; a filed
  one is late only when `days_to_file` exceeds 50. **IV.C.2.e.ii:** a packet capture capacity under 24 hours is the
  finding (the 24 hours cap what TSA may direct).
- **NISTIR 7628 (AMI):** control ids follow Rev 1 (SG.AC-3 account management, SG.AC-12 session lock, SG.AC-15 remote
  access, SG.AU-10 retention, SG.IA-3/-4/-5, SG.IR-3/-4/-5/-7, SG.SC-7/-9/-11/-12/-15/-26); SG.IA-7 and SG.IA-8, which do
  not exist, are SG.SC-12 and SG.IA-4. Weak cipher suites and algorithms are matched by the parts of their names
  (TLS_RSA_WITH_3DES_EDE_CBC_SHA, DES-CBC3-SHA, SHA-1), in the SG.SC module and in the AMI device policy.
- **EU AI Act Art. 5(1):** social scoring is prohibited for any actor, not only public authorities; points (d) to (h) carry
  the letters of Regulation (EU) 2024/1689 ((d) profiling-based crime risk, (e) facial scraping, (g) biometric
  categorisation, (h) real-time remote biometric identification).

**What callers must send (NERC CIP):** the section facts of `frameworks/critical_infrastructure/nerc_cip/DATA_SOURCES.md`
for each standard (the owned keys are listed there); a standard without them is not assessed. New facts:
`insm.systems[].network_data_feeds.{implemented, risk_based_rationale_documented}`,
`insm.data_retention.{process_documented, retains_anomalous_data_until_action_complete}`,
`insm.data_protection.{process_documented, mitigates_unauthorized_deletion_or_modification}`,
`bes_cyber_systems[].has_external_routable_connectivity` (for the CIP-015 exemption),
`transmission_risk_assessment.control_center_notification.{required, transmission_operator_notified, notification_date}`,
optional `control_center_communications.entity_has_control_centers: false` and
`transmission_risk_assessment.{registered_transmission_owner, notified_transmission_operator}: false` to declare CIP-012
or CIP-014 not applicable. The low impact vendor remote access fact is `low_impact_plan.vendor_electronic_remote_access`.
**TSA:** `implementation_plan.amendments.pending_permanent_changes[].days_to_file` when `amendment_filed` is true.
**EU AI Act:** `social_scoring.evaluates_persons_based_on_social_behavior` (or the treatment facts) now decides;
`deployed_by_public_authority` alone no longer assesses the practice.


### Changed — read first: STIG and NIST fixes from the 2026-12-25 validation (stored scores will fall)

- **STIG reports on partial coverage (decision 1):** the STIG `compliance_report` of Windows 11 and Server 2016/2019/2022/2025,
  Ubuntu 22.04/24.04, Amazon Linux 2023, SLES 15, RHEL 8/9/10, Oracle Linux 8/9, AlmaLinux 9, OpenShift 4, PostgreSQL 16,
  MS SQL 2016, Apache 2.4 UNIX, Cisco IOS XE router and vSphere 8 ESXi carries `assessed_controls` and `standard_total` (the
  rules of the STIG release), and `compliant` is true only when every rule of the release is assessed and none is open. A
  host that passes every implemented rule of a partial module is no longer compliant; stored scores that relied on it fall.
  RHEL 9 implements all 445 rules (the header and README said 104).
- **Windows STIGs: the check text's Not Applicable clauses** (domain controller, member or standalone role, Exchange,
  SharePoint, Server Core, events written to an audit server, classified systems, SMBv1 feature removed) give
  `Not_Applicable` on a typed fact; without the fact the registry logic decides. 27 rules on Server 2022, 24-26 on the other
  servers, 9 on Windows 11. `not_applicable_controls` is in the report.
- **SLES 15:** SLES-15-010220 reads firewalld enabled and active plus the PPSM CLSA review (it read PermitRootLogin, now under
  its own SLES-15-020040); SLES-15-010280 needs ClientAliveInterval 600 (it read X11Forwarding, now SLES-15-040290);
  SLES-15-040440 also needs PermitUserEnvironment no; SLES-15-010045 and AZLX-23-001270 read the CURRENT.pol hash list
  and min_rsa_size.
- **Ubuntu 22.04/24.04:** the telnet rules look for the telnet server (telnetd, inetutils-telnetd, telnetd-ssl, any
  `:arch` suffix), not the client; UBTU-22-255015 needs ssh enabled and active; kdump passes when not installed, inactive
  or documented; the Ciphers rules accept a subset of DISA's list. **Amazon Linux 2023:** RekeyLimit accepts any non-zero
  data amount and time.
- **RHEL 8:** RHEL-08-010291 and -010290 read `/etc/crypto-policies/back-ends/opensshserver.config` with DISA's V2R9 cipher
  list (aes192-ctr is a finding, the GCM ciphers pass); RHEL-08-040259 reads net.ipv4.conf.all.forwarding; rp_filter 2 is a
  finding; Bluetooth needs the blacklist (a stopped service no longer counts).
- **PostgreSQL 16 / MS SQL 2016 / vSphere 8:** CD16-00-003800 also needs no stored non-SCRAM password; CD16-00-004400,
  SQL6-D0-016200, SQL6-D0-008300, ESXI-80-000035 and -000068 read the value the check queries. The other rules of these five
  modules are caller attestations, now listed as such in each header.
- **OpenShift CNTR-OS-000400 (decision 8):** ClientAliveCountMax 0 is checked as the STIG writes it; the rule text notes that
  on OpenSSH 8.2 and later 0 stops idle sessions from being ended and that the RHEL 9 STIG uses 1.
- **Juniper SNMP and VPN (decision 9):** Not_Applicable only when the collected configuration shows the feature absent or
  deactivated. An snmp stanza that is there but empty, null or without users, or a tree without an interface list for the
  lo0 rule, is Open. The 23 pending bad-input lines are resolved (18 now Open, 5 accepted with the decision).
- **NIST 800-53 IA-5(1)** reads all eight Rev 5 elements (a) to (h); `encrypted_at_rest` no longer satisfies (d).
- **PQC (nss profile):** P-521 and IKE group 21 are not CNSA 1.0 suite algorithms (CNSS Policy 15 names P-384).
- **FISMA:** an authorization whose expiration date is before the assessment date is EXPIRED and not granted.
- **FedRAMP SC-13:** disallowed algorithms are matched by family and size ("3DES-CBC", "RC4-128", "RSA-512", ...).

What callers must send now:

| Module | New or changed input |
|---|---|
| STIG SLES 15 | `services.firewalld.{enabled,active}`, `firewall.ppsm_clsa_matched`, `sshd_config.{ClientAliveInterval,PermitRootLogin,X11Forwarding,PermitUserEnvironment}`, `crypto_policy_state.{hash,min_rsa_size}` |
| STIG Amazon Linux 2023 | `crypto_policy_state.{hash,min_rsa_size}` |
| STIG Ubuntu 22.04 | `services.ssh.enabled`; optional `services.kdump-tools.use_documented` |
| STIG RHEL 8 | `opensshserver_config.{Ciphers,MACs}` (was `ssh_config.*`), `kernel_params["net.ipv4.conf.all.forwarding"]`, `kernel_modules.bluetooth.blacklisted` |
| STIG Windows | optional `system_info.{domain_role,exchange_server,sharepoint_server,installation_type,events_written_to_audit_server,classification,smb1_feature_removed}` |
| STIG PostgreSQL 16 | `pg.non_scram_roles` (the pg_shadow query, `[]` when none), `os.fips_enabled`, `openssl.fips_provider_active` |
| STIG MS SQL 2016 | `sql.sa_login.is_disabled`; the SCHANNEL protocol keys under `registry` |
| STIG vSphere 8 | `esxi.advanced_settings["Security.PasswordQualityControl"]`, `["UserVars.ESXiShellInteractiveTimeOut"]`, `esxi.vmotion_vlan_isolated` |
| NIST 800-53 IA | `ia_controls.authenticator_management.{compromised_password_list_maintained, new_passwords_checked_against_list, passwords_stored_salted_kdf, new_password_on_account_recovery, long_passphrases_allowed, strength_tools_provided, composition_rules_enforced}` |
| FISMA | `fisma.authorize.decision.authorization_expiration_date` (YYYY-MM-DD) for an authorize decision; optional `fisma.assessment_date` |


### Changed — read first: CIS fixes from the 2026-12-25 validation against the published benchmarks

- **CIS PostgreSQL 13, 14, 15:** 3.6 `log_truncate_on_rotation` must be `on` (the rule passed only `off`); 3.7
  `log_rotation_age` takes PostgreSQL units (`1d`, `60min`, `24h`, a bare number is minutes), at most one day; 3.15
  `log_error_verbosity` must be `verbose`; 3.16 `log_hostname` must be `off` (it passed only `on`); 3.17 the
  `log_line_prefix` time stamp may be `%m` or `%t`. Hosts that passed 3.6 or 3.16 now fail them, and the reverse.
- **CIS MySQL 8.0:** 2.9 no longer asks for `NO_AUTO_CREATE_USER`, which MySQL 8.0 removed (GRANT cannot create users; a
  readable `sql_mode` is still needed); 4.3 passes when `old_passwords` is absent (removed in 5.7.5) or 0; 6.22 reads
  `binlog_expire_logs_seconds` (1 to 2592000) first and the deprecated `expire_logs_days` only when that is 0 or not sent.
  The report is labelled "(module numbering)". **Legacy CIS MySQL (`cis.server.mysql`) 4.2** reads `authentication_string`
  and needs a credential on every root row.
- **CIS AWS Foundations v7.1.0 4.8 / 4.9** are judged per account: one multi-region trail that logs every S3 object write
  (read) event passes; other trails are not judged. **2.5:** a root user with no password and no MFA passes only when root
  access is managed centrally (2.1.1 attested).
- **CIS Azure Foundations v7.0.0 7.2.2:** every predefined Application Gateway SSL policy dated before
  `AppGwSslPolicy20220101` is weak (`AppGwSslPolicy20170401S`, TLS 1.1 minimum, passed).
- **CIS AWS and Azure Level 2 views:** with `cis_profile.level` 1 the Level 2 recommendations are not evaluated, so
  `l2_compliant` is false and the new `l2_evaluated` is false. It was true.
- **CIS Microsoft 365 v7.0.0:** 5.2.2.1, 5.2.2.2, 5.2.2.6, 5.2.2.7 and the other MFA checks count a Conditional Access
  policy as requiring MFA only when MFA (or an authentication strength) is its only grant control or the operator is
  `AND`; MFA OR a compliant device is not MFA. 1.1.4 is an allowlist: an administrator passes with no licence or only
  `AAD_PREMIUM` / `AAD_PREMIUM_P2`; any other SKU fails (Business Premium, E1, F1/F3 and others passed). The README
  lists the Intune, Teams and Fabric modules.
- **CIS GCP v5.0.0 2.1** needs `ADMIN_READ` as well as `DATA_READ` and `DATA_WRITE` (the audit text names all three);
  `cis_gcp.main` `violation_count` is the number of violation messages, as in the AWS and Azure reports.
- **CIS GKE v1.9.0:** the report states that it is a partial cover (`scope`, `scope_note`, `assessed_controls`,
  `standard_total` null).
- **Kubernetes Pod Security Standards:** a pod-level `runAsNonRoot` other than true or unset fails Restricted; a container
  value of null inherits the pod value; only the boolean true counts. Restricted capabilities and seccomp are their own
  controls, so a pod failing every control reports 18 failed; with `pss_profile: baseline` the report counts 12 controls.
- **CIS Ubuntu 20.04:** the report is labelled "(module numbering)" with `numbering`, `numbering_note` and
  `standard_total` 304; `hmac-sha1-etm@openssh.com` is a weak MAC. **Debian 11 (derived):** `version` is `derived`, with
  `derived_from_version` v3.0.0.
- **Deprecated (decision 3), ids are not the benchmark's:** `cis.mobile.android`, `cis.kubernetes.master`,
  `cis.azure.iam` (no caller found: left out of the OSCAL catalogs, `oscal_export: false`), `cis.docker.host`,
  `cis.aws.iam`, `cis_vcenter_8`, `cis_windows_server_2022_legacy` (still called from the compliance repo: kept in the
  OSCAL export for now). Each names its replacement in its METADATA and in a README.md beside it. `cis.kubernetes.master` reads `--authorization-mode` and the
  admission plugin flags as comma lists of the flag's own value: `Node,AlwaysAllow,RBAC` failed to fail, and an absent
  `--authorization-mode` (default AlwaysAllow) now fails 1.2.7.

What callers must send:
- MySQL 8.0: `mysql.config.binlog_expire_logs_seconds` (number). `old_passwords` may be left out.
- Microsoft 365: `grant_controls.operator` on every Conditional Access policy with more than one grant control.
- AWS: `attest.org_root_access_centralized` true for a member account whose root user has no password and no MFA.
### Changed — read first: AAP gates deny on unreadable input; financial, privacy and governance modules corrected against the text (validation 2026-12-25)

- **AAP job gates (`aac.aap.policy`, all eleven) fail closed** (decision #7): a gate that cannot read what it decides on
  denies, and the violation names the field. They allowed a job with no input at all.
  **What callers must send:** `launch_type` (non-empty string) and a `created_by` object with `username` (non-empty
  string) and `is_superuser` (boolean) on every request (`created_by` may be null for a scheduled, callback, webhook,
  workflow, dependency, sync or scm launch); `extra_vars` (`{}` when none; absent or null is denied); for `owner_scope` an `inventory` and `job_template`
  object with a `name`; for `credential_scope` a `credentials` list (`[]` when none) of objects with `name` and
  `organization` (number, `{"id": n}` or null); for `source_control` a `project` with `scm_url` and a string `scm_branch`.
  The AAP 2.7 payload already carries all of these (`enforcement/aap/README.md`, Input contract).
- **GLBA:** the 314.6 small-institution exemption no longer switches off 314.4(b)(2) periodic reassessment; new checks
  for 314.4(d)(1) testing or monitoring of key controls and (e)(3) security updates and training (36 controls, 9 exempt).
  Callers send `testing.key_controls_tested` (or `testing.continuous_monitoring`) and
  `personnel.security_updates_and_training`.
- **DORA:** Art.45 is permissive: no sharing arrangement is not a breach; a participant must have notified its
  authority (Art.45(3)). Callers send `information_sharing.arrangements.in_place` (boolean) and, when true,
  `authority_notified`. The initial notification also needs `incident_reporting.initial_notification.within_24_hours_of_awareness`
  (Delegated Regulation 2025/301 Art.5(1)(a)).
- **HKMA TRM:** TM-C-1 4.3 (STDB) and 5.1 (CISP) are HKMA initiatives, not AI duties: reported under `advisory`, not failed
  (65 controls).
- **SEC cyber disclosure:** nine posture checks Item 106 and Item 1.05 do not require (CISO, framework, formal program,
  risk assessments, IR plan, board-reporting frequency, national-security delay process, incident register, expertise)
  moved to `advisories`; 14 controls. Effective dates in the header corrected; `section_summary` no longer double-counts.
  BREAKING for report readers: `section_summary.risk_management_program` is gone (its checks are advisories now).
- **NY DFS 500:** new checks for 500.16(b), (c), (d)(1) BCDR testing, (d)(2) restore testing, (e) backups, 500.17(a)(2)
  and 500.17(c) extortion payments (53 controls). BREAKING: `mfa.third_party_access.enforced` is now
  `mfa.third_party_applications.enforced` (500.12(a)(2), remote access to third-party applications). Callers send
  `business_continuity.plan.tested_annually`, `backups.restore_tested_annually`, `backups.protected`,
  `incident_response.plans.distributed_and_accessible`, `incident_response.plans.role_training_provided`,
  `superintendent_notice.process.updates_and_requested_information`, `superintendent_notice.extortion_payment.process`.
- **PCI DSS Requirements 1 and 3:** the OpenShift, cloud and network-monitoring checks are platform advisories and no longer
  gate the requirement or its score. 3.5.1 accepts keyed hashes, truncation or index tokens
  (`pci.pan_protection.<keyed_one_way_hash|truncation|index_tokens>.used`) besides strong cryptography; 3.6.1.2 accepts
  an HSM, a key-encrypting key stored apart, or split components (`pci.key_storage.split_components.used`); 1.4.5 accepts
  `pci.network.internal_address_disclosure.limited_to_authorized` instead of NAT; 3.2.1 no longer asks for automated
  discovery tools.
- **GDPR:** an Art.45 adequacy decision covers a transfer without SCCs (`international_transfers.adequacy_decision.covers_all_destinations`);
  Art.9(2) conditions other than consent are accepted (`special_category_data.art9_2_condition`, "b" to "j") and the DPIA
  is required only for large-scale processing (`special_category_data.large_scale`, boolean); Art.32 pseudonymisation is
  "as appropriate" (`technical_measures.pseudonymisation.assessed_not_appropriate`) and anonymisation no longer gates;
  consent checks apply only when `lawful_basis.consent_relied_on` is true (a new gate, stated as a boolean); retention
  no longer needs automated deletion. `gdpr.data_transfers` is compliant when `international_transfers.occur` is false;
  the adequacy list adds Brazil and the European Patent Organisation, and Canada needs
  `transfers.adequacy.canada_recipients_commercial`.
- **CCPA data practices:** the invented "72-hour report to the CPPA" check is removed; citations corrected (1798.100(e),
  Civil Code 1798.82(a), 11 CCR 7155(a)(2)). BREAKING: `data_protection_assessments.reviewed_annually` is now
  `reviewed_at_least_every_three_years`; automated deletion is an advisory.
- **HIPAA:** 164.514(b) safe harbor checks all 18 identifiers (fax, e-mail and vehicle identifiers added; every element of
  dates but the year, `safe_harbor.dates.elements_except_year_removed`) and accepts expert determination
  (`de_identification.expert_determination.{performed,methods_and_results_documented}`). 164.308(a)(4)(ii)(A) applies
  only to a health care clearinghouse.
- **DORA (digital sovereignty):** the TLPT cycle is at most three years (Art.26(1)); a longer declared
  `tlpt_frequency_years` is read as three. The concentration threshold is the entity's own (DORA sets no percentage).
- **OIDC (`governance.oidc`)** (decision #5): every claim, roles included, is read only from the verified token.
  **What callers must send:** `token.jwt` and `token.jwks` (JWKS or PEM) on every request, with `issuer` and
  `client_id`; `token.claims` is no longer read. A request without key material is denied. `summary.user` falls back
  to `sub` when `preferred_username` is absent.
- **EU AI Act:** deployer-becomes-provider cites Article 25(1) (was 28); Article 50 paragraphs renumbered (emotion
  recognition and biometric categorisation 50(3), deep fakes 50(4), machine-readable marking 50(2)); Article 55(1)
  letters corrected, energy consumption cited to Article 53 and Annex XI; input-data relevance is 26(4); the
  post-market plan follows the Article 72(3) template. Article 26(8) registration binds public authorities only:
  callers send `governance.deployer.public_authority_or_union_body` when `annex_iii_use_case` is true.
- **GEISA manifest validation** follows the schema on main: `manifest-version` must be "0.9.0" (was "1.0.0"), and the
  manifest and artifact `signature` is a signatureBlock (`signatureType` ECDSA or MLDSA, `signatureLength`,
  `signatureHex` of at least 128 hex characters) instead of a SHA-256 string.
- **Corporate access control:** users are looked up by id when `input.users` is a list as well as when it is keyed;
  privileged sessions were never judged and every managed account was reported orphaned. A session naming an unknown
  user is judged like a privileged one. **Password policy:** the organisation's name is the company term (the
  substrings "inc", "corp", "llc" rejected ordinary passwords, and a missing name switched the check off); the history
  must hold 12 entries or `user.password_changes_total` of them. **Backup policy:** GDPR sets no minimum retention.
- **21 CFR Part 11:** a hybrid system (electronic records, handwritten signatures) declares
  `electronic_signatures.in_use` false; 11.50, 11.70, 11.100, 11.200 and 11.300 are then not applicable (22 controls).

### Changed — read first: STIG and CIS product modules report evidence they cannot read

- **49 DISA STIG modules derive their guard from their rules** (`tools/stig_generators/evidence_guard.py`): a rule whose
  evidence cannot be read is Open, "evidence invalid — <fact> cannot be read". A hand-kept list of guarded facts missed
  some; the tool stops the build when it cannot settle one.
- **STIG RHEL 9, RHEL 10, Oracle Linux 8 and 9, OpenShift: `ClientAliveInterval` must be 1 to 600.** DISA writes "600 or
  less", which admits 0, but 0 switches the check off (sshd_config(5)); AlmaLinux 9 already required 1 to 600.
- **STIG IIS 10.0 Site IIST-SI-000221** needs every privileged group it lists in `local_groups`, the Certificate Service
  group included (`[]` for a group the server lacks). No collector sends `local_groups` yet, so the rule is evidence missing.
- **STIG JBoss:** a service account whose primary group is root or wheel is a finding; interfaces and security realms
  that cannot be read are findings. **STIG Tomcat:** `examples.war` and `docs.war` are findings.
- **CIS FortiGate:** policies are judged through zones and SD-WAN zones; a name nothing resolves is missing evidence. An
  antivirus profile without a protocol block has outbreak prevention off there. **CIS PAN-OS:** a rule needs a recognised
  action and its zones.
- **CIS Apache, nginx, Oracle 23ai and 26ai, PostgreSQL 13 to 15:** limits of 0 or -1 that switch a setting off fail; Oracle
  parameter names are read in any case; nginx judges `proxy_pass` and `grpc_pass` TLS separately.
- **SAP ABAP baseline:** ACL lines that cannot be read are findings, and `total_controls` counts the not applicable checks
  (138).

### Changed — read first: the frameworks report evidence they cannot read, and NERC CIP follows its applicability sections

- **NERC CIP** (`nerc_cip_main`, `nerc_cip`, the CIP sections):
  - **The low impact exemption (section 4.2.3.5)** in CIP-004, 005, 006, 007, 008, 009, 010, 011 and 013: when every system of a
    readable inventory is rated low, those standards are not applicable and are listed in `standards_not_applicable`. They
    were failed. CIP-002, 003, 012, 014 and 015 are still judged. No exemption when another record rates a system higher.
  - **`nerc_cip_main` ties records to the inventory:** a high or medium system without a `system_id`, or without its CIP-007,
    CIP-009 or CIP-010 records, fails those standards and is named. It passed.
  - Ratings are read in any letter case under `impact_categorization` or `impact_level`; two different ratings, or one that
    cannot be read, count as possibly high or medium. An empty inventory is missing evidence in CIP-007, 009 and 010. A row
    that names no system fails the per-system requirements. CIP-010 R2.1 applies to high impact only. CIP-004 and CIP-006
    read access and employment words in any spelling; an unknown word is a finding.
- **An unreadable row of an evidence list fails each requirement that reads the list** (IEC 62443, CMMC, FISMA, RMF, TSA,
  AMI, HIPAA, corporate, NIST 800-53); the other controls are judged as before. TSA: the evidence lists are required, `[]`
  when there are none.
- **Words are compared in any spelling, and an unknown word is a finding,** in IEC 62443, CRA, CMMC, HIPAA, corporate,
  estate continuity and the EU AI Act.
- **A period, count or retention of 0 is no limit** (NIST 800-53, ISO 27001, SOC 2, TSA, NERC CIP-005); SC-7(3) keeps 0.
- **OIDC:** OT framework names are refused for other roles in any spelling; a request without a framework is allowed for
  auditor and admin only. **AI governance:** an action that is missing, unreadable or unknown is judged as critical.
- **A report that is not compliant states at least one failed control** (ENS, GLBA, ISO 27017, ISO 27018, OWASP ASVS,
  GovRAMP, TX-RAMP).

### Changed — read first: the CIS cloud, container and SaaS modules report evidence they cannot read

Modules: AWS, Azure, Google Cloud, OCI, EKS, AKS, Docker, Kubernetes, OpenShift, Microsoft 365, the Pod Security Standards and
the supply-chain substrate.

- **A row, a nested list or a policy document that cannot be read is a finding.** It was skipped, and the control passed.
- **"Open to the world" is judged on the address space.** `0.0.0.0/1` with `128.0.0.0/1`, `/00`, and rules that are open only
  together (one AWS security group, one Azure network security group, Google firewall rules for the same instances) are found.
- **A word the provider does not use** in a rule, key purpose, protocol or source is a finding.
- **CIS Docker:** `no-new-privileges=0` and every other false or unknown spelling fails (5.26); a daemon host without a scheme
  counts as TCP (2.8).
- **CIS Azure 7.2.4:** a bot-rule override without a state, or without rules, counts as disabled.
- **CIS AKS:** node pool and API server settings are read under every spelling of the key; spellings that disagree fail.
- **CIS AWS IAM 1.3** (`cis.aws.iam`): a user without an active credential passes. A credential that was never used is judged by
  the user's creation date.
- **What collectors must send** (the module headers have the full list):
  - AWS: `active_access_keys` per user, or an empty `iam_access_keys`; `created_date` for a user who never signed in; both
    `IpRanges` and `Ipv6Ranges`; `PortRange` for TCP and UDP ACL entries.
  - Azure: `sslProfiles` (an empty list when none) and `servicePrincipalType`.
  - Google Cloud: role and members per binding; a source per ingress rule, and `network`, `targetTags` and
    `targetServiceAccounts`; `networkInterfaces`; `defaultKeySpecs` on signed zones; `access` per dataset.
  - OCI: the four credential lists per user, empty when none.
  - EKS: `metadata.namespace`, `kind` and `containers`. Kubernetes: the etcd `--data-dir` flag, and `path` on every file entry.
  - Docker: the HostConfig lists, mount `Source` and `Propagation`, and the registry configuration.

### Changed — read first: the enforcement gates deny what they cannot read

- **`sentinel.terraform` and `sentinel.ansible` answered "allow" when called without an input document**, and for null, a
  list or a text. They deny now.
- **Terraform gates** (`enforcement.terraform.plan`, `sentinel.terraform`):
  - They judge an IAM `Statement` written as one object, the statements of `data.aws_iam_policy_document`, IPv6 and split
    address ranges, `aws_vpc_security_group_ingress_rule`, and public bucket ACLs and grants. All of these were allowed.
  - A judged value that is unknown at plan time is denied. An argument nobody set, or made only of variables, constants and
    defaults, counts as unset. **Newly denied:** an IAM policy built with `jsonencode` around an ARN that does not exist
    yet; the message names two ways to write it.
  - An inline ingress block whose source lists are all empty admits nobody and is allowed. So is a value that `ignore_changes`
    left as it was.
  - **Google and Azure:** ordinary Google resources were denied for their region and missing tags. Regions are compared for AWS
    only, Google labels count as tags, and Azure tag names are read in any case. `enforcement/README.md` lists which
    providers each rule judges.
  - Separate S3 encryption resources, `default_tags`, portless protocols, `removed` blocks and no-op resources are accepted.
  - A plan that lost a source, protocol, port, ACL or its list of changes is denied. A resource without `region` is judged by
    the region of its provider configuration; a region taken from the environment is in no plan and gives no finding.
  - `advisory_notes` lists each policy judged by its data document: a plan does not show a function wrapped around it.
  - **Newly denied (AAC-TF-000, SENTINEL-TF-000):** a `configuration` that does not have the shape Terraform writes (not an
    object, no `root_module` object, `resources` that is not a list of resources with an address, `module_calls` whose
    calls hold no `module` object), and a created or updated resource that a sent `configuration` does not hold. Such a
    configuration read as one that sets nothing. Send `terraform show -json` output whole: a hand-trimmed `configuration`
    is denied, and a plan without one still has its unknown values denied.
  - A resource change whose `after` and `after_unknown` are both empty no longer shows that its type has no tags: the tag
    rules judge it. (A resource whose every argument is unknown, an empty `after` with marks, is still judged by its marks.)
  - `enforcement.terraform.plan` refuses an action Terraform does not write (`""`, `"banana"`), as `sentinel.terraform` did.
- **Provider gate 1.2.0** (`provider_change`): delete and replace need `prior_state`; create, update and replace need
  `unknown_paths` (an empty list when everything is known). Masked, mistyped or missing governing values are denied, and so
  are rules without a source. `config` no longer fills in a value the plan lost. An unknown attribute that neither `config`
  nor `planned_state` holds is the provider default. Public grants on the bucket are found.
  `options.ignore_changes` is honoured.
- **Dockerfile gate:** keywords are read in any case, with stages, flags, ONBUILD and variables. `from evil:latest` passed.
- **Dockerfile and CI/CD gates:** a download is denied when an interpreter gets it as its program: through a pipe (also
  from a loop or a group), `<(...)`, `-c`, `<<<`, a here document, `eval` or a variable. One that is read as data is
  allowed; any `RUN` with "curl" in it was denied before. A script that downloads and is longer than 32,768 characters is
  reported as too long to read.
- **Kubernetes gates:** Job, CronJob, PodTemplate, and init and ephemeral containers are judged. The admission report has
  `total_controls`, `passed_controls`, `failed_controls` and `not_applicable_controls`.
- **CI/CD gate:** reusable workflows must be pinned, and `${{ matrix.* }}` images are resolved. A reference that cannot be
  resolved no longer hides a `latest` tag beside it. **Newly reported:** a
  production job whose environment has a `url`, when `_metadata.environments` names no reviewers; a `url` switched the rule off.
- **Ansible gates:** blocks, handlers, and pre and post tasks are read, and every pattern that gives all hosts is found. A play without
  hosts and an empty task are denied. An
  unknown `sentinel_environment` is production.
- **AAP gate:** `extra_vars` sent as YAML text is read, and text that cannot be read is refused.
- **SLSA gate:** a package without `vulnerabilities` is reported. Send an empty list when none is known.
- **`enforcement/README.md`:** every command was run, and the rule lists match the gates.

### Changed — read first: the Juniper STIGs need a whole, resolved configuration

- **A rule that passes when a setting is absent needs the whole configuration** (`collection_status.config` is `"ok"`) **with
  its groups resolved.** A setting that stood only in a configuration group was not seen, and the rule passed. Such a rule now
  stays Open when an applied group says something about it, and names the group; an interface range that is not expanded counts
  the same way. Fetch the configuration with inheritance
  applied; the module headers say how.
- **A value of a kind the rules cannot read leaves every rule Open and names the path.** An SNMP community, a root password
  hash or a BGP neighbor in the wrong container could hide its finding. The readable kinds are derived from the rules and
  checked against Juniper's published 23.1 YANG models. A value no rule reads does not matter.
- **JUSX-VN-000031 finds `no-anti-replay` where Junos writes it** (under `ike`); it passed before. LAG members under
  `gigether-options`, route-filter lists and the default policy action are read where Junos writes them too.
- **Deactivated or empty statements no longer count as configured** (filter terms, IDP actions, DDoS protection, NTP keys,
  classifiers, route filters, `system`). A clear-text MD5 key stored under its id is found, and the same NTP, syslog or AAA
  server entered twice counts once.
- **`class-of-service interfaces` is read as `display json` prints it**; that form gave false findings.
- **Rule titles are complete.** 42 titles in six modules were cut at 220 characters.
- **Not readable:** the output of `export-format json verbose`. Every rule stays Open.
- **The modules evaluate faster, and their tests take seconds instead of minutes on OPA 1.10.0.** The exhaustive damage
  sweeps run in `scripts/tests/test_juniper_shapes.py`.

### Changed — read first: a control nobody assessed is not counted as passed

- **The verdict was right and the score was not.** With no usable facts, 112 of 1,136 report entry points said "not
  compliant" and still counted controls as passed: `hipaa` 123 of 246, CIS Debian 11 64 of 163, CIS Ubuntu 20.04 53 of 163,
  `cra` 52 of 194, CIS Google Cloud 45 of 93. A control now passes only on evidence. **Scores stored before this
  release can be too high where facts were missing; scores from complete facts do not move for this reason.**
- **Findings that stand for a section** (CIS Debian 11 and Ubuntu 20.04, "CIS 3.x: ...") count as one failed control
  each, in the failed count and in the total. The totals of the two reports change from 163 to about 158 to 164. Read
  their list of findings beside the percentage: one section can hold many settings.
- **Every framework report has `total_controls`, `failed_controls` and `passed_controls`**, which add up with the controls
  that are not applicable. Failed counts controls, not findings. Some totals change: `pci_dss` 14 (12
  requirements and 2 gates), `digital_sovereignty` 142, `ami_headend` 19, `ami_nist_ir7628` 32. `cis_m365_v7` has no
  `compliant`, by design.
- **Not applicable needs a fact that says so.** EU AI Act: without a risk tier all five modules are failed, where four were
  "not applicable". HIPAA: a gate that is not declared no longer takes its rows out.

### Fixed — values that passed without being what the rule needs

- **Terraform provider gate (`provider_change`):** a create, update or replace without `planned_state` was allowed, because no
  rule had an attribute to judge. It is denied. Callers must send the planned state with every write.
- **`true` and null in place of a number** no longer pass: CIS 5.4.1.6 on Debian, Ubuntu and SUSE, STIG RHEL 8
  `ClientAliveInterval`, and others the harness now tries.
- **CIS OCI 2.1 and 2.3:** a port range with one bound missing covers every port; it covered none, so an open rule passed.
- **STIG AlmaLinux 9 ALMA-09-009920 (CAT I):** `repo_gpgcheck` set to `no`, `off` or `False` was not found. Send the
  setting for every repository, null when it is not set.
- **Juniper STIGs:** a configuration with an entry that cannot be read leaves every rule Open and names the path.
- **NERC CIP-005 to CIP-013:** a system or vendor that is not rated `low` is judged as in scope, also when the rating is
  missing. It was skipped. CIP-006 R1.2 needs the access level of every person.
- **NIST SP 800-53 AC-7 and AU-11:** an organization-defined period that is text, zero or negative is a finding; it was ignored.
- **AMI:** session, token, patch and storage limits need a value above zero (patch limits: zero or more).
- **CIS 5.4.1.6 (RHEL, Rocky, Amazon, Debian, Ubuntu, SUSE):** a null last-change field means password aging is off and
  is not a finding; the key must be sent.
- **CIS FortiGate 4.5.x:** an application entry without `action` is read with FortiOS' default, block.
- CIS Azure 5.4 and 7.2.2, CIS OPNsense rules without an action, CIS MCP Server 7.2.2, CIS VyOS SSH settings, CIS RHEL 9 1.4.5.
- **CRA supply chain (Annex VII(2)(c)):** a provenance whose source URI or the expected prefix (`policy.expected_source_uri_prefix`)
  is missing or unusable is a finding. Only a URI that did not match was reported.
- **CIS AWS 2.14, 2.16, 6.7, 7.2.4:** an instance whose `State` cannot be read is judged, not skipped. A policy `Resource` must
  be `*` or an ARN. A guardrail filter type outside the Bedrock list is a finding.
- **CIS Kubernetes 3.2.1:** every audit policy rule needs a `level` (None, Metadata, Request, RequestResponse). A null or
  text row counted as a rule.
- **CMMC 3.3.2 and 3.3.7:** a null, object or blank row in `audit.privileged_command_rules` or `audit.ntp_servers` is a finding.
- **ISO/IEC 27001 operations security:** A.12.6.2 (`software_restriction`) and A.12.7.1 (`audit_controls`) now count in
  `compliant`. Callers must send both. Before, they were only reported.
- **STIG Juniper router and EX RTR:** a PIM neighbor-policy needs a policy that accepts with some term. A routing key
  chain counts only when every key has a secret. **SRX NDM JUSX-DM-000115:** the attestation needs at least one local account.
- **STIG Office 365 ProPlus:** an installed program whose Office executable names another application (`winword.exe`
  labelled `banana`) is unreadable evidence.

- **Exports:** no control id is gone. The numbered ids of generic evidence messages in `cis_oci`, `cis_opnsense` and `cis_vyos`
  (`cis_oci.main#4` and later) moved by one or two places. The check count is 34,586.

### Added

- **`make test-module MODULE=<directory>`** tests one module with the packages it reads. Twenty-two modules fail under a plain
  `opa test <directory>` because their tests read another package.
- **The bad-input harness** checks that a document without evidence counts no control as passed, and tries `true` and null for
  every number.

### Changed — read first: policies that passed on missing or unfinished evidence, and the SAP baseline

Found while writing a passing test input for every framework that had none. Each change has tests.

**What a collector or caller must send**

- **SAP ABAP baseline:** `input.sap.abap.software_components.SAP_BASIS` (the release, `"757"`). Without it
  `DISCL-O_b.2` fails and the release-bound checks all stay in scope.
- **Digital sovereignty:** every list section as a list, empty when there is none (`software_components`,
  `update_mechanisms`, `code_repositories`, `personnel`, `vendor_access`, `support_contracts`, `network_segments`,
  `cloud_providers`, `hardware_components`, `infrastructure_components`,
  `vendor_lock_in_assessment.proprietary_api_dependencies`, `geopolitical_risk.geopolitical_event_triggers`,
  `geopolitical_risk.country_exit_procedures`), and on each row its classification and yes/no facts.

**Results that were wrong**

- **AI governance (`ai_governance`):** a medium, high or critical action with no approval yet (`pending_approval`) was
  reported compliant. Only `allow` and `allow_with_logging` pass now. A scope or rate limit sent as text passed any
  count; it must be a number.
- **AMI device compliance (`ami_device`):** without `device_standards.minimum_firmware_version` the firmware finding
  disappeared and the fleet was compliant. It is now `evidence missing`.
- **SAP ABAP baseline (`sap_abap_baseline`):** the importer dropped the join that says which systems a check is for.
  - USRCTR-A_a.1 to .4 are two alternatives and were all required, so no system could be compliant at profile standard
    or extended. One parameter `ALL` and the other `OFF` or empty now passes, either way round.
  - Checks for one release range failed systems outside it. They are `not_applicable` when the facts show that;
    `results` has this new value, projections list it, and the report counts `not_applicable_controls`. A missing or
    unreadable release sets nothing aside.
  - `DISCL-O_b.2` passed for any value, and `SSO-A_d` accepted `1` on kernel 916 and later. Each of SAP's variants now
    counts only on its own release.
- **Digital sovereignty (`digital_sovereignty`):** an absent list, a row without its classification or flag, and a date
  in the future no longer pass. An unrecognised classification is read as the strictest. The `controls` map shows
  `false` for a control that has an evidence finding.
- **NCSC CAF (`ncsc_caf`):** B3.b needs `unencrypted_protocols_in_use` as a list; an empty text passed as "none".
- **Estate continuity (`estate_continuity`):** a retired host whose last successful answer has no readable time is
  `invalid_record`, not `retired`.
- **CIS RHEL 10 (`cis_rhel10`):** the report counted 312 controls although the module makes 25 checks, so everything it
  does not assess was counted as passed and a host with three findings read 99 percent. `total_controls` is now 25;
  `benchmark_recommendations` (312) says how large the benchmark is. Three checks also passed on missing or partial
  evidence: 6.2 needs every directory of root's PATH to be secure (one was enough), 8.1.1 needs the unit list, and
  3.1.1 the interface list.
- **CIS Debian 12 and 13, SUSE 16, Ubuntu 22.04, 24.04 and 26.04, control 5.4.1.3:** a password warning period sent as
  text passed whatever its value. It must be a number.
- **CIS Amazon Linux 2023:** 4.3.3 reads the `Defaults logfile=` line only, so an empty path no longer passes; 2.2.15
  needs `mta.has_mta` as true or false when it is sent.
- **DORA and FISMA:** `compliance_score` was 100 beside `compliant: false` when only an input-contract finding was open.
  It is at most 99 then.

### Changed — every framework report carries the control counts

- **`total_controls`, `failed_controls` and `passed_controls` are in 22 more reports**, so every framework key has the
  report shape the README describes: `aca_155_260`, `apra_cps234`, `bnm_rmit`, `c2m2`, `cert_in`, `cis_mcp_server`,
  `cisa_ssdaf`, `dcc`, `dfars_7012`, `dpdp`, `eo_14028`, `far_cyber`, `fedramp_20x`, `ftc_red_flags`, `hkma_trm`,
  `iso_42005`, `mas_trm`, `meti_csm`, `nist.sp800_171_r2`, `owasp_llm`, `provider_change`, `sap_abap_baseline`. Nothing
  was removed. Microsoft 365 (`cis_m365_v7`) still has no `compliant`, by design.

- The check count is 34,450 (was 34,457): seven entries named `controls` in the digital sovereignty exports were a report
  field, not checks. Every other exported control id is unchanged.

### Added — input schemas with types for every framework key

- No schema is `paths-only` any more (50 were): each framework has a test input that passes it, which gives the nested
  names and types. Two Cisco NX-OS STIGs have a rule DISA's text leaves open on every device; their types come from the
  input that passes every other rule.
- The bad-input harness mutates these inputs too, which is how the defects above were found.

### Changed — read first: eight CMMC Level 2 practices read benchmark results through their own Rev 2 controls

- **The composed map `cmmc_l2_via_800_171_r3` put some benchmark gaps on the wrong practice.** It joined a practice (an
  SP 800-171 Rev 2 requirement) to the Rev 3 requirement with the same number, also where the two state different
  duties: an Open audit-generation rule (AU-12) failed AU.L2-3.3.3, which is about reviewing logged events, and left
  AU.L2-3.3.1 alone. AC.L2-3.1.1, AU.L2-3.3.1, AU.L2-3.3.2, AU.L2-3.3.3, AU.L2-3.3.7, CM.L2-3.4.8, IA.L2-3.5.1 and
  IA.L2-3.5.2 now take the controls NIST prints for the Rev 2 requirement (SP 800-171 Rev 2, Appendix D; PDF pinned by
  sha256 in `scripts/gen_nist_framework_maps.py`).
- **Results move when benchmark results are supplied; nothing changes without them.** A gap can only fail a practice,
  so no false pass was possible before or is now. NIST gives 3.1.1/3.1.2, 3.3.1/3.3.2 and 3.5.1/3.5.2 one shared
  control list per pair, so a gap on any control of the list fails each mapped practice of these eight that shares it.
  Example: an Open password rule (IA-5) now fails IA.L2-3.5.1 and IA.L2-3.5.2.
- The `chain` of these practices has `r3: []`, and new fields `r3_not_followed`, `r2_table`, `r2_table_controls_rev4`
  and, where a Rev 4 id was withdrawn, `rev4_to_rev5`. The finding names the Rev 2 table. 217 pairs (was 205); 58 of
  the 104 joined practices are reached by a STIG rule and 27 can read satisfied, as before.

### Changed — contributor setup, downloads and what the README says is built

- **`make dev` ends by running one module's tests** (CIS RHEL 9, 1,768 tests, a few seconds).
- **The publish and release workflows check the sha256 of OPA and oras** before using them, as the test workflow does.
- **Dependabot proposes new action pins once a month**, in one grouped pull request.
- **WASM bundles no longer list their Rego files under the build machine's absolute path.**
- **README:** bundle signing and the per-engine generators are named as planned, not listed as outputs; the entrypoint
  sentence says that a few frameworks differ and points to `docs/LOOKUP.md`.

### Changed — read first: a file mode is read from a string only

- **CIS Linux and STIG Linux: a file mode sent as a number never passes.** The shared `octal()` helper printed
  its argument and read the digits as octal, so the JSON number 644 passed a 0644 limit, and a collector that
  sent the stat mode as a real number (420 for the same file) was read as octal 420. A file mode is now a
  string of octal digits (`"0644"`, `"644"`, `"0o644"`). Anything else that was sent (a number, a boolean, a
  list, other text) fails the control with `evidence invalid — <fact> cannot be read as a file mode`; missing
  and null stay `evidence missing`. Covered: RHEL 8, 9 and 10, Rocky 8 and 9, Amazon Linux 2023, Ubuntu 20.04 to
  26.04, Debian 11 to 13, SUSE 16, the legacy RHEL 9 and Red Hat modules (432 generated controls and the
  hand-written modules), and the `file_permissions` modules of the RHEL 8, 9 and 10, AlmaLinux 9 and Oracle Linux
  8 and 9 STIGs, where a mode that is not a string leaves the rule Open. The generators carry the same rule
  (`tools/cis_generators/file_mode_evidence.py`, `tools/stig_generators/rhel9_rules.py`).
- **Who is affected.** The AAC collector already sends every mode as a string (`stat -c '%04a'`), so its results
  do not change. A collector that sends modes as JSON numbers sees those controls fail until it sends strings.
- **The check count rises from 33,932 to 34,446 with the Linux modules; the controls do not.** The 514 new entries are the
  evidence-invalid findings, counted as further checks of controls that already existed. Distinct cited controls
  stay at 24,536.
- **The other CIS modules that read file modes follow the same rule:** Apache 2.4 (3.7 to 3.10, 7.3), NGINX
  (2.3.2, 2.3.3, 4.1.3), Docker (twelve file checks in section 3), EKS (3.1.1, 3.1.3), PostgreSQL 16, 17 and 18
  (2.2, 3.1.6), Oracle 19c (eight controls), the Oracle legacy `installation_patches` and
  `listener_configuration` modules, the MySQL server module and the Kubernetes master-node module. A mode sent
  as a number fails there too; where the module reports finding text it says `evidence invalid`. One result to
  note: Oracle legacy `listener.ora` permissions sent as the number 640 passed and now fail. Palo Alto has no
  file-mode check. The generators carry the rule (`modes` in `cis_genlib.emit_control` and in the PostgreSQL
  spec). The check count is 34,457 (eleven more evidence findings on existing controls).

### Changed — read first: results change for systems that passed before (issues #425, #429, #430, #431, #437, #441, #451)

- **A umask is read from a string only (#430).** Every CIS Linux module (RHEL 8 and 9, Rocky 8 and 9, Amazon Linux
  2023, Ubuntu 20.04 to 26.04, Debian 11 to 13, SUSE 16, the legacy RHEL 9 module) read a number as octal digits,
  so the JSON number 27 passed as 027 although decimal 27 is octal 033. A number, a boolean or text that is not a
  umask is now a finding, `evidence invalid`, that says to send a string such as `"027"`. **Collectors must send
  `pam.default_umask`, `pam.login_defs_umask` and `user_group.root_umask` as strings.** Debian 11 and Ubuntu 20.04
  read octal only: a symbolic umask is `evidence invalid` there. The generators carry the same helper.
- **DISA STIG RHEL 8: RHEL-08-020014 and RHEL-08-020015 are evaluated (#441).** Both require faillock
  `unlock_time` 0 (locked until an administrator releases the account), from the V2R9 check text. The fact is
  `input.pam_config.lockout_time`; only the number 0 passes, and a missing or wrongly typed value is Open. 020014
  applies to RHEL 8.0 and 8.1 and reads the PAM lines; 020015 reads `/etc/security/faillock.conf`, has no
  applicability note in the check text and is never set aside. One fact does not pass both: on 8.2 and newer
  `lockout_time` is the faillock.conf value; on 8.0 and 8.1 it describes the PAM lines, and 020015 needs
  `input.faillock_conf.unlock_time` (new, optional; when supplied it is the evidence for 020015 on every
  release). When the release cannot be read neither rule passes on `lockout_time`. An input that met every
  other rule is non-compliant until the value is 0.
- **CIS RHEL 9 legacy module follows the v3.0.0 values (#429).** Password history `remember` is 24 or more (was 5);
  the inactivity limit is 45 days in the default and per-account controls (the module said 30, 35 and 30);
  faillock `unlock_time` 0 (never unlock) passes beside 900 or more. In those four controls a missing or wrongly
  typed fact is a finding; before, it left the finding undefined and the control passed. The "v2.0.0" label in the
  module's name is not verified against a benchmark and the header says so.
- **Every control of the three legacy RHEL 9 modules fails closed.** In the PAM, SSH and user-accounts modules
  (40 controls) a missing, null or wrongly typed fact is a finding; before, the finding text read the fact
  directly, so a missing fact left the finding undefined and the control passed, and `to_number` read null as 0
  and true as 1. On empty input every control reports. `total_pam_controls` is 15 (the module has 15 controls,
  it said 16), and the passed-controls counts of all three modules count a failed control once (one finding per
  account could take them below zero). Two limits: 6.2.12 still reads a home-directory mode sent as a JSON
  number (file modes are the next change), and password complexity (5.2.1) now needs `minclass` 4 or every one
  of the four credits negative; one class required four times no longer passes.
- **CIS Cisco IOS legacy module: `exec-timeout` is held to 10 minutes on console and vty (#437).** Any line except
  `0 0` passed before. The value is parsed (`exec-timeout <minutes> [seconds]`), every line in the block must
  comply, and `0 0`, `no exec-timeout`, an unparsable line and a missing line fail. Evidence with `line ...`
  headers is read block by block (each block needs its own timeout, and every header must be of the control's
  line type), and one entry that is not text makes the list unreadable. A list without headers is read as one
  block: send the headers when the device has more than one. **Collect with
  `show running-config all`**: a device left at the default shows no line in the plain running configuration.
  Three rules were weaker than the recommendation they check and are tightened: `aaa accounting commands` must be
  level 15, `logging trap` must be informational, and every `ntp server` line needs a key. The findings keep their
  `UNMAPPED-CISCO` labels; the header lists the IOS XE 17.x v2.2.2 recommendation that checks the same setting.
- **`rhel_9_simple` is compliant only when every check passes (#431).** It reported compliant at 80 percent of
  checks, a threshold CIS does not define. An organization can lower the bar with
  `input.policy.minimum_compliance_score_percent`; the summary then says the value is the organization's. Nothing
  in this library reads the module.

### Fixed

- **README and the site no longer call the policies "production-ready".** COVERAGE.md labels 267 of the 277
  framework keys experimental (not yet run on real evidence), so the claim did not hold. The count line now reads
  "**1,253 Rego policies**" and points to COVERAGE.md for each framework's label. The site's header prints
  the label counts, generated from `scripts/coverage_labels.json`. `count_controls.py --check-readme` and
  `build_site.py` read the new wording, and `build_site.py` now fails instead of printing an old fallback count
  when the README line is missing.
- **CIS RHEL 9: the docs described a default profile that the module does not have.** `README.md` and
  `examples/rhel9/README.md` said a run without a profile was scoped to Level 1 server (263 controls). The module
  has had no default since the profile change listed below: an absent profile puts all 352 recommendations
  in scope, reports `"profile": "unrecognised"`, and is never compliant. With facts but no profile it also reports
  `PROFILE NOT SELECTED`. The docs are corrected. The module is unchanged. `examples/rhel9/check.sh`, which CI
  runs, now asserts the no-facts run (352 of 352 failed), the sample without a profile (352 in scope, 25
  failed) and the sample at `level1_server` (263, 19 failed).

- **Eleven CIS tests asserted nothing about `in_scope` (#451).** `opa fmt` on OPA 1.10.0 drops the brackets in
  `c.in_scope == (c.status != "not_applicable")`, which then always holds. The assertion is written in a form both
  supported OPA versions leave alone, in the tests and in the two generators; no policy defect was behind it.
- **Oracle legacy: the patch-age finding says what the rule does (#425)**: at most 90 days, and that 90 is this
  library's value, not a CIS number.
- **Exports: an evidence rule is part of its control.** `violations contains msg if some msg in x_<id>` was
  exported as a separate control with a synthesised id (`cis_ubuntu_26_04.accounts#1`); the inventory now counts
  the evidence rule's message under the control it cites.
- **Every published copy carries LICENSE and NOTICE.** The bundle on GHCR, the WebAssembly bundles and the
  converter archives attached to a release had neither file (v2.8.0 and earlier). `scripts/archive_license.py`
  adds them; `check_bundle.py` and the release workflow fail without them.

### Added

- **README: a Support section** states that this is a community open-source project, not a Red Hat product and
  not supported by Red Hat.
- **CI: documentation links are checked** (`scripts/check_doc_links.py`, every relative link in a tracked `.md`
  file), **skipped tests are counted and none is allowed**, and the test-count floor is 56,000 (was 3,000).
- **CI: a weekly secret scan that fails closed** (`.github/workflows/secret-scan.yml`): gitleaks 8.30.1, pinned by version and SHA-256, scans the full history every Monday and on demand. A finding fails the job, and so does a scanner that cannot run or writes no report. Findings reviewed on 2026-12-19 and accepted as not secrets (framework keys, control ids, placeholder hashes, public GPG fingerprints) are listed in `.gitleaks.toml` (the two generated harness lists, by path) and `.gitleaksignore` (76 others, by exact fingerprint), so any new finding fails.
- **CI: a per-module test floor** (`scripts/check_test_floor.py`, `make check-test-floor`, lint part of the
  required check). A policy package that has unit tests fails CI when it loses all of them or drops below half of
  the count recorded in `scripts/test_floor_baseline.txt` (1,088 packages, 63,818 test rules at 3fa4993a).
  Deleting one module's tests used to pass, because the suite-wide floor cannot see 30 tests out of 63,000. After
  a deliberate removal, `--update` rewrites the baseline (CONTRIBUTING.md, "Tests are not removed by accident").
- **CI: the bad-input harness has a floor.** `check_bad_input_fails.py --check` on a whole run fails below 1,020
  entrypoints or 65,000 cases (1,136 and 72,219 at 3fa4993a), so a discovery collapse no longer reads as a clean run.
- **Release: one check before anything is uploaded.** `converters.yml` builds every release archive first, then
  fails unless every wasm bundle the manifest names and the five converter archives are present and each carries
  the repository's LICENSE and NOTICE byte for byte (`archive_license.py --check`); only then are they uploaded.
  `publish-ghcr.yml` checks the bundle the same way before the push. The v2.8.0 assets were built before #454 and
  still lack the two files; the next release carries them.

### Fixed — CI steps that could pass on a failure

- **The OSCAL round trip in `exports-fresh.yml` and `converters.yml` takes the test's exit status.** Both piped
  `roundtrip.sh` into `tee` without `pipefail`, so the step took `tee`'s status and a failing round trip passed.
  The SKIP check in `converters.yml` (`! grep -q "^SKIP"`, not the last command) never stopped the step under
  `bash -e`; it is now an explicit `if ... exit 1`.
- **`converters.yml` stops when a converter build fails.** `build.py >/dev/null && (tar ...)` does not stop a
  `bash -e` step when `build.py` fails; each command now stands on its own.
- **`publish-ghcr.yml`: the oras download fails the step on an HTTP error** (`curl -f`, `pipefail`) instead of
  handing an error page to `tar`.

### Fixed — main was red on OPA 1.10.0 from #439 (2026-12-16); reports are faster on older OPA

- **Faster reports on OPA 1.10.0, same results.** `nist_800_53_main.rego` built the per-control findings and
  statuses with rules keyed by control id that read a grouped rule in their body; OPA 1.10.0 evaluates such a rule
  per key. Both are now complete rules that bind the grouped findings once. `govramp_main.rego` grouped the applied
  parameter paths once per report instead of scanning every parameter for every row. Three GovRAMP reports (Low,
  Moderate, High) took 1.05 s on OPA 1.10.0 and take 0.28 s; on 1.23.2, 0.26 s and 0.21 s. The reports are
  byte-identical before and after on both versions.
- **CI: the OPA 1.10.0 test leg has its own time limit (600 s; 1.23.2 keeps 30 s).** `opa test` on 1.10.0 runs a
  test several times slower than `opa eval` runs the same query, so the four GovRAMP parameter tests, which build a
  report per parameter, passed the 30 s limit there. Pull requests run only the 1.23.2 leg, so #439, #440, #444 and
  #450 were green as pull requests and red on main.
- **The per-level GovRAMP parameter tests are four tests per level**, each a quarter of the level's parameters,
  with a test that the quarters add up to the whole table. The slowest single test on OPA 1.10.0 drops to about a
  third, which leaves room under the limit on a shared runner.

### Changed — COVERAGE.md counts a policy that a test reads

`scripts/coverage_report.py` also counts a policy file as tested when a test reads a rule of its package
(`data.<package>.<rule>`, directly or through an import), not only when a test package is named for it; the
library-wide empty-input sweeps do not count. A test package name such as `security_testing` is no longer
mangled. Most of the previous queue was tested and not seen. New tests for the three non-STIG files that had
none of their own: the `cis_windows_2019` / `cis_windows_2022` key entrypoints and the SAP requirement view.
The `tested` stamp in METADATA and `docs/COVERAGE_SCAN.md` now comes from the same function, so restamping moves
modules from `false` to `true`.
### Tests — STIG entry points (audit 2026-12-28, M-6)

- 88 STIG `.main` wrappers and framework-key bridges have tests under their own package name: empty input, the
  platform's green fixture, and one removed fact with the rule ids it opens. Written by
  `tools/stig_generators/main_tests.py`. No policy or verdict changes.
- Return-value tests for the Google Chrome and Microsoft Edge registry helpers (`lib.rego`).
### Added — `compliance_report` on the modules that answered only at `report` (audit 2026-12-28, L-1)

- 115 section and framework modules (CIS Amazon Linux 2023, Debian 11, RHEL 8 / 9, Rocky Linux 8 / 9, Ubuntu 20.04;
  GDPR and HIPAA sections; Digital Sovereignty sections; `nerc_cip_main`) now export `compliance_report`. It is the
  value of `report`, which stays; nothing a caller reads today changes. `nerc_cip_main.compliance_report` also
  carries `compliant` and `violations`, which its `report` does not have. Their coverage stamps now read
  `entrypoint: compliance_report`.
- Not aliased: `crosswalk.editorial` and `crosswalk.pqc_readiness` (advisory data, no verdict) and
  `git_audit.playbook_documentation`.
- Nine object-only smoke test files (L-9) now assert the verdict or the helper values they cover.
  `enforcement/git/tests/test_playbook_documentation_smoke.rego` is unchanged (protected path).
- The four GDPR section reports (`gdpr.compliance`, `controller_processor`, `cookies_tracking`, `data_transfers`)
  now carry `violations`: one entry (`control`, `article`, `title`) per unmet check behind `compliant`. Added to
  `report` and `compliance_report`; no verdict changes.

### Fixed — Chrome, Edge and Office 365 ProPlus STIGs: input without `registry` is missing evidence

`lib.missing_hklm` returned `[]` when input had no `registry` key, so HKLM rules read "check failed". They now read
"evidence missing — registry not collected". The verdict is unchanged (not compliant); for a caller that sends no
`registry`, counts move from `fail` to `evidence_missing` in `control_results`.
### Changed — read first: NIST SP 800-171 Rev 3 03.05.03 needs MFA for local access to non-privileged accounts (audit 2026-12-28)

- **New fact:** `input.nist_800_171.identification_authentication.mfa.non_privileged_local_mfa` (boolean). Rev 3
  03.05.03 is MFA for access to privileged and non-privileged accounts; it was decided by the Rev 2 3.5.3 rule, which
  leaves out local access to non-privileged accounts. **Callers:** until the fact is sent as `true`, 03.05.03 fails in
  `nist_800_171.main` and in the 03.05 family report.
- The requirement's row now reads `coverage: full` (51 full, 28 partial). `controls["03.05.03_multifactor_authentication"]`
  carries the Rev 3 result; the unchanged Rev 2 rule `multifactor_authentication` is reported as
  `superseded_rev2_checks["rev2_3.5.3_multifactor_authentication"]`. CMMC 3.5.3 reads its own facts and is unchanged.

### Changed — read first: UK Cyber Essentials assesses Requirements for IT Infrastructure v3.3 (audit 2026-12-28)

- **Changed in v3.3 (April 2026; was v3.2, "Willow"):** cloud services cannot be excluded from scope (`SCP-3`), a partial
  scope is justified to the assessor (`SCP-4`), and FIDO2 authenticators count as MFA (`UA-3`). No technical control changed.
- **Required before v3.3 and not modelled until now:** scope boundary (`SCP-1`) and end-user devices (`SCP-2`), user
  authentication before access to data or services (`SC-7`), removal of special access privileges (`UA-9`). The wording
  of FW-2, FW-3, FW-4, SC-4, SC-5, SC-6, SU-2, SU-4, UA-1, UA-3, UA-6, UA-7, UA-8, MW-1 and MW-4 now carries every
  condition of the document (for example: inbound rules approved by an authorised person, code signing for allow lists).
- **Callers:** 35 requirements (were 29). Attest `SCP-1` to `SCP-4` under `input.cyber_essentials.scope.requirements`,
  and `SC-7` and `UA-9` in their themes; each is a gap until then. Re-confirm existing attestations against the new
  wording. The report adds `scope` and `requirements_version`; `themes_evaluated` stays 5. IASME's Danzell question set
  is not modelled.
### Changed — read first: CJIS Security Policy v6.1, new control ids and a new input leaf (audit 2026-12-28, M-3)

- `cjis.*` follows CJISSECPOL v6.1 (2026-06-25) instead of the v5.9.x areas: 77 checks under the policy's own ids. MFA is IA-2(1) and IA-2(2); IA-2 is
  unique identification. The report covers 15 of 20 policy areas and 77 of 314 units; `not_assessed` lists the rest.
- **Verdict:** `compliant` is false until the whole policy is assessed. `assessed_checks_compliant` is the result for the 77.
- **Input:** `input.cjis.<area>.controls["<id>"]` replaces `.requirements["<id>"]`. The old leaf is not read, because ids such as `AC-3` changed
  meaning; areas that still send it are in `legacy_input_areas`. New areas: `assessment_authorization_monitoring`,
  `system_services_acquisition`, `system_information_integrity`. `formal_audits` is gone (now CA-5 and SA-9).
- **Report:** `policy_area` is the family (`"AC"`, `"5.20"`), not a number; area names are the policy's. `edition_note` is removed. Findings cite
  ids such as `IA-2(1)` and `5.20.2`; a parser that expects `XX-0` must accept them. The entry point is unchanged.
- **Stricter values from v6.1:** 256-bit keys, training before access and annually, weekly audit review, incident reports within one hour, access
  removed within 24 hours of termination, security updates within 15 to 90 days by severity.
- **Dropped, no requirement behind them in v6.1:** witnessed destruction of media, incident evidence preservation, periodic reinvestigation (PS-3(b)
  only recommends it), VoIP, a named contact in agreements, a documented physically secure location, NCIC/III use audits, and the triennial FBI and
  CSA audits of the agency (permitting an inspection stays, in SA-9).
- **Old id to v6.1 id** (one old attestation does not prove the new control: re-assess, the v6.1 text asks for more):
  - IEA: 1 → CA-3, 5.1.1; 2, 3 → SA-9; 4, 6 → 5.1.1, CA-3; 5, 7 → CA-3. SAT: 1, 2, 6 → AT-2; 3, 4 → AT-3; 5 → AT-4; 7 → AT-2(3), AT-3
  - IR: 1 → IR-8; 2, 8 → IR-4; 3 → IR-6; 4 → IR-5; 5 dropped; 6 → IR-3; 7 → IR-2
  - AA: 1 → AU-2, AU-12; 2 → AU-3; 3 → AU-11; 4 → AU-6; 5 → AU-9; 6 → AU-8 (no authoritative-source duty); 7 → AU-5
  - AC: 1 → AC-6; 2 → AC-2; 3 → AC-11; 4 → AC-7; 5 → AC-17, AC-17(1), AC-17(2); 6 → AC-8; 7 → AC-3
  - IA: 1 → IA-2; 2 → IA-2(1), IA-2(2); 3 → IA-5(1); 4 → IA-5(6); 5 → IA-4; 6 → IA-6; 7 → IA-3
  - CM: 1, 5 → CM-2; 2 → CM-7; 3 → CM-3; 4 → CM-5; 6 → CM-6; 7 → CM-4. MP: 1 → MP-2; 2 → MP-4; 3 → MP-4, MP-5, SC-28; 4 → MP-5; 5, 6 → MP-6; 7 dropped
  - PP: 1 dropped; 2 → PE-2; 3, 4, 6 → PE-3; 5 → PE-8; 7 → PE-4. PS: 1, 2, 8 → PS-3; 3 dropped; 4 → PS-7; 5 → PS-4; 6 → PS-5; 7 → PS-8
  - SC: 1 → SC-8(1), SC-13; 2, 12 → SC-28; 3, 4 → SC-7; 5 → SI-3; 6 → SI-3, SI-8; 7 → 5.20.4.3; 8, 10 → SI-2; 9 → SI-4; 11 dropped
  - FA: 1, 2, 4 dropped; 3, 6 → SA-9; 5 → CA-5
  - MD: 1, 3 → 5.20.2; 2 → AC-19(5); 4 → 5.20.1.1, AC-18(3); 5 → 5.20.7.1, 5.20.7.2; 6 → 5.20.7.2.1; 7 → 5.20.4.1, 5.20.4.2; 8 → AC-20
### Changed — read first: GovRAMP parameters, SSDF fact names, IRS 1075 sections, MARS-E successor (audit 2026-12-28)

- **GovRAMP (#443): stricter, new input.** The parameters GovRAMP's Controls Matrices define are now compared where they
  state several values, a list or a condition, and the single periods missed before are added: 75 / 94 / 99 bounds at
  Low / Moderate / High (were 42 / 60 / 60), and lists for IA-2(6), IA-2(8), AU-6(7) and CP-2(3). Nine facts the 800-53
  module does not read are **required** under `input.govramp_parameters` where the scope selects the control:
  `audit_record_retention_meets_government_requirements` (AU-11), `authorization_updated_on_significant_change` (CA-6),
  `security_status_reported_to_sponsoring_body` (CA-7), `full_backup_frequency_days` (CP-9, at most 7),
  `privileged_user_initial_training_days` (IR-2, 10), `high_risk_`, `moderate_risk_` and `low_risk_remediation_days`
  (RA-5, 30 / 90 / 180) and `privileged_session_inactivity_seconds` (SC-10, 600; Moderate and High). **Until a caller sends
  them those controls are `evidence_missing` or `not_attested` and the report is not compliant.** Backups must be daily
  (CP-9). The report lists the controls with no parameter compared in `govramp_parameters.not_applied`; a
  control with one compared can have others that are not, and `govramp_parameters_applied` on its row names what was.
  `scripts/gen_govramp_parameters.py --check` no longer fails on the coverage stamp.
- **NIST SSDF (#447): input names.** `provenance.artifacts_signed` is now `signing.artifacts_signed`, and
  `release_management.provenance_recorded` is now `provenance.present`, the names of the supply-chain contract. An input
  that still carries a retired name gets an `evidence invalid` finding on PS.2.1 or PS.3.2 and does not pass.
  **Stricter:** PS.3.2 now needs `provenance.present: true` beside the SBOM; it did not decide the task before.
- **IRS Publication 1075 (#433): section numbers and wording.** `section` on areas and requirements is the section of
  Rev. 11-2021. Areas: 3 → 2.A, 4 → 2.B, 5 → 2.C, 6 → 2.D, 7 → 2.E, 8 → 2.F, 9 → "3.0 and 4.0", 10 → "1.8 and 4.8". The
  requirement ids (`RK-1`, ...), which are the input keys, did not change. Six titles are corrected to the text; **re-check
  an attestation of RA-4 (reinvestigation within five years, the module said ten) and IR-6 (written notice to the taxpayer
  when disciplinary action is proposed)**; also RK-3, RK-6 (logs kept five years), SS-5 (combinations changed annually) and
  RP-5 (live-data testing needs approval).
- **CMS MARS-E 2.0 (#435):** the report gains `superseded_by` (ARC-AMPE 1.0, compliance date 2026-03-04, not modelled).
- **SAP ABAP baseline:** source commit moved from `cb687307` to `38cc1c76` (2026-12-17). Nothing under `BaselinePolicies/`
  changed between them, so the 355 checks are the same.
- **HITRUST wording:** the README, the site generator, `standards.yaml` and the gap document call the module HITRUST-style
  healthcare checks, not a CSF assessment.
- **Standards watch:** the drafts IRS Publication 1075 Rev. 12-2026 and NIST SI RMF 2.0 (successor of AI RMF 1.0) are
  recorded; neither is followed.
### Fixed — scheduled secret scan red on test fixtures (audit H-2026-12-28-1)

All 314 gitleaks findings were fixture values or test identifiers, not credentials. `.gitleaks.toml` allows the two
value shapes in the five generated unreadable-evidence tests (path and value must both match); the other four
findings are accepted by fingerprint in `.gitleaksignore`. No rule or input contract changed.

## [2.8.0] - 2026-12-16

Thresholds and limits read against the standards, one SLSA fact contract, and two more frameworks on the spine. The
threshold review of 2026-12-04 and the audit carry-overs of 2026-12-14 are closed: a value that turns a setting off
no longer meets an "at most" limit, TLS versions are parsed, and numbers a standard leaves to the organization are
parameters with documented defaults. EU CRA checks with no provision in the regulation are reported as good practice
and leave the verdict. IRS Publication 1075 and CMS MARS-E 2.0 read benchmark results through the spine. Results
change for systems that passed before, and several modules need facts collectors do not send yet: read the first
entry below before moving a pin from 2.7.0. Built and tested on OPA 1.23.2.

### Changed — read first: what collectors and report consumers must change (threshold review of 2026-12-04, audit carry-overs of 2026-12-14, SLSA contract, verification of 2026-12-16)

This block lists every consumer-visible change of the entries below it. Nothing else in those entries changes an input name, a result or an id.

**(a) New or renamed input facts, by module.** A module that does not get its new fact reports "evidence missing" for it and is not compliant.

- **SLSA governance gate and SLSA overlay** (`supply_chain.slsa_governance`, `supply_chain.slsa`): nine names are retired and no longer read. An input that still carries one gets `SLSA: evidence invalid - input.<old> was renamed input.<new>`.
  `provenance.exists` → `provenance.present`; `build.hardened_platform` → `build.hardened`; `build.isolated_environment` → `build.isolated`; `build.build_service_used` → `build.hosted`; `build.non_falsifiable_provenance` → `provenance.unforgeable`; `artifact.signed` → `signing.artifacts_signed`; `artifact.signature_verified` → `signing.signature_verified`; `artifact.signing_identity` → `signing.identity`; the top-level array `dependencies[]` → `dependencies.packages[]`.
  New: `provenance.signed`, `build.hosted` and `provenance.unforgeable` decide the Build level; `policy.trusted_builder_ids` and `policy.trusted_builder_prefixes` (optional lists, arrays of strings); `policy.expected_source_uri_prefix` scopes the default trusted builders and must name at least an owner below the host (`https://github.com/org`, optionally `git+https://`). `dependencies.packages` is required evidence: send an empty list when the product has no third-party package.
- **GDPR** (`gdpr.compliance`): `gdpr.data_subject_rights.access.response_within_30_days` → `response_within_one_month`. The old name is no longer read; sending it without the new one fails with a finding that names the rename. Optional `cookies.org_defined.consent_record_retention_months`.
- **DISA STIG RHEL 8** (`stig.rhel_8`): `pam_config.fail_interval` (RHEL-08-020012 and the new RHEL-08-020013) and `os_release.version_id` (which of the two applies; when it is not collected neither rule is set aside). `attest.rhel_08_030731_realtime_alerts` for RHEL-08-030731 when `space_left_action` is not `email`.
- **NERC CIP**: CIP-007 `password_policy.maximum_age_days`; CIP-014 `development_date` and optional `execution_timeline_months`; the per-item lists `bes_cyber_systems`, `electronic_access_points`, `electronic_security_perimeter_ids`, `physical_access_controls`, `physical_locations` and `applicable_transmission_stations` must be sent (absent, not a list or empty is not met).
- **DORA sovereignty** (`dora_sovereignty`): `dora.initial_notification_hours_from_awareness`; `dora.is_microenterprise` keeps an entity's own frequency for Art. 6(5) and Art. 24(6).
- **EU CRA**: `cryptography.protocols_in_use` and `cryptography.ciphers_in_use` must be non-empty lists of recognised names (`cra.crypto_evidence`: TLS or DTLS versions, AEAD suites or algorithms in IANA or OpenSSL spelling); optional `incident_reporting.incident_notification_date` (Art. 14(4)(c)) and `manufacturer.support_period.expected_use_years` (Art. 13(8)).
- **Corporate policies** (`corporate.*`): `backup_vendors` (send an empty list when there is none), `systems` and `users` as lists or id-keyed objects. Every row carries the fields the checks read: users `id`, `status`, `employment_status`, `mfa_enabled`, `roles` (each with `name`) and, for the environment policy, `environment_access`; systems `id`, `login_monitoring`, `privilege_monitoring`, `sensitivity_level`; backup systems `id`, `criticality_level`, `data_types`, `backup_config`, `recovery_config`; vendors `certifications`, `sla`, `contract`.
- **CIS Oracle (legacy tree)** (`cis_oracle.*`): `parameters.REMOTE_LISTENER` (empty when unset) and `parameters.SEC_MAX_FAILED_LOGIN_ATTEMPTS` are required like the other parameters; `listener_ora.contains_extproc` (boolean) and `listeners[].services` (list).
- **GovRAMP** (`govramp.main`): no new fact. The organization's parameter values that the NIST SP 800-53 module already reads (`...odp.frequency_days` and the like) are now held to the publisher's values.
- **Organization-defined parameter blocks** (all optional; the previous number is the documented default):
  NIST SP 800-171 Rev 3 `nist_800_171.org_defined.*` (`max_unsuccessful_logon_attempts`, `lockout_duration_minutes`, `device_lock_inactivity_seconds`, `audit_record_retention_days`, `password_minimum_length`, `physical_access_log_retention_days`, `critical_vulnerability_remediation_days`, `high_vulnerability_remediation_days`);
  CMMC `org_defined.incident_response_plan_review_days`;
  FedRAMP `authorization.renewal_lead_days`;
  FISMA `org_defined.control_implementation_minimum_percent`, `conditional_authorization_max_poam_items`, `interim_authorization_critical_items_days`;
  GDPR cookies `cookies.org_defined.consent_record_retention_months`;
  ISO/IEC 27701 `iso27701.org_defined.backup_max_age_days`, `tls_min_version`;
  IEC 62443 `iec_62443_parameters.*` (18 names, listed in each module's header);
  FinOps `policy.budget_overrun_tolerance_percent`.
  A block that is sent must be an object; a string, list, number, boolean or null is a finding and the module is not compliant.
- **CIS PostgreSQL** (`cis_postgresql`): the key now evaluates the PostgreSQL 18 benchmark and reads its facts (`logging.log_connections` as `all`, `login_roles_with_superuser_path`, `ssl.ssl_tls13_ciphers`, `ssl.unapproved_cipher_sessions`). A PostgreSQL 17 estate queries `cis_postgresql_17`.

**(b) Results that get stricter.** An input that passed and should not have now fails.

- **A value that turns a setting off no longer meets an "at most" limit** (0, a negative number, or in some modules a value that is not a number): CMMC interval, timeout and inactivity checks and AC.L2-3.1.10; NIST SP 800-171 Rev 3 limits and timeouts; NIST SP 800-53 AC-7 and AC-11; PCI DSS Requirements 6, 7 and 11 intervals; IEC 62443 session lock timeout, intervals, delays and notification times; ISO/IEC 27701 backup age; FedRAMP RA-5 scan age; CIS Windows 10 and 11 18.5.12 and 18.9.26.6; CIS vCenter 8 password age, lockout thresholds and token lifetime; CIS RHEL 10 faillock deny and shell timeout; CIS AWS IAM `MaxPasswordAge`; corporate lockout threshold and MFA session timeout; SLSA `policy.required_slsa_level` below 1; AAP naming `max_length` below 0.
- **TLS versions are parsed, not compared as text**: PCI DSS Requirement 4 (`"SSLv3"`, `"TLSv1.0"` and `"none"` passed `>= "1.2"`); SOC 2 confidentiality and network infrastructure (`"SSLv3.0"` read as 3.0); ISO/IEC 27701 (a TLS "version" of 2 or more).
- **CIS Linux** (RHEL 8 and 9, Rocky 8 and 9, Amazon Linux 2023, Ubuntu 22.04, 24.04 and 26.04, Debian 12 and 13, SUSE 16): sudo `timestamp_timeout` as a fraction or a quoted value; a symbolic umask with relative clauses or unnamed classes; a `root_unlock_time` that is not a whole number (5.3.3.1.3).
- **CIS generic Red Hat and legacy RHEL 9 SSH**: the first occurrence of an sshd keyword decides; `LoginGraceTime` 1 to 60; `ClientAliveCountMax` above 0; `MaxStartups` compared part by part against 10:30:60.
- **CIS Oracle (legacy tree)**: 2.2.10 `SEC_MAX_FAILED_LOGIN_ATTEMPTS` 3 or less (was 10); a recommendation whose own fact was not collected has an evidence-missing finding and is a failed control (2.2.1 to 2.2.13 per parameter, 2.1.1 to 2.1.6 without a listener, 2.1.1 without `services` or `contains_extproc`, 3.5 without `all_accounts`).
- **CIS RHEL 9 storage encryption**: with `fips_mode_required`, only the crypto policy `FIPS` or `FIPS:<subpolicy>` passes under RHEL-09-215105; `FUTURE` no longer passes.
- **sshd configuration read as text** (generic Red Hat `cis.access_control`, legacy RHEL 9 `ssh_validation`, Debian 11, OPNsense and pfSense 1.1): keywords are matched in any case and `Keyword=value` is read, so `permitrootlogin yes` or `PermitRootLogin=yes` ahead of a compliant line no longer passes; the first `Banner` line decides.
- **DISA STIG RHEL 8**: RHEL-08-020012 passes on `fail_interval` 900 or less and not 0 (it read `lockout_time` and passed at 900 or more); RHEL-08-030731 passes on `email` only.
- **NERC CIP**: CIP-007 R5.6 password age 1 to 455 days; CIP-014 R5 plan developed within 120 calendar days of completing R2; ten requirement flags that were true on empty input (CIP-002 R1, CIP-005 R1.1, CIP-006 R1 and R1.2, CIP-014 R4, R5 and R6) need their list.
- **TSA SD Pipeline-2021-02G III.G.2.d**: 33 percent is below one-third.
- **DORA sovereignty**: a declared review or test frequency longer than a year is read as a year; the initial notification is also due within 24 hours of awareness.
- **GDPR Art. 12(3)**: only `response_within_one_month` is read.
- **EU CRA**: Art. 13(8) in `vulnerability_handling`, an expected use time of 0 or less no longer switches the five-year floor off; Art. 14(4)(c), without `incident_notification_date` the limit is 28 days (was 30); `crypto_evidence` reports a missing or empty protocol or cipher list, finds deprecated protocols and weak ciphers in any spelling (`TLSv1.0`, `SSL 3.0`, `rc4`, `DES-CBC3-SHA` passed) and treats a name it does not recognise as invalid evidence; a CVE with no numeric CVSS score reaches the Art. 13(6) finding of `supply_chain_evidence`; `good_practice_met` is false until a module's applicability facts are present.
- **EU AI Act GPAI**: a `training_flops` value that is null, a boolean or not a number is invalid evidence (it counted as a classification).
- **FISMA**: an implemented-controls percentage above 100 fails; "COMPLIANT" needs the compliance verdict as well as the score.
- **FinOps tagging**: spend above budget is reported from 100 percent (the rule fired only above 110 percent).
- **GovRAMP**: where the publisher states one period, an organization value weaker than it fails the control (42 parameters at Low, 60 at Moderate and at High).
- **Corporate policies**: a user, system or vendor row without the fields a check reads is a finding and passes nothing (an empty user row passed the access-control roll-ups).
- **Corporate policies and FISMA**: six backup sub-verdicts, environment access segregation and five access-control violation lists need their rows; a user without a usable `mfa_methods` list has no backup method; a backup retention that is not a number fails; 21 verdict rules and two FISMA verdicts default to false.
- **SLSA**: Build L2 needs signed provenance and a hosted build, Build L3 needs unforgeable provenance (both modules); the default trusted builders are Cloud Build's `GoogleHostedWorker` id and, inside `policy.expected_source_uri_prefix`, a GitHub workflow ref or a GitLab runner URL; `https://github.com/actions/runner`, `https://gitlab.com/gitlab-org/gitlab-runner` and the `slsa-github-generator` prefix are no longer trusted by default. The overlay's `total_controls` goes from 3 to 5. An expected source value without an owner (`https://`, `https://github.com`) is refused, matches no source and trusts no builder; the source URI must be the expected value or continue it after `/` or `@` (`https://github.com/acme` matched `https://github.com/acme-evil/app`); a source URI or builder id with a `..` or `.` segment, an empty segment, `%`, `?` or `#` matches nothing; a trusted-builder list that is not an array trusts nothing; a document without `dependencies.packages` has an evidence-missing finding (its pinning and known-vulnerability checks judged nothing and it passed), and `cra.supply_chain_evidence` carries that finding to Art. 13(5) and 13(6).
- **Organization-defined parameters**: a parameter block that is not an object is a finding (IEC 62443, NIST SP 800-171, CMMC, FISMA, GDPR cookies, ISO/IEC 27701).
- **Future-dated evidence is not evidence**: a date later than the evaluation time no longer counts as current in NISTIR 7628 (access control, configuration management, identification and authentication, incident response), AMI device compliance, digital sovereignty (breach notification, data residency, network, software, DORA) and the corporate backup and password policies.
- **CIS PostgreSQL** under the key `cis_postgresql`: the PostgreSQL 18 benchmark (3.1.20 and 6.2 need `log_connections` `all`; 4.8, 6.8 and 6.10 differ, see `benchmarks/cis/postgresql_18/README.md`).

**(c) Finding ids, prefixes and package paths that change.**

- `supply_chain.slsa` (the governance gate in `enforcement/supply_chain/slsa_governance.rego`) → `supply_chain.slsa_governance`; REST path `/v1/data/supply_chain/slsa_governance/{violations,compliant,compliance_report}`. `supply_chain.slsa` is the overlay only (`level`, `report`, `compliance_report`). Framework key of the gate: `enforcement_supply_chain`; its `compliance_report.standard` is `supply_chain.slsa_governance`.
- SLSA gate: source items are reported as `SLSA Source track: ...`; `predicate v0.2 is not supported` is a finding of its own.
- EU CRA `cra.main`: `total_controls` 242 → 194 (196 checks of the regulation were declared after the relabel; 194 are evaluated). 49 findings now start `Good practice (not a requirement of the regulation):`, name no article or annex, and are reported in `good_practice` (`good_practice_total`, `good_practice_count`, `good_practice_met`), outside `compliant`, `violations` and `failed_controls`. `advisories` and `advisory_count` remain as aliases. "Applicability not determined" notes are in the new `good_practice_applicability`, not in `good_practice`. `cra.online_marketplace`: `violations` is always empty, `controls_evaluated` is 0 and its 13 checks are in `good_practice`. New finding prefix `CRA Annex I Part I (2)(e): evidence invalid: cryptography.<list> holds '<name>'`.
- GLBA: `16 CFR 314.5` → `16 CFR 314.4(j)` (FTC notification).
- EU AI Act GPAI: `Article 55.1` → `Article 52.1` (notification to the Commission); new `Article 51.2: evidence invalid`.
- Digital sovereignty breach notification: `NIS2 Art. 20` → `NIS2 Art. 23(4)(a)`.
- DISA STIG RHEL 8: new rule `RHEL-08-020013`.
- NERC CIP-007: the password change interval finding carries `requirement` `R5.6` (was `R5.5`).
- CIS Oracle (legacy tree): a missing parameter's finding moves from `CIS 2.2: evidence missing` to the recommendation's own id (`CIS 2.2.7: evidence missing — parameter REMOTE_OS_AUTHENT not collected`).
- Corporate policies: new finding types `control_not_met` (with `failed_checks`) and `offsite_vendor`, and `evidence_missing` findings with `row` and `field`.
- New report fields `organization_parameters` and `parameter_notices` in every module that reads an organization-defined parameter.
- `supply_chain.scrm_800_161`: `total_controls` is 4 when no level is sent and 5 when one is (a level that was not sent counted as a passed control).
- CIS RHEL 9 storage encryption: `STIG RHEL-09-231010` and `RHEL-09-231030` → `STIG RHEL-09-231190`; `STIG RHEL-09-672010` → `STIG RHEL-09-671010`; `STIG RHEL-09-672020` → `STIG RHEL-09-215105`; the crypttab missing-device and swap findings lose `RHEL-09-231020` and `RHEL-09-231040` and carry `NIST SC-28`.
- CIS RHEL 9 authorized_keys: `STIG RHEL-09-255045`, `RHEL-09-255050`, `RHEL-09-255060` and `CIS 5.2` → `CIS 5.1 (extension)`.
- `compliance_report` is new on 23 modules that only had `report` (list below); `report` is unchanged.
- New framework-key packages: `stig_<key>.main` for fifteen DISA STIG platforms (list below) and `cis_postgresql_17.main`. `cis_postgresql.main` reports `benchmark_package` `cis.postgresql_18` and gains `violation_count`.

**(d) Values that were relaxed.**

- **FedRAMP RA-5**: "monthly" scanning is checked as at most 31 days (was 30); consecutive monthly scans can be 31 days apart.
- **SLSA overlay** (`supply_chain.slsa`): Build L2 no longer needs a signed artifact. SLSA v1.x asks for signed provenance at L2; artifact signing stays a control of the overlay's `compliance_report`.
- Smaller ones, each from the text of the standard: EU CRA Art. 13(8) in `manufacturer_obligations` accepts a support period that matches a declared expected use time below five years; Art. 14(4)(c) allows up to the 31 days of the month in question when `incident_notification_date` is sent; EU AI Act Art. 51(2) presumes systemic risk above 10^25 FLOPs, not at exactly 10^25; the 46 CRA checks that left the verdict (above).
- An organization-defined parameter can be set looser than the old fixed number. The defaults are the old numbers.

### Added — IRS Publication 1075 and CMS MARS-E 2.0 read benchmark results through the spine

- Two framework maps in `crosswalk/framework_maps/data.json`, both in the publisher lane. `irs_1075_2021`: the 376 controls of IRS Publication 1075 (Rev. 11-2021) Section 4.0, which carry NIST SP 800-53 Rev 5 identifiers. `cms_mars_e_2_0_via_r4_r5`: 337 of the 352 MARS-E 2.0 rows, each a SP 800-53 Rev 4 control carried to Rev 5 with NIST's own comparison workbook and Appendix J mapping; the other 15 rows have no Rev 5 control to carry them to; they are listed in the map with the reason and never get a verdict.
- `irs_1075.main` and `cms_mars_e.main` report the benchmark results that reach each control through the spine. No existing result changes.
- Written by `scripts/gen_irs_1075_framework_map.py` and `scripts/gen_mars_e_framework_map.py`; `crosswalk/README.md` and `docs/SPINE.md` (v1.3) describe both.
- CJIS is not included: its Security Policy text was not in hand.

### Changed — EU Cyber Resilience Act (`cra.*`): 194 checks of the regulation, 49 good-practice checks outside the verdict
- Owner decision of 2026-12-16: a check with no provision behind it in Regulation (EU) 2024/2847 is kept with its logic and relabelled. 49 checks in 13 modules report in `good_practice`; `cra.online_marketplace` is good practice throughout. The three advisory checks of 2026-12-07 are among the 49.
- Art. 13(8), third subparagraph: the five-year floor gives way to a shorter declared expected use time in `manufacturer_obligations`; an expected use time of 0 or less no longer switches the floor off in `vulnerability_handling`.
- Art. 14(4)(c): one month is counted as a month, 28 to 31 days.
- Optional numeric facts are read through a default, so a missing value never drops a finding rule (also FedRAMP).
- Counts are what is evaluated: `essential_requirements` holds 20 checks (21 was declared) and the support period is one check in `vulnerability_handling` (15), as in `manufacturer_obligations`.
- `cra.crypto_evidence` normalises protocol and cipher names and matches weak algorithms as tokens of a suite name; an unrecognised name is invalid evidence.
- `cra.online_marketplace` has no regulation verdict: its findings are good practice only, as `cra.main` already reported it.
- `good_practice_met` fails closed, and `good_practice_count` cannot exceed `good_practice_total`.
- `frameworks/compliance/cra/COVERAGE.md` v0.9 and the bad-input harness (`good_practice*` is advisory output) follow.

### Changed — SLSA: one fact contract, the governance gate in its own package, Build levels per SLSA v1.x, trusted builders the providers emit
- The gate and the substrate overlay both declared `package supply_chain.slsa`. The overlay keeps it; the gate is `supply_chain.slsa_governance` (audit 2026-12-14, L4). The CRA supply-chain bridge reads the new package.
- Both modules read the same fact names (list in the block above); no old name is read as a fallback. `benchmarks/supply_chain/README.md` holds the contract and the new `benchmarks/supply_chain/PROVENANCE_MAPPING.md` maps GitHub, Google Cloud Build and GitLab provenance fields to the facts.
- Build levels follow the Build track of SLSA v1.x in both modules, over the same six facts: L1 `provenance.present`; L2 adds `provenance.signed` and `build.hosted`; L3 adds `provenance.unforgeable`, `build.isolated` and `build.hardened`. A test holds the two modules to the same level on all 64 subsets of those facts.
- Trusted builders: the organization's lists when sent (a malformed list trusts nothing and is reported), otherwise the default set described above. A level below 1 in `policy.required_slsa_level` is reported and the default of 2 applies.
- Source and builder URIs are compared against an owner namespace with a boundary, and a URI that a parser would resolve elsewhere matches nothing.
- The dependency list is required; the bad-input harness found that dropping it from an all-pass document stayed compliant.
- `https://github.com/actions/runner/github-hosted` and `.../self-hosted` (the builder id `@actions/attest` wrote before 1.3.0, February to June 2024) are not trusted by default; a statement that carries one gets a finding that says so and how to list it.

### Changed — numbers the standard leaves to the organization are parameters, and the finding says whose value it is
- NIST SP 800-171 Rev 3, CMMC (IR.L2-3.6.1; the IR.L2-3.6.2 finding attributes 72 hours to DFARS 252.204-7012), FedRAMP CA-6 renewal lead time, FISMA (controls floor and ATO recommendation figures; score bands labelled as the library's scale, also in SOX), GDPR cookie consent retention, ISO/IEC 27701 backup age and TLS minimum, IEC 62443 (18 limits in nine modules), NERC CIP-013 and CIP-015 intervals (labelled in the remediation text), CIP-014 R5 execution timeline, FinOps budget tolerance.
- The check stays, the previous number is the default, and a supplied value that is not a number above zero is reported and not used.
- Every report lists the parameters applied in `organization_parameters` (name, path, value, library default, source) and states each value looser than the default in `parameter_notices`, for example "iec_62443_parameters.password_min_length_min is 1, looser than this library's default of 8; the organization set it". The framework entrypoints of IEC 62443, CMMC, NIST SP 800-171 and FedRAMP do not aggregate the notices yet; the section reports carry them.

### Added — GovRAMP applies the publisher's parameter values (audit 2026-12-14, L5)
- `govramp.parameters` (generated by `scripts/gen_govramp_parameters.py` from the "GovRAMP-Defined Assignment / Selection Parameters" column of the Low, Moderate and High Controls Matrices, same workbooks and sha256 as the control lists): 42 parameters at Low, 60 at Moderate and at High.
- Parameters that are not one number stay with the organization's value and the report says so. Tests hold every parameter at its bound and one step past it.

### Fixed — thresholds that a disabling or unreadable value could pass (threshold review of 2026-12-04)
- Every row of the review that was still present on the branch and had the publisher's text behind it: CIS Linux family, CIS generic Red Hat and legacy RHEL 9 SSH, CIS Windows 10 and 11, CIS vCenter 8, CIS RHEL 10, CIS Oracle legacy, CIS AWS IAM, DISA STIG RHEL 8 (against `U_RHEL_8_V2R9_STIG.zip`), CMMC, NIST SP 800-171 Rev 3, NIST SP 800-53 AC, PCI DSS, SOC 2, TSA, NERC CIP, IEC 62443, FedRAMP, FISMA, GDPR, ISO/IEC 27701, DORA sovereignty, corporate policies, FinOps, EU AI Act, AAP naming. The changed results are in the block above; each has a regression test in the module's tests directory.
- Generators changed with their output: the three CIS Linux generators, `gen_windows_10.py`, `gen_rhel_9.py`, `gen_pci_dss_evidence_spec.py` (new term `tls_ge`; it stopped on the Requirement 4 helper).
- Citations: GLBA 314.4(j), EU AI Act Art. 52(1), NIS2 Art. 23(4)(a). HIPAA advisories marked "library practice, not a 45 CFR requirement" no longer go on to say that HIPAA requires the library's value.

### Fixed — NERC CIP: per-item checks need their list; CIP-014 R5 and CIP-007 R5.6 read against the standards
- CIP-014-3 R5: the plan is developed within 120 calendar days of completing R2; the execution timeline is the plan's own.
- CIP-007-6 Part 5.6: `password_policy.maximum_age_days` from 1 to 455.
- Ten requirement flags were true on empty input because a per-item check ran over an absent list; each module now names the missing list in an evidence-missing violation.
- The nine parity test files (43 scenarios) assert the standard, requirement and severity of a violation and that one fact removes exactly one violation, not the wording.

### Fixed — CIS RHEL 9: findings carry the DISA ids of the rules they test, or none
- Every RHEL-09 id in the module was checked against the XCCDF of DISA's RHEL 9 STIG V2R10. Labels only; no check logic changed. Old and new prefixes are in the block above.
- The crypto-policy check carries RHEL-09-215105 and passes on `FIPS` or `FIPS:<subpolicy>` only; `FUTURE` passed under that id until now.

### Added — `compliance_report` on 23 modules that only had `report` (audit 2026-12-14 carry-over)
- NERC CIP-002 to CIP-014 (13 modules): `total_controls`, `failed_controls` and `passed_controls` over the scored entries of `report.requirements`.
- CIS Oracle legacy sections (4): counts over the recommendation ids the findings carry.
- Supply-chain overlays (`slsa`, `ssdf`, `ssdf_genai`, `s2c2f`, `scrm_800_161`) and `supply_chain.coverage`: a verdict over the substrate themes each names.
- With no facts every control fails. `report` is unchanged.
- CIS Oracle legacy: a control is passed only when its own fact was collected and passes, and the reports stay defined on input that is not an object.

### Added — framework-key entrypoint for fifteen DISA STIG platforms
- `data.stig_<key>.main.compliance_report` was undefined for `active_directory_domain`, `active_directory_forest`, `cisco_asa_firewall`, `cisco_asa_ips`, `cisco_asa_ndm`, `cisco_asa_vpn`, `cisco_nx_os_switch_l2s`, `cisco_nx_os_switch_ndm`, `cisco_nx_os_switch_rtr`, `iis_10_server`, `iis_10_site`, `mariadb_enterprise_10`, `mongodb_enterprise_7`, `rke2` and `windows_server_dns`; only `data.stig.<key>.main` existed. Each directory now holds the `stig_<key>_key_main.rego` bridge the other generated platforms have, with its two tests.
- `gen_k8s.py` holds the template; `gen_cisco.py`, `gen_windows_services.py`, `gen_nosql_mariadb.py` and `gen_k8s.py` write it.
- The 36 `stig_<key>_main.rego` wrappers said they serve `/v1/data/stig_<key>/main/compliance_report`; their headers now state the path they serve, `/v1/data/stig/<key>/main/compliance_report`.

### Changed — CIS PostgreSQL: the key `cis_postgresql` resolves to PostgreSQL 18; `cis_postgresql_17` is new
- The version-agnostic key resolves to the latest benchmark the library carries. It stayed on 17 when 18 was added; it now imports `data.cis.postgresql_18` (CIS PostgreSQL 18 Benchmark v1.0.0, 72 recommendations).
- PostgreSQL 17 has its pinned key, `data.cis_postgresql_17.main.compliance_report`, like 16 and 18. 13, 14 and 15 are queried at their packages as before.
- `gen_postgresql.py` writes the default bridge in the run of the version flagged `default_key` in `postgresql_versions.py`, so the next version moves a flag.

### Fixed — corporate policies and FISMA fail closed without their rows
- Sub-verdicts and violation lists that were true or empty on empty input need their rows and name the missing evidence; verdicts default to false so the scores and reports that embed them stay defined.
- Rows are checked field by field, and a verdict that is false always carries a finding (`control_not_met` names the failed checks; failing backup vendors are reported).
- A date that cannot be read is named as missing evidence; `is_number` guards on eight age and limit comparisons (also NIST SP 800-53 AC and CIP-014).

### Fixed — sshd keywords in any case and with `=`; sudo `timestamp_timeout` with a leading zero
- The generic Red Hat module, the legacy RHEL 9 SSH module, Debian 11, OPNsense and pfSense read sshd keywords without regard to case and accept `Keyword=value`. The generated CIS Linux families already did.
- `timestamp_timeout=015` is read as 15 in the eleven CIS Linux sudo modules and their generators; the package document failed to serialise on it.

### Changed — generated smoke tests assert the fail-closed behaviour each module has
- `scripts/gen_tests.py --strengthen` evaluates a package on empty input with its import closure and writes `fail_closed` and `violations` assertions for what it finds. 119 smoke tests regenerated: 115 assert a verdict or a finding, 4 packages have no verdict.

### Changed — module headers and METADATA titles state what the modules are today
- Comments and titles only. CIS Ubuntu 20.04 and Debian 11 (the module's own numbering), CIS MySQL 8.0 and Oracle 19c, the CIS RHEL 9 legacy tree, IRS Pub 1075, CJIS, MARS-E 2.0, ISO/IEC 27701, SWIFT CSCF v2026. CIS source notes paraphrase the benchmark.

### Fixed — reports stay defined without an input document
- `gdpr.cookies_tracking.report` was undefined with no input, null or a list (an `object.get` on `input` added with the consent-retention parameter); the SLSA overlay lost two findings the same way. Both read through a document that is always an object.

### Fixed — `standards.yaml`: `enforcement_supply_chain` and `cis_postgresql_17`
- `make check-standards` failed on the governance gate's new framework key. It is registered against SLSA v1.2, and the SLSA row of the registry names both keys.
- `scripts/coverage_labels.json`: the fifteen DISA STIG keys that gained an entrypoint and `cis_postgresql_17` are labelled experimental.
- `scripts/bad_input_accepted.txt`: the fifteen new `stig_<key>.main` entrypoints carry the reviewed reasons of the `stig.<key>.main` cases they wrap (103 lines); `cis_postgresql_17.main` takes the four PostgreSQL 17 reasons and `cis_postgresql.main` the PostgreSQL 18 ones; 17 lines for the CRA good-practice facts and the substrate's `vulnerabilities` fact; the SLSA overlay reasons name its five controls.
- Regal (bugs category) and the numeric-guard and undefined-negation gates are clean: the future-date guards are written as a non-negative age, with the same result.

### Added — sign-up for backlog items
- Comment `/claim` on an open issue labelled `good first issue` or `help wanted` to have it assigned to you, `/release` to give it back (`.github/workflows/sign-up.yml`). Two items at a time; a reminder after 7 quiet days; back on the list after 14.

### Changed — one OPA version for everything that is built
- The GHCR bundle and the exports check are built with OPA 1.23.2, the version the pull-request suite and the release assets already use. OPA 1.10.0 stays as the compatibility test leg. A bundle built with 1.23.2 loads and evaluates on 1.10.0.

### Changed — the newest tested OPA is 1.23.2
- CI, the release bundle build and `make dev` move from OPA 1.23.0 to 1.23.2, which carries the fix for GHSA-3286-9922-cjp3. The oldest supported version stays 1.10.0.

### Added — a first pull request in a few minutes
- **`make dev`** (`scripts/dev_setup.sh`): `.venv/` with the packages the scripts import and the OPA version CI tests pull requests with, installed after checking the release's published checksum. No `sudo`, nothing written outside the clone.
- **`CONTRIBUTING.md`** opens with a first-pull-request path: test one module directory (not the tree), what makes a good first change, the sign-off rule (Developer Certificate of Origin, `git commit -s`), a 48-hour first response, AI-assisted changes, and where to ask.
- **`CONTRIBUTORS.md`**.
- **Sign-off check** (`.github/workflows/dco.yml`): a pull request check that every commit carries a `Signed-off-by` line, with the command that adds it. Dependency bots and merge commits are skipped. It is not a required check.

### Changed — every action is pinned by commit
- `converters.yml` and `publish-ghcr.yml` used `actions/checkout@v7`; they now use the commit the other workflows pin (v7.0.1).
### Changed — NIST SP 800-171 Rev 3: ten requirements decided by their Rev 3 duty, partial fact coverage marked; CMMC `compliance_report` (audit 2026-12-14)
- `nist.sp800_171.main` keyed each Rev 2 fact check to the Rev 3 requirement in the same slot. For ten requirements
  (03.01.01, 03.01.02, 03.03.01, 03.03.02, 03.03.03, 03.03.07, 03.04.08, 03.05.01, 03.05.02, 03.05.05) the Rev 3 duty
  differs from the Rev 2 duty of that slot. Eight (03.01.01, 03.01.02, 03.03.02, 03.03.07, 03.04.08, 03.05.01,
  03.05.02, 03.05.05) now have a fact check written for the Rev 3 sentence, with new input facts; the eight Rev 2 rules
  stay in the family modules, are listed in `superseded_rev2_checks` and decide nothing. Two are re-keyed: 03.03.01
  (review and update the logged event types) is decided by the Rev 2 3.3.3 check and 03.03.03 (generate and retain
  audit records) by the Rev 2 3.3.1 check; the two were crossed. 03.04.08 requires deny-all, allow-by-exception and no
  longer passes on the deny-by-exception (blacklist) fact. Findings for these ids carry the Rev 3 sentence and the Rev 3
  id only.
- Every row of `requirements` carries `coverage` (`full`, `partial` or `attested`) and `not_checked` (the Rev 3
  statements no fact checks, from the new `partial_coverage` table). Counts: 50 full, 29 partial, 18 attested
  (`requirements_fact_full`, `requirements_fact_partial`, `requirements_satisfied_on_partial_facts`); the 79 fact
  checks are unchanged in number. Fail-closed behaviour is unchanged.
- **Breaking for collectors:** an input that passed the eight ids above before fails them until the new facts are
  collected, each a boolean `true` under `input.nist_800_171`: `access_control.account_management` (`account_types_defined`,
  `account_lifecycle_per_policy`, `users_roles_privileges_specified`, `access_authorized_on_valid_authorization`,
  `account_use_monitored`, `accounts_disabled_when_required`, `account_managers_notified`, `logout_required`);
  `access_control.access_enforcement` (`approved_authorizations_enforced`, `covers_cui_and_system_resources`,
  `access_control_policies_applied`); `audit_accountability.record_content` (`event_type_recorded`,
  `event_time_recorded`, `event_location_recorded`, `event_source_recorded`, `event_outcome_recorded`,
  `identity_recorded`, `additional_information_provided`); `audit_accountability.time_stamps`
  (`internal_clocks_used`, `granularity_meets_defined`, `utc_or_offset_recorded`);
  `configuration_management.authorized_software` (`authorized_software_identified`,
  `deny_all_allow_by_exception_implemented`, `list_reviewed_and_updated`);
  `identification_authentication.user_identification` (`users_uniquely_identified`, `users_authenticated`,
  `processes_associated_with_users`, `reauthentication_enforced`); `identification_authentication.device_identification`
  (`device_types_defined`, `devices_uniquely_identified`, `devices_authenticated_before_connection`);
  `identification_authentication.identifier_assignment` (`assignment_authorized`, `identifiers_selected_and_assigned`,
  `reuse_prevented`, `individual_status_identified`). 03.03.01 and 03.03.03 read facts that already existed.
  `tests/test_nist_800_171_rev3_duty.rego` locks the Rev 3 sentences.
- CMMC: `compliance_report` is added in package `cmmc` as the entry point beside `cmmc_compliance_report`.
- The composed map `cmmc_l2_via_800_171_r3` was **not** changed and has a known limitation: it joins a Rev 2 practice
  to the Rev 3 requirement in the same slot, also where NIST labels the change significant (AC.L2-3.1.1,
  AU.L2-3.3.1, AU.L2-3.3.2, AU.L2-3.3.3, AU.L2-3.3.7, CM.L2-3.4.8, IA.L2-3.5.1, IA.L2-3.5.2). To be corrected separately.

### Changed — CSA CCM v4.0: eleven checks leave IAM-14 and A&A-04 for library ids (audit 2026-12-14)
- Single sign-on, its federation and session timeout, account lockout (policy and threshold) and identity
  federation and the preference for managed identities over static service account credentials were reported under **IAM-14** (strong authentication); the four continuous control-monitoring
  checks under **A&A-04** (requirements compliance). Neither control's subject is tested by them, and no CCM v4.0
  control title in the repository matches theirs, so they are now reported under library ids that are not CCM
  control ids: `LIB-SSO` (3 checks), `LIB-LOCKOUT` (2), `LIB-FED` (1), `LIB-MANAGED-ID` (1), `LIB-CCMON` (4). The ids are listed in the
  new `library_finding_ids` of the main report and of the identity and audit modules and take no part in
  `controls_checked`, `failed_controls` or `passed_controls`. **Breaking for a consumer that keyed on those
  finding prefixes:** the messages now start `LIB-SSO: `, `LIB-LOCKOUT: `, `LIB-FED: `, `LIB-MANAGED-ID: `, `LIB-CCMON: `. A&A-04 is
  no longer assessed: 126 of 197 controls (was 127), 71 not checked. `checks_total` is unchanged (549). IAM-14 now holds only the four MFA checks.
  `tests/test_csa_ccm_control_ids.rego` locks the new ids; the header of `csa_ccm_main.rego` describes the result.

### Changed — HITRUST (`hitrust.main`): findings carry the module's own ids, `HITRUST-HC-<group>.<letter>` (audit 2026-12-14)
- Findings were printed as "HITRUST CSF 11.a" ... "18.c". In CSF v11 those numbers name other controls (11.a
  is reporting information security events, 12.a business continuity, 13.a the privacy notice) or do not exist
  (14.a-18.c). The ids are the module's own numbering and now read `HITRUST-HC-11.a: ...` (HC = healthcare
  check). `category_summary` and the technical-debt effort key follow. `compliance_report` carries `id_scheme`
  and `coverage_note`: HIPAA-oriented healthcare checks from public knowledge, not an assessment against the
  CSF, and CSF v11.0-v11.3 are decommissioned (HAA 2026-007). **Breaking for a consumer that matched the old
  "HITRUST CSF " prefix.** Checks and counts are unchanged (63).

### Fixed — 23 NYCRR Part 500: the cryptographic inventory no longer fails 500.13(a) and 500.15(a) is optional (audit 2026-12-14)
- `ny_dfs.main` raised "23 NYCRR 500.13(a), (a)(2): cryptographic assets are not in a documented inventory..." from
  `input.pqc`, and 500.15(a) fired whenever the algorithm list or migration plan was missing, including on an
  evaluation that never supplied `input.pqc`. 500.13(a) is an inventory of information systems; a list of
  algorithms is not that inventory. The 500.13(a) cryptographic finding is removed. The 500.15(a) evidence
  finding runs only when the caller supplies `input.pqc`, and says the evidence toward "encryption that meets
  industry standards" is incomplete, not that the encryption is deficient. Without `input.pqc` there is no
  violation; the report lists the check under the new `not_evaluated` field and counts it in
  `not_applicable_controls`.
- `ny_dfs.main` `total_controls` 47 → 46 (empty input: 47 failed of 47 before; 45 failed, 1 not applicable of 46
  after). `pqc.regulation_evidence` lists five controls, not six. PCI DSS 12.3.3 is unchanged.

### Changed — DORA cryptographic inventory checks are optional and worded as evidence (audit 2026-12-14)
- `dora.crypto_inventory` raised three violations on any input without `input.pqc`. The three checks now run only when
  the caller supplies `input.pqc`; without it they raise no violation and the reports list them under `not_evaluated`
  and count them in `not_applicable_controls` (neither passed nor failed). Supplied but malformed or incomplete input
  still fails closed. Art.8(4)/8(6) stays a real evidence check (cryptographic assets are ICT assets). The Art.9(4)(d)
  and RTS Art.6(1)-(3), 7(1)-(2) finding now says a list is evidence toward those provisions, not proof of key
  protection, an encryption policy or key lifecycle management. The update-plan finding cites RTS Art.6(4); Regulation
  Art.7 is context only.
- `dora.main` on empty input: total_controls 303 (unchanged), failed 303 -> 300, not_applicable 0 -> 3, passed 0;
  `compliance_score` is floor(100 * passed / (total - not applicable)).
- `dora.crypto_inventory` queried on its own without `input.pqc` (empty input, no input document, input that is not
  an object) reports `compliant: false`, not `true`: nothing was assessed, so there is no pass. The report is
  otherwise as above (`controls_evaluated` 0, `passed_controls` 0, `failed_controls` 0, `not_applicable_controls` 3,
  the three checks under `not_evaluated` with the reason, no violation). `compliant: true` needs `input.pqc` supplied
  and complete. `dora.main` does not read the section's verdict: its `compliant`, totals and score are unchanged.

### Fixed — PQC Readiness names all the documents it implements in `standards.yaml`
- The `pqc` row listed NIST CSWP 39 and FIPS 203/204/205 only. It now also names NIST IR 8547, EO 14412, OMB
  M-26-15 and NSA CNSA 2.0, as `STANDARDS_UPDATE_REGISTRY.md` and the module header already did, so the lookup
  finds the set by any of them.

### Added — a search page on the published site
- `find.html` (generated by `scripts/gen_find_page.py` through `scripts/build_site.py`, from `docs/lookup.json`):
  a search box over every policy set by standard, version, platform, publisher or key, with menus for publisher,
  coverage label and open gap. A result opens to its entrypoint, the commands that download only that set, the
  `opa eval` line and its files. The search is kept in the address (`find.html?q=rhel+9`), so a search can be
  linked; `find.html?key=stig_rhel_9` opens one set. A set is also found by its module's own title (PQC Readiness by `quantum` or `readiness`), and a
  set with several source documents lists each with its version. The page carries the index inline and fetches nothing. README and the catalog homepage link to it.

### Changed — PQC Readiness (`pqc.main`) v1.2: only NIST-approved post-quantum algorithms are credited; DSA; hybrids under nss (2026-12-10)
The seven points the 2026-12-09 correction left for a decision. The owner's direction: do what a readable source
clearly supports, and record the rest. Sources read: NIST IR 8547 (final), FIPS 186-5, SP 800-186, NSA's
draft-becker-cnsa2-tls-profile-06. **`version` is "1.2". Control counts are unchanged (general 14, federal 21,
nss 20). Asset counts and some results change:**
- **A pre-standard or not-yet-published post-quantum name is no longer counted as post-quantum.** Kyber,
  Dilithium, SPHINCS+, FN-DSA/Falcon and HQC rows had class `post_quantum` and were in `inventory_assets_pqc`.
  They now have class `post_quantum_not_nist_approved` (`hybrid_not_nist_approved` when combined with a classical
  algorithm, such as `X25519Kyber768Draft00`) and are counted in the new
  `inventory_assets_post_quantum_not_nist_approved` (which also holds the sntrup761 classes). IR 8547 §2.1: the
  FIPS are "derived from" those submissions; §4.1.2: HQC will be approved "after publication". The finding under
  federal and nss (`data.nist_approved_only`) is unchanged.
- **`inventory_assets_pqc` = `inventory_assets_post_quantum` (new: post-quantum only) + `inventory_assets_hybrid`**
  (a classical algorithm with an approved post-quantum one; IR 8547 §3.2). `inventory_assets_hybrid` no longer
  includes a hybrid whose post-quantum part is pre-standard; `inventory_assets_hybrid_not_nist_approved` is new.
  `tls_key_establishment_measured.post_quantum_or_hybrid` follows the same rule.
- **`migration_progress.percent_migrated` keeps its meaning** (migrated + hybrid_deployed over the public-key rows;
  it never credited an unapproved row). `percent_post_quantum` and `percent_hybrid` are new and give its two parts,
  at the top level and in `by_usage`.
- **DSA is not NIST-approved** (`DSA`, `DSA-2048`, `ssh-dss`, `dsaEncryption`). FIPS 186-5: "DSA is no longer
  approved for digital signature generation. DSA may be used to verify signatures generated prior to the
  implementation date of this standard." A DSA row now fails `data.nist_approved_only` under federal and nss and
  sets `not_nist_approved` in every profile. A key that only verifies old signatures is reported too: the row
  cannot say which it is. **Stricter under federal and nss.**
- **Brainpool and secp256k1 are checked and not flagged**: SP 800-186 allows the Brainpool curves "for
  interoperability reasons" and secp256k1 "for blockchain-related applications".
- **Under `nss` a hybrid is never a pass.** Any hybrid row (`SecP384r1MLKEM1024`, `X25519MLKEM768`, …) gets a
  `data.cnsa_suite_algorithms` finding that says it is not judged against CNSA 2.0, naming
  draft-becker-cnsa2-tls-profile-06 §7.2 ("CNSA 2.0 requires the use of ML-KEM-1024 for key establishment in TLS.")
  and §7.2.1. A hybrid whose parts were each in a suite passed before. **Stricter under nss.**
- **SHA-1 message**: "deprecated now for all remaining applications and will be disallowed in FIPS-validated
  cryptographic modules after 2030 — it is not yet disallowed" (IR 8547 Table 8 note 4). The control id
  `data.disallowed_symmetric_or_hash` keeps its name: it is part of the report contract; the header says why.
- **Open points** are listed in the module header with the date, behaviour unchanged: P-521 under CNSA 1.0, the
  2033 per-category CNSA dates, X25519/X448 and ElGamal/ECIES under `data.nist_approved_only`, verification-only
  DSA, a criticality value for "highly-sensitive data" systems (M-26-15 §3.C.2), the input-schema fields read
  through an alias. The header also says the module reflects its sources as read on its version date.

Counts on one mixed inventory of 12 rows (2 FIPS post-quantum, 2 hybrids with ML-KEM, 4 pre-standard or pending,
1 Kyber hybrid, 1 sntrup761 hybrid, RSA-3072 planned, AES-256), every attested fact true:

| Profile | Controls (before → after) | Failed controls | Violations | `inventory_assets_pqc` | post-quantum / hybrid / not approved | `percent_migrated` |
|---|---|---|---|---|---|---|
| general | 14 → 14 | 0 → 0 | 0 → 0 | 9 → 4 | – → 2 / 3 → 2 / – → 6 | 36.4 → 36.4 (18.2 + 18.2) |
| federal | 21 → 21 | 1 → 1 | 6 → 6 | 9 → 4 | same | same |
| nss | 20 → 20 | 2 → 2 | 12 → 16 | 9 → 4 | same | same |

Tests: `frameworks/federal/pqc/tests/test_pqc_classification_2026_12_10.rego` (12 tests); 171 in the directory. The
nss test fixture's hybrid row became `MLKEM1024`. **Rollout:** a consumer that reads `class` must accept the two new
values; one that charts `inventory_assets_pqc` will see it fall where pre-standard names are deployed; an `nss`
consumer with hybrid rows gets new findings.

### Added — one cryptographic inventory reported against PCI DSS 12.3.3, DORA and 23 NYCRR Part 500
**Stricter for `pci_dss.main`, `dora.main` and `ny_dfs.main`: a PCI DSS, DORA or 23 NYCRR Part 500 assessment that
does not supply the PQC cryptographic inventory under `input.pqc` now fails the new checks as evidence missing.**
This is intended: each provision requires the inventory, so its absence is a finding. Collectors for the three
frameworks must send `input.pqc` (the PQC readiness module's document, plus `inventory.reviewed_date`); a
deployment that already runs `pqc.main` sends the same document. Mapping, sources and limits:
[`frameworks/federal/pqc/README.md`](frameworks/federal/pqc/README.md).
- **Evidence.** `input.pqc.crypto_inventory` (a non-empty list, every row stating `asset`, `algorithm` and `usage`),
  `input.pqc.inventory.reviewed_date` (new, `YYYY-MM-DD`) not more than 12 calendar months before
  `input.pqc.assessment_date`, and `input.pqc.inventory.migration_plan_exists`. No policy reads the clock.
- **PCI DSS v4.0.1 requirement 12.3.3 (`pci_dss.governance.requirement_12`).** New check
  `cryptographic_suites_reviewed`, gating requirement 12: the three evidence facts plus
  `input.pci.cryptography_review.industry_trends_monitored`. Requirement 12 has 21 gating checks (was 20);
  `pci_dss.main` still reports 12 requirements. `scripts/gen_pci_dss_evidence_spec.py` gains two term tests
  (`inventory`, `date_within_12m`) so the main report tells evidence missing from a present, failing fact.
- **DORA (`dora.crypto_inventory`, new, aggregated by `dora.main`).** Three evidence checks: Regulation (EU)
  2022/2554 Art.8(4) and 8(6); Art.9(4)(d) with Delegated Regulation (EU) 2024/1774 Art.6(1)-(3) and
  Art.7(1)-(2); Delegated Regulation Art.6(4) with Regulation Art.7. `total_controls` on empty input grows by 3.
  The attested Level-1 checks and RTS rows are unchanged.
- **23 NYCRR Part 500 (`ny_dfs.main`).** Two evidence checks, under 500.13(a) and 500.15(a). `total_controls`
  45 → 47.
- **PQC readiness (`pqc.main`).** The report gains `regulation_evidence` (`pqc.regulation_evidence`): the three
  evidence facts and, for each of the six controls above, whether the evidence it reads is met. The module's own
  controls, counts and verdict are unchanged (`total_controls` 14 on the general profile).
  `tests/pqc_regulation_evidence/` runs all four modules on the same inputs and requires the same answer.
- **CISA automated cryptography discovery and inventory strategy (August 2024).** A table in the PQC README of
  what the module's input covers of the nine OMB M-23-02 inventory data items. Documentation only, no rule.

### Fixed — `policy_lookup.py` explains a ref that has no index
- `get`, `find`, `show` and `gaps` with `--ref` set to a release that predates `docs/lookup.json` (v2.7.0 and
  earlier) ended in a Python traceback on the HTTP 404. They now say that the ref carries no index and to use
  `--ref main` or a later tag; other fetch failures are reported in one line.

### Added — find a policy by standard or version, download one set, list the gaps
- `scripts/policy_lookup.py`: `find` (standard, version, platform, publisher or key), `show`, `get` (copies or
  downloads only the files one framework key needs, as a directory or a `.tar.gz`), `gaps`. `find`, `show`, `get`
  and `gaps` need only Python; the script also works on its own without a clone, reading the index and the files
  from GitHub at a tag or `main`.
- `docs/lookup.json` and `docs/LOOKUP.md` (generated): one row per framework key with its standard, version,
  publisher, entrypoints, coverage label, sample input and download paths. A row's paths include every module and
  data file its modules read from elsewhere in the library; `make check-generated` fails when the index is stale
  or when a row's set does not compile on its own.
- Gaps are generated from the same index: keys not yet run on real evidence, keys with incomplete evidence, keys
  with no sample input, modules that do not state their version, keys with no `<key>.main` entrypoint.
- README: a "Find a policy" section ahead of the quick start.

### Fixed — PQC Readiness (`pqc.main`): citations checked against the sources, and what applies to national security systems (2026-12-09)
From an audit that read every citation of the module against the published document. Sources read: EO 14412
(91 FR 38483), OMB M-26-15, NIST IR 8547 (final), NIST CSWP 39-upd1, NIST CSWP 48 ipd, NSA's
draft-becker-cnsa2-tls-profile-06 and the IANA IKEv2 registry. NSA's own PDFs (advisory PP-26-4956, CNSA 2.0 FAQ)
returned HTTP 403 and were not read. **Behaviour changes; control count under `nss` changes (26 → 20; general 14 and
federal 21 are unchanged).**
- **`nss` no longer cites EO 14412 or OMB M-26-15.** OMB M-26-15 section 1: "This memorandum does not apply to
  national security systems." EO 14412 Sec. 4(b)(i): "review their inventory of HVAs and high impact systems,
  excluding National Security Systems". Under `nss` the five `federal.*` facts are not read,
  `data.inventory_context` is out of scope, the EO dates no longer fire `data.deadline_passed`, and `deadlines`
  lists neither document's dates. The checks are dropped from the profile, not re-cited: no NSS source that could
  be read states them. `data.nist_approved_only`, the four `nss.*` facts and `data.cnsa_suite_algorithms` stay.
  **Rollout:** an `nss` consumer sees fewer controls and can stop sending `federal.*`; a civilian federal system
  that was assessed as `nss` to get both sets must be assessed as `federal`.
- **Multi-tree HSS and XMSS^MT fail the CNSA suite check** (`data.cnsa_suite_algorithms`, `nss`). CNSA 2.0 takes
  single-tree LMS and XMSS only; any name starting `HSS` or `XMSSMT` passed. Checked against published descriptions
  of the CNSA 2.0 FAQ v2.0 and v2.1 and against NSA's TLS profile draft; FAQ Ver. 2.2 could not be opened. Both
  remain NIST-approved post-quantum schemes (SP 800-208) in the other profiles. **Stricter under `nss`.**
- **OMB M-26-15 locators.** The memorandum body has four sections and no "§5"; its "§4" is "Coordination and
  Support". TLS 1.3 by 2030-01-02 is Appendix A §4; the continuously updated inventory is body §3.C.5 and
  Appendix A §6; PQC-capable key exchange on TLS terminators is Appendix A §7. Messages, header and tests now say
  so, and the header quotes the memorandum's headings and sentences.
- **Outside profile `federal`, the inventory and plan findings cite NIST CSWP 39 chapter 5**, not OMB M-26-15 or
  EO 14412, which bind federal agencies only (this applies to `general`, `nss` and an absent or unrecognised
  profile). "Automated cryptographic inventory ... is not complete" is now "Cryptographic inventory ... is not
  complete": both sources recommend automation ("should"), neither requires it. **Message texts change**; a
  consumer that matches on "PQC OMB M-26-15:" or "PQC EO 14412:" must match on the control id instead.
- **EO 14412 messages name no required algorithm.** "PQC key establishment (for example ML-KEM, FIPS 203)" and
  "PQC digital signatures (for example ML-DSA or SLH-DSA, FIPS 204/205)": the order says "use PQC".
- **`DH14`, `DH-group14` and the like are IKE group numbers, not modulus sizes.** `DH14` was read as a 14-bit
  modulus and reported undersized; `DH-group19` and `DH-group20` had no size, so the 384-bit ECP group failed the
  CNSA check. Group numbers are now read from the IANA IKEv2 "Transform Type 4" registry (MODP 1, 2, 5, 14 to 18,
  22 to 24; ECP 19 to 21, 25, 26; Brainpool 27 to 30; Curve25519 31, Curve448 32). A number the registry does not
  assign to such a group (`DH-group99`, `DH33`) is **unrecognised**, a finding in every profile.
- **Wording.** IR 8547 Tables 2 and 4 are cited for the families NIST lists there (ECDSA, EdDSA, RSA, DH, MQV);
  DSA, X25519/X448, ElGamal, ECIES and non-NIST curves are stated as this library's classification. "FIPS 206" is
  no longer attributed to IR 8547 §2.1.1. The header lists all eight row classes.
- **Crosswalk and docs.** `crosswalk/editorial_800_53/data.json` gives NIST CSWP 48 its cover title and says CP-2
  is the base control of CP-2(8); `docs/SPINE.md` and `crosswalk/pqc_readiness.rego` name OMB M-26-15 and EO 14412
  and no longer say approved algorithms "today are classical" (FIPS 203/204/205 are approved); `docs/ASSURANCE.md`
  and the `pqc` coverage label now say the same thing about the one live run.
- Tests: `frameworks/federal/pqc/tests/test_pqc_citations_2026_12_09.rego` (14 tests); 159 in the directory. The
  nss test fixture (`main_test.base`) no longer carries a `federal` block, so the fixture the input schema is
  typed from is `main_test.federal_base` (`schemas/input/pqc/schema.json` regenerated).
- Not changed here, listed in the pull request for a decision or as follow-up: the OSCAL catalog title and the
  placeholder control titles of `pqc.main` (generator-wide), the three different counts published for the two
  modules, the input-schema fields read through an alias, and seven classification and source questions.

## [2.7.0] - 2026-12-09

Values checked against the publishers' benchmark text, post-quantum readiness on the 800-53 spine, and release
assets that build again. Five CIS modules (Microsoft 365 v7.0.0, Debian 11, Ubuntu 20.04, MySQL 8.0, Oracle 19c)
were read against the benchmark documents and corrected: results change for systems that passed before, and
several checks need facts collectors do not send yet. PQC Readiness findings now reach NIST SP 800-53 controls
through a lane of their own. v2.6.0 was published without download files; this release carries them, built as
per-class WASM bundles. Read the entries marked stricter or breaking before moving a pin from 2.6.0.

### Added — post-quantum readiness on the 800-53 spine, in a lane of its own (2026-12-07)
`crosswalk/pqc_readiness.rego` (`data.crosswalk.pqc_readiness.report`) places the findings of PQC Readiness
(`pqc.main`) beside the 800-53 controls they concern, for every framework that inherits those controls: 24 of the
27 controls of `pqc.main` on 10 base controls (CM-8, CP-2, RA-3, RA-5, RA-7, SC-8, SC-12, SC-13, SC-28, SI-7).
- It never changes a control's verdict: SP 800-53 Rev. 5 does not require post-quantum algorithms. Statuses are
  `ready` and `not_ready`; the report carries `"lane": "pqc_readiness"` and `"affects_control_verdict": false`.
  `crosswalk.correlation` and `crosswalk.framework_overlay` do not read the map and are unchanged by a PQC report.
- It runs one way: a benchmark result never counts towards readiness.
- The map (`crosswalk/editorial_800_53/data.json`, `pqc_readiness`) has two steps. The capability to control step
  is NIST CSWP 48 (initial public draft, 2025-09-18), Table 2, recorded as printed; which capability a control of
  `pqc.main` belongs to is the library's assignment. Three controls about suppliers and contracts are not placed,
  with the reason. Revise the map when NIST publishes the final.
- `pqc.main.compliance_report` gains `benchmark` and `evaluated_control_ids`, so the report can be put in
  `input.reports` as it is. No existing field changes.
- The header of `pqc_main.rego` said a PQC assessment "discharges the quantum-readiness dimension" of the
  cryptographic controls for every framework. Nothing implemented that; the comment now says what the code does.
Docs: `docs/SPINE.md` v1.2, `crosswalk/README.md`. Tests: `crosswalk/tests/test_pqc_readiness_lane.rego`.


### Fixed — release assets, stale figures, a STIG quick start
- **Release assets.** The v2.6.0 release has no download files: the release workflow builds the WASM bundles on
  OPA 1.10.0, and at the library's current size the `opa-security` bundle alone passes 17 GB of memory within
  seconds on that version, so the runner was shut down. Pull-request CI builds the same bundles on 1.23.0 and
  passes. `make wasm`, which the release workflow calls, now builds the per-class bundles (`opa-security`,
  `opa-compliance`, `opa-ot`) only, the same build pull-request CI runs; the combined bundle moves to
  `make wasm-all` and is no longer a release asset. Moving the release workflow to OPA 1.23.0 is a separate,
  owner-approved workflow change; the assets attach once both are in a tag.
- **Figures.** `converters/README.md` said 143 OSCAL catalogs (234); `docs/ASSURANCE.md` said 61,328 tests
  (61,382, passing on OPA 1.10.0 and 1.23.0 at `cb75d518`).

### Added — DISA STIG quick start
- `examples/stig_rhel9/`: a sample RHEL 9 input for `stig.rhel_9.main` (445 rules, 6 open: 2 CAT I, 4 CAT II),
  with a README that explains each finding and a `check.sh` that CI runs.

### Changed — CI runs its gates side by side
- `make check-coverage-static` is `make check-coverage` without the bad-input harness; `make check-coverage` runs
  both, so the local command is unchanged. The workflow runs the two halves, the unit tests, the lint steps and
  the converters as parallel parts of the same required check, and runs the unit-test suite once instead of
  twice. Every gate still runs on every pull request. A run took about 62 minutes in one job on 2026-12-07; the
  longest part (the bad-input harness) is about 16.

### Fixed — values checked against the publisher's benchmark text: CIS Microsoft 365 v7.0.0, Debian 11, Ubuntu 20.04, MySQL 8.0, Oracle 19c (2026-12-07)
**Stricter, and breaking for collectors.** These modules were written without the benchmark text in hand; each check
was now read against it. Results change for systems that passed before, and several checks need facts that
collectors do not send yet: until they do, those checks report evidence missing.
- **CIS Microsoft 365 Foundations v7.0.0 (`cis_m365_v7.*`).** All 160 ids exist in v7.0.0 and carry the right
  subject. 62 of the 144 evaluated recommendations tested less than, or something other than, the benchmark's
  audit: a setting present but its value never read (guest expiry 7.2.9, reauthentication 7.2.10, application
  credential lifetime 5.1.5.3 to 5.1.5.6), one field of several (Safe Links 2.1.1, anti-phishing 2.1.7, the
  Conditional Access policies 5.2.2.1 to 5.2.2.17), a deny-list where the benchmark gives the allowed values
  (7.2.3, 7.2.7, 7.2.11, 8.5.5), the wrong property (1.3.9, 7.2.6, 7.2.8), SPF and DMARC by presence only
  (2.1.8, 2.1.10), privileged role assignments and access reviews by a flag (5.3.1 to 5.3.3). Wrong numbers:
  device quota 5.1.4.2 is 10 (was 20), file-type threshold 2.1.11 is more than 120 (was 100). Three checks were
  stricter than the benchmark and now follow it (5.1.6.2 guest role, 5.2.3.1 number matching, 7.2.6). About 55
  recommendations read facts the collector does not send today; each is listed with its Microsoft Graph or
  PowerShell source in the module headers.
  Not done: 2.1.11 also requires 90 % of the benchmark's own list of 184 extensions, which is not reproduced here.
- **CIS Ubuntu 20.04 and Debian 11 (`cis_ubuntu_20_04.*`, `cis_debian_11.*`).** A value that disables the control
  passed: faillock `deny` 0, `PASS_MAX_DAYS` -1 or 0, `TMOUT` 0, GDM idle delay 0. Password history accepted 5
  (the benchmark says 24). `MaxStartups`, `ClientAliveInterval` and `ClientAliveCountMax` passed on presence;
  their values are read. `PermitRootLogin` accepts only `no`; `max_log_file_action` only `keep_logs`. Kernel
  audit parameters and auditd settings are read from active lines, not by substring. Two limits were stricter
  than the benchmark and are relaxed: account inactivity 45 days (was 30), `cron.allow` and `at.allow` 0640
  (was 0600). New fact: `initial_setup.gdm_lock_delay`.
  **Known and not changed:** the recommendation ids of both modules follow an older numbering, not the v3.0.0
  the Ubuntu module names; the Debian 11 module is derived from the Ubuntu benchmark, not from CIS Debian 11.
- **CIS MySQL 8.0 (`cis_mysql_8`).** Password length 14 (was 8) with policy STRONG; password lifetime 1 to 365
  days (0, never expires, passed); every listed TLS version must be 1.2 or 1.3; file modes are upper limits, so a
  stricter mode no longer fails; account locking is read per account. About twenty checks passed on a null or
  wrongly typed value and now fail closed. New facts: three `connection_control_*` settings and, per account,
  `failed_login_attempts` and `password_lock_time`.
- **CIS Oracle Database 19c (`cis_oracle_19c`).** `SEC_MAX_FAILED_LOGIN_ATTEMPTS` must be 1 to 3 (4 and 5 passed,
  1 and 2 failed); `SEC_PROTOCOL_ERROR_FURTHER_ACTION` must be `(DROP,3)`; password lifetime plus grace at most
  365 days; reuse max `UNLIMITED`; lock time accepts `UNLIMITED`. Lists that arrive null, or rows without the
  field a check reads, are reported. Profile limits are a number or the string `UNLIMITED`; an unresolved
  `DEFAULT` fails.
  **Known and not changed:** the ids of the MySQL and Oracle 19c modules match neither the version they name nor
  the current one.
- **CIS Oracle 23ai and 26ai.** Two defects shared with 19c: `sec_max_failed_login_attempts` accepted 0 and
  negative values, and a `PASSWORD_LOCK_TIME` of `UNLIMITED` failed.


## [2.6.0] - 2026-12-07

The compliance spine and 37 more DISA STIGs. Benchmark results now reach six frameworks through a shared set of NIST SP 800-53 controls (SP 800-53, FedRAMP, SP 800-171, CSF 2.0, ISO/IEC 27001, CMMC), the STIG side grows to 6,803 rules on 60 platforms, PQC Readiness reports migration progress, and the bad-input backlog is closed. Many entries below are marked stricter or breaking: read them before moving a pin from 2.5.0.

### Fixed — weekly audit of 2026-12-07: 23 NYCRR 500, Cyber Resilience Act, CSA CCM, the public site, test timeouts
**Breaking for collectors of `ny_dfs.main`; finding ids change in `ny_dfs.main`, `cra.*` and `csa_ccm.*`.**
- **23 NYCRR Part 500 (`ny_dfs.main`).** The module claimed the second amendment (November 2023) and cited the
  paragraphs of the 2017 text. 39 of its 46 findings are re-keyed to the amended paragraphs: the annual review of
  access is 500.7(a)(4), prompt termination 500.7(a)(6), the password policy 500.7(b) (there is no 500.7(d)),
  awareness training 500.14(a)(3), monitoring of authorized users 500.14(a)(1), endpoint detection 500.14(b)(1),
  training of cybersecurity personnel 500.10(a)(2), and so on through 500.2 to 500.17. **The two retention periods
  of 500.6(b) were reversed**: records of financial transactions are kept not fewer than five years and audit trails
  of cybersecurity events not fewer than three. 500.5(a)(2) no longer says "bi-annual": the text sets the frequency
  by the risk assessment and after material system changes. Four facts are renamed because their names stated the
  wrong period or an interval the text does not have; the old names are no longer read and report evidence missing:
  `audit_trail.retention.minimum_3_years_financial` → `minimum_5_years_financial`,
  `audit_trail.retention.minimum_5_years_security` → `minimum_3_years_cybersecurity_events`,
  `testing.vulnerability_assessment.semi_annual` → `at_risk_assessment_frequency`,
  `personnel.training.cybersecurity.annual` → `updates_and_training_provided`.
  Source: the amended section text, and for 500.5(a)(2), 500.6, 500.7 and 500.14 the Department of Financial
  Services' own copy of the second amendment. Not modelled, and now stated in the header:
  the 500.19 exemptions and the class A company test. `tests/test_ny_dfs_citations.rego` locks 39 facts to their
  paragraph and sentence.
- **Cyber Resilience Act (`cra.*`).** All 169 distinct citations were read against the Official Journal text
  (OJ L, 2024/2847). 14 findings carried a wrong provision: substantial modification is Art. 3(30), not 3(40);
  the end-of-support check moves from Art. 13(14) to Art. 13(19) and no longer claims a 12-month advance notice,
  which the regulation does not contain; the distributor's duty to inform is Art. 20(3); "Annex I.6(b)" is
  Annex I Part I (2)(f) and "Annex I.4" is (2)(d); "Annex VII.6(b)" is Art. 32(3) and (4). Checks on something
  the regulation does not ask for keep failing but no longer cite an article: they are labelled
  `(practice, not a CRA clause)` (storage and transport conditions for importers and distributors, a PSIRT role,
  an annual review of modification criteria, four authorised-representative checks, the support period in the
  declaration of conformity). No fact is renamed and no check is removed.
  **Three of those are now advisory (owner decision 2026-12-07)**, because they failed a product for something
  the regulation permits or does not ask for: a non-EU manufacturer without an authorised representative
  (Art. 18(1) says "may"), conformity assessment delegated to the representative, and the support period stated
  in the declaration of conformity. They are reported in a new `advisories` list (`advisory_count`,
  `advisories_evaluated`) of `cra.authorised_representative`, `cra.declaration_of_conformity` and `cra.main`, and
  take no part in `compliant`, `violations` or the control counts: `cra.main` `total_controls` is 242 (was 245).
  A caller that showed these three as violations will no longer see them there.
  `tests/test_cra_citation_lock.rego` locks 70 citations to their fact.
- **CSA CCM v4.0 (`csa_ccm.*`).** Seven checks move to the control whose title they match: directory
  synchronisation IAM-03 → IAM-07, separate administrative accounts IAM-09 → IAM-10, audit logging enabled
  LOG-07 → LOG-08, network traffic monitoring LOG-07 → LOG-03, the review of cryptography when standards change
  and the migration plan CEK-09 → CEK-06, the search for deprecated algorithms CEK-09 → CEK-04. IAM-09 and CEK-09
  are no longer assessed; CEK-04 and CEK-06 now are (127 of 197 controls, as before). Single sign-on (under
  IAM-14) and continuous control monitoring (under A&A-04) have no control of their own in v4.0 and stay where
  they are; the module header now says so. The titles are still from public pages, not CSA's workbook.
- **NIST CSF 2.0.** Three findings used the CSF 1.1 sentence: DE.CM-01, ID.AM-01 (hardware only) and RC.RP-01
  now use the 2.0 wording of the catalog beside them.
- **ISO/IEC 27701:2025 A.3.23** carried its 2019 title; it is "Secure authentication to systems processing PII".
- **The public site was two releases behind** (1,083 policies, 31,188 checks). The pages are rebuilt, and
  `scripts/count_controls.py --check-readme` now also fails when `index.html`, `largest-policy-library.html` or a
  `compare/` page states a figure that is not the tree's.
- **Duplicate test names.** Two test rules of one name in one package are OR-ed and counted once. One pair was in
  the CIS M365 v7 tests (a weak body beside a strict one). 33 more were generated: the no-data test named
  `nist.csf.main` and `nist_csf.main` alike, so 33 entrypoints had no test of their own. The generator now
  separates the names (261 tests, all pass), and `scripts/check_duplicate_test_names.py` runs in
  `make check-coverage`.
- **AlmaLinux 9 STIG tests on OPA 1.10.0.** Four sweep tests met the 30 s per-test limit and failed main twice.
  The sweeps run in 12 slices instead of 4.
- **XCCDF id export** regenerated; it was stale.
Not changed, and why: SWIFT CSCF 6.1 and 7.2 wording (the v2026 document was not available to check); the CI
workflow (hiding a failed converter check behind `tee`, no diff check after the site build, the weekly job's
concurrency group) is a protected path.

### Added — `SECURITY.md` and `docs/ASSURANCE.md` (2026-12-07)
How to report a policy that fails open or is weaker than its source, and one page listing the gates every change
passes, the reviews the library has been through with what each found, and what is not yet verified. `docs/COMMUNITY.md`
points at the active Kubewarden policy repository (the one listed before is archived) and adds the OPA Gatekeeper
library and the AutoGov policy library. `.github/CODEOWNERS` names the maintainer.

### Fixed — the spine fails closed on results it cannot read; CMMC level verdicts; crosswalk generator (2026-12-06)
Eight findings of an independent review of the spine (`crosswalk/`, its generators and the modules that read it).
**Stricter: results that were silently left out are now findings.**
- **A result row with no `status` was dropped.** `crosswalk.correlation` now reads a missing status as Open, as it
  already did an unknown or null one. Before, the rule vanished, and a control whose other rules passed read
  `satisfied`.
- **A report that could not be read was ignored when another report could.** An entry of `input.reports` with no
  readable rule row (wrapped one level too deep, empty, another shape) and a row with no rule id are now counted
  (`correlation.unreadable_reports`, `unreadable_rows`) and raise a `FAIL-CLOSED` finding in every framework
  module. A report whose `benchmark` an editorial map names is the editorial lane's and is not counted.
- **One set of fail-closed conditions.** The four conditions were copied into six modules (SP 800-53, FedRAMP,
  SP 800-171, CSF 2.0, ISO/IEC 27001, CMMC) and had begun to differ. They are now `correlation.fail_closed`, read
  by all six; message texts are unchanged. Each module still states for itself that the crosswalk is not loaded,
  and keeps its own rule-list helper: a module must compile and report `FAIL-CLOSED` when `crosswalk/` is absent,
  and a call to a function of an unloaded package does not compile.
- **CMMC `level_1_compliant` and `level_2_compliant`** were true beside a `FAIL-CLOSED` finding (`compliant` was
  not). Both now require that there is no input-contract finding.
- **`tools/stig_generators/gen_crosswalk.py`.** Re-joining a catalog in the default mode replaced every map entry
  of its prefix, including entries another STIG owns (the NX-OS STIGs share `CISC-ND` and `CISC-RT` with IOS XE).
  In `--add` mode an id two STIGs share under the same controls had only the first as owner, so re-joining the
  first could unmap or re-map the second. Each benchmark now records the entries it shares
  (`meta.benchmarks[*].shared`); a shared entry is handed over or kept as an override when its owner drops or
  changes it; the default mode leaves owned entries alone and refuses a conflicting join. The shipped map and
  overrides are unchanged; `shared` is recorded for the two benchmarks that have such ids (NX-OS Switch NDM 31,
  Active Directory Forest 1).
- Removed the unused `_any_evaluated` from `crosswalk/framework_overlay.rego`. The SAP editorial tests are in
  package `crosswalk.editorial_test`, so `crosswalk/editorial.rego` is stamped as tested.
Tests: `crosswalk/tests/test_correlation_fail_closed.rego`, `tests/crosswalk_fail_closed` (the six modules on the
shipped crosswalk), `frameworks/federal/cmmc/tests/test_cmmc_benchmark.rego`, `scripts/tests/test_gen_crosswalk.py`.

### Added — SAP ABAP Baseline on the 800-53 spine, in an editorial lane (2026-12-05)
`crosswalk/editorial.rego` (`data.crosswalk.editorial.report`) reads the SAP Security Baseline Template report onto
800-53 through `crosswalk/editorial_800_53/data.json`: 21 Baseline requirements to 23 base controls, assigned by the
library because SAP publishes no 800-53 mapping. Results carry `"lane": "editorial"` and are never merged into the
publisher lane; `crosswalk.correlation` and `crosswalk.framework_overlay` do not read the editorial data.

### Added — 37 DISA STIGs, generated from the October 2026 compilation (2026-12-05)
Red Hat Ansible Automation Controller (Application Server and Web Server), AlmaLinux OS 9, Apple macOS 26, Active
Directory Domain and Forest, Windows Server DNS, IIS 10.0 Server and Site, Apache Tomcat 9, JBoss EAP 6.3, MongoDB
Enterprise Advanced 7.x, MariaDB Enterprise 10.x, Google Chrome, Microsoft Edge, Office 365 ProPlus, Cisco NX-OS Switch
(NDM, L2S, RTR), Cisco ASA (NDM, Firewall, VPN, IPS), Juniper EX Switches (NDM, L2S, RTR), Juniper Router (NDM, RTR),
Juniper SRX (NDM, ALG, VPN, IDPS) and F5 BIG-IP TMOS (NDM, ALG, Firewall, DNS, VPN). Directories, releases and
generators are in `benchmarks/stig/README.md`.
- 2,206 of the 2,252 rules are implemented: every rule of 36 STIGs, and 393 of AlmaLinux's 439. Each is written
  against its own check text, as a check on collected facts or, where DISA's check is a documentation or interview
  review, a named attestation. Every rule has pass, fail and evidence-missing tests; absent, null, wrongly typed or
  partly collected evidence leaves a rule Open.
- After the build, every high-severity rule and a seeded sample of the rest were re-read against DISA's text by a
  reviewer that did not write them, and every reused AlmaLinux rule was compared with both check texts. The defects
  found (34 in AlmaLinux's reuse of RHEL 9 logic, about 40 elsewhere) were fixed at the generators.
- **Not_Applicable where DISA's text is silent (Cisco, Juniper, F5):** a rule that governs a protocol, feature or
  role the device does not have reports `Not_Applicable`, on evidence of a whole, well-formed configuration. This is
  the library's reading; each module header lists the rule ids (223 in all).
- None of these modules has been run against a real device or host. Collectors are not shipped yet; each module
  header names the Ansible module or command that returns every fact.

### Changed — the 800-53 spine: 6,803 rules, 60 platforms, 76 base controls (2026-12-05)
- 2,229 of the new rules join the spine through DISA's CCI list (2025-01-23). Eleven controls are new to it: SC-18,
  SC-20, SC-21, SC-47, SI-4, AC-23, AC-24, CM-1, CM-8, SI-13 and SI-17. The earlier statement that more platforms
  add no controls held for operating systems, databases and containers; network, DNS and browser STIGs add some.
  `docs/SPINE.md` (v1.1), the README and `crosswalk/README.md` carry the new measurements.
- Reach of the NIST-published maps: SP 800-171 Rev 3 46 of 97 requirements (was 42), ISO/IEC 27001:2022 50 of 121
  (was 38), CSF 2.0 38 of 106 (was 30). The composed CMMC Level 2 map: 58 of 104 joined
  practices (was 55), 27 can read satisfied (was 26). The Moderate baseline: 60 of 177 base controls (was 54).
- **Rule ids shared between STIGs.** DISA reuses rule ids within a product family: 35 ids are in both the Cisco IOS XE
  Router NDM and the NX-OS Switch NDM STIG, four with different CCIs. `crosswalk/stig_800_53/data.json` gains
  `overrides[<benchmark>][<rule id>]`, and `crosswalk.correlation` reads it for a report or finding that names its
  benchmark in `benchmark`. Without the field the map is read, as before. The Cisco NX-OS and ASA reports carry the
  field. `tools/stig_generators/gen_crosswalk.py --add` writes the overrides.
- `converters/exports/crosswalk_csv`: `platform_prefix` in `stig_to_800_53.csv` is the owning STIG where the join
  records one, and a shared rule id has one row per STIG (6,807 rows).

### Changed — CMMC (`cmmc`, key `cmmc`) reads benchmark results through the spine; new composed map `cmmc_l2_via_800_171_r3` (2026-12-05)
**Stricter when benchmark results are supplied; unchanged when they are not.** CMMC Level 2 practices are the 110
SP 800-171 **Rev 2** requirements; the shipped `nist_800_171_r3` map is Rev 3. The new map composes two NIST
statements: NIST's *Analysis of Changes Between SP 800-171 Rev. 2 and Rev. 3* (xlsx, pinned URL and sha256) names the
Rev 3 requirement(s) each Rev 2 requirement is carried into, and `nist_800_171_r3` gives their source controls. It is
generated by `scripts/gen_nist_framework_maps.py` like the other NIST maps.
- 104 of 110 practices join: 77 carried under the same number, 1 renumbered (3.12.4 → 03.15.02), 21 withdrawn and
  "incorporated into" one or two Rev 3 requirements, 5 withdrawn and "addressed by" one to seven. A practice takes
  the union of the source controls of every requirement NIST names. Each entry's chain (Rev 2 id, Rev 3 id(s),
  NIST's label) is in the map's `chain`.
- 6 are not joined, with NIST's reason in `not_joined`: 3.5.6, 3.5.8, 3.5.9 ("Consistency with SP 800-53"), 3.7.1
  and 3.13.2 ("Recategorized as NCO"), 3.13.14 ("Technology-specific"). Benchmark results never reach them.
- The workbook's withdrawal texts are checked against the CPRT export: they differ for 03.01.13 (workbook
  "Incorporated into 03.01.12", CPRT "Addressed by 03.13.08"; the map follows the workbook and carries the CPRT text
  on the chain) and 03.08.06 (same target, verb differs). Three defects of the workbook are handled and recorded in
  `meta.source_notes`; any other difference stops the build.
- In `data.cmmc`: a gap on any mapped 800-53 control fails the practice, whatever its domain facts say, and every
  Level 1 practice that carries the same requirement (`PE.L1-b.1.ix` fails on a gap at 3.10.4). A satisfied verdict
  is recorded and never makes a practice pass. Every gap finding prints the chain and says the map is composed.
  `benchmark_evidence.scope` states that the 24 Level 3 (SP 800-172) practices are not covered.
- Results without the crosswalk, with no readable rule, with only unknown rule ids, or from a report with
  `facts_supplied: false` are FAIL-CLOSED input-contract findings (they reach the `cmmc.main` bridge).
- Measured reach: 55 practices reached by at least one STIG rule, 26 can read satisfied.
Tests: `frameworks/federal/cmmc/tests/test_cmmc_benchmark.rego` (crosswalk stubbed, including report equality with
and without the crosswalk when no results are supplied, Levels 1 and 2, module and bridge) and `tests/crosswalk_cmmc`
(the shipped maps, `RHEL-09-411075` → AC-7 → 03.01.08 → `AC.L2-3.1.8`, the fan-in through 03.01.12, and an audit of
every entry against its two hops).

### Changed — ISO/IEC 27001:2022 (`iso27001`) and NIST CSF 2.0 (`nist.csf.main`) read benchmark results through the spine (2026-12-05)
**Stricter when benchmark results are supplied; unchanged when they are not.** Both modules now accept
`input.reports` and `input.findings` in the shapes `crosswalk.correlation` reads, with the rule SP 800-171 Rev 3
applies.
- A benchmark gap on any mapped 800-53 control fails the Annex A control or CSF Subcategory, whatever its fact
  checks or attestation say (`A.8.5` and `PR.AA-03` fail when `RHEL-09-411075` is Open; `A.8.9` and `PR.PS-01`,
  both attested, fail when the CM-6 rule `RHEL-09-211010` is Open). For ISO a gap also makes
  `iso27001_assessment` non-compliant.
- A satisfied verdict is recorded on the row and never makes a control pass.
- The report gains `benchmark_evidence` (with NIST's caution in `mapping_caution`: a mapping is a relationship,
  not an equivalence) and each row a `benchmark` object, only when results are supplied.
- Results supplied without the crosswalk loaded, with no readable rule, with only unknown rule ids, or from a report
  with `facts_supplied: false` are FAIL-CLOSED violations.
- ISO joins on the 91 Annex A ids of `iso_27001_2022`. Its 30 ISMS clause keys are not controls of the module and
  are listed under `benchmark_evidence.clauses_not_evaluated_by_module`, never as findings. `A.7.6` and `A.8.34`
  have no map entry. CSF joins on all 106 Subcategory ids.
Tests: `frameworks/management/iso27001/tests/test_iso27001_benchmark.rego`,
`frameworks/federal/nist/cybersecurity_framework_2.0/tests/test_nist_csf_benchmark.rego` (the rule, with the crosswalk
stubbed, including a comparison of the report with and without the crosswalk when no results are supplied) and
`tests/crosswalk_iso27001`, `tests/crosswalk_csf` (the shipped maps and real STIG rule ids). `docs/SPINE.md` and
`crosswalk/README.md` updated; the "not yet wired" list now names CMMC, CJIS, IRS 1075 and CMS MARS-E with what
each needs.

### Changed — NIST SP 800-171 Rev 3 (`nist_800_171.main`) reads benchmark results through the spine (2026-12-04)
**Stricter when benchmark results are supplied; unchanged when they are not.** The module now accepts `input.reports`
and `input.findings` in the shapes `crosswalk.correlation` reads and carries them to each requirement through its
source controls (map `nist_800_171_r3`, NIST's CPRT export). The rule is the one NIST SP 800-53, FedRAMP, GovRAMP and
TX-RAMP apply.
- A benchmark gap on any source control fails the requirement, whatever its fact checks or attestation say
  (`03.01.08` fails when the RHEL 9 lockout rule `RHEL-09-411075` is Open).
- A satisfied verdict is recorded on the requirement's row and never makes a requirement pass.
- The report gains `benchmark_evidence` and each requirement row a `benchmark` object, only when results are supplied.
- Results supplied without the crosswalk loaded, with no readable rule, with only unknown rule ids, or from a report
  with `facts_supplied: false` are FAIL-CLOSED violations.
- Reach of the shipped map: 42 of 97 requirements can take a verdict; 26 can read satisfied.
Tests: `frameworks/federal/nist/sp_800_171/tests/test_nist_800_171_benchmark.rego` (the rule, with the crosswalk
stubbed) and `tests/crosswalk_800_171` (the shipped maps and real STIG rule ids).

### Added — `docs/SPINE.md` and a README section on the compliance spine (2026-12-04)
Documentation only; no policy changes. One page on the shared NIST SP 800-53 control spine: what it is, the figures
counted from `crosswalk/` (4,610 STIG rules, 23 platforms, 65 base controls, 11 families, 5,738 pairs), which modules
read it (NIST SP 800-53, FedRAMP Rev 5, GovRAMP, TX-RAMP), which do not yet (CSF 2.0, SP 800-171 Rev 3,
ISO/IEC 27001:2022) and what it does not cover (54 of 177 Moderate base controls addressed). The README gains a
short section linking to it. `crosswalk/README.md` said 17 platform prefixes; the map holds 23 platforms.

### Changed — PQC Readiness (`pqc.main`) v1.1: row context, deadlines on a supplied date, measured TLS and host evidence (2026-12-04)
From the same external coverage review. **Stricter under federal and nss; control counts change (general 13 → 14,
federal 19 → 21, nss 24 → 26, one more in any profile when `host` is supplied).** Deadline sources are the ones the
module already cites (NIST IR 8547 final, EO 14412, OMB M-26-15, NSA CNSA 2.0 FAQ Ver. 2.2).
- **`assessment_date` (YYYY-MM-DD), required under federal and nss.** The policy never reads the clock. New control
  `data.deadline_passed`: a migration plan stops clearing a row once its date has passed: quantum-vulnerable
  public-key algorithms after 2035-12-31 (every profile), 112-bit hashes after 2030-12-31, key establishment after
  2030-12-31 and signatures after 2031-12-31 on high-value and high-impact systems (federal), classical algorithms
  after 2031-12-31 (nss). The report lists `deadlines` with `status` and `days_remaining`.
- **Row context**: optional `protocol`, `criticality`, `data_lifetime_years`, `system`, `library`,
  `client_offered_pqc`, type-checked when present. New control `data.inventory_context` (federal and nss): a
  public-key row must state `protocol` and `criticality`, or the EO 14412 dates cannot be evaluated for it.
- **Harvest-now-decrypt-later order**: `migration_priority` (report and per row): key establishment on critical
  systems or long-lived data first, other key establishment second, signatures third.
- **Measured TLS**: a `protocol: tls` key-establishment row that is classical although the probe offered a
  post-quantum group (`client_offered_pqc: true`) fails `federal.tls_endpoints_support_pqc_kem` whatever is
  attested. `tls_key_establishment_measured` counts the endpoints.
- **Host evidence** (`host.crypto_policy`, `host.pqc_capable`, `host.openssl_version`): control
  `host.pqc_not_disabled` reports a `NO-PQ` subpolicy, the RHEL 10.1+ opt-out from post-quantum algorithms.
- **Rollout**: a federal or nss consumer must send `assessment_date` and put `protocol` and `criticality` on its
  public-key rows before taking this release, or it will see new findings. The product collector change follows.

### Added — PQC Readiness (`pqc.main`) reports how far the migration has gone (2026-12-04)
From an external coverage review: a federal inventory of one RSA-2048 key-establishment row with a recorded plan is
compliant, and nothing in the report separated "planned" from "migrated". `compliant` keeps its meaning (permitted
during the transition, NIST IR 8547 §4.1.1–4.1.2). Additive report fields, derived from the classified rows with no
new input; no control or violation changes.
- `readiness_state`: `migrated` (compliant and nothing left to migrate), `in_transition` (compliant, quantum-vulnerable
  rows remain under a plan) or `not_compliant`.
- `migration_complete`: true only when no row is quantum-vulnerable, unrecognised, or post-quantum without NIST approval.
- `migration_progress`: public-key rows by state (`migrated`, `hybrid_deployed`, `post_quantum_not_nist_approved`,
  `planned`, `not_planned`), `percent_migrated`, and the same split `by_usage` (key establishment, signature, other).
- `inventory_classification[].migration_state` per row.
- Header comment now states the final IR 8547 scope (all quantum-vulnerable public-key algorithms, not only 112-bit);
  `docs/FRAMEWORKS.md` control counts corrected to 13/19/24.
### Fixed — EU Cyber Resilience Act (`cra.*`), citations read against the Official Journal text (2026-12-03)
Source: Regulation (EU) 2024/2847, OJ L, 20.11.2024 (CELEX 32024R2847), read from the Publications Office.
**Finding text changes; no check added, removed or changed in logic.** About 140 citation strings in eleven
modules pointed at the wrong article, paragraph or annex point (numbering from the 2022 proposal, or annex
points that do not exist). Each now names the provision that carries the requirement, for example: substantial
modification Art.11 → Art.22; declaration of conformity content → Annex V(1)–(8); technical documentation →
Annex VII(1)–(6) and Art.13(13); importer checks → Art.19(2)–(7); distributor checks → Art.20(2)–(4);
essential requirements → Annex I Part I (1), (2)(b)–(m) and Part II (2); user information → Annex II(1)–(9).
- Consumers that match findings by their citation prefix must update the prefix.
- Annex V(3) finding now uses the regulation's wording (sole responsibility of the "provider").
- `frameworks/compliance/cra/COVERAGE.md`: same corrections, plus penalties Art.53 → Art.64 and the conformity
  procedures (Annex VIII: Module A, B+C, H; there is no Module B+D).
- Not changed: about 30 checks that have no provision in the regulation behind them (for example a named PSIRT
  role, a 12-month end-of-support notice, FIPS validation, OIDC, anti-rollback, reproducible builds, an annual
  review) keep their present citation until their status is decided.
- OSCAL: the CRA catalog keys on the citation, so checks that now share one provision are one control
  (203 → 181; library total 25,348 → 25,326). The number of checks is unchanged.

### Fixed — PQC Readiness (`pqc.main`), readiness review against the source documents (2026-12-03)
Sources re-read: NIST IR 8547 (final, 2026-10-27), EO 14412, OMB M-26-15 (2026-06-24), NSA advisory PP-26-4956
(December 2026, CNSA 2.0 and 1.0 tables from CNSS Policy 15), NSA CNSA 2.0 FAQ Ver. 2.2 (October 2026).
**Stricter; control counts change (general 13,
federal 18 → 19, nss 22 → 24).**
- **NSS profile passed inventories outside CNSA.** With the four attested facts true, an inventory of ML-KEM-512,
  ML-DSA-44, AES-128, SHA-256 and RSA-2048 (migration planned) was compliant. New control
  `data.cnsa_suite_algorithms`: every algorithm a row names must be in CNSA 2.0 (ML-KEM-1024, ML-DSA-87, AES-256,
  SHA-384, SHA-512, LMS, XMSS) or CNSA 1.0 (RSA and DH of 3072 bits or more, ECDH and ECDSA on P-384; P-521
  accepted), and a name that does not state its size, curve or parameter set is reported the same way.
- **`profile` is required.** Absent or null was read as "general"; it is now a finding and the report shows
  `profile: "not stated"`. Empty input gives 9 violations (was 8).
- **New fact `federal.tls_1_3_supported`** (federal and nss; federal only since the 2026-12-09 entry): OMB M-26-15 Appendix A §4 (this entry first said "§4", which in the memorandum body is "Coordination and Support"), TLS 1.3 or a successor not later than
  2030-01-02.
- **A post-quantum scheme filed under the wrong usage** (ML-KEM as `signature`, ML-DSA as `key_establishment`) is
  an input-contract finding.
- **Vocabulary:** OpenSSH names as `sshd` prints them now classify (`ssh-ed25519`, `ssh-rsa`, `ssh-dss`,
  `*-cert-v01@openssh.com`, `diffie-hellman-group*`, with the MODP size read from the group number); KMAC128/256
  (SP 800-185) is recognised.
- **Vocabulary for Windows and network devices:** IKE random ECP groups (`ecp256`, `ecp384`, `ecp521`; `ecp384` and
  `ecp521` count as CNSA 1.0 curves), AES-GCM with a tag length (`aes256gcm16`), `esp-` and `prf-` transform names,
  X.509 SSH host keys (`x509v3-ssh-rsa`), `hmac-sha1-96`, and a bare `SHA` read as SHA-1 (TLS suites ending in
  `_SHA`, IKE `sha`). Bare IKE group numbers (`group14`) and size-after-mode forms (`aes-cbc-256`) stay
  unrecognised: a collector renames them from the IANA IKEv2 registry.
- **Citations:** the hybrid allowance is IR 8547 §3.2 (was cited as §4.1.2); the inventory-refresh finding says
  that M-26-15 asks for a continuously updated inventory and one year is this module's outer limit; the contractor
  finding cites EO 14412 Sec. 6(c) and says the FAR rule is a proposed rule.
- Unchanged after checking: HMAC-SHA-1 stays reported, because IR 8547 Table 8 note 4 deprecates SHA-1 "for all
  remaining technical applications".
- `pqc` moves from "experimental" to "partial" in `scripts/coverage_labels.json`.
- **CNSA dates corrected to the NSA CNSA 2.0 FAQ Ver. 2.2 (PP-26-3194, October 2026):** new NSS acquisitions by
  2027-01-01; equipment and services that cannot support CNSA 2.0 phased out by 2030-12-31; CNSA 2.0 algorithms
  mandated for use by 2031-12-31. The module said "full migration 2033", from FAQ v2.1. Two nss messages reworded.

### Fixed — bad-input backlog, last nine: CRA conformity assessment read against the Official Journal, `git_audit.playbook_documentation` (2026-12-02)
`scripts/bad_input_section_known_failures.txt` goes from 9 entries to 0.
- **CRA `cra.conformity_assessment`, checked against Regulation (EU) 2024/2847 (OJ L, 2024/2847, 20.11.2024).
  Stricter, and control ids change:**
  - `product_class` must be one of `default`, `important_class_1`, `important_class_2`, `critical`;
    `procedure_used` one of `module_a`, `module_b_c`, `module_h`, `european_cybersecurity_certification_scheme`
    (Art.32(1)). Any other string is "evidence invalid" and names the value. `module_b_d` is no longer accepted:
    Annex VIII has modules A, B, C and H only.
  - Citations corrected, so the exported control ids change: Class II is Art.32(3) (was 32(2)); critical products
    Art.32(4) / Art.8(1) (was 32(3) / Art.8); notified body engaged is Annex VIII Parts II and IV (was Art.32(4));
    notified body number recorded is Annex V(7); CE marking is Art.30(3) and Art.30(1) (was "Art.32/Annex VIII");
    declaration contents are Art.28(2) / Annex V (was Annex IV, which is the list of critical products);
    re-assessment after substantial modification is Art.3(30) / Art.22 (was Art.32(5), which is about free and
    open-source software).
  - The notified body number after the CE marking is asked for with Module H only, as Art.30(4) says (it was also
    asked for with Module B+C).
  - Not modelled, stated in the module: Art.32(2) (Class I without harmonised standards applied in full) and the
    Art.32(4)(b) alternative for critical products.
- **CRA `cra.technical_documentation`:** `product.classification` takes the same four classes.
- **`git_audit.playbook_documentation` (`enforcement/git/`):** the report is defined, with `audit_passed: false`, when
  there is no input document, the input is not an object, or `playbooks` is absent, null or not a list. It was
  undefined.
- Known and not fixed here: an audit of the other CRA modules against the same text found about 135 of 236 citations
  pointing at the wrong paragraph or annex point (Annex I, II, V and VII numbering; Art.13, 18, 19, 20, 22). They are
  corrected in a separate change.

### Fixed — bad-input backlog, third batch: the long tail (CIS, STIG, gates, NERC CIP, GEISA and others) (2026-12-02)
`scripts/bad_input_section_known_failures.txt` goes from 442 entries to 9: six CRA entries that wait on the Art. 32
vocabulary, and three of `git_audit.playbook_documentation` under `enforcement/git/` (protected path, not edited).
- **Reports defined with no input document** (they were undefined, or `compliant: true`): 28 Ubuntu 20.04 / Debian 11
  section modules, IEC 62443 (9), NCSC CAF (7), GEISA (3), NERC CIP-002 / CIP-014, Oracle legacy, `supply_chain.slsa`,
  `supply_chain.coverage`, `ami.device.compliance`, `eu_ai_act.transparency`. `sentinel.kubernetes` denies a request
  with no input document.
- **CIS Ubuntu 20.04 / Debian 11. Stricter:** a collector's own summary flag no longer outvotes its count
  (`world_writable.compliant: true` with `count > 0`, `ip_forwarding.ipv4_compliant: true` with forwarding on); a
  filesystem row with `loaded: true` or `disabled: false` fails whatever its `compliant` says; tallies must be
  numbers, repository and key lists must be lists, an AppArmor profile mode outside the known set is a finding.
- **CIS RHEL 8/9, Rocky 8/9:** firewalld backend, LogDenied and zone target pass only on their valid values
  (generator changed to match). `cis_rhel9.certificate_validation` requires `certificates.system_certs` and
  `crypto_policy`; `cis_rhel9.authorized_keys` fails closed on a null or mistyped section.
- **CIS databases and web servers. Stricter:** `cis_oracle.user_account_management` requires every account
  collection (lists; empty is accepted except `password_profiles`) and types its flags and limits;
  `cis_oracle.database_parameters` passes its two flags only as boolean `true`; NGINX 1.20 ports and return code
  must be JSON numbers; Apache 2.4 `vhosts` must be a list; FortiGate admin ports must be numbers and 2.4.8 exempts
  only `deny`; MySQL 8 privilege columns must be "Y" or "N"; PostgreSQL 13 to 15 `connection_limit` must be a number.
  `cis_windows_server_2022_legacy.compliant` is `false`, not undefined, on a host with findings. NGINX, Apache and
  FortiGate generators changed to match; not re-run (CIS workbook).
- **Gating policies. Malformed requests are refused:** `enforcement.terraform.plan` (a resource change without
  `type`, `address`, `change`, `actions` or `after` is AAC-TF-000; `resource_changes: null` is refused; `encrypted`
  passes only as `true`), `cicd.pipeline` (jobs need steps or a reusable `uses`), `aac.repo.hygiene`,
  `aac.repo.install_hygiene` (AAC-CFG-000 on malformed input), `finops.tagging` (a resource without `id` or `type`
  is reported by position; it used to pass).
- **GEISA:** `discovery_response.pillars.vee` and `manifest.applicationId` are required. **NERC CIP-002 / -003 /
  -014:** inventory attributes must hold something; a row without a valid impact categorization makes every part
  of CIP-003 apply. **STIG RHEL 8 services:** `services.<unit>: false` is Open.
- 258 lines added to `scripts/bad_input_accepted.txt` (reviewed cases with reasons; some are patterns); two `sentinel_kubernetes.main`
  lines removed because a new fixture shows the fact scored.

### Fixed — bad-input backlog, second batch: NIST 800-53, CRA, digital sovereignty, CIS M365 (deprecated tree), SCuBA (2026-12-02)
`scripts/bad_input_section_known_failures.txt` goes from 703 entries to 442.
- **NIST SP 800-53 (15 family modules).** A query with no input document returned `compliant: true` in CM, PT, RA,
  SR and SI and fewer findings than `{}` in nine others; all now return what `{}` returns. A null or non-object fact
  group (AC-7, AC-11, AC-14, SC-13, SC-28) made the finding disappear; it is now "evidence missing". SC-8 / SC-28: a
  `protected` fact that is present and not a boolean is "evidence invalid".
- **Digital sovereignty. Stricter, breaking for inputs that omit these:** `data_flows` (data residency),
  `ai_services` and `ml_models` (AI sovereignty), `encrypted_resources` and `encrypted_resources_in_transit`
  (cryptographic sovereignty) must be declared; `[]` declares none. Absent or null is "evidence missing" (AI
  sovereignty treated an absent inventory as nothing in scope). `stores_regulated_data` must be a boolean on every
  resource. Six section reports are defined and not compliant with no input document or null sections.
- **CRA.** `cra.incident_reporting` lists its Art. 14 fact paths as literals (findings unchanged, pinned);
  `expected_use_years: null` is a finding under Art. 13(8). Six entries of `cra.conformity_assessment` and
  `cra.technical_documentation` stay listed: `product_class`, `procedure_used` and `product.classification` accept
  any non-empty string, and the closed vocabulary needs the Art. 32 text checked first.
- **CIS M365, deprecated tree (`benchmarks/cis/saas/m365`). Stricter:** identity requires `security_defaults_enabled`
  (boolean), `pim_available` and each admin's `has_strong_mfa` as boolean `true`; purview requires
  `audit_log_accessible` as boolean `true`; sharepoint requires `settings_reachable` (an input with only
  `controls_by_id` no longer passes); fabric requires `controls_evaluable`; exchange requires `mailbox_audit_summary`
  as an object with `evaluable` and `sampled`. No control renumbered. Use `m365_v7/`.
- **SCuBA M365.** `_collected` in seven product modules reads a literal path (behaviour unchanged, pinned by
  `tests/test_scuba_m365_collected_paths.rego`).
- Reviewed and recorded in `scripts/bad_input_accepted.txt`: NIST SP 800-171 system communications (45 cases on
  facts of the four retired Rev 2 checks, which gate nothing), `stig.openshift_4.core` and `cis_docker` (on the
  reasons already recorded for their framework entrypoints), SC-8 / SC-28 either-or.

### Fixed — bad-input backlog, first batch: CIS section reports, HIPAA, ISO 27001 (2026-12-02)
`scripts/bad_input_section_known_failures.txt` goes from 2,809 entries to 703 in this change (1,517 by the checker
change below, 589 by the fixes and reviewed cases here).
- **CIS RHEL 8/9, Rocky Linux 8/9, Amazon Linux 2023 and two Oracle legacy modules (72 section modules).** The
  section `report` was undefined when OPA was queried with no input document, because it read
  `collection_timestamp` through `object.get(input, ...)`. It is now defined and not compliant. Both generators
  (`tools/cis_generators/gen_rhel_9.py`, `gen_amazon_linux_2023.py`) emit the same; the change was applied to the
  generated files directly, the generators were not re-run (they need the CIS workbook).
- **HIPAA (`frameworks/privacy/hipaa`). Stricter, breaking for collectors that omit these facts:**
  - `hipaa.authentication` requires `input.users`; a missing or empty list is a 164.312(d) "evidence missing"
    finding (before, the default-password check had nothing to read and passed). Every `users[]` entry must state
    `using_default_password`. This also fails `hipaa.security_rule` and `hipaa.main` when it is absent.
  - `phi_systems` that is not a list raises the "no ePHI systems in scope" finding; in `hipaa.security_rule` a null
    `phi_systems`, null top-level keys and no input now give a defined, not compliant report (it was undefined).
  - `phi_systems[].protocols_in_use`, `phi_systems[].audited_events`, `tls.enabled_ciphers` and
    `mfa.methods_allowed` must be lists when sent. `phi_systems[].api_endpoint` is boolean `true` or a non-empty
    address string; the request-signing advisory now fires for the string form the fixtures always used.
  - `hipaa.hitech` and `hipaa.security_rule` list their advisory fact paths as literals (they were assembled at
    evaluation time, which hid from the check which facts each module reads). Findings and wording unchanged.
  - New `tests/test_hipaa_conditional_facts.rego`: 27 tests on facts read only under a condition. The directory
    README lists the contract points.
- **ISO/IEC 27001 (`frameworks/management/iso27001`). Additive, the verdict is unchanged:**
  `iso27001.compliance_report` (and `iso27001.main`) carry `advisory_checks` and `advisory_checks_not_met`: the
  fact checks that are read and not scored (owner decision 2026-11-17) are now visible in the report.
  `iso27001.cryptography` and `iso27001.system_acquisition_maintenance` gain a `compliance_report` with one
  violation per scored check that is not met and the advisory checks listed apart. The three other section
  packages do not have one yet.
- 117 cases are recorded in `scripts/bad_input_accepted.txt` with reasons (either-or controls, advisory-only
  sections, generator helper code a section does not call); 44 `iso27001.main` lines that no longer apply are removed.

### Changed — bad-input check: a fact the module never reads is not a failure (2026-12-02)
- `scripts/check_bad_input_fails.py`: a fixture case on a section's primary fixture is now `unread`, not a
  failure, when both hold: the honestly bad value changes nothing in the report, and the module's parsed sources
  (its files and every package they reference) read no input path at, above or under the fact. A directory's tests
  often share one input document across its section packages, so a section's fixture carried its siblings' facts.
  A module with no parsed references, or one that reads the fact through an iterated element, gets no excuse.
- `scripts/bad_input_section_known_failures.txt` goes from 2,809 to 1,292 entries (1,517 were such facts). The
  1,292 that remain are facts the module does read, or cases with no fixture at all; they are the list to fix.
- `scripts/input_refs.py` gains `rule_graph` and `reachable_paths`: the input paths read by the entrypoint rule and
  the rules it reaches. A listed failure whose fact is read only by a rule the entrypoint does not depend on now
  says so ("unreached"): 176 of the 1,292, among them every entry of `iso27001.cryptography` and
  `iso27001.system_acquisition_maintenance`, whose `compliant` leaves out controls the file defines. These stay
  failures: an orphan control is a defect, not noise.

### Fixed — breaking for consumers keyed on CCM ids: CSA CCM control ids and IEC 62443-3-2 ZCR numbering (audit 2026-11-30)
**CSA CCM (`csa_ccm.main`, 16 domain modules).** The control ids in the finding messages did not follow CCM v4.0
from IAM-02 on: password checks were filed under IAM-11, MFA under IAM-03, the logging section was shifted, and ids
that do not exist (A&A-07, IVS-10, IVS-11) were in use. Every check now sits
under the control whose subject it tests. This is a relabelling: no rule changed what it tests, and the SET of
failing checks is the same for the all-pass, all-fail, empty and wrong-type fixtures, only the id prefix differs.
- **Breaking for anything keyed on the id**: the literal message prefix (`IAM-14: ...`), `failed_control_ids`, a
  crosswalk or export that joins on the prefix. The OSCAL catalog and crosswalk CSV number the checks by position and
  carry no CCM id, so they are unchanged by this. The old-to-new table is below, by fact group; the full list of
  `<domain>.<group>.<fact>` to id is `frameworks/management/csa_ccm/tests/test_csa_ccm_control_ids.rego`.
- **Counts.** The module checks 127 of the 197 controls (it claimed 150, which counted a control once per module
  and used ids that do not exist). 70 are not assessed: A&A 01; AIS 03; BCR 05; CCC 05; CEK 02, 04, 05, 06, 07, 08, 11, 15, 16, 17, 18, 19, 20; DCS 01, 02, 03, 04, 05, 06, 07, 08, 09, 10, 11, 12, 13, 14, 15; DSP 07, 08, 13, 14, 15, 18; GRC 04, 08; HRS 03, 04, 07, 08, 12, 13; IAM 04, 11, 12; IVS 01, 05, 07, 08; LOG 10, 11, 12, 13; SEF 02; STA 02, 03, 04, 06, 10, 11, 12; TVM 02; UEM 03, 10, 11, 12.
  `controls_checked` is now the number of distinct ids across the modules (the report adds `checked_control_ids`;
  each domain report adds `control_ids`), because one control can be checked from two modules (for example
  dependency scanning in the application module sits under TVM-05 beside the threat module's own checks); the
  identity `passed_controls + failed_controls + controls_not_checked = 197` holds. `checks_total` is unchanged (549).
- **Decisions for the owner.** (1) API security has no control in v4.0 (AIS-08 arrives in v4.1); the five checks sit
  under AIS-04. (2) These groups have no control of their own and sit under the nearest: key storage (CEK-01),
  certificate management (CEK-21), insider threat (HRS-09), third-party personnel (HRS-09), e-discovery (SEF-03),
  removable media and network access control (UEM-05), supplier policy (STA-01), vendor offboarding (STA-09),
  evidence retention (A&A-05), continuous compliance monitoring (A&A-04), zero trust (IAM-16). (3) SBOM and software
  supply chain: v4.1 adds a service bill of materials control; here it sits under STA-07. (4) Whether to move the
  module to CCM v4.1 (207 controls, infrastructure domain renamed I&S, DCS and STA renumbered).
- **Old id to new id** (fact group: old to new; several new ids means the group was split by fact):
  - application_security: appsec_policy AIS-01 to AIS-01; sdlc AIS-02 to AIS-02/AIS-04/AIS-06; testing AIS-03 to AIS-05/AIS-07; input_validation AIS-04 to AIS-04; api_security AIS-05 to AIS-04; dependencies AIS-06 to TVM-05; code_review AIS-07 to AIS-04.
  - audit_assurance: independent_audit A&A-01 to A&A-02; audit_scope A&A-02 to A&A-03; findings_tracking A&A-03 to A&A-06; reporting A&A-04 to A&A-05; internal_audit A&A-05 to A&A-02; evidence_retention A&A-06 to A&A-05; continuous_monitoring A&A-07 to A&A-04.
  - business_continuity: bcm_policy BCR-01 to BCR-01; bia BCR-02 to BCR-02; bcp BCR-03 to BCR-04; bcp_testing BCR-04 to BCR-06; drp BCR-05 to BCR-09; drp_testing BCR-06 to BCR-10; dependencies BCR-07 to BCR-02/BCR-11; rto_rpo BCR-08 to BCR-03; backup BCR-09 to BCR-08; crisis_communication BCR-10 to BCR-07; lessons_learned BCR-11 to BCR-04.
  - change_control: change_policy CCC-01 to CCC-01; change_approval CCC-02 to CCC-03; emergency_change CCC-03 to CCC-08; config_baseline CCC-04 to CCC-06; config_tracking CCC-05 to CCC-03; unauthorized_change_detection CCC-06 to CCC-07; rollback CCC-07 to CCC-09; separation_of_duties CCC-08 to CCC-04; post_implementation_review CCC-09 to CCC-02.
  - cryptography: crypto_policy CEK-01 to CEK-01; encryption_at_rest CEK-02 to CEK-03; encryption_in_transit CEK-03 to CEK-03; key_generation CEK-04 to CEK-10; key_storage CEK-05 to CEK-01; key_rotation CEK-06 to CEK-12; key_destruction CEK-07 to CEK-13/CEK-14; certificate_management CEK-08 to CEK-21; crypto_review CEK-09 to CEK-09.
  - data_security: classification DSP-01 to DSP-01/DSP-04; labeling DSP-02 to DSP-04; retention DSP-03 to DSP-16; disposal DSP-04 to DSP-02; dlp DSP-05 to DSP-17; privacy DSP-06 to DSP-09/DSP-11/DSP-12; data_flows DSP-07 to DSP-05; cross_border DSP-08 to DSP-10/DSP-19; data_inventory DSP-09 to DSP-03/DSP-06; access_to_data DSP-10 to DSP-17.
  - endpoint_management: uem_policy UEM-01 to UEM-01; mdm_deployment UEM-02 to UEM-04/UEM-05; device_encryption UEM-03 to UEM-08; remote_wipe UEM-04 to UEM-13; byod UEM-05 to UEM-07/UEM-14; edr UEM-06 to UEM-09; endpoint_patching UEM-07 to UEM-07; removable_media UEM-08 to UEM-05; screen_lock UEM-09 to UEM-06; application_control UEM-10 to UEM-02; configuration_baseline UEM-11 to UEM-05; network_access_control UEM-12 to UEM-05.
  - governance: security_framework GRC-01 to GRC-03/GRC-05; roles_responsibilities GRC-02 to GRC-06; risk_management GRC-03 to GRC-02; compliance_obligations GRC-04 to GRC-07; executive_approval GRC-05 to GRC-01; metrics GRC-06 to GRC-05.
  - human_resources: background_checks HRS-01 to HRS-01; security_awareness HRS-02 to HRS-11; acceptable_use HRS-03 to HRS-02; nda HRS-04 to HRS-10; termination HRS-05 to HRS-05/HRS-06; role_based_access_removal HRS-06 to HRS-06; insider_threat HRS-07 to HRS-09; security_roles HRS-08 to HRS-09/HRS-11; third_party_personnel HRS-09 to HRS-09.
  - identity_access: iam_policy IAM-01 to IAM-01/IAM-05; identity_lifecycle IAM-02 to IAM-06/IAM-07/IAM-13; mfa IAM-03 to IAM-14; privileged_access IAM-04 to IAM-10; sso IAM-05 to IAM-14; service_accounts IAM-06 to IAM-03/IAM-05/IAM-14/IAM-15; access_reviews IAM-07 to IAM-07/IAM-08; jit_access IAM-08 to IAM-10; rbac IAM-09 to IAM-05/IAM-16; zero_trust IAM-10 to IAM-16/IVS-06; password_policy IAM-11 to IAM-02; account_lockout IAM-12 to IAM-14; federated_identity IAM-13 to IAM-03/IAM-07/IAM-14; privileged_identity IAM-14 to IAM-05/IAM-09/IAM-10.
  - incident_management: ir_policy SEF-01 to SEF-01/SEF-03; classification SEF-02 to SEF-06; escalation SEF-03 to SEF-03/SEF-08; notification SEF-04 to SEF-07; forensic_readiness SEF-05 to SEF-03; post_incident_review SEF-06 to SEF-04; ir_testing SEF-06 to SEF-04; ediscovery SEF-07 to SEF-03/SEF-08; metrics SEF-08 to SEF-05.
  - infrastructure: network_segmentation IVS-01 to IVS-06; hypervisor IVS-02 to IVS-04; vm_isolation IVS-03 to IVS-06; network_security_groups IVS-04 to IVS-03; container_security IVS-05 to IVS-04; workload_protection IVS-06 to IVS-09; vulnerability_scanning IVS-07 to TVM-07; host_hardening IVS-08 to IVS-04; network_monitoring IVS-09 to IVS-09; patch_management IVS-10 to TVM-03; resource_management IVS-11 to IVS-02.
  - interoperability: data_portability IPY-01 to IPY-04; api_standards IPY-02 to IPY-02/IPY-03; exit_plan IPY-03 to IPY-01; data_format_standards IPY-04 to IPY-01; portability_testing IPY-05 to IPY-03.
  - logging_monitoring: audit_logging LOG-01 to LOG-01/LOG-07; log_retention LOG-02 to LOG-02; centralized_logging LOG-03 to LOG-03; real_time_alerting LOG-04 to LOG-03/LOG-05; anomaly_detection LOG-05 to LOG-05; privileged_access_logging LOG-06 to LOG-08/LOG-09; ntp LOG-07 to LOG-06; log_integrity LOG-08 to LOG-04/LOG-09; monitoring_coverage LOG-09 to LOG-07; incident_detection LOG-10 to LOG-03; monitoring_program LOG-11 to LOG-01; data_access_logging LOG-12 to LOG-03/LOG-07; metrics_dashboards LOG-13 to LOG-03.
  - supply_chain: supplier_policy STA-01 to STA-01; supplier_assessments STA-02 to STA-14; third_party_risk STA-03 to STA-08; subprocessor_inventory STA-04 to STA-07; contract_requirements STA-05 to STA-09; transparency STA-06 to STA-05/STA-13; software_supply_chain STA-07 to AIS-06/STA-07/TVM-05; offboarding STA-08 to STA-09; incident_response STA-09 to SEF-03/SEF-07.
  - threat_vulnerability: tvm_policy TVM-01 to TVM-01/TVM-03; internal_scanning TVM-02 to TVM-07; external_scanning TVM-03 to TVM-07; patch_critical TVM-04 to TVM-03; patch_high TVM-05 to TVM-03/TVM-10; penetration_testing TVM-06 to TVM-06; threat_intel TVM-07 to TVM-04; cvss_scoring TVM-08 to TVM-08; remediation_tracking TVM-09 to TVM-09/TVM-10; zero_day_response TVM-10 to TVM-03.
**IEC 62443-3-2 (`iec_62443.part3_2`).** The module numbered the initial risk assessment ZCR 1, partitioning ZCR 2,
target security levels ZCR 3, requirements ZCR 4, residual risk ZCR 5, and stopped there; the standard has seven
steps (ZCR 1 identify the system under consideration, 2 initial cyber security risk assessment, 3 partition into
zones and conduits, 4 risk comparison, 5 detailed cyber security risk assessment, 6 document requirements, assumptions
and constraints, 7 asset owner approval; numbering from the published tables of contents of ANSI/ISA-62443-3-2-2020
and IEC 62443-3-2:2020). Renumbered: asset inventory ZCR 1; risk assessment conducted ZCR 2; zones and conduits ZCR 3;
threat modelling, vulnerability assessment, consequence analysis, risk register, zone risk assessment, SL-T per zone
and residual risk ZCR 5; high-level security requirements ZCR 6. Added three attested requirements so every step has
a check: ZCR 1 perimeter and access points, ZCR 4 risk comparison, ZCR 7 asset owner approval.
- [ ] **New required facts (booleans) under `risk_assessment`, breaking for collectors**: `suc_perimeter_and_access_points_identified`
  (ZCR 1), `initial_risk_compared_to_tolerable` (ZCR 4), `asset_owner_approved` (ZCR 7). A missing or non-boolean
  value is a finding, so an assessment that passed before fails until the collector sends them.
- Not assessed within the steps: ZCR 1 is partial (no per-asset detail), ZCR 6 covers the requirements specification only, and the
  sub-steps (ZCR 3.2 to 3.6 separation of business, safety, temporary, wireless and external-network assets, ZCR 5.x)
  are not checked individually. Requirement text was not read (the standard is paid); only the headings are.
- The message prefix `IEC 62443-3-2 ZCR n:` changes for the relabelled checks; `tests/test_part3_zcr_numbering.rego` locks
  every fact to its step.

### Added — reference policy documents, a new section (`policy_documents/`, 2026-11-30)
- **Eight written policies in the library's own words**, for customers to adopt as a reference: Information Security (umbrella, PL), Access Control, Identification and Authentication, Audit and Accountability, Configuration Management, Incident Response, Contingency Planning, and System and Information Integrity. The other families (AT, CA, MA, MP, PE, PS, PT, RA, SA, SC, SR) are listed as `planned` in `policy_documents/README.md`; no stubs. Every statement is a numbered "shall" requirement tied in the front matter to NIST SP 800-53 Rev. 5 spine controls, and every Moderate-baseline control of a policy's family is referenced or listed as not addressed. Values 800-53 leaves to the organisation are bracketed parameters with a recommended value, taken from the RHEL 9 STIG and CIS modules where a check exists (the stricter value where they differ) and marked "convention, no library check" where none does.
- **`scripts/gen_policy_traceability.py`** (`--write`, `--check`, `--self-test`, `--docx DIR`) generates, from `converters/exports/crosswalk_csv/dist/`, each policy's traceability appendix (statement, spine controls, baseline, STIG rules, the NIST 800-53 module's evidence mode, citing frameworks), the status table in the README and `policy_documents/index.json`. `--check` fails on a stale generated part, an unknown spine id, front matter that disagrees with the body, an unreferenced Moderate control and a bracketed parameter without a Parameters row; it runs in `make check-generated`. New targets: `make policy-documents` (regenerate) and `make policy-documents-docx` (Word files in `dist/policy_documents/` with pandoc; not committed). Unit tests: `scripts/tests/test_policy_traceability.py`.
- The bundle build ignores `policy_documents/`, so nothing in it ships in the OPA bundle.

### Changed — breaking: ISO/IEC 27701 rebuilt on the 2025 edition (`iso27701.main`, 2026-11-27)
ISO/IEC 27701:2025 (second edition, October 2025) is a standalone management system standard; it replaces the 2019 extension of ISO/IEC 27001/27002 and renumbers everything. The module now assesses 108 items: 30 clause 4 to 10 rows (ids `C.4.1` to `C.10.2`) and the 78 Annex A controls (Table A.1 controllers 31, A.2 processors 18, A.3 shared 29). Ids come from public pages only (publisher preview for the clauses, three corroborating sources for Annex A); no ISO text is carried and the standard has not been bought (bring your own licence to verify what the report lists under `unverified`). New generated index `iso27701_index.rego` (from `scripts/iso27701_2025_index.json`, `scripts/gen_iso27701_index.py --check` in `make check-generated`) with a source grade per id and the 2019 id per row (`legacy_id_2019`). Report: `edition "2025"`, `current_edition`, `edition_current`, `role`, `role_assessed`, `source_grade_counts`, `unverified`. Findings and `failed_control_ids` carry 2025 ids. The five 2019 ids the earlier compilation could not confirm are resolved: 6.15.2.2 and 6.15.2.3 map to `A.3.16`; 6.3.2.2, 6.12.1.1 and 6.14.2.1 have no 2025 counterpart and are dropped.

Check each list against your collector before moving the pin.
- [ ] Send `input.iso27701.role` = `"controller"`, `"processor"` or `"both"`. Missing or invalid: a finding names the field, both roles are assessed, the result is never compliant. It replaces `scope.pii_controller` / `scope.pii_processor`, which are no longer read (a finding names them if present).
- [ ] Re-key every attestation to the 2025 id. 2019 ids are not accepted (one 2019 id can map to several 2025 rows, several to one); an old key produces a finding that names the 2025 replacement(s) and the row stays `evidence_missing`. Map: 7.2.x to `A.1.2.(x+1)`, 7.3.x to `A.1.3.(x+1)`, 7.4.x to `A.1.4.(x+1)`, 7.5.x to `A.1.5.(x+1)`; 8.2.x to `A.2.2.(x+1)`, 8.3.1 to `A.2.3.2`, 8.4.x to `A.2.4.(x+1)`, 8.5.x to `A.2.5.(x+1)`; clause 5 rows to `C.4` to `C.10` (5.5.5 becomes `C.7.5.1` to `C.7.5.3`, 5.7.2 `C.9.2.1` and `C.9.2.2`, 5.7.3 `C.9.3.1` to `C.9.3.3`, 5.8.1 `C.10.2`, 5.8.2 `C.10.1`); clause 6 rows to `A.3.3` to `A.3.31`. The full table is `legacy_to_2025` in the index and `legacy_id_2019` on every result row.
- [ ] Technical facts keep their names. Two 2019 controls became one: `A.3.25` (logging) needs all four of `logging.audit_daemon_active`, `logging.pii_access_logged`, `logging.central_forwarding`, `logging.log_access_restricted`; before, 6.9.4.1 and 6.9.4.2 could pass separately.
- [ ] The old boolean paths (`pims_requirements.*`, `pii_controller.*`, `pii_processor.*`, `data_subject_rights.*`) are still read, now for the matching 2025 control (`legacy_fact_paths_accepted: true`); the report says `legacy_attestation_ids_accepted: false`.
- [ ] Item count and ids change: total 108 as before, but 7 (not 8) items are decided from facts and 101 (not 100) by attestation; a consumer that matched `id_source`, `unconfirmed_ids`, `group_results` keys (`clause_5`, `clause_6`, `annex_a`, `annex_b` are now `clauses`, `table_a1`, `table_a2`, `table_a3`) or the area views' counts must be updated. `pii_processor` now holds 18 items (A.2), `data_subject_rights` 11 (A.1.3.2 to A.1.3.11 and A.2.3.2), `pims_requirements` 59 (clauses and Table A.3).

### Changed — breaking: SWIFT CSP moves from CSCF v2024 to CSCF v2026 (`swift_csp.main`)
The module now follows the Customer Security Controls Framework v2026 (document dated 01 July 2025; attestations July to December 2026): all 32 controls (26 mandatory, 6 advisory), one result per control in `control_results`, and scope and mandatory/advisory status that depend on the architecture type. The v2024 module checked a subset of the ids and filed several checks under the wrong control; every id is now represented. Collector checklist, in order of impact:
- [ ] **Architecture type.** Send `user_type` as `"A1"`, `"A2"`, `"A3"`, `"A4"` or `"B"` (trimmed, case-insensitive). It used to be echoed and drove nothing. Missing, null, not a string or unknown is a finding, the result is never compliant, and the widest scope is assessed (all 32 controls, each at its strictest status). A user of a customer client connector that attested as B before attests as A4.
- [ ] **Explicit "does not apply" flags** (boolean, `false` means not applicable and the control counts as not applicable, an absent or non-boolean flag is a finding): `infrastructure.virtualised` (1.3, existed), `outsourcing.swift_activities` (2.8, existed), and two new ones, `token_management.tokens.in_use` (5.2) and `database_integrity.in_scope` (6.3, A1 without a messaging interface, or A4 without a connector database).
- [ ] **Facts removed or replaced** (a collector that still sends the old name is no longer read): `patch_management.os.critical_patches_within_3_months` becomes `patch_management.security_updates.within_timelines` (the document's default targets, critical within one month and high within three, apply only when the user has no timelines of its own); `vulnerability_scanning.swift_zone.quarterly` becomes `vulnerability_scanning.swift_zone.annual_or_after_change` (the document requires annual or after a significant change; quarterly is a recommendation); `logging.retention.minimum_3_months_online` and `minimum_2_5_years_archived` become `logging.retention.interface_and_system_logs_12_months` and `logging.retention.operator_pc_firewall_database_logs_31_days`; `credential_storage.encrypted` becomes `credential_storage.repository_protected`; `token_management.hardware_tokens.used_for_swift` becomes `token_management.tokens.lifecycle_managed` (hardware tokens are not required, managed tokens are); `authentication.passwords.change_on_compromise` becomes `authentication.passwords.lockout_on_failed_attempts`; `transmission.swift_messages.integrity_protected` is replaced by the advisory 2.5A facts below; `network.jump_server.deployed` is dropped (a jump server is one design option inside 1.1, not a control).
- [ ] **Facts that moved control, same path**: `access_control.privileged_access.mfa` is judged under 4.2 (was 5.1); `environment.transaction_business_controls.implemented` is now 2.9, mandatory (was advisory "6.2(A)"); `software_integrity.swift_components.verified` is 6.2 (was advisory "6.3(A)"); `environment.data_flow.documented` is the 2.4 flow inventory (was 1.1).
- [ ] **New facts (booleans)**: 1.5 (A4 only) `environment.customer_zone.defined`, `.network_segmentation`; 2.1 `data_security.internal_flows.integrity_authenticated`; 2.4 advisory `back_office.legacy_direct_flows.protected`; 2.5A `external_transmission.data_outside_zone.protected`, `external_transmission.backups.encrypted_in_transit`; 2.10 `application_hardening.applications.hardened`, `application_hardening.interfaces.swift_compatible`; 2.11A `rma.business_controls.implemented`; 3.1 `physical_security.hardware.access_restricted`, `physical_security.removable_equipment.protected`; 4.2 `authentication.mfa.interactive_access`; 5.1 `access_control.swift_systems.separation_of_duties`; 5.3A `staff_screening.operators.screened_periodically`; 5.4 `credential_storage.access_need_to_know`; 6.2 `software_integrity.origin_verified`; 6.3 `database_integrity.checks_regular`; 6.4 `logging.monitoring.reviewed`; 6.5A `intrusion_detection.network.deployed`; 7.1 `incident_response.plan.tested`; 7.3A `penetration_testing.performed_regularly`; 7.4A `scenario_risk_assessment.performed_regularly`.
- [ ] **Report.** `version` is `CSCF v2026`; new fields `document_date`, `assessed_scope`, `passed_controls`, `not_applicable_controls`, `mandatory_controls_in_scope`, `advisory_controls_in_scope`, `mandatory_failed_controls`, `advisory_failed_controls`, `control_results`. `total_controls` stays 32 and passed + failed + not applicable always equals it; `failed_controls` now counts failed controls (it used to count findings, clamped at 32). `user_type` in the report is the assessed type or `"unknown"`. Findings no longer carry a fixed `(M)` or `(A)` tag from the v2024 table: the tag follows the control's status for the declared type (1.2, 1.3 and 2.7 are advisory for B; 6.2 and 6.3 for A4). Mandatory controls decide `compliant`; an advisory control whose evidence is missing is a failed advisory control, never a pass.
- Per-type totals (derived from the document's summary table, p.28 and the per-control headers; the document states only 32, 26 and 6): A1 25 mandatory, 6 advisory, 1 not applicable; A2 25, 6, 1; A3 24, 6, 2; A4 21, 8, 3; B 16, 7, 9.

### Added — ISO/IEC 27018:2025 as a delta on ISO/IEC 27001, beside the 2019 edition (2026-11-29)
- **`iso_27018_2025.main.compliance_report`** (framework key `iso_27018_2025`, `frameworks/privacy/iso_27018_2025/`, beside `iso_27018`). The third edition of ISO/IEC 27018 (2025-08; cancels and replaces the 2019 edition, aligned with ISO/IEC 27002:2022, Annex A informative, new Annex B correspondence with 2019) has 25 Annex A extended controls, A.2.1 to A.12.2, in 8 groups. Same input and report shape as the 2019 module, under its own key: `input.iso_27018_2025.public_cloud_pii_processor`, `iso27001_isms_in_place`, `controls`, `not_applicable`. Only boolean `true` passes. Findings write `ISO/IEC 27018:2025 <id>`.
- **Source and limits.** The identifiers come from DIN's public table of contents of the CEN draft adoption prEN ISO/IEC 27018:2026 (E DIN EN ISO/IEC 27018:2026-08, which names ISO/IEC 27018:2025 in its title), a single source, not the purchased ISO text; its clause list 5.1 to 8.34 matches the publisher's ISO preview. Compared title by title with the 2019 contents, A.11.9 and A.11.10 name their subjects in the reverse order (2025: A.11.9 user ID management, A.11.10 records of authorised users), so a 2019 result must not be sent as a 2025 result; the separate input key prevents that by default. Not verified: the 2025-to-2019 correspondence (Table B.1), the ISO/IEC 27002:2022 controls that carry added guidance (Table 1, not evaluated here), and whether iso.org lists the 2019 edition as withdrawn (iso.org blocks scripted fetches). Sources with fetch dates and sha256 in `scripts/iso_cloud_controls.json`; `scripts/gen_iso_cloud_index.py` now writes all three ISO cloud indexes.
- **The 2019 module stays** (`iso_27018`), not deprecated. Its report field `newer_edition_not_covered` is renamed `newer_edition` and now names the `iso_27018_2025` key.

### Fixed — audit sweep (2026-11-29): the same two defect classes beyond the audited files
The #366 sweep table, fixed. A yes/no fact passes only as the boolean `true`; a missing fact the control needs is
a finding. **Inputs that passed before and now fail are marked (breaking).**
- **NERC CIP-005-7 R2 Part 2.1 was inverted (breaking).** The NERC Glossary of Terms defines Intermediate System
  (RM13-5-000, effective 2016-07-01): "The Intermediate System must not be located inside the Electronic Security
  Perimeter." The rule required `remote_access.intermediary_device.in_esp == true`. It now passes only on boolean
  `false`; `true` is a finding that quotes the location rule. A deployment that passed R2.1 with `in_esp: true`
  now fails it: either the Intermediate System is inside the ESP (a real finding) or the value was set to meet
  the old rule; check where the jump host sits. The report is also defined on null lists. The product entrypoint
  (`nerc_cip_main`, key `nerc_cip.main`) reads the same fact the same way: `in_esp` passes only as boolean `false`.
- **CIS RHEL 9 storage encryption** (`benchmarks/cis/rhel_9/storage_encryption_validation.rego`). The string
  `"false"` (and, for `fips_enabled`, the /proc value `0`) suppressed RHEL-09-672010, SC-28 and RHEL-09-231040.
  Contract: `fips_enabled` is on for boolean `true` or the number `1`, off for `false` or `0`, anything else is
  `evidence invalid`; `fips_enabled: 1` now passes (it was "evidence missing"). `swap_encrypted` (with swap
  present) and `fstab_entries[].encrypted` pass only on `true` (breaking for a missing `swap_encrypted`). The
  report is defined with no input.
- **Corporate backup and password policies** (`frameworks/management/corporate/`). Every backup `enabled`,
  `complete`, `procedures_documented`, `rbac_enabled`, `mfa_required`, `encryption_in_transit` and
  `data_residency_compliant` passes only on `true`; RTO and RPO hours must be numbers. Password: a missing or
  string `is_temporary` fails the temporary-password rule, `mfa_enabled` must be `true`, and the reuse check needs
  `password.value_hash` and `user.password_history` (breaking: with neither it passed).
- **CIS Oracle (legacy tree)** (`benchmarks/cis/databases/oracle_legacy/modules/`). `oracle_version.supported`,
  `oracle_inventory.exists`, `listener_ora.admin_restrictions_enabled`, `logging_enabled` pass only on `true`;
  `password_protected` and `valid_node_checking_enabled` used `== false` and now pass only on `true` (breaking:
  missing failed open). Also: missing `critical_patches` counts, a missing or string listener `port`, logging on
  with no `log_directory`, and null blocks are findings; reports are defined with no input.
- **CIS RHEL 9 legacy SSH** (`benchmarks/cis/os/linux/rhel_9_legacy/modules/ssh_validation.rego`). A missing
  setting made the violation undefined, so the control passed: 17 of 21 controls were silent on an empty sshd
  config (breaking). `sshd_config_stat.exists` passes only on `true`; missing host-key lists are findings.
- **AAP enforcement** (`enforcement/aap/`). `allow_unlisted`, `unbound_teams_allowed` and `unbound_users_allowed`
  set to the string `"false"` turned the gate OFF. Only `true` relaxes a gate; any other value keeps it on and the
  decision carries `config invalid: data.aac.aap.config.<setting> must be a boolean` (breaking for a mistyped
  config). A global credential is exempt as managed only when `managed` is `true`.
- **Provider change gate** `_truthy`: reviewed, unchanged. The string `"true"` is the documented tag value
  (aac-tfprovider `docs/CONTRACTS.md` §4); the comment now says so.

### Changed — the bad-input check covers section modules (2026-11-29)
`scripts/check_bad_input_fails.py` (`make check-bad-input`) evaluated only the 200 `<key>/main/compliance_report`
entrypoints, which is why the 2026-11-28 audit findings were green. It now also evaluates every other library
package that exposes `compliance_report`, `report` or `compliant` (775 packages), scoped to the package, in the
same OPA server. The failures it found are listed in `scripts/bad_input_section_known_failures.txt`, a baseline
that only shrinks: a new failure fails the check, and so does a listed entry that no longer fails (this now
applies to `scripts/bad_input_known_failures.txt` as well).

### Changed — CI: newest pinned OPA leg is 1.23.0 (2026-11-29)
- The newest pinned leg in `.github/workflows/opa-test.yml` moved from OPA 1.22.4 to 1.23.0 (released 2026-11-26). The oldest supported leg stays 1.10.0 and the published bundle is still built with 1.10.0. Audit 2026-11-28, L1.

### Fixed — external audit of main c8449770 (2026-11-28): string booleans and missing facts no longer pass
Same rule as #358 / #361: a yes/no fact passes only as the boolean `true`; missing, null or another type
(`"true"`, `"false"`, `1`) is a finding that says which.
- **SLSA governance** (`enforcement/supply_chain/slsa_governance.rego`, package `supply_chain.slsa`). A document
  whose yes/no facts were the string `"false"` reported `compliant: true`, `current_slsa_level: 3` and no
  violations. Every level gate and finding now requires the boolean; a present non-boolean is
  `SLSA: evidence invalid - input.<path> is not a boolean (got <type>)`. `assessment.artifact_signed`,
  `assessment.sbom_present` and `controls_checked.licenses` are booleans. A string
  `license_exemption_approved` no longer suppresses the copyleft finding. `required_slsa_level: false` is
  reported as not a number. `current_slsa_level` and the overlay's `report.build_level` agree on a document that
  carries both contracts' facts (tested on all true, all `"false"`, all `false`, the bad-type matrix and a mixed
  case); the two halves still read different fact names (see the PR).
- **NERC CIP-005-7 R2 Part 2.1** (`cip_005_electronic_security.rego`). `controlled_intermediary` passed when
  `remote_access.uses_intermediary_device` was absent or `false`. It now needs the flag,
  `access_controlled` and `monitored` as boolean `true` and `intermediary_device.in_esp` as boolean `false`
  (corrected by the sweep below: the Intermediate System must be outside the ESP); otherwise an R2.1 violation
  names each fact that is wrong, missing or not a boolean. `report.requirements.R2_1_intermediate_system` is new.
  New requirement-part tests (`tests/test_cip_005_requirement_parts.rego`): an all-pass input and, per
  requirement key, inputs that break only that fact.
- **NERC CIP-004, 007, 008, 009, 010, 011, 012, 013 requirement parts (audit M5).** New
  `tests/test_cip_0NN_requirement_parts.rego` per module, the CIP-005 pattern: one all-pass input and, per
  requirement key, each fact broken alone (boolean facts `false`, `"false"`, `"true"`, `1`, `null`, absent; dates
  absent, null, not a date, stale, future, on the boundary; numeric thresholds on and past the boundary and as a
  string or null) fails exactly that part, and the findings carry exactly that part's label. Defects they found:
  - Record lists passed when absent or not a list (empty comprehension or vacuous `every`): CIP-007
    `security_patches` (R2.2), `user_accounts` (R5.3); CIP-010 `configuration_changes` (R1.2, R1.4),
    `vulnerability_assessments` as a list (R3.4); CIP-011 `information_access`, `bcsi_transmissions` (R1.2),
    `media_disposals` (R2.2), `system_redeployments` (R2.1); CIP-012 `control_center_communications.links`
    (R1, R1.1, R1.4); CIP-013 `vendors` (R1.1, R2). They now require a list; `[]` still declares none.
  - Applicability flags read as `== true` skipped an item on `"true"` or an absent flag: CIP-004
    `had_shared_account_access` (R5.4), CIP-007 `applicable` (R2.2) and `shared` (R5.3), CIP-010
    `is_major_change` (R1.4). Only an explicit `false` takes an item out of scope now.
  - Bare references passed on null, `1` and strings: CIP-008 `incident_response_testing.test_type` (R2.1, now a
    non-empty string) and CIP-012 `real_time_assessment_data_flag` / `real_time_monitoring_data_flag` (R1, now
    boolean `true`).
  - CIP-007 R5.5 passed `lockout_threshold` 0 (never lock out) and negative values; it must be 1 to 5.
  - CIP-013 `vendor_notification_monitoring` gated compliant with no default and no key in
    `report.requirements`; it is `R2_supporting_vendor_notification_monitoring` now.
  - CIP-008 with `reportable_cyber_incidents` undeclared failed R3.1 and R4.2 with one finding labelled R3.1;
    each part has its own finding now.
  - CIP-004, 008, 012, 013: a `null` roster, team, link or vendor list made `count()` in the summary undefined and
    the whole `report` undefined. The summaries count a list only.
  **Breaking for collectors:** these lists must now be sent (`[]` when empty): `security_patches`,
  `user_accounts`, `configuration_changes`, `information_access`, `bcsi_transmissions`, `media_disposals`,
  `system_redeployments`, `vendors`; `control_center_communications.links` must be a non-empty list. Rows must
  carry `applicable: false` / `shared: false` / `is_major_change: false` / `had_shared_account_access: false` to be
  out of scope: a collector built to the earlier DATA_SOURCES.md rows (which did not list these flags) now fails
  R2.2 and R5.3 on every patch and account row. `lockout_threshold: 0` now fails. These are the per-module
  `report`s only: `nerc_cip.main` has its own checks and does not read them.
  Left to the owner (tests lock today's behaviour, `TODO(owner)`): an absent or unknown `impact_categorization`,
  `criticality_level`, `access_level` or `employment_status` is out of scope; the CIP-008 test-type vocabulary;
  whether a CIP-012 link carrying one data type only is classified.
- **NERC CIP product entrypoint** (`nerc_cip_main`, framework key `nerc_cip`; also `nerc.cip.simplified` and
  `nerc_cip_cip015`). New `tests/test_nerc_cip_main_requirement_parts.rego` (all fourteen standards, the
  bad-type matrix per fact, through `nerc_cip.main.compliance_report` too) and
  `tests/test_nerc_cip_simplified_requirement_parts.rego`. Defects they found:
  - CIP-002, 004, 005 and 012 passed when `bes_cyber_systems`, `personnel`, `electronic_access_points` or
    `control_center_communications.links` was a string (`count()` of a string is its length), or when a
    record was not an object (the id lookup raised an error that dropped the finding).
  - CIP-007 passed with `system_access_controls` absent or wrong-typed (the R5 check was skipped).
  - CIP-005 read only the EAPs: no remote-access fact was read. R2.1, R2.2 and R2.3 are evaluated now with
    the facts of `cip_005_electronic_security.rego`.
  - CIP-006 read only that `physical_security_perimeters` was non-empty; each perimeter now needs
    `boundary_defined: true`.
  - Per-system maps and record lists that were null, a number, a boolean or the wrong collection type
    failed with no finding; each now has an evidence-missing finding.
  - CIP-015 (`nerc_cip_cip015`): `system_id`, `esp_name` and `documentation_review.reviewer` were bare
    references and `malicious_comm_detection.tools` was counted (a string passed); `insm.systems: null`
    left the report undefined.
  - `nerc.cip.simplified`: the same string-as-list holes, bare `system_id` / `system_name`, and the low
    impact waiver read `false` as "not supplied".
  **Breaking for collectors of the product entrypoint:** send `remote_access` (the R2 facts above) and
  `remote_access_sessions` (`[]` when none), `system_access_controls`, and `boundary_defined` on every
  perimeter. The required shapes are in the table in `DATA_SOURCES.md`, "Product entrypoint contract".
- **CIS M365 section 4, deprecated tree** (`benchmarks/cis/saas/m365/exchange_validation.rego`). SPF, DKIM and
  DMARC as the string `"false"` passed. They pass only as boolean `true`; `is_initial` must be boolean `true` to
  skip a domain; a non-boolean `mailbox_audit_summary.evaluable` no longer suppresses the not-evaluable finding.
  The tree stays loadable (benchmark versions are immutable); use `m365_v7/`.
- **CIS MySQL 8.0** (`benchmarks/cis/mysql/cis_mysql_8.rego`). 2.2 to 2.4 passed when
  `mysql.startup_options.<flag>` was missing; they pass only on boolean `false`. 4.9 and 8.3 read
  `mysql.config.skip_grant_tables` / `skip_networking`, passed when missing and failed on the server value
  `"OFF"`; they pass only on `"OFF"`, as every other `config.*` check does. Missing or mistyped flags are named.
- **MCP governance** (`governance/mcp/mcp_governance.rego`). With no agent registry (`data/aac/agents`) every
  agent was authorised (the documented transition state). No registry now means no agent is authorised, with the
  reason `Agent registry missing ...`. **Breaking for deployments: push `data/aac/agents` before the pin moves.**
- README: ISO/IEC 42001 and 42005 (was "41901 and 41905").

### Added — ISO/IEC 27017:2026 and ISO/IEC 27018:2019 as deltas on ISO/IEC 27001 (2026-11-27)
- **`iso_27017.main.compliance_report`** (framework key `iso_27017`, `frameworks/management/iso_27017/`, beside `iso27001`). The second edition of ISO/IEC 27017 (2026-07; replaces the 2015 edition, which is not covered) adds 4 cloud controls marked CLD: 5.38, 5.39, 8.35 and 8.36. The module takes one attested result per control and per role: `input.iso_27017.role` (`customer`, `provider` or `both`; missing or unknown is a finding and `both` is assessed), `input.iso_27017.controls` (control id to role to boolean) and `input.iso_27017.not_applicable` (control id to role to a non-empty reason). Only boolean `true` passes; a missing, null or non-boolean result is a finding naming the control and the role; a result for the role outside the declared one is ignored and listed. `total_controls` is 4. Which role each control addresses is not shown in the public contents and is unverified, so a result is asked for every role in scope.
- **`iso_27018.main.compliance_report`** (framework key `iso_27018`, `frameworks/privacy/iso_27018/`, beside `iso27701`). ISO/IEC 27018:2019 Annex A has 25 extended controls (A.2.1 to A.12.2) for a public cloud PII processor. `input.iso_27018.public_cloud_pii_processor` must be a boolean (missing or other: a finding and the 25 are assessed; `false`: every control is not applicable with `not_applicable_reason`, `applicable` false and `compliant` false), `input.iso_27018.controls` (id to boolean) and `input.iso_27018.not_applicable` (id to reason). **A newer edition exists and is not covered:** ISO/IEC 27018:2025 (2025-08) is aligned with ISO/IEC 27002:2022 and its Annex A identifiers are not in any public preview found, so they are unverified.
- **Link to ISO/IEC 27001.** Both modules are deltas: they do not re-evaluate Annex A. Each requires `iso27001_isms_in_place` (boolean): an ISO/IEC 27001 ISMS covering the cloud service is in place; missing, null, non-boolean or false is a finding and `compliant` is false. Run `iso27001.main` for the base.
- **Licence treatment.** ISO text is copyrighted; the modules carry control identifiers, clause numbers and their own short labels only, with a note in `NOTICE`. `scripts/gen_iso_cloud_index.py` writes both indexes from `scripts/iso_cloud_controls.json` (source URLs, fetch dates, sha256 of the public contents pages, and the list of unverified facts) and is wired into `make check-generated`.

### Fixed — bad evidence never passes: every yes/no fact passes only as boolean `true` (audit 2026-11-24)
Breaking for collectors across most of the library. Before this release a fact sent as the string `"false"`, `"no"` or `"true"`, as null, as 0 or 1, or left out could clear a finding, and the report said compliant. Now a yes/no fact passes only as the JSON boolean `true`; a missing, null or wrong-typed fact fails the control and the finding names the problem (`evidence missing: <path> not collected`, `evidence invalid: <path> is not a boolean (got string)`). A number sent as a string no longer passes where a number is required, and a missing number no longer defaults to a passing value. A fact that switches an obligation off must be stated (`false`), never inferred from a missing field. The bad-input harness (`make check-bad-input`) now feeds every entrypoint empty input, string and null versions of every input path its sources read, and mutated copies of its all-pass fixtures: on the previous main it reported 3,101 failures; it reports 0 known failures now, and 361 accepted cases (291 lines in `scripts/bad_input_accepted.txt`), each with a written reason citing the standard, the rule id or the collector contract (`scripts/bad_input_accepted.txt`). The unit-test count rose from 43,926 to 46,565; every test finishes inside the 30-second cap on OPA 1.10.0 as well as 1.22.4 (the long sweeps run in slices, each file with a test that the slices cover the whole set). A valid all-true input still passes as before. Control ids, citations and declared totals are unchanged except where listed under Changed.

### Fixed — breaking: the CRA supply-chain bridge and null CRA sections fail closed (2026-11-30)
The SLSA string-boolean fix itself landed separately (see the 2026-11-28 audit entry). This entry covers what `cra.main` did around it.

- [ ] `cra.main`: when `data.supply_chain.slsa` is not loaded the bridge used to produce no findings and the supply-chain section read compliant. It now reports "supply-chain evidence not evaluated" and the section fails. The crypto bridge already failed closed when its upstream is absent.
- [ ] `cra.main`: a null `authorised_representative`, `foss` or `oss_steward` section used to read as "does not apply" (`not f(object.get(null, ...))` is undefined); it is now "not declared". State the applicability fact (`manufacturer_outside_eu`, `claimed_exemption`, the steward threshold facts) as `false` when a module does not apply.
- Added: `frameworks/compliance/cra/tests/test_cra_all_pass_fixture.rego`, an all-pass `cra.main` input that the bad-input harness mutates, and `test_cra_slsa_not_loaded.rego`.

### Added — drift check and probe for the yes/no evidence rule (2026-11-27)
`make check-boolean-rule` (part of `make check-coverage`) keeps the boolean rule from drifting. `scripts/check_boolean_rule.py` compares every local copy of the yes/no helper (314 copies in 256 files, 72 reviewed variants in `scripts/boolean_rule_templates/`) with its template after normalising rule and variable names, and fails when a copy changes (a truthiness test instead of `== true`, a dropped `is_boolean` guard, a `not` on a possibly undefined path), when a helper-named rule is in no registry entry, or when an entry points at nothing; `scripts/check_boolean_probe.py` sends HITRUST, CSA CCM, CCPA, SWIFT CSP, NYDFS and the EU CRA every yes/no fact as `"false"`, `"true"`, `"no"` and null and asserts non-compliance, no finding lost against boolean `false`, and a finding that names the problem. No policy changed.

### Changed — breaking: facts a collector must send, or send with a different type (2026-11-24)
Check each list against your collector before moving the pin. "Number" means a JSON number, "boolean" a JSON boolean.

**All families**
- [ ] Booleans as JSON booleans and numbers as JSON numbers. An Ansible template that renders `"true"` or `"8"` (no `| bool`, `| int`) now fails every check that reads it, with an evidence finding.
- [ ] A section sent as null or as a non-object counts as not collected. Finding strings for missing or wrong-type evidence carry a suffix after the old text, so an exact-match on a finding string holds only for boolean `false`.

**SOX** (`sox.main`, `sox.itgc`, `sox.application_controls`)
- [ ] Post the SOX facts as `input.sox.<area>.<control>.<field>`, the shape `sox.simplified` and the input schema already used. The three modules used to read `data.sox` only. When the input has no `sox` key, `data.sox` is still read and the report says `evidence_source: "data"`; the two are never merged. As soon as the input carries a `sox` key (even `null`), `data.sox` is not read and `data_sox_ignored: true` says so, so a partial `input.sox` fails the missing checks as missing evidence. The fallback will be removed in a later release.

**CCPA, EU CRA, NYDFS, SWIFT**
- [ ] `ccpa.main.compliance_report.violations` holds one row per failing module (7 in all); the per-row detail moved to `findings`. A missing `revenue_tier` is a finding when the Article applies.
- [ ] CCPA, state `true` or `false`: `business_obligations.data_broker.applicable`, `risk_assessments.admt_provider.provides_admt_to_recipient_businesses`, `risk_assessments.timing.legacy_processing_continuing`, `cybersecurity_audits.auditor.internal`, `admt.access.aggregate_responses_used` (when ADMT is used).
- [ ] CRA `incident_reporting`: `actively_exploited_vuln_known`, `severe_incident_occurred`, `users_impacted`, and `corrective_measure_available` when a vulnerability is known; the clocks (`hours_since_aware_of_vuln`, `hours_since_aware_of_incident`, `days_since_*`) must be numbers whenever their flag is true.
- [ ] CRA `distributor`, `importer`, `substantial_modification`, `conformity_assessment`, `declaration_of_conformity`, `technical_documentation`, `authorised_representative`, `online_marketplace`, `oss_steward`, `cryptography.signing.in_use`, `foss.*`: every applicability and risk-awareness flag is a stated boolean (for example `product_is_imported`, `non_conformity_suspected`, `significant_risk_known`, `modification_classified_substantial`, `product_placed_on_market`, `authority_takedown_order_received`, `involved_in_development`); `corrective_action.severity`, `product_class`, `procedure_used` and `product.classification` are text when they apply. The per-package lists are in `schemas/input/cra_*`.
- [ ] NYDFS 500 and SWIFT CSP: no new fact; only the boolean type is enforced.


**Frameworks: privacy, federal, management, critical infrastructure**
- [ ] HIPAA: `access_control.users` (non-empty list) and `users[].shared_account` (boolean) on every account; `transmission_security.email.phi_sent_via_email` (boolean); `privileged_accounts` as `[]` when none and `vpn.split_tunneling_enabled` stated (advisory raised when not collected). A specification that the facts decide takes no attestation: an attestation sent as `false` while the facts pass is a new "evidence contradictory" finding in `security_rule`, `hitech` and `privacy_rule`.
- [ ] GLBA: `entity_type` (non-empty string; it used to default to "unknown"). FERPA, COPPA, ITAR, COBIT, NIST SSDF: booleans only.
- [ ] EU AI Act high-risk: the four applicability booleans, true or false (absent used to mean "does not apply").
- [ ] ISO 27001: `test_data.production_data_used` (boolean; A.8.33 fails without it); list facts as arrays (`user_management.unauthorized_users`, `privileged_access.shared_accounts`, `cryptography.policy.approved_algorithms`, `cryptography.algorithms_in_use`; `key_management.key_specifications` an array or object). ISO 42001: `organization_role` (non-empty string). The ISO 27001 test `test_data_controls_adequate` is renamed `production_test_data_controls_adequate`.
- [ ] FedRAMP: `data_residency.us_only_required` (every level) and `personnel_requirements.us_persons_required_for_admin` (Moderate, High, unknown level) as stated booleans; absent or null is evidence missing and the check applies, so `total_controls` on bare input rises from 10/11/12 to 11/13/13. Non-empty `data_residency.storage_locations` and `processing_locations` when SA-9(5) applies; non-empty `personnel` and `cryptography.algorithms_in_use`; KEV `due_date` and `assessment_date` as `YYYY-MM-DD`; `ato_expiry_days` a number when sent.
- [ ] SEC cyber disclosure and NIST SP 800-82: booleans for every fact (a frequency word in `governance.board.informed_of_risks_frequency` now fails).
- [ ] HITRUST (63 checks) and the 16 CSA CCM domains (549 checks): booleans only. No field added or renamed.
- [ ] AMI device: `security.tamper_status` is a string in the vocabulary `ok` or `tamper_detected` (case-insensitive, trimmed); anything else is an evidence finding.
- [ ] NIST SP 800-53 (Release 5.2.0): `sa_controls.development_process.logging_syntax.{format_defined, event_types_defined, detail_level_defined, developer_required}` (booleans) and `.components_not_conforming` (whole number, 0 passes); `si_controls.flaw_remediation.root_cause_analysis.{conducted, actions_developed, effectiveness_monitored}` (booleans) and `.issues_without_analysis`, `.actions_not_implemented` (whole numbers, 0 passes). Until sent, SA-15(13) and SI-2(7) report evidence missing, so an input that passed all 542 controls now passes 542 of 544 and is not compliant.
- [ ] CMMC: no new fact. `cmmc.main.compliance_report.violations` holds one row per failed practice (`violation_count == failed_controls + input_contract_violations`); the per-user and per-system rows moved to `findings`.
- [ ] IEC 62443, stated true or false per system: `wireless_access`, `remote_access_enabled`, `default_credentials_unchanged`, `error_messages_expose_sensitive_data`, `uses_deprecated_ciphers`, `malware_protection`; at SL 2 and above `application_whitelisting`, `sensitive_data_transmitted`, `uses_shared_platform`. Per zone `general_purpose_comms_unrestricted` and a numeric `security_level`; `network.direct_internet_connectivity_to_ics`; `conduits` a non-empty array.
- [ ] TSA pipeline: the applicability booleans; `hours_to_report` on every reported incident (a reported incident with none is an II.C.3 finding, not "0 hours"); `supplemental_hours_after_available` when the first report was incomplete; `days_since_information_change` (0 when nothing changed); `months_since_last_review`, `months_since_plan_approval`, `months_since_previous_approval`, `months_since_last_exercise`, `objectives_tested`, `packet_capture_max_hours`; `duration_days` on every pending change.
- [ ] Digital sovereignty, CMMC audit, FISMA, NERC CIP, corporate, FinOps, CI/CD, SLSA, Terraform plan, Dockerfile: fields that a row read through a negation and so dropped when absent now count against the row. Send, among others: `cloud_providers[].hq_country` and `.data_processed_pct` (number), `concentration_limits.max_single_provider_pct` (number), `hardware_components[].manufacturer_country`, `personnel[].location_country`, `encrypted_resources[].algorithm`; CMMC `audit.privileged_command_rules`, `audit.ntp_servers`, `audit.audit_admins` (lists), `scp.tls_min_version`; NERC CIP `bes_cyber_systems[].impact_level`, `recovery_plans.<system_id>`; `users[].roles`, `roles[].name`; FinOps `resources[].name`, `current_spend`; SLSA `sbom.format`, `provenance.predicate_type`; Terraform `from_port` and `to_port` as numbers; the Dockerfile `FROM` value. The per-package input schemas under `schemas/input/` list every path.


**Benchmarks: Linux and databases**
- [ ] CIS RHEL 9, RHEL 8, Rocky 9, Rocky 8, SUSE 16, Ubuntu 22.04, 24.04 and 26.04, Debian 12 and 13, Amazon Linux 2023: send `input.profile` (one of the four profile names, or `level1` / `level2`). There is no default any more. An absent, null, non-string or unknown profile evaluates every recommendation, reports `"profile": "unrecognised"` and one `PROFILE NOT SELECTED` violation, and is never compliant; `compliance_percentage` (and `score`) is then null with `compliance_percentage_reason` (the 99.999 cap of an earlier pass is gone). At Level 1 `auditd` is not needed; at Level 2 and with no profile it is evidence missing. Public `aac` sends the profile for RHEL 9; the private compliance mapper (read 2026-10-22) sends none.
- [ ] Same trees, numbers: `chronyd.servers_configured`, `chronyd.pools_configured` (whole, 0 or more), `initial_setup.gdm_idle_delay`, `gdm_lock_delay`, `pam.pass_max_days`, `pass_warn_age`, `inactive_days`, `tmout`, and `user_group.shadow_entries[].max_days`, `warn_days`, `inactive`, `last_change` are whole JSON numbers (decimal strings and fractions fail). `shadow_entries[].has_password` is a boolean on every row; `world_writable.truncated`, `unowned_files.truncated`, `ungrouped_files.truncated` are absent or boolean; `sudo.logfile_exists`, `ssh.banner_contains_sensitive_info`, `mta.has_mta` are absent, null or boolean; `mta.inet_interfaces` a string; `services.<unit>.state` a non-empty string for units that must be off; `authorized_keys.files[].mode`, `ssh_dirs[].mode`, `keys[].fingerprint` (RHEL 9) are required. A section key sent as null is not collected.
- [ ] CIS Ubuntu 20.04 and Debian 11: 59 yes/no facts per tree as booleans, and the facts a host used to answer by omission must be stated: `initial_setup.gdm_installed`, `autofs.installed`, `ipv6.disabled`, `require_remote_logging`, `require_ipv6_disabled`, `cron.cron_deny_exists`, `cron.at_deny_exists`, `sudo.sudoers_world_readable`, `initial_setup.motd_contains_sensitive_info` (and the `issue` copies), `process_hardening.core_dumps_enabled`, `prelink_installed`, `webserver.any_installed`, `client_packages.any_installed`, `x11.any_installed`, `wireless_interfaces.has_wireless`, `time_synchronization.active_service`, and the lists `unnecessary_services.analysis` and `.non_compliant`, `pam.users_with_future_password_change`, `pam.system_accounts_with_login_shell`, `sudo.nopasswd_entries`, `sudo.noauthenticate_entries` (empty is an answer). The local compliance mapper does not send several of these.
- [ ] DISA STIG RHEL 9, RHEL 10, Oracle Linux 9 and 8, RHEL 8 (the "Fix the STIG" ruling): numeric facts are JSON numbers only; a decimal string is an evidence-invalid finding (round 2 had accepted decimal strings; that is withdrawn). Affected: `auditd_config.freq`, `crypto_policy_state.min_rsa_size`, `faillock_conf.{deny, fail_interval, unlock_time}`, `login_defs.FAIL_DELAY`, `password_policy.{dcredit, dictcheck, difok, inactive_days, lcredit, maxclassrepeat, maxdays, maxrepeat, minclass, mindays, minlen, ocredit, retry, ucredit}`, `ssh_config.ClientAliveCountMax` and `ClientAliveInterval` (RHEL 9, OL9), `kernel_info.uek_release` (OL8), `pwquality_values.<opt>[]` (OL8), `interactive_users[].home_gid` and `primary_gid`, `file_permissions.*[].gid`, `chrony_conf.sources[].maxpoll`, `profile_tmout[].value`, `limits_maxlogins[].value`. The public `aac` collector sends `auditd_config.freq` and the two `ssh_config` values as text today; convert them before moving the pin. `disk_encryption.filesystems[].mount` is required on every entry (RHEL 9). RHEL 10 and OL8 sshd `ClientAliveInterval` and `ClientAliveCountMax` are read from digits-only text. Text facts compared by equality stay text (the list is in `benchmarks/stig/LINUX_COLLECTOR_CONTRACT.md`).
- [ ] STIG Oracle Database 19c and Oracle MySQL 8: profile limits (`SESSIONS_PER_USER`, `FAILED_LOGIN_ATTEMPTS`, `max_idle_time`) and MySQL `max_user_connections`, `validate_password.length`, `audit_log_rotate_on_size` are whole numbers; the day limits accept a number. The row-list facts (`unauthorized_object_owners` and 13 more, MySQL `unauthorized_audit_admins`, `sample_schemas_present`, `unused_plugins_installed`, `unauthorized_ddl_grantees` and the like) are arrays, `control_files`, `redo_log_groups[].members`, `unified_audit_policies_enabled` arrays of non-empty strings, `parameters.audit_trail` a string, `instance_name` a non-empty string, `version` a string starting with digits, `users_with_10g_password_verifier` an empty array when clean. MySQL `audit.filters` an array of non-empty strings and `users` an array of rows.
- [ ] CIS MySQL: every `mysql.users[]` row needs `host`, `user`, `privileges` (an object with the eight `*_priv` / `all_privileges` flags as text), `sql_mode`, `password_strength`, `password`, `roles` (array), `user_type`, `default_roles` (array) and the key `password_lifetime` (null allowed); also `database_privileges.mysql_db[].user`, `database_grants[].db`, `databases[].name`, `user_profiles[].content`, `replication.users[].privileges.{super, file, process}_priv`.
- [ ] CIS PostgreSQL 16, 17, 18: `security_definer_functions[].prosecdef` a boolean on every row (`"t"` and `"f"` are rejected), `security_definer_functions[]` rows carry string `schema` and `name`, `roles[].name` a string, `roles[].connection_limit` a number except on `pg_` roles, `authentication.pg_hba_entries[].connection_type` a string (17), `ssl.ssl_tls13_ciphers` a string (18). A non-array list fact is a failed control in the counts. PostgreSQL 13 to 15: `name` on extension rows.
- [ ] CIS SQL Server 2022 and 2025: `sql.configurations[<name>].value_configured` and `.value_in_use`, and `sql.asymmetric_keys[].key_length`, are numbers (a null used to read as "disabled" and `true` as "enabled").
- [ ] CIS Oracle Database 23ai and 26ai: `authorized_grantees` as a list (without it every grant to a non-Oracle-maintained grantee is a finding) and `grantee` on every grant row. Oracle 19c: `status` on default accounts. Legacy Oracle: `network_encryption.crypto_checksumming` when encryption is on; `account_name` and `profile_name` on rows.


**Benchmarks: Windows**
- [ ] CIS Windows 10, 11 and Server 2016 to 2025 (and the 2019 and 2022 key bridges), CIS Intune Defender Antivirus: send each registry value in its own type. A REG_DWORD or REG_QWORD is a JSON number; a REG_SZ or REG_EXPAND_SZ is a string, including one that holds a number; a REG_MULTI_SZ is a list of strings; numeric `secedit.system_access.<key>` and `audit_policy[<guid>]` are numbers; `secedit.privilege_rights.<right>` is a list of SID strings (omit a right nobody holds); Intune CSP integers are numbers. `Winlogon\CachedLogonsCount` is a string; `CloudContent\DisableSpotlightCollectionOnDesktop` and Windows 10 `PreviewBuilds\AllowBuildPreview` are numbers.
- [ ] Same trees, selectors: state `cis_profile.level`, `cis_profile.bitlocker` (Windows 10 and 11) and `cis_profile.next_generation` (every version except Windows 11) as booleans or the level as a number. A selector that is absent or not a boolean puts its tier's recommendations in scope as not assessed (round 2 treated an absent selector as opt-out; that is withdrawn); the profile block lists `<selector>_defaulted` and `selectors_not_stated`.
- [ ] DISA STIG Windows 11 and Server 2016, 2019, 2022, 2025: `LegalNoticeText` must equal the DoD Notice and Consent Banner printed in the check (any white-space layout); `LegalNoticeCaption` (2016, 2019) is one of the two titles the check names, or `attest.<id>_organization_defined_title: true`; `input.device_guard` (the Win32_DeviceGuard properties) feeds the VBS, Credential Guard and HVCI rules; `attest.<id>_transcript_directory_acl` for the PowerShell transcript rule; REG_SZ numbers as digit strings. A missing registry value is a finding unless the rule's own check text says a missing value is not a finding (the ids are in `benchmarks/stig/*/tests/`); a null is always a finding; a missing `registry` section opens every registry rule.

**Benchmarks: network, SaaS, mobile**
- [ ] CIS Palo Alto Firewall 11, `input.panos_config`: password-complexity and expiry numbers, `idle_timeout`, lockout, zone-protection flood and scan rates, `alert_threshold` are numbers (numeric strings were accepted); yes/no facts are `"yes"` or `"no"` in any case, or booleans; rulebase `from`, `to`, `source`, `destination`, `application`, `service` and the url-filtering action lists are arrays; `rulebase.security[].action` and `licenses[].feature` strings; `licenses[]` entries need `feature` and `expired`; `url_filtering[].log_container_page_only` must be sent as `"no"` (the PAN-OS default is yes).
- [ ] CIS VMware ESXi 8 and 9, `input.esxi`: the listed `advanced_settings` timeouts and lockout numbers, `sshd_config.clientalivecountmax` and `clientaliveinterval` are numbers; `firewall.rulesets[].enabled` and `allowed_ip_all` are booleans on every ruleset; port-group security flags booleans; `kernel_settings.disableHwrng` TRUE or FALSE.
- [ ] `cis_profile.level` is the number 1 or 2 (or absent) in Palo Alto, ESXi, iOS, Cisco IOS XE 17, Docker, AWS and Azure; any other value (including `"1"`, `"level1"`) is an evidence finding, the report is scoped at Level 2 and every Level 2 recommendation fails. iOS: `cis_profile.ownership` is `end_user` or `institutional` (or absent). CIS Docker and Azure with no level: `PROFILE NOT SELECTED`, never compliant.
- [ ] SCuBA M365: the 49 yes/no facts under `input.scuba.{exo, powerbi, powerplatform, sharepoint, teams}` must be boolean `true` (the string `"false"` used to clear 49 policies). CIS M365 v7: `entra.device_registration.user_device_quota` a number; `exchange.mailbox_audit.sampled` and `sample_limit` required numbers; `implementation_status` on Secure Score rows. CIS OPNsense: `input.filter` an object; pfSense and OPNsense `system.dnsserver` and `hasync.synchronizetoip` are IP addresses; OPNsense MVC booleans are `"1"`, `1` or `true` (`"true"` no longer counts).
- [ ] CIS VyOS is rewritten on the shapes `show configuration json` produces: `service` an object, valueless nodes `{}` or null, `system.name-server` a list, `system.ntp.server`, `system.syslog.host`, `firewall.name`, `system.login.user` objects, `encrypted-password` a crypt hash or `!` / `*`. CIS FortiGate: `minimum_length`, `admin_lockout_threshold`, `admin_lockout_duration`, `trap_free_memory_threshold`, `trap_freeable_memory_threshold`, `admintimeout`, `ha.group_id` as numbers (a collector that parses CLI text sends strings and fails these seven). Juniper: `junos_config.protocols` and `external_interfaces` must be collected.

**Benchmarks: cloud, containers, gates**
- [ ] CIS OCI: all 20 lists sent (empty when none): `iam.users`, `iam.policies`, `iam.dynamic_groups`, `iam.compartments`, `iam.root_compartment_resources`, `network.security_lists`, `network.security_groups`, `network.subnets`, `integration_instances`, `analytics_instances`, `autonomous_databases`, `compute.instances`, `tagging.default_tags`, `notifications.topics`, `events.rules`, `kms.keys`, `object_storage.buckets`, `block_storage.volumes`, `block_storage.boot_volumes`, `file_storage.file_systems`; per item the boolean flags (`console_password`, `mfa_enabled`, `is_tenancy_admin`, `active`, `root`, `is_default`, `flow_logs_enabled`, `customer_managed`, `write_logging_enabled`); `network_access` on integration, analytics and database instances; `ingress` on every security list and group with text `source` and `protocol`.
- [ ] CIS Azure and AWS: API booleans are booleans (the strings `"true"` and `"false"` are rejected); fields the APIs return as strings are unchanged. Azure: `bastion_hosts[].enableShareableLink` present and false on Standard and Premium; role names, SKU names, NAT gateway ids and role-assignment scopes and conditions real values; `logs[].enabled` boolean. AWS: `type` on every guardrail content filter; credential-report `password_enabled` and `mfa_active` as `true`, `false` or `not_supported`; `bedrock_api_keys[].Status` Active, Inactive or Expired; security-group rule protocols tcp, udp, icmp, icmpv6, `-1`, `all` or a number 0 to 255.
- [ ] CIS Docker: `docker.info.RegistryConfig.IndexConfigs.<name>.Secure` present and true. CIS OpenShift: every `scc.items[]` entry carries `allowPrivilegedContainer`, `allowHostPID`, `allowHostIPC`, `allowHostNetwork`; endpoint and container ports are numbers. STIG OpenShift 4: `rhcos.nodes[].sshd_enabled` and `sshd_active` are the raw words from `systemctl is-enabled` and `is-active`; an SCC `allow*` field may be absent (the check's jq reads it as false) but a string or number counts as set (CNTR-OS-000660; round 2 had read a missing field as an offender, that is withdrawn); a missing `runAsUser.type` selects the SCC.
- [ ] k8s_pss (Pod Security Standards): switches are booleans, `runAsUser` a number, `spec.containers` a non-empty list of objects; `input.pod.metadata` is not required (an earlier pass required it, withdrawn); sysctls carry `name`. nsa_cisa_k8s, CIS GKE, EKS, AKS, AKS Automatic, GCP, MCP server: yes/no facts as booleans, listed in `evidence_problems`. GCP `flowSampling` a number.
- [ ] crypto_miner_detection: all six lists (`running_processes`, `installed_packages`, `network_connections`, `systemd_services`, `cron_jobs`, `suspicious_files`), and per item `name`, `remote_host`, `remote_port`, `command` or `path` with no null fields.
- [ ] `kubernetes.admission`: a workload that leaves `allowPrivilegeEscalation`, `readOnlyRootFilesystem` or `automountServiceAccountToken` unset, sends a switch as a string, a null label or limit, an unnamed container, or has no readable containers is now denied; a blank `request.kind.kind` is denied; `policy.approved_registries`, when sent, is a list of host-name strings. Run the webhook in warn or audit mode first and read what it would deny before enforcing.
- [ ] `sentinel_kubernetes` (the pre-deployment gate) now denies a manifest whose `kind` is missing, empty, not a string or not recognised (SENTINEL-K8S-000); the 2026-10-19 exception that let it through is withdrawn. Recognised and judged: Deployment, StatefulSet, DaemonSet, Job, CronJob, Pod, Namespace, ClusterRole, ClusterRoleBinding, ConfigMap, Secret, Service, ServiceAccount, NetworkPolicy, Ingress, Role, RoleBinding, PersistentVolumeClaim. Recognised and not judged: the other stable built-in kinds of the core, apps, batch, networking.k8s.io, rbac.authorization.k8s.io, policy, autoscaling, storage.k8s.io, scheduling.k8s.io, coordination.k8s.io, discovery.k8s.io, admissionregistration.k8s.io, apiextensions.k8s.io, node.k8s.io, certificates.k8s.io and flowcontrol.apiserver.k8s.io groups (and events.k8s.io), read from the Kubernetes API reference (kubernetes.io/docs/reference/kubernetes-api/, 2026-11-24). A custom resource is denied with a finding that says how to allow it: list its kind in `input.policy.additional_kinds` (a list of non-empty strings; any other type is an evidence finding and denies). ReplicaSet and ReplicationController manifests are judged like a Deployment (they carry a pod template), as `kubernetes.admission` already did. Also denied now: a manifest that is not an object, a workload with no readable containers, a container with no name; `input.kind` and `input.manifest` must be sent. Run the gate in warn or audit mode in CI before enforcing, and list your custom kinds first. The Terraform and Ansible gates deny input they cannot read (SENTINEL-TF-000, SENTINEL-ANS-000).


### Changed — report counts and shapes (breaking for consumers of the reports) (2026-11-24)
- `total_controls` is a property of the standard, not of the input. Totals now: HITRUST 63 (was 59; `total_checks` 63, `failed_checks`), SEC cyber 23 (was 22), NYDFS 45 (was 44), GLBA 34 (was 33), NCSC CAF 23, TSA pipeline 12 sections (`total_requirements_evaluated` 112 directive subparagraphs, `total_checks` 175; was 175 raised to the finding count), IEC 62443 55 (51 requirements plus one per process module; was 58 raised to the finding count, 108 on empty input), NERC CIP 14 standards (was 48 raised), NIST SP 800-53 544 (was 542). `failed_controls` counts distinct failed controls, not findings and is no longer clamped; `violation_count` stays the finding count; passed + failed + not applicable = total.
- CSA CCM `failed_controls` is at most 150 (was 197); the report adds `controls_checked` (150), `controls_not_checked` (47), `passed_controls`, `failed_control_ids` and `checks_total` (549) beside `total_controls` 197.
- NIST SP 800-53 reports `release: "5.2.0"`, `coverage.catalog_release_date` and `coverage.release_5_2_0_additions_evaluated`. ISO 27001 and SP 800-171 add `advisory_evidence_findings` and `retired_rev2_input_findings`. `sox.itgc` and `sox.application_controls` add `evidence_problems`; `sox.main` findings add `detail`.
- CIS RHEL, Rocky, SUSE 16, Ubuntu, Debian, Amazon Linux, Docker: `compliance_percentage` and the scores derived from it are null with a reason when no profile is selected. The control-results roll-up and the Windows profile blocks gain keys (see schemas).
- CIS Windows Server 2016 and 2025 empty-input totals are 422 and 428 (were 415 and 420), because a recommendation whose tier selector is not stated is now counted.

### Fixed — by family (2026-11-24)
- **CCPA, NYDFS, SWIFT CSP, EU CRA.** Sending every fact as `"false"` cleared NYDFS from 45 findings to 2, SWIFT from 39 mandatory findings to 2, and made four CCPA modules and eleven CRA modules report compliant; all 28 packages now require boolean `true`. A null CCPA section no longer makes the report undefined; CRA `authorised_representative` and `oss_steward` no longer report compliant with no input.
- **HITRUST and CSA CCM.** Every check read its fact with a bare `not input…`, so every fact sent as `"false"` or null cleared it and both modules reported compliant; 63 and 549 checks now need boolean `true`.
- **HIPAA, GLBA, FERPA, COPPA, ITAR, COBIT, NIST SSDF, EU AI Act.** Bare `not input.x` let strings clear findings; bad-input failures for these eight entrypoints fell from 183 to 0 known. HIPAA rejects sections sent as null and mistyped attestations; fact-decided rows take no attestation (round 3 reversed round 1, which had accepted one).
- **ISO 27001, ISO 42001, CISA CPG, NIST CSF 2.0, SP 800-171, ACA 155.260, CPS 234, CERT-In, DPDP, PQC, AS9100D.** Boolean-only facts; a missing `production_data_used` is no longer "production data was not used" (A.8.33); attestations that did not count say why; the facts container missing or null leaves the report defined and failing. AS9100D 10.2.2 names a status that is not `open` or `closed`.
- **FedRAMP.** Selectors and evidence for CA-6, SA-9(5), RA-5, SC-13, PS-3 and PS-3(3) no longer pass on a number sent as a string, an empty list, a non-object entry or an unparsable date; an absent selector no longer switches a control off.
- **CMMC, IEC 62443, TSA.** Mutating an all-pass fixture (4,683 mutations) passed 2,479 times before and never now. A reported TSA incident with no `hours_to_report` is a finding. `iec_62443` is defined with no input document; the same no-input test was added to TSA, NERC CIP, NCSC CAF, HITRUST, SEC cyber and NYDFS.
- **SOX.** All three modules read the same document; sending the facts as input used to fail 31 of 31 checks with the facts present. `sox.simplified` no longer reports compliant with no input.
- **CIS Linux (RHEL, Rocky, Ubuntu, Debian, SUSE, Amazon Linux).** A wrong-typed or null fact no longer passes; audit rules (6.2.3.x) must be in both the on-disk and the running rules; the sudo log file check reads the `Defaults logfile` line only; a Level 1 host that loses its profile is scored against all 352 RHEL 9 recommendations (81 failed) instead of passing at Level 1; a pam_faillock argument without a number (`deny` for `deny=5`) fails 5.3.3.1.1.
- **CIS and STIG databases.** SQL Server `to_number(null)` read as 0; PostgreSQL rows without a name, schema or connection type dropped out of 5.5, 4.5 and 6.8 and a failed recommendation counted as passed; Oracle 19c, MySQL 8 and legacy Oracle lost rows without `account_name`; all closed.
- **CIS Windows and Windows STIG.** `"1"` passed where the benchmark requires the REG_DWORD 1; text or null read as "No One" for a user right; STIG ordering comparisons passed on any string (`>=`) and on null (`<=`). The legal-notice STIG rules now require the full banner rather than a fragment.
- **Network and SaaS benchmarks.** 49 SCuBA policies that cleared on the string `"false"`; CIS M365 5.2.2.11 now requires the sign-in frequency control to be on; Palo Alto empty security-profile lists on a collected configuration are a failed recommendation; VyOS no longer passes telnet, HTTP and SNMP checks when `service` is missing; Arista vetoes a control whose fact has the wrong type.
- **Cloud and Kubernetes.** nsa_cisa_k8s and CIS GKE cleared on a string in a yes/no fact; Azure and AWS accepted `"true"` and `"false"`; the Kubernetes gate dropped a finding when a container had no name; the Terraform gate failed to evaluate a change with several shape problems and now reports them; crypto_miner_detection reported a clean host on null or mistyped facts; CIS Azure 5.12, 5.3.3, 8.3.1.3, 8.4.2, 8.5 and 6.1.1.x read placeholders as real values; CIS AWS 2.14 cleared an administrative policy on a null attachment count.
- **Undefined negation.** Fail-open reads where a missing field made `not f(x.y)` undefined and dropped a finding (digital sovereignty, CMMC TLS, SLSA, corporate, FinOps, NERC CIP rows, Terraform port ranges, Dockerfile `FROM`, owner scope, Debian and Ubuntu pam_faillock, MySQL, Oracle legacy) now fail.
- **NIST SP 800-53 text.** The converters' OSCAL pin moves from v1.5.0 to v1.6.0 (usnistgov/oscal-content `f0de6d8d`, catalog sha256 `64ca6b41…`) because v1.5.0 repeated the SA-15(12) statement under SA-15(13); the policy module was written from the corrected text.


### Added — Spain ENS (Real Decreto 311/2022): one result per security measure of the declared category (2026-11-27)
- **`ens.main.compliance_report`** (framework key `ens`, `frameworks/regional/ens/`, next to `bsi_c5` and `cyber_essentials`). The Esquema Nacional de Seguridad has 73 measures in Anexo II (org 4, op 33, mp 36); the table of Anexo II 2.4 marks each as not applicable, applicable, or applicable with reinforcements per system category, so `total_controls` is 52 (BASICA), 68 (MEDIA) or 73 (ALTA). Each measure is an attested result of the self-assessment (BASICA) or audit (MEDIA, ALTA).
- **Input a collector or assessor must send:** `input.ens.category` (`"basica"`, `"media"` or `"alta"`; a missing or other value is a finding and ALTA is assessed), `input.ens.measures` (object: id such as `op.acc.6` to boolean; only `true` passes, `false` fails, a missing, null or non-boolean value is a finding naming the id), `input.ens.reinforcements` (object: id to an object of reinforcement to boolean, e.g. `{"op.acc.6": {"R2": true, "R5": true}}`; each `+ Rn` of the category's cell must be `true`, one alternative of a `[R1 o R2]` group must be `true`; cells are read as printed, not cumulatively), optionally `input.ens.not_applicable` (id to a non-empty reason, refused for a measure the table marks n.a. at the category) and `input.ens.programme` (booleans: `security_policy_approved`, `roles_assigned`, `security_responsible_separate`, `applicability_declaration_signed`, `conformity_published`, plus `self_assessment_documented` and `self_assessment_reviewed` at BASICA or `certification_audit_current` and `audit_report_reviewed` at MEDIA and ALTA, each cited to its article). The report has `control_results`, `group_results`, `family_results`, `programme_results` and `passed_controls + failed_controls + not_applicable_controls == total_controls`.
- **Limits.** Measures the table selects by security dimension are assessed at the category, which can ask for more than the decree when a dimension is lower than the category; the remedy is `not_applicable` with a reason. The conformity certificate's validity period and the certifier's accreditation are in the conformity ITS, not in the decree, and are not modelled. Source and licence: BOE official text, "Basado en datos de la Agencia Estatal Boletín Oficial del Estado"; `scripts/gen_ens_index.py` writes `ens_index.rego` from `scripts/ens_measures.json` (ids, applicability cells, sha256 of the document) and is checked by `make check-generated`.

### Added — OWASP ASVS 5.0.0: one result per requirement of the declared level (2026-11-26)
- **`owasp_asvs.main.compliance_report`** (framework key `owasp_asvs`, `governance/owasp_asvs/`, next to `owasp_top10` and `owasp_llm`). The Application Security Verification Standard 5.0.0 (release tag `v5.0.0_release`, 2025-05-30) has 345 requirements in 17 chapters and 80 sections; every requirement carries the lowest level that includes it (70 at L1, 183 at L2, 92 at L3) and the levels are cumulative, so `total_controls` is 70, 253 or 345 for the declared level. Requirements are verified by testing or review, so each is a verifier's attested result.
- **Input a collector or assessor must send:** `input.owasp_asvs.level` (the JSON number 1, 2 or 3; a missing or other value is a finding and Level 3 is assessed), `input.owasp_asvs.requirements` (object: id such as `V1.2.3` to boolean; only `true` passes, `false` fails, a missing, null or non-boolean value is a finding naming the id) and optionally `input.owasp_asvs.not_applicable` (object: id to a non-empty reason string; counted in `not_applicable_controls`, refused for an id above the declared level, an unknown id, or an id that also has a result). Unknown ids are findings; a result for a real id above the level is ignored and listed in `results_above_level`. The report has `control_results`, `chapter_results` and `passed_controls + failed_controls + not_applicable_controls == total_controls`.
- **Licence treatment.** ASVS is CC BY-SA 4.0 and this library is Apache-2.0, so no requirement text is copied: the module carries ids, chapter and section numbers, levels and its own short chapter labels, with the attribution in `NOTICE`. `scripts/gen_owasp_asvs_index.py` writes `owasp_asvs_index.rego` from `scripts/owasp_asvs_requirements.json` (tag, commit, sha256 of the release JSON, one row per requirement) and is checked by `make check-generated`.

### Added — GovRAMP (formerly StateRAMP): one result per baseline control (2026-11-26)
- **`govramp.main.compliance_report`** (framework key `govramp`, `frameworks/federal/govramp/`). StateRAMP has been GovRAMP since 2025 (the publisher's bylaws read "StateRAMP dba GovRAMP"); there is one key and no alias. The module selects the controls of the declared impact level (`input.impact_level`: low, moderate, high) and verified status (`input.verification_status`: core, ready, authorized, provisionally_authorized) and reports one row per control, with `total_controls`, `passed_controls`, `failed_controls`, `not_applicable_controls` (always 0 until the 800-53 module can state "not applicable") adding up. Each control takes its result from the NIST SP 800-53 module, so no rule body is copied; benchmark results (`input.reports` / `input.findings`) go through the same STIG to 800-53 crosswalk as FedRAMP.
- **The control lists are GovRAMP's, not FedRAMP's.** The publisher's Controls Matrices select 153 (Low, V1.05), 319 (Moderate, V1.06) and 406 (High, V1.1) controls; FedRAMP Rev 5 selects 156 / 323 / 410. GovRAMP leaves out IA-2(12), IA-8(1) and SA-4(10) at every level and CA-8(2) at Moderate and High, and adds nothing. Ready selects 29 / 80 / 90 controls and Core 60 (Moderate only). `scripts/gen_govramp_framework_maps.py` writes the ids from `scripts/govramp_baselines.json` (ids, versions, URLs and sha256 of the source workbooks; no GovRAMP text) into `govramp_index.rego` and the new `govramp_*` maps of `crosswalk/framework_maps/data.json`; `--from-xlsx <dir>` refreshes the list from the workbooks.
- **Attestations a collector must send** (boolean or number; only boolean `true` passes): `verification.pmo_assessment_completed` (Core), `verification.third_party_assessment_completed` (Ready, Authorized, Provisionally Authorized), `verification.sponsoring_body_approved` (Authorized, Provisionally Authorized), `verification.status_valid_days_remaining` (number, negative means expired) and `continuous_monitoring.reports_submitted_on_schedule` (quarterly for Core, monthly otherwise), each cited to the Security Assessment Framework v4.2 or the Continuous Monitoring Guide v2.0 in the module header. An undeclared level assesses High, an undeclared or impossible status (Core outside Moderate) assesses Authorized, each with a finding.
- **Not applied:** GovRAMP's own parameter values. Where the Federal Overlay v1.0 lists a difference from FedRAMP (AU-11, CA-6, CP-9(8), IA-2(6), MP-5, SC-8(1), SC-13, SI-4(10)) the row says so (`federal_overlay_differs_from_fedramp`) and the control is checked with the 800-53 module's parameter.

### Added — NIST SP 800-53: AC-17(9) and SA-10(1) evaluated, 546 of 1,014 ids (2026-11-26)
- **`nist_800_53` and the AC and SA family modules** now evaluate AC-17(9) Disconnect or Disable Access and SA-10(1) Software and Firmware Integrity Verification, the two controls TX-RAMP Level 2 selects that were not among the 544 ids. Both are evidence-based, one finding each, only boolean `true` passes, numbers must be JSON numbers; neither is in an SP 800-53B or FedRAMP baseline (checked against the pinned OSCAL catalog v1.6.0, sha256 `64ca6b41...`; titles and the single organization-defined parameter, AC-17(9)'s time period, read from it). The stated evaluated-id count moves 544 to 546 (246 enhancements).
- **New facts a collector must send** (until it does both ids report `evidence_missing`, so an input that passed all 544 has 544 of 546 passing and `compliant: false`): `ac_controls.remote_access.disconnect.capability_provided` (boolean), `.measured_minutes` (number, minutes a test took to disconnect or disable remote access), `.odp.time_period_minutes` (number greater than 0; measured may not exceed it); `sa_controls.developer_cm.integrity_verification.required` (boolean), `.enabled` (boolean), `.components_unverified` (whole number, 0 passes).

### Added — TX-RAMP (Texas Risk and Authorization Management Program): one result per baseline control (2026-11-26)
- **`txramp.main.compliance_report`** (framework key `txramp`, `frameworks/federal/txramp/`). The module selects the controls of the declared certification level (`input.certification_level`: `level_1`, `level_2`) and reports one row per control, with `total_controls` (117 at Level 1, 223 at Level 2, the counts of Program Manual 4.0 Appendix A), `passed_controls`, `failed_controls`, `not_applicable_controls` (always 0) adding up. Each control takes its result from the NIST SP 800-53 module, so no rule body is copied; benchmark results go through the same STIG to 800-53 crosswalk as FedRAMP. A missing, unknown or `provisional` level is a finding and the Level 2 baseline is assessed; Provisional has no control list and is never compliant.
- **The control lists are TX-RAMP's own** (TX-RAMP Control Baselines 2.0, DIR, last updated 2022-11-14), not FedRAMP's. `scripts/gen_txramp_framework_maps.py` writes the ids from `scripts/txramp_baselines.json` (ids, URLs, sha256 and the published counts; no TX-RAMP text or parameter values) into `txramp_index.rego` and the `txramp_level_1` / `txramp_level_2` maps of `crosswalk/framework_maps/data.json`; `--from-xlsx <dir>` refreshes the list and refuses a workbook that does not reproduce the published counts per family.
- **Every control has a check:** all 117 and 223 controls are among the 546 ids the NIST SP 800-53 module evaluates (AC-17(9) and SA-10(1) were added for this). A control the 800-53 module has no row for would be reported `not_evaluated`, counted failed and listed in `not_evaluated_control_ids`.
- **Equivalence** (Program Manual 9.2): `input.equivalence` with `program` (fedramp, govramp), `status`, `impact_level` (FedRAMP), and the booleans `status_current` and `reciprocal_certification_granted`. FedRAMP Authorized earns Level 1 (Low) or Level 2 (Moderate, High); GovRAMP Core, Ready, Provisionally Authorized and Authorized earn Level 2; In Process, Ready (FedRAMP), Snapshot and Low-impact SaaS earn none. An accepted equivalence reports `certification_basis: "equivalence"`, every row `basis: "equivalence"` with the 800-53 verdict kept in `evidence_status`, and does not ask for control facts; a benchmark gap still fails its row. A claim that is not accepted lists each reason and the assessment applies in full.
- **Attestations a collector must send** (boolean or number; only boolean `true` passes): `certification.acknowledgment_inventory_approved`, `continuous_monitoring.breach_notices_within_48_hours`, `continuous_monitoring.significant_changes_reported_within_30_days` (both bases); on the assessment path also `certification.assessment_questionnaire_approved`, `certification.security_plan_workbook_submitted`, `certification.poam_current`, `certification.valid_days_remaining` (number, negative is expired) and `continuous_monitoring.vulnerability_reports_on_schedule` (quarterly Level 2, annual Level 1). TX-RAMP's own parameter values are not applied.

### Added — bad-input harness, undefined-negation check, crosswalk maps, NIST 800-53 Release 5.2.0, locked acceptance tests (2026-11-24)
- **Bad-input harness** (`make check-bad-input`, part of `make check-coverage`). `scripts/input_refs.py` reads each module's sources through OPA's parser and collects every input path; the harness sends one document with every path set to `"false"`, `"true"`, `"no"` or null, tries boolean fixture leaves as the opposite string, `"no"`, null and removed, and runs several all-pass fixtures per entrypoint. A report that passes fails the check, and so does one with fewer findings than the same document with boolean `false` (kind `fewer-findings`). It covers the 69 entrypoints that have no all-pass fixture. `scripts/bad_input_accepted.txt` holds 291 lines covering 361 accepted cases, one line each with a reason that cites a rule id, a standard's procedure or a collector contract; `--lint-accepted` rejects a line without one and a line whose case no longer fails. The unit tests of the check scripts run first.
- **Undefined-negation check** (`scripts/check_undefined_negation.py --check`, in `make check-coverage`). It parses every policy with `opa parse` and reports where a missing field makes a negated call, `not x.y in S`, a comparison or `object.get` with a passing default undefined inside a violation rule, so a finding silently disappears. It is gated for `enforcement/`, `frameworks/`, `governance/` and `threat_detection/` against a baseline in `scripts/undefined_negation_baseline/` where every entry has a reason. `benchmarks/` is not gated yet: a seeded sample of 40 detector hits found 14 real holes and 25 false positives (a false-positive rate of about 62%), so its 505 current hits need a reviewed baseline (about 366 entries were drafted) before it can gate.
- **Crosswalk maps.** `crosswalk/framework_maps/data.json` carries NIST CSF 2.0 (106 subcategories, 736 pairs, NIST OLIR reference 186), SP 800-171 Rev 3 (97 ids, 157 pairs, NIST CPRT export) and ISO/IEC 27001:2022 (121 ids, 643 pairs, OLIR reference 155, inverted, identifiers only) onto SP 800-53 Rev 5, generated by `scripts/gen_nist_framework_maps.py` from NIST files verified against a pinned sha256; `make check-generated` fails on a hand edit. The file also carries the 800-53 Rev 5.2.0 catalog ids and every mapped id is checked against them. `crosswalk.framework_overlay` gains `inherited_by` and `map_info`. The CIS Controls v8.1 map is not shipped (the CIS workbook is CC BY-NC-ND 4.0; the generator builds it locally from a workbook you download) and PCI DSS v4 is not shipped (no source whose licence allows it); both stay pending and empty. The CSF 2.0 and SP 800-171 modules do not read the maps yet.
- **NIST SP 800-53 Rev 5 Release 5.2.0** (27 August 2025): 544 of 1,014 active ids evaluated; SA-15(13) Logging Syntax and SI-2(7) Root Cause Analysis added (evidence-based and fail-closed), SA-24 already present. The catalog was diffed 5.1.1 to 5.2.0: three new ids, none withdrawn, no title or baseline change, no FedRAMP Rev 5 change.
- **Locked acceptance tests**: `tests/test_acceptance_r3.rego` in 32 trees: the Linux and Windows STIGs and Oracle STIGs, the CIS Linux, Docker and SUSE benchmarks (report arithmetic, profile selection), and the frameworks HIPAA, FedRAMP, CMMC, CCPA, GLBA, SEC cyber, NYDFS, HITRUST, CSA CCM, NCSC CAF, NERC CIP, IEC 62443 and TSA (count arithmetic and fact removal). 581 tests (160 requirements; the long sweeps are split into slices); `opa test . -r acceptance_r3` must stay at 581 of 581 and a locked file is not edited to make a change pass.
- `make check-standards` compares `STANDARDS_UPDATE_REGISTRY.md` with `standards.yaml` (`registry_rows`) and checks the counts stated in `docs/FRAMEWORKS.md`; `make check-no-library-tests` rejects a `test_*` rule in a policy file. New registry row: TSA Pipeline Security Directives.

### Known limits (2026-11-24)
- ISO/IEC 27701 stays on the 2019 edition.
- The published GHCR bundle omits `crosswalk/` until a separate workflow change lands (tracked as its own pull request).
- `enforcement/git` (the repository's own change-governance gates) is exempt from the metadata check, with the reason recorded in `scripts/check_metadata.py`.
- Several CIS generators were edited by hand in step with their generated output and not re-run, because the licensed workbooks are not in the repository: `gen_aws.py` (closed vocabularies, `aws_lib.rego.tmpl`), the Windows selector template (`windows_lib_selector.rego.tmpl`, `gen_windows_10.py`), `gen_rhel_9.py` and its Rocky and RHEL 8 users (null percentage), `gen_suse_16.py`, `gen_ubuntu_26_04.py`, `gen_amazon_linux_2023.py`, `gen_docker.py`, the Debian and Ubuntu 22.04 and 24.04 trees (generated Rego patched from the SUSE pattern), STIG RHEL 10 and Oracle Linux 8 sshd numbers, and `gen_openshift_stig.py`. The 123 `is_number(x)` lines added before comparisons in the CIS Linux and Docker mains and the STIG RHEL 9, RHEL 10 and Oracle Linux account, ssh and configuration rules (so that `make check-coverage` sees the guard) are in the generated output only. A plain regeneration will revert these edits; diff it against the tree before committing it.
- Trees read for the missing-field idiom but not proven (the detector's hits there are baselined by reading, not by a test): AKS Automatic, GKE, Kubernetes, OpenShift, GCP, VMware ESXi 8 and 9, Cisco IOS XE 17, Fortinet, Arista, pfSense, OPNsense, VyOS, Juniper, Android and iOS, Intune Defender, MCP server, SAP ABAP, Windows 10, 11 and Server 2016 to 2025 modular, Apache, nginx, SQL Server 2022 and 2025, `cis/os` legacy, RHEL 10. Sibling `x.y == "v"` selectors inside comprehensions are outside the detector, and Oracle 19c still has row comprehensions that select with `p.user == "root"`.
- Accepted cases whose reason rests on a document that was not read (UNVERIFIED): CIS AKS 5.3.1 (`securityProfile.azureKeyVaultKms.enabled` and service-managed `infrastructureEncryption` as an alternative to KMS, 4 lines); CIS AWS 7.4.2 (`embedding` and `image` data delivery needed only for modalities in use, 4 lines); AS9100D 7.1.5.2, 9.3.1, 9.3.3 (`outputs_recorded`, `measuring_equipment[].traceable`, 4 lines) and the identifier and free-text presence tests of 8.5.2, 8.7.2 and 10.2.2 (3 lines); SAP ABAP baseline template v2.6 conditions (3 lines); ISO 42001 `organization_role` as free text (3 lines, the value gates nothing).
- CIS RHEL 10 declares 312 controls and its directory holds 25 checks (recorded in `scripts/coverage_stamp.py` as a known gap).
- STIG RHEL 10 and Oracle Linux 8 sshd line lists, exact-match sysctl and chrony text facts stay text; they are candidates for a follow-up. STIG Oracle 19c day limits (`PASSWORD_LIFE_TIME`, `PASSWORD_GRACE_TIME` and the like) still accept a fraction.

### Fixed — weekly audit 2026-11-23: counts, missing-evidence gates, citations and standard versions
Breaking for collectors of the frameworks below: facts must be JSON booleans, and several report totals change.
- **DORA**: `total_controls` and `failed_controls` are sums of the parts evaluated (300–320 for Title II, 172
  for Title III; was a fixed 399 with `failed_controls` clamped). Level-1 checks need boolean `true`. Citations
  corrected against Regulation (EU) 2022/2554 (Art. 9(4)(f), Art. 24(5)/(6), Art. 11(6)) and Delegated
  Regulation (EU) 2025/301 for the reporting time limits.
- **GDPR**: the Art. 9, Art. 37 and Chapter V gates, and six more conditional gates, exempt only on boolean
  `false`. Absent, null or wrong-typed is listed under `evidence_missing`. `failed_controls` is counted.
- **21 CFR Part 11**: 50 declared and 50 implemented (was 43 declared, 42 found). IQ/OQ/PQ is a non-scoring
  advisory; §11.200(a) and §11.300(c)–(e) citations corrected; four paragraphs gained a check; the string
  `"no"` no longer passes; five typed `in_use` scope declarations.
- **FISMA / RMF**: an empty POA&M, tailoring list, compensating-control list, network-connection list or
  external-dependency list passes only with an explicit typed "there are none" fact (SP 800-53 Rev 5 CA-5,
  PL-2, PL-11, RA-5).
- **NERC CIP**: CIP-003-9, CIP-004-7 and CIP-012-2 with their new parts; CIP-015-1 dates corrected (US
  effective 2028-10-01); requirement and part labels corrected in eleven modules; log review is Part 4.4 at 15
  calendar days; a future date is a finding and a missing date is evidence missing. `nerc_cip.main` now checks
  CIP-003-9 Attachment 1 Section 6 and CIP-012-2 Parts 1.2/1.3.
- **NIS2**: Art. 21(2)(j) is MFA or continuous authentication plus secured communications, with an explicit
  "not appropriate" statement; training cites Art. 20(2); log retention is a defined period (library
  criterion). 37 controls (was 35).
- **SOX**: one check list feeds score, findings, verdict and counts; Section 409 gates on the Form 8-K
  four-business-day deadline and automation is an advisory; four stray `.rego.fix*` files removed.
- **Docs and tooling**: `docs/FRAMEWORKS.md` is checked against `standards.yaml` and the coverage labels;
  NIST 800-53 header says 542; the coverage stamp requires equality for `full` and labels a count above the
  declared total `over`; the site catalog has a section for every tree (sums to the headline); the bundle
  manifest declares the `crosswalk` root.

### Fixed — FedRAMP Rev 5: three malformed inputs no longer pass (2026-11-22)
- `input.cryptography: null` (and any section sent as null or a non-object: `authorization`,
  `continuous_monitoring`, `data_residency`, `cloud_service`) reads as an empty section, so each check on it
  reports missing evidence. Before, `object.get` on the null section was undefined and the whole section
  raised nothing.
- `authorization.fedramp_authorized` and `authorization.in_process` must be the booleans true or false. The
  string `"true"` was truthy and passed CA-6; it is now `evidence invalid`.
- `personnel[].admin_access` must be a boolean. The string `"true"` skipped the PS-3 screening checks for
  that person; a missing or non-boolean value is now `evidence invalid`.
- Three entries leave `scripts/bad_input_known_failures.txt`. Collectors that send these fields as strings
  will see new findings: send booleans.

### Added — FedRAMP Rev 5 takes technical verdicts from benchmark results through the crosswalk (2026-11-22)
- `crosswalk/framework_maps/data.json` gains `fedramp_rev5_low`, `fedramp_rev5_moderate`, `fedramp_rev5_high`
  and `fedramp_rev5_li_saas`: identity maps (FedRAMP control id to the same NIST SP 800-53 Rev 5 id) for the
  156 / 323 / 410 / 156 controls and enhancements each baseline selects, status `authoritative`. Generated by
  `scripts/gen_fedramp_framework_maps.py` from the FedRAMP OSCAL baseline profiles this repository already pins
  (`converters/exports/oscal/dist/profiles`); each map cites the source URL, commit and sha256.
  `make check-generated` fails when they are stale. `crosswalk.framework_overlay` now reports these four
  baselines beside the three 800-53B ones.
- `fedramp.main.compliance_report` and `fedramp.fedramp_compliance_report` read benchmark results from the
  same input, in the two shapes `crosswalk.correlation` accepts and no other (`input.reports`,
  `input.findings`), for the baseline at the declared impact level (High until one is declared). The
  combination rule is the NIST SP 800-53 module's: a mapped Open rule fails the baseline control whatever the
  module's own check, declared evidence or attestation says; satisfied, not reviewed and not applicable are
  recorded and change nothing; benchmark results never turn a control into a pass. A verdict on a control the
  baseline does not select is listed (`controls_not_in_baseline`, `gap_not_in_baseline`) and is not a finding.
- Fail closed: a report with `facts_supplied: false` counts every rule as Open and adds a finding; results
  that cannot be read, results with no rule id the crosswalk knows, and results supplied when the crosswalk
  packages, the STIG map or the baseline map are not loaded are `FAIL-CLOSED` findings.
- With benchmark results the reports gain `benchmark_evidence`, `control_results` (one row per baseline
  control and per check of the module: `{id, status, checked, findings, benchmark}`, status pass / fail /
  not_evaluated) and `control_result_counts`; `failed_control_ids` also names the baseline controls a
  benchmark gap fails. `total_controls`, `failed_controls`, `area_summary` and `compliance_score` keep their
  meaning (the module's own checks and areas). With neither key in the input both reports are byte-identical
  to the previous release.
- Measured reach of the RHEL 9 STIG V2R10 module (445 rules, 47 base controls of 800-53): 27 of the 135 base
  controls of FedRAMP Low and LI-SaaS, 41 of 181 of Moderate, 45 of 191 of High. No enhancement is reached.
- Tests: 15 for the combination rule (`frameworks/federal/fedramp/tests/test_fedramp_benchmark.rego`, crosswalk
  supplied with `with`) and 8 on the shipped data from the RHEL 9 STIG module's report
  (`tests/crosswalk_fedramp`, repository root). No scoring, weighting or ranking was added.

### Fixed — crosswalk data lands at `data.crosswalk.*` in the wasm bundles (2026-11-22)
- `converters/packaging/wasm/build.py` passed each top-level directory to `opa build` as a bare path, so
  `crosswalk/stig_800_53/data.json` was in the opa-compliance bundle at `data.stig_800_53` and the modules,
  which read `data.crosswalk.stig_800_53`, saw no map there (`spine_loaded` false, so benchmark results could
  only end in the `FAIL-CLOSED` finding). Directories are now passed as `<dir>:<path>`, so every data file is at its
  path from the repository root (`data.crosswalk.stig_800_53`, `data.crosswalk.framework_maps`,
  `data.crosswalk.attack_800_53`).
- Every wasm build checks its own `data.json` and fails when a data file is not at that path.
  `build.py --check-data-paths` runs the check on a plain bundle without the wasm compile, and
  `make check-converters` runs it.
- Sample and fixture JSON in the policy trees, which opa also loads as data, moves with it from `data.<path
  below the top-level directory>` to `data.<top-level directory>.<path>`; no module reads it.
- Not changed: the bundle published to GHCR excludes `crosswalk/` and every `*.json`
  (`.github/workflows/publish-ghcr.yml`), so it carries neither the crosswalk packages nor their data.

### Added — generated JSON Schemas for framework input facts, with a validator (2026-11-22)
- `schemas/input/<framework key>/schema.json`: one JSON Schema (draft 2020-12) per `data.<key>.main.compliance_report`
  entrypoint for the facts the module reads, with `schemas/index.json` listing every key, its derivation and its
  sources. Generated by `scripts/gen_input_schemas.py` (`make schemas`); nothing is written by hand.
- Each schema records its derivation in `x-derivation`: `table` (the four Linux STIG rule tables, through the
  collector contract's extraction: types, the rules that read each path, and `required` from each rule's evidence
  list), `manifest` (the Windows CIS `collector_manifest.json` files), `static-scan+fixture` (input references in
  the module sources plus the shape of its all-pass test fixture) and `paths-only` (the scan alone, no types).
  Only the `table` schemas state required paths.
- `scripts/validate_input.py <framework key> <input.json>` (Python standard library only) reports missing required
  paths, type mismatches and misnamed keys (a key the module does not read that is close to one it does read and
  that is absent), with exit status 1. It checks a document; it collects nothing.
- `make check-generated` now runs `gen_input_schemas.py --check`: a stale schema fails, and so does a self-test
  (each key's all-pass fixture validates; a re-spelled key and a wrong-typed value are flagged).
- Docs: `docs/INPUT_SCHEMAS.md`. No policy, entrypoint or report changes.

### Added — SOC 2: checks for the 12 optional criteria that had none (2026-11-22)
- `soc2.criteria` now covers every one of the 61 criteria: all 28 criteria of the optional categories are
  evaluated for the categories in scope (was 16). `coverage.optional_criteria_not_mapped` is now empty.
- From evidence (5): PI1.4 (`data_processing.transmission.delivery_confirmation`,
  `data_processing.transactions.reconciliation.enabled`, `...reconciliation.frequency_hours` <=
  `input.soc2.commitments.reconciliation_interval_hours`), PI1.5 (`data_processing.integrity_checks.checksums.enabled`,
  `databases.integrity_constraints.enforced`, `databases.transactions.rollback_capability`), P4.3
  (`privacy.retention.automated_deletion`, `data_disposal.verification.completion_verified`), P6.2
  (`privacy.third_party_sharing.disclosure_logging.enabled`, a new path) and P6.7
  (`privacy.gdpr.records_of_processing`, `privacy.data_subject_requests.request_logging`,
  `privacy.data_subject_requests.response_timeline` <= `input.soc2.commitments.data_subject_response_days`).
- By signed attestation at `input.soc2.attestations[id]` (7): PI1.1, P1.1, P2.1, P6.3, P6.4, P6.5, P8.1.
- Titles are short paraphrases written for this library; no AICPA text. Numbers are compared only with the
  entity's own commitments.
- Behaviour change: with processing integrity or privacy in scope, `total_controls` rises by up to 12 (61
  with all four optional categories). An input that was compliant before also needs the five new evidence
  sets, the two new commitments and the seven new attestations; missing evidence is `evidence_missing`.
- Tests: pass, fail and evidence-missing for each new criterion, from the all-pass fixture, plus commitment,
  type, unsigned-attestation and scope tests.

### Changed — SOC 2 and ISO 27701 per-control status values match NIST SP 800-53 and TISAX (breaking) (2026-11-22)
- **Breaking change to the status values** in `control_results` of `soc2.main` (and `soc2.criteria`) and
  `iso27701.main`. Both now use the vocabulary of `nist_800_53.main` and `tisax.main`: `pass`, `fail`,
  `evidence_missing`, `not_attested`. The status `not_assessed` is gone from both, and so is the per-row
  `reason` field: every value it carried is now the status itself, or (`reason: pass` / `fail` in SOC 2) was
  the status already.

  | module | old status / reason | new status |
  |---|---|---|
  | SOC 2 | `not_assessed` / `evidence_missing` | `evidence_missing` |
  | SOC 2 | `not_assessed` / `attestation_missing` (no attestation) | `evidence_missing` |
  | SOC 2 | `fail` / `fail` (attestation present, not signed) | `not_attested` |
  | SOC 2 | `fail` / `fail` (attestation says `attested: false`) | `fail` (unchanged) |
  | ISO 27701 | `not_assessed` / `evidence_missing` | `evidence_missing` |
  | ISO 27701 | `not_assessed` / `not_attested` | `not_attested` |

- `control_result_counts` keys are now `pass`, `fail`, `evidence_missing`, `not_attested` in both modules
  (was `pass`, `fail`, `not_assessed`). Finding text changes with them (`evidence missing - ...`,
  `not attested - ...`; no more `not assessed`).
- Precedence in SOC 2 is that of NIST: fail > not_attested > evidence_missing > pass. Missing evidence and an
  unsigned attestation never pass; `total_controls`, `failed_controls` and `compliant` are unchanged.
- Out of scope is not a status in any of the four: rows outside the scope are left out and the scope is shown
  in `categories_in_scope` (SOC 2), `group_results` (ISO 27701), `part_results` (TISAX) or `baseline_results`
  (NIST). TISAX's top-level `not_assessed` list (superseded 3.1.2) and NIST's `withdrawn_not_assessed` are
  catalogue notes, not statuses, and are unchanged.
- One difference is kept on purpose: in SOC 2 and ISO 27701 an attestation that says `attested: false` is a
  `fail` (an explicit refusal), where TISAX and NIST report it as `not_attested`.

### Added — SOC 2: all 33 common criteria with per-criterion results (2026-11-22)
- `frameworks/management/soc2` now evaluates every common criterion of the 2017 Trust Services Criteria
  (points of focus revised 2022), CC1.1 to CC9.2 (was 12 of 33). New module `soc2.criteria`
  (`criteria/soc2_criteria.rego`) lists each criterion with a short paraphrased title (no AICPA text), its
  basis, the input paths it reads and the test each must meet.
- 10 criteria are decided from evidence (CC6.1, CC6.2, CC6.3, CC6.5, CC6.6, CC6.7, CC6.8, CC7.1, CC7.2,
  CC8.1) and 23 by a signed attestation at `input.soc2.attestations["<id>"]` = `{attested: true, by, date}`.
  CC1.2, CC1.4, CC3.2, CC7.4, CC9.1 and CC9.2 still need the records they read before as well, so an
  attestation never passes a criterion whose record says otherwise. The 16 mapped optional-category criteria
  move onto the same fact tests.
- `compliance_report` gains `control_results` (one row per criterion in scope: status pass / fail /
  not_assessed, reason pass / fail / evidence_missing / attestation_missing, basis, evidence paths, findings),
  `control_result_counts`, `basis_counts` and `coverage`. Missing evidence or a missing attestation is
  `not_assessed` and never passes; a supplied fact that fails outranks a missing one.
- Behaviour change: `total_controls` rises from 12 to 33 (plus the optional criteria in scope),
  `failed_criteria` lists every criterion that did not pass, and `violations` carry one message per unmet part
  (`SOC 2 <id>: <title> - ...`). Inputs that were compliant before now also need the attestations and the
  new CC6.5, CC6.7, CC6.8 and CC7.1 facts (`data_disposal`, `encryption.in_transit`, `dlp.monitoring`,
  `security.edr`, `security.vulnerability_management`). `soc2.main`, `soc2.soc2_assessment`, the submodules
  and every existing input path are unchanged; `compliance_report.criteria` keeps the earlier mapped checks
  and decides nothing.
- Tests: pass, fail and evidence-missing for each of the 49 criteria, plus record-versus-attestation,
  unsigned attestation, unknown key and type tests.
- Not mapped (no check): PI1.1, PI1.4, PI1.5, P1.1, P2.1, P4.3, P6.2-P6.5, P6.7, P8.1.

### Changed — ISO/IEC 27701:2019: one result for each of 108 controls (breaking ids) (2026-11-22)
- `frameworks/privacy/iso27701` now evaluates 108 controls of the 2019 edition: clause 5 (23 requirements
  extending ISO/IEC 27001), clause 6 (36 subclauses extending ISO/IEC 27002), Annex A controllers (31) and
  Annex B processors (18). 8 are decided from system facts (`input.iso27701.evidence`), 100 by signed
  attestation (`input.iso27701.attestations[id]`). Statuses are pass, fail and not_assessed; missing or
  mistyped evidence is never a pass. Annex A / B drop out only on `scope.pii_controller` /
  `scope.pii_processor` set to the boolean false.
- The control list was compiled from public secondary sources (publisher preview table of contents, two NQA
  analyses, the NIST Privacy Framework crosswalk by Microsoft) and has not been checked against the purchased
  standard; sources, inclusion rule and the five unconfirmed clause 6 ids (6.3.2.2, 6.12.1.1, 6.14.2.1,
  6.15.2.2, 6.15.2.3) are in the module header and in the report (`unconfirmed_ids`, `id_source`). It should be
  verified against the purchased standard when one is bought. The old declared total of 134 had no source.
- Per-control results: `control_results`, `control_result_counts`, `group_results`, `failed_control_ids`.
  `iso27701.main`, `compliance_report` and `overall_compliant` are unchanged in name; the four area packages
  (`pims_requirements`, `pii_controller`, `pii_processor`, `data_subject_rights`) are now views over the same
  results.
- Input paths: the old boolean fields are still read, mapped by meaning to the control each one evidences
  (`legacy_inputs`); a control passes on them only when every mapped field is true, and any false one fails
  it. Not read any more: `pii_processor.privacy_by_design.controls_throughout_lifecycle` (no 2019 control) and
  `pii_controller.privacy_by_design.transmission_controls` (7.4.9 is now decided from evidence).
- Breaking for anyone parsing violation prefixes: the old ids were misnumbered against the 2019 edition. Old
  prefix -> new id: 5.2 -> 5.2.1; 5.3 -> 5.2.2; 5.4 -> 5.2.3; 5.5 -> 5.3.1 / 5.5.1; 5.6 -> 5.3.2; 6.1 ->
  5.4.1.2 / 5.4.1.3 / 7.2.5; 6.2 -> 5.4.2; 6.3 -> 5.6.1; 7.2.5 -> 7.3.3; 7.3.2 -> 7.3.3; 7.3.3 -> 7.3.4;
  7.3.4 / 7.3.5 -> 7.3.6; 7.3.6 -> 7.3.8; 7.3.7 -> 7.3.9; 7.3.8 -> 7.3.10; 7.4.8 -> 7.4.9; 7.5.3 -> 7.5.4;
  8.2.3 -> 8.5.7; 8.2.4 -> 8.2.3; 8.3.2 -> 8.2.6; 8.4.1 -> retired; 8.4.2 -> 8.4.1; 8.4.3 -> 8.4.2;
  8.5.1 -> 8.5.5; 8.5.2 -> 8.5.4; 8.5.3 -> 8.5.6; 8.5.4 -> 8.5.1; "Annex B / GDPR Art. 15-22" -> 7.3.5,
  7.3.6, 7.3.7, 7.3.8, 7.3.9, 7.3.10. Unchanged: 7.2.1-7.2.4, 7.2.6, 7.2.7, 7.3.1, 7.4.1-7.4.7, 7.5.1, 7.5.2,
  8.2.1, 8.2.2, 8.3.1.
- 324 per-control tests (pass, fail and evidence-missing for each control) plus contract, scope, attestation
  and legacy-input tests. `coverage_stamp.py` known gap for iso27701 removed; label stays experimental.

### Added — NIST SP 800-53 takes technical verdicts from benchmark results through the crosswalk (2026-11-22)
- `nist.sp800_53.main` / `nist_800_53` now read benchmark results from the same input, in the two shapes
  `crosswalk.correlation` already accepts (`input.reports`: STIG compliance reports; `input.findings`: a flat
  `stig_id` + `status` list). For each 800-53 control the DISA map reaches, the row in `control_results` gains
  `benchmark: {status, rules, open_rules, not_reviewed_rules}` and the report gains a `benchmark_evidence` block.
- Combination rule: a benchmark gap fails the control, whatever its declared evidence or attestation says (the
  finding names the Open rules; `family_summary` counts it). A satisfied verdict is recorded and changes no
  status, so benchmark results never turn a control into a pass. Controls no rule maps to, and every enhancement
  (the map is at base-control granularity), are `not_evaluated`.
- Fail closed: a report with `facts_supplied: false` counts its rules as Open; rule ids the map does not know
  are listed under `unmapped_rules` and speak to no control; unreadable benchmark results, results with no known
  rule id, and results supplied while the crosswalk is not loaded each add a `FAIL-CLOSED` finding.
- No change without benchmark results: with neither key in the input the report is identical to before.
- New in `crosswalk`: `correlation.control_evidence`, `evidence_supplied`, `spine_loaded`,
  `reports_without_facts`, and `framework_overlay.control_evidence[<map key>][<control id>]` for the frameworks
  that will follow through `framework_maps`. No mapping was added; nothing is scored or ranked.
- Fixed: `framework_overlay.coverage` listed a framework control once per mapped 800-53 control, so
  `controls_satisfied` over-counted any control mapped to more than one (the shipped maps are one to one, so no
  published number changes).
- The RHEL 9 STIG module's 445 rules reach 47 base controls in 7 families (SC 11, AC 10, AU 9, IA 6, CM 5, SI 4,
  MA 2). The RHEL 9 slice of `crosswalk/stig_800_53/data.json` was regenerated from the V2R10 XCCDF, so all 445
  rule ids are in the map (three V2R10 ids were missing and three retired ids remained).
- Loading: to use benchmark results, `crosswalk/correlation.rego` and the map at `data.crosswalk.stig_800_53`
  must be in the same OPA as the 800-53 module. See `crosswalk/README.md` and `examples/nist_800_53/README.md`.

### Added — DISA STIG RHEL 9 V2R10: all 445 rules (2026-11-22)
- `benchmarks/stig/rhel_9` now implements every rule of the V2R10 STIG (was 104 of 445). The 341 new rules are
  reviewed table entries written against DISA's full check text (`tools/stig_generators/rhel9_rules_part1.py`
  to `rhel9_rules_part5.py`), each with pass, fail and evidence-missing tests. 366 rules are decided from
  facts, 77 from facts plus an attestation the check text asks for, 2 are attestation only.
- Input contract: the module now reads 484 fact paths and 98 attestation keys (was 133 and 24), all listed in
  `benchmarks/stig/LINUX_COLLECTOR_CONTRACT.md`. A rule whose facts are not supplied reports `evidence missing`
  (Open), so an older collector sees more Open findings, never a false pass. `total_controls` for `stig.rhel_9`
  and `stig_rhel9` rises to 445.
- The coverage label stays `partial`: the new rules are unit-tested and have not run on a real host.
- Oracle Linux 9, Oracle Linux 8 and RHEL 10 STIG modules regenerated (shared mount and audit-rule test
  fixtures grew); their rule sets are unchanged (114, 95 and 100 rules).
- `stig.rhel_9` score: `compliance_percentage` is 100 only when every control passed. With 445 controls one Open
  finding is 99.78 %, which rounded to 100 beside `compliant == false`; it now reports 99.
- `test_gate_transparent_when_facts_supplied` no longer requires a non-zero percentage from one supplied fact
  (1 of 445 rounds to 0); it requires a passed control and fewer failures than controls.

### Changed — CISA SCuBA M365 follows ScubaGear v2.0.0: Defender baseline replaced by Security Suite, Defender kept as a deprecated shim (2026-11-21, issue #341)

- `benchmarks/scuba/m365` now implements every active policy of the ScubaGear v2.0.0 baselines (2026-10-22): 109
  policies, 59 SHALL / 50 SHOULD, id and criticality checked one by one against `baselines/*.md`. The 85 Entra ID,
  EXO, Power BI, Power Platform, SharePoint and Teams ids were unchanged.
- v2.0.0 removed the Defender baseline. New module `scuba_m365.securitysuite` (`securitysuite_validation.rego`, 24
  MS.SECURITYSUITE policies in 8 groups: malware, impersonation, DLP, alerts, audit logging, inbound anti-spam,
  link protection, IP allow lists), input `scuba.securitysuite.*`. Where the rework is one to one the field names
  are kept (impersonation, `safe_attachments`, DLP, `alerts.routed_to_monitored_target`,
  `audit.unified_logging_enabled`); new facts: `malware.*`, `impersonation.user_warnings`, `alerts.enabled` (list
  of alert names; 4.1 names the seven it requires and reports the missing ones), `audit.searchable_retention_days`
  (>= 90) and `audit.retrievable_retention_days` (>= 365) for 5.2, `antispam.*`, `links.*`, `allow_lists.*`.
  MS.DEFENDER.4.5 and 6.2 have no successor.
- The orchestrator `scuba_m365.main` totals 109 and counts the Security Suite baseline only (its product summary
  carries `MS.SECURITYSUITE`, never `MS.DEFENDER`).
- **Not breaking in this release — deprecation shim.** `scuba_m365.defender` stays as a deprecated compatibility
  layer: `/v1/data/scuba_m365/defender/compliance_report` and input `scuba.defender.*` keep working with the same
  19 MS.DEFENDER ids, and the report gains `deprecated`, `successor` and `successor_ids`. The 11 policies with a
  one-to-one successor (2.1-2.3, 3.1, 4.1-4.4, 4.6, 5.2, 6.1) are evaluated by the Security Suite rule on the
  translated fact; the other 8 (1.1-1.5, 4.5, 5.1, 6.3) keep their original rule. When input arrives only as
  `scuba.defender.*`, `scuba_m365.main` evaluates the Security Suite baseline from the one-to-one facts (the 13
  policies with no legacy fact fail closed) and reports `securitysuite_input_path` and an `input_note`;
  `scuba.securitysuite.*` always wins when present. **The shim and the `scuba.defender.*` input path are removed in
  the next minor release** — move collectors to `scuba.securitysuite.*`.
- `standards.yaml` pins ScubaGear v2.0.0 (was unknown).
- `benchmarks/scuba/m365/aad_validation.rego`: the 30 checks written `not input.scuba.aad.<fact>` now require the
  boolean `true` (`not ... == true`), so a string such as `"true"` no longer passes (found by `make check-bad-input`
  once the Security Suite fixture let `scuba_m365.main` reach a pass).

### Changed — SAP ABAP baseline re-pinned to frun-csa-policies-best-practices cb687307 (2026-11-21, issue #341)

- `benchmarks/sap/abap` re-imported at `cb687307` (2026-11-12, upstream HEAD). The five commits since `888f3c53`
  carry the November Patch Day only (`NotesPolicies/` ABAP and HANA security notes, FRUN 3.0 FP01 `NO_PD`
  containers); `BaselinePolicies/SOS/v2.6/ABAP_ALL` is unchanged, so `scripts/import_sap_baseline.py` produces the
  same 355 registry rows and 127 translated checks, and only the source-commit stamp moves.

### Changed — TISAX rebuilt on VDA ISA2027.1 (2026-11-22) — BREAKING: control ids and input contract

- `frameworks/management/tisax` (package `tisax.main`, entrypoint unchanged) now evaluates every active control
  number of VDA ISA2027.1 (English workbook 2026-09-30; applies to TISAX assessments ordered from 2027-01-01):
  Information Security 45 (chapters 1–7), Prototype Protection 20 (8.1.1–8.1.13, 8.2.1–8.2.7), Data Protection 12
  (9.1.1–9.8.1) = 77. 3.1.2 is superseded in the catalogue and is listed under `not_assessed`.
- 13 Information Security controls (1.3.4, 3.1.4, 4.1.2, 4.1.3, 4.2.1, 5.1.1, 5.1.2, 5.2.3, 5.2.4, 5.2.5, 5.2.6,
  5.2.7, 5.2.9) are evaluated from system facts at `input.tisax.evidence.*` (facts and limits in `evidence_spec`;
  the limits are library defaults). The other 64 are organisational and pass only on a signed attestation
  `input.tisax.attestations["<id>"] = {attested: true, by, date}`, with an optional `maturity_level` that must be at
  least 3. Absent evidence or attestation is `evidence_missing`, never a pass.
- Prototype Protection and Data Protection are evaluated unless `input.tisax.scope.<part>` is the boolean false
  (replaces the old `assessment_level`-based gating of the three "TISAX PD AL2" checks).
- Report: `total_controls` = controls in scope, `failed_controls`, `failed_control_ids`, `control_results` (id, title,
  part, chapter, basis, status pass / fail / evidence_missing / not_attested, findings) and
  `control_result_counts`, `part_results`; `domain_summary` is gone. Violations read `TISAX ISA2027 <id> (<label>): ...`.
- **Breaking:** the previous ids were the module's own numbering under an ISA 6.0.3 heading (most on another topic
  than the catalogue control of the same number) and the old `input.isms.*` / `input.it_security.*` / ... facts are no
  longer read. Any consumer keyed on the old ids, the old "TISAX VDA ISA" / "TISAX PD" message prefixes or the old
  input paths must move. `technical_debt.scoring` now keys TISAX effort on the ISA2027 chapter (PD key removed).
- Not approved by ENX. VDA ISA © ENX Association, used under CC BY-ND 4.0 with the ENX additional grant; checks
  written independently. Only control numbers and paraphrased short labels are used; no catalogue text is carried.
  NOTICE gains a "Third-party notices" section with that credit. `standards.yaml`, STANDARDS_UPDATE_REGISTRY.md,
  docs/SCF_GAP.md, counts and the OSCAL / crosswalk exports updated.

### Reviewed — COBIT 7 blocked by vendor (2026-11-22, issue #194)

- ISACA requires a paid commercial licence to embed COBIT 7 content, objectives or derived material in software, with
  no free or open-source exception. The library takes no licence that costs money, so `frameworks/management/cobit`
  stays on COBIT 2019 and COBIT 7 is not planned; the module header, STANDARDS_UPDATE_REGISTRY.md and
  `standards.yaml` say "blocked by vendor", and the monthly watch no longer reports COBIT 7 as newer.

### Changed — DISA STIG VMware vSphere 8.0 ESXi V2R5, MS SQL Server 2016 bundle 2026-04 (2026-11-21, issue #341)

- `benchmarks/stig/vmware_vsphere_8` follows DISA's V2R5 (30 Sep 2026, bundle `U_VMW_vSphere_8-0_Y26M10`): 76 rules,
  none added or removed, no CCI changes. Of the eight rules DISA revised, only ESXI-80-000124 is implemented and its
  change is DoD → DoW wording, so no rule logic changed; version strings and `standards.yaml` move to V2R5 / 2026-10.
  Not implemented here: ESXI-80-000227 `Security.PasswordMaxDays` check now 365 (was 90) while the fix text says 180;
  ESXI-80-000193 adds an SSH scanning note; 000006/191/192/229/247 are DoD → DoW wording.
- `benchmarks/stig/ms_sql_2016`: the 2026-04 bundle `U_MS_SQL_Server_2016_Y26M04` carries the Instance STIG V3R6
  byte-identical to the 2026-01 bundle; only the Database STIG moves V3R4 → V3R5 (SQL6-D0-003300 TDE check query
  rewritten), which this Instance module does not cover. No rule change; `standards.yaml` released → 2026-04.

### Changed — SLSA re-pinned to v1.2 (build track unchanged) (2026-11-21, issue #341)

- `benchmarks/supply_chain/slsa` and `enforcement/supply_chain/slsa_governance.rego` now state SLSA v1.2 (2025-11-24;
  v1.0 is retired on slsa.dev). The Build track's three levels and requirements are the same as in v1.0 — v1.1 and
  v1.2 reworded them and added a RECOMMENDED signing method (transparency logs or time stamping) — so no level logic
  changed. v1.2's new Source track (L1-L4) is not implemented. The `slsa_governance` header now records that its
  gates keep the v0.1 shape (version-controlled source and verified history counted toward build levels; under v1.2
  they are Source L1/L2). Report strings "SLSA v1.2 (build track)" and "SLSA v1.2 + Supply Chain Governance".

### Changed — OpenSSF S2C2F pinned to v1.1 (2026-11-21, issue #341)

- `benchmarks/supply_chain/s2c2f` now states S2C2F v1.1 (ossf/s2c2f release, 2022-10-19, still the latest): the
  header maps all 25 v1.1 requirement ids with their maturity levels to the four substrate themes the overlay reuses
  (AUD-1 and REB-1 have no consumption-side theme). Report string "OpenSSF S2C2F v1.1 (consumption)";
  `reuses_substrate` and the collapse metrics are unchanged. `standards.yaml` pins v1.1 (was unknown).

### Reviewed — NIST Privacy Framework 1.1 still a draft (2026-11-21, issue #341)

- NIST Privacy Framework 1.1 remains the Initial Public Draft (NIST CSWP 40 ipd, 2025-04-14; comments closed
  2025-06-13; no second draft or final on CSRC). `frameworks/privacy/nist_privacy_framework` stays on 1.0; no rule
  changed. The `standards.yaml` page check now reads the final-document link ("Version 1.0 (PDF)") instead of any
  "Privacy Framework 1.1" text, so the draft no longer reports as a newer release; a final 1.1 link will. New
  STANDARDS_UPDATE_REGISTRY.md row.

### Changed — OWASP LLM MITRE ATLAS crosswalk re-pinned to atlas-data v2026.10 (2026-11-21, issue #341)

- `governance/owasp_llm` crosswalk metadata now cites atlas-data v2026.10 (2026-10-28, 44 mitigations
  AML.M0000-M0043; v2026.09 had 40). All 19 cited mitigation ids still exist with the same intent; three were renamed
  upstream (AML.M0023 "Maintain an AI Bill of Materials", AML.M0026 "Manage AI Agent Service Access", AML.M0028
  "Enforce Access Controls for AI Agent Tools"). The crosswalk table and the 30 checks are unchanged; the new
  mitigations AML.M0040-M0043 are not mapped.

### Changed — DISA STIG RHEL 8 V2R9 (2026-11-21, issue #341)

- `benchmarks/stig/rhel_8` follows DISA's standalone V2R9 (30 Sep 2026): 56 of 371 rules. Added RHEL-08-010287
  (sshd CRYPTO_POLICY commented), RHEL-08-010293 (openssl.cnf includes opensslcnf.config) and RHEL-08-030565
  (useradd audit rule), each fail-closed with an "evidence missing" detail. RHEL-08-020200 is 180 days (was 60);
  RHEL-08-010020 now checks the FIPS crypto policy without subpolicies, the CURRENT.pol hashes and min_rsa_size (it
  checked FIPS mode); the crossed banner ids are corrected (010040 sshd Banner file, 010060 /etc/issue, exact text);
  DoD → DoW titles. Crosswalk re-joined (V2R9 CCIs; RHEL-08-040221/040222 now have no Rev 5 mapping).
- `benchmarks/stig/ubuntu_20_04` (sunset) follows DISA's final V2R4 (01 Oct 2025; the module said V2R1): the five
  stub checks carried invented ids and non-DISA thresholds. Now 4 of 173 rules against the V2R4 check text —
  UBTU-20-010001 (vendor-supported release, attested), -010443 (DoD root CA), -010054 (minlen 15, was 14) and
  -010070 (remember 5, was 24); guest account and antivirus had no Ubuntu 20.04 rule and are removed. Every rule
  fails closed with an "evidence missing" detail; `stig_assessment` carries `rule_results`. UBTU-20 joins the
  800-53 crosswalk (173 of 173).

### Reviewed — HITRUST CSF and TISAX, licensed rows (2026-11-21, issue #341)

- `frameworks/management/hitrust` still names CSF v11.3.0 (released 2024-04-16); upstream is v11.9.0 (HAA 2026-005,
  2026-09-24) and v11.0–11.3 are decommissioned (HAA 2026-007: new r2 objects from 2026-12-23 must use v11.4+, no
  v11.0–11.3 submissions after 2027-03-31). The header now says so and that its ids are the module's own numbering in CSF reference style
  (the CSF has 14 categories, 00–13), not CSF control references; `published` corrected from 2023 to 2024-04-16. No
  rule logic changed. A rebuild needs HITRUST's written consent: the CSF licence is free but excludes IT security
  vendors and consultants and forbids derivative software without consent.
- `frameworks/management/tisax` still names VDA ISA 6.0.3; ISA2027 (published 2026-07-01, English ISA2027.1 dated
  2026-09-30) applies to assessments ordered from 2027-01-01. The header records that, the public id changes (1.2.4 →
  6.1.3, Prototype Protection renumbered) and that the module's ids are its own numbering (30 of 49 exist in ISA 6,
  nearly all on another topic); the objectives line now names the catalogue's Information Security, Prototype
  Protection and Data Protection modules. No rule logic changed. The catalogue is a free CC BY-ND 4.0 download with
  ENX's grant for marked derivatives, so a rebuild with catalogue ids and
  checks in our own words needs no permission.
- `standards.yaml`: notes on both rows (versions unchanged); the HITRUST watch pattern now matches "CSF Version
  11.9.0" (it stopped at 11.8). `STANDARDS_UPDATE_REGISTRY.md` rows rewritten.

### Reviewed — HIPAA amendment of 2026-11-19

- 45 CFR Part 164 amendment of 2026-11-19 (HIPAA Privacy Rule final rule, 91 FR 74848, FR doc 2026-23429; effective
  2027-01-19, compliance 2027-07-19) reviewed: it amends Subpart E (164.501-.525, .532) and 160.103 only, not the
  Security Rule (Subpart C). No rule logic changed; `standards.yaml` hipaa checked_through 2026-11-19. The
  `hipaa.privacy_rule` changes owed before 2027-07-19 are listed in STANDARDS_UPDATE_REGISTRY.md.
- 45 CFR Part 160 amendment of 2026-03-24 / 2026-05-26 (claims attachments final rule, 91 FR 14350, FR doc
  2026-05676; compliance 2028-05-26) reviewed: it changes only the 160.103 "Transaction" definition, which
  `hipaa.part160` does not evaluate.
- 45 CFR Part 162 amendments of 2025-04-14 and 2025-08-21 (NCPDP F6 retail pharmacy rule and its date
  corrections, 90 FR 9289, 90 FR 40746) reviewed: `hipaa.part162` already carries the August 14, 2027 /
  April 14, 2028 dates. The standards watch now covers 45 CFR Parts 160, 162 and 164.

### Changed — decisions of 2026-11-21

- NIST 800-53 PT-6(1) and PT-6(2) are attestation-based
  (`input.pt_controls.system_of_records_notice.{routine_uses,exemptions}.attestation`): a system with no system
  of records cannot produce review evidence. Attestation-based ids: 64 → 66.
- The AC family aggregate `nist_sp800_53_ac_compliant` (the AC report's `overall_compliant`) is true exactly when
  no AC id has a finding; it used to check 34 of the 60 evaluated ids.
- STIG RHEL 9 / RHEL 10 / Oracle Linux 8 / 9 follow DISA's check text: the pwquality ucredit, lcredit, dcredit and
  ocredit rules pass at 0 or any negative value (only a positive or commented-out value is a finding), and
  ClientAliveInterval "600 or less" no longer treats 0 as a finding. Fixed in the generator tables; modules,
  tests, golden cases and the Linux collector contract regenerated.
- STIG OpenShift 4 CNTR-OS-000400 follows DISA's V2R7 check text: only a ClientAliveInterval "> 600" (or missing)
  is a finding, so 0 now passes. The module has no pwquality credit rules. Generator fixed, module regenerated, golden cases added.
- CI runs every `examples/*/check.sh`; a monthly standards-watch workflow opens a "standards watch: YYYY-MM" issue
  when an upstream release is newer than `standards.yaml` or a source cannot be read.
- examples/nist_800_53 supplies the AC-3(14) facts again; its pins match the 542-id module.
- PCI DSS v4.0.1: findings tell a real failure (`status: fail`) from missing evidence (`status: evidence_missing`,
  whose title says "evidence missing" and names the input paths); new `requirement_results` and
  `requirement_result_counts` report all 12 requirements, passes included. Scope flags pass only on boolean `true`.
  `scripts/gen_pci_dss_evidence_spec.py --check` runs in `make check-generated`. Violation titles changed.
- PCI DSS 6.4.2: public-facing web apps need an implemented WAF that blocks, or alerts for immediate
  investigation, with audit logging; `automated_detection.waf_or_vapt` alone no longer satisfies it.

### Fixed — the last unguarded numeric comparisons (#300)

- STIG: the last 26 unguarded numeric comparisons (Kubernetes version gates and group ranges, RHEL 8 account_auth,
  Oracle Linux 8 pwquality, Ubuntu 20.04/22.04/24.04) now require `is_number`; a string or null value is Open,
  never Not_a_Finding. The numeric-guard baseline is empty, so any new unguarded comparison fails CI.
- The generator tables (gen_k8s.py, gen_linux.py, ol8_rules.py) carry the guards; type-trap tests per module.

### Added — coverage labels on the published site (#313)

- Every standard page and homepage card shows its validated / partial / experimental badge with the evidence; the
  new coverage-labels.html explains the three labels and lists every framework key.
- `scripts/coverage_labels.json` is the single source: `coverage_report.py --check` (CI) fails when a framework key
  has no label, a label names no key, or a module's METADATA carries its own label.

### Added — OSCAL assessment-results and SARIF for any framework key (#312)

- `converters/exports/oscal/build_assessment_results.py` and `converters/exports/sarif/build.py` take a
  compliance_report (opa eval, REST or bare) and `--key`, read `control_results` statuses (only `pass` is
  satisfied), fall back to violations, and `--validate` against the shipped schemas.
- SARIF works with GitHub code scanning: physical locations, severity-based levels and `security-severity`,
  per-finding fingerprints, categories, optional pass rows.
- `<key>.main` entrypoints resolve to their framework in every results export (about 40 keys did not, including
  `nist_800_53`, every `stig_*` key and `cis_windows_2022`). New all-keys roundtrip in `make check-converters`.
- CIS id exports include ids a module lists in `CONTROL_INDEX` (CIS M365 v7: 160 of 160, was 111); the XCCDF table
  keeps one row per benchmark, not per platform directory (#322).

### Fixed — numeric comparisons in benchmarks/ require a number (#300)

- 442 comparisons in benchmarks/ (outside STIG and Ubuntu 22.04, handled separately) now need `is_number`: pass
  rules no longer pass on "1", null or text; violation rules report "<id>: evidence missing — <field> is not a
  number". Type-trap tests across PostgreSQL, MySQL, Oracle, vCenter, Debian 11, Ubuntu 20.04, RHEL 9, M365, MCP and
  others. Library-wide, 26 scanner-detected comparisons remain in the baseline.

### Added — bad input never passes (#301)

- `make check-bad-input` (run by `check-coverage`) evaluates every compliance_report entrypoint on empty, absent,
  null and string-typed input, and mutates each module's all-pass test fixture (fields dropped or nulled, number and
  boolean leaves as strings). Current failures are listed in `scripts/bad_input_known_failures.txt`; the gate fails
  only on new ones and reports entries that now pass as stale.

### Added — mutation testing and golden cases (#305, #306)

- `scripts/mutation_test.py` / `make mutation MODULE=<dir>` (on demand, not CI) reports surviving mutants by
  file:line; docs/testing/MUTATION_AND_GOLDEN.md.
- Golden cases from public-domain text: 70 for NIST SP 800-53 AC (OSCAL statements), 87 for 32 DISA STIG RHEL 9
  rules. New tests raise mutation scores: PCI DSS Req 7/8 31.7%→95.9%, NIST AC 78.8%→98.1%, SCuBA M365 96.3%→100%.

### Added — NIST SP 800-53: the full Privacy baseline (542 ids); stricter counts and booleans

- All 96 Privacy-baseline ids are evaluated (19 added; 542 ids in total).
- A count that is negative or fractional is evidence missing in every 800-53 family.
- CP and IA: a non-boolean fact is evidence missing; `false` keeps the failure message.
- PT, SA, RA and SR attestation findings now say "not attested" and are counted as attestation-based.

### Added — Linux STIG collector contract

- `benchmarks/stig/LINUX_COLLECTOR_CONTRACT.md` lists every input fact path the RHEL 9, RHEL 10 and Oracle Linux
  8/9 STIG rules read, with type, accepted forms, a pass example and the rules that read it (for example
  `fips.fips_enabled` must be the string "1"; `fips_mode` is not read). Generated from the rule tables;
  `make check-generated` fails when it is stale. The RHEL 9 rule table imports without the DISA catalog.

### Fixed — CIS Ubuntu 22.04: five gaps found with real host evidence (#332)

- 2.4.1.7 passes when `/etc/cron.yearly` is absent (`cron.cron_yearly_exists: false`).
- 2.3.3.2, 5.4.3.3 and 6.3.2 take a `collected: true` marker on `chronyd`, `pam` and `aide`, so collected-and-empty
  is "not met" rather than "evidence missing"; 5.4.3.3 requires a umask line in `/etc/profile.d/*.sh`.
- The module README holds the full input contract; its numeric comparisons are guarded.

### Added — standards registry and release check (#308)

- `standards.yaml`: every framework key with the standard, the implemented version tied to module text, the
  publisher and a release-check method. `make check-standards` (run by `check-generated`) fails on drift.
- `scripts/check_standard_releases.py` network mode checks OSCAL, GitHub, DISA, eCFR, CIS and publisher pages;
  an unreadable source reports `failed`, never `current`.
- STANDARDS_UPDATE_REGISTRY.md v1.2: stale rows fixed; COBIT 7 publication (2026-11-19) recorded (#194).

### Added — coverage labels and quick starts beyond RHEL 9 (#313, #302, #311)

- Every framework key is labelled validated, partial or experimental (`scripts/coverage_labels.json`); COVERAGE.md
  prints the label with its evidence. 4 validated, 5 partial, 186 experimental.
- STIG RHEL 9 V2R10 is partial (about 45 fact paths not collected); ISO/IEC 27701 is experimental, not validated.
- `examples/` quick starts for CIS Windows Server 2022, CIS M365 v7, NIST 800-53, PCI DSS 4.0.1, CIS Kubernetes and
  CIS AWS, each with a `check.sh` that asserts the result; walkthrough in docs/QUICKSTARTS.md.

### Fixed — numeric comparisons outside benchmarks/ require a number (#300, part)

- 390 comparisons across IEC 62443, NERC CIP, AMI, CMMC, NCSC CAF, CRA, FISMA, NIST 800-171, SSDF, SOX, PCI DSS,
  SOC 2, ISO 27001, privacy, sovereignty, SLSA, FinOps and others now require `is_number`; violation rules report a
  non-number as evidence missing. Type-trap tests in every changed module; the baseline shrinks to 468.

### Added — per-control findings for CIS M365 v7, RHEL 9 and Windows Server 2022 (#309)

- Every `control_results` row now carries `findings`: the messages that cite that recommendation (Windows
  includes the observed value). It is empty for passes and for out-of-profile rows.
- #310: no CIS benchmark → other-framework crosswalk ships yet, so rows carry no `mappings` field.

### Added — NIST SP 800-53 Rev 5: all 300 base controls and every High-baseline control (523 ids)

The module evaluates 523 ids (was 370): all 300 active base controls and 223 enhancements, which is every control
the 800-53B Low, Moderate and High baselines and the FedRAMP Rev 5 Low, Moderate and High baselines select
(`baseline_results`: 149, 287, 370, 156, 323, 410 evaluated, none missing). Privacy baseline: 77 of 96.

- 153 ids added in 16 families (45 base controls, 108 enhancements), from NIST's OSCAL catalog 5.2.0. Each fails
  closed, compares organization-defined values under `odp.`, guards every number; 145 are evidence-based and 8 take
  an attestation (AU-14 in part, CA-8(1), IR-9(3), SC-31, SC-37, SC-38, SC-48, SI-23).
- **Strict booleans:** 62 older rules in AU (10), CM (11), IA (10), IR (6), SC (13) and SI (12) passed on any
  truthy value (`"yes"`, `1`, `"false"`, an object). They now pass only on `true`; any other value is "evidence
  missing" and `false` keeps the rule's message. Collectors that send booleans as strings will see findings.
- `control_results` on `{}`: 475 evidence missing, 48 not attested, 0 fail. 1,216 tests in the module.
- Report lookups read the grouped findings and baseline membership once (whole-object `object.get`).

### Changed — STIG → 800-53 map: RHEL 10 and Ubuntu 24.04

- `crosswalk/stig_800_53/data.json` gains RHEL 10 V1R3 (435 rules) and Ubuntu 24.04 V1R7 (195 rules), joined from
  DISA's October 2026 compilation and CCI list (2025-01-23) with `tools/stig_generators/parse_xccdf.py` +
  `gen_crosswalk.py`; 4,437 rules (was 3,807). Every rule of the library's RHEL 10 and Ubuntu 24.04 modules now
  reaches its 800-53 controls in `crosswalk.correlation` and the OSCAL baseline coverage.
- Windows Server 2016 / 2019 stay unmapped: DISA retired both in July 2026 and their XCCDF is not in the
  compilation.

### Added — waivers: required fields, maximum time to live, expiring soon

- `governance/exceptions/waivers.rego` reads optional site settings at `data.waivers.settings`:
  `required_fields` (for example `["reason", "approver", "mitigation"]`), `max_ttl_days` and
  `expiring_within_days` (default 14). Entries may carry `mitigation` and `evidence_ref`.
- An unexpired entry that matches a finding but breaks a setting is not applied: the finding stays active and
  the entry is listed in the new `rejected` set with the reasons (`rejected_count` alongside). A malformed
  setting rejects every entry. `expiring_soon` lists applied waivers that run out inside the window.
- No settings loaded: the decision is unchanged apart from the three new, empty keys.

### Added — STIG results roll up onto NIST SP 800-53 (crosswalk.correlation)

- Every STIG report (24 platforms) gains `rule_results`: each rule's DISA status, passes included. Additive;
  `violations`, totals and percentages do not change.
- `crosswalk.correlation` reads `input.reports` (one or more STIG `compliance_report`s) as well as the older
  `input.findings`, and rolls them onto 800-53 controls: `gap`, `not_reviewed`, `satisfied`, `not_applicable`;
  unassessed controls stay absent. `summary` reports `rules_supplied` and `rules_unmapped`.
- Fixed: a `Not_Reviewed` rule (an unresolved manual review) left its 800-53 control `satisfied`; it is now
  `not_reviewed`. An unrecognised status counts as Open, and a report without facts contributes Open rules.
- Known gap: the crosswalk map predates the rule ids of the current RHEL 10, Ubuntu 24.04 and Windows Server
  2016 / 2019 modules; those rules are reported as unmapped until the map is regenerated.

### Added — NIST SP 800-53 Rev 5: every Low and Moderate baseline control

The module evaluates 370 ids (was 266): 255 base controls and 115 enhancements, which is every control the
NIST SP 800-53B Low (149) and Moderate (287) baselines select. 104 ids added in 16 families (6 base controls:
CM-12, IA-11, IA-12, SC-4, SC-22, SC-39; 98 enhancements), ids and titles from NIST's OSCAL catalog 5.2.0.
FedRAMP Moderate is now 292 of 323 evaluated, FedRAMP High 300 of 410 (`baseline_results`).

- Each new id fails closed (absent or mistyped evidence is "evidence missing"), compares organization-defined
  values under `odp.`, guards every number; 102 are evidence-based, 2 (CA-2(1), CA-7(1)) need an attestation.
  Enhancement facts nest under the base control's object; an enhancement never fails its base control.
- Existing rules in AC, AT, AU, CA, CM, IA, IR, MA, PE, SC and SI now say "evidence missing" when their facts are
  absent or the wrong type, so `control_results` no longer reports absent evidence as `fail` (on `{}`: 330
  evidence missing, 40 not attested, 0 fail). Pass conditions are unchanged; IA-7 no longer passes silently on a
  non-object fact. An absent attestation reads `not_attested`.
- Tests for AC, AU, IA, IR and SC no longer wrap `with input as` in helper functions, so those families build
  to wasm again; SI and CM gain full test files. 881 tests in the module.
- Known gap, unchanged here: about 50 older AU, CM, IR, SC and SI rules still pass on a truthy non-boolean
  (`"yes"`, `1`); making them strict changes pass conditions and is a separate change.

### Added — NIST SP 800-53 Rev 5: per-control and per-baseline results

`nist_800_53.main.compliance_report` gains three fields. Additive: no existing field, total or finding changes.

- `control_results`: one row per evaluated id (370), passes included, in natural id order (AC-2 before AC-2(1)
  before AC-10): `id`, `status` (`pass`, `fail`, `evidence_missing`, `not_attested`), `basis` (`evidence` or
  `attestation`), `baselines` (the baseline keys that select the id) and `findings`. Every family check fails
  closed, so `pass` means the evidence was supplied and met the requirement.
- `control_result_counts`: rows per status.
- `baseline_results`: for NIST SP 800-53B Low, Moderate, High and Privacy and FedRAMP Rev 5 Low, Moderate and
  High: `in_scope`, `evaluated`, `passed`, `not_passed` (+ ids) and `not_evaluated` (+ ids). Controls the module
  does not evaluate are listed as not evaluated, never assumed met; the report is still not a baseline
  authorization.
- The static half (attestation basis, natural order, baseline membership) is generated into
  `nist_800_53_index.rego` by `scripts/gen_nist_800_53_index.py` from the module itself and the committed OSCAL
  baseline profiles (`--check` reports a stale file). 11 tests in `tests/test_nist_800_53_results.rego`.
- OSCAL assessment-results asserts a control `satisfied` only from a `control_results` pass row. NIST findings now
  target their catalog statements (the orchestrator package resolves to the framework of its family packages).

### Added — NIST SP 800-53 Rev 5: all 20 control families

The NIST 800-53 module evaluated 7 of the 20 Rev 5 families. It now aggregates all 20. Thirteen new family
modules (AT, CA, CP, MA, MP, PE, PL, PM, PS, PT, RA, SA, SR) cover every active base control in their family,
157 controls, with ids and titles checked against NIST's OSCAL catalog (release 5.2.0, the same catalog the
OSCAL export uses). The module now evaluates 266 ids: 249 of the 300 base controls plus 17 enhancements. The
51 base controls still missing are in the original families (AC, AU, CM, IA, SC, SI).

- Every new control fails closed: absent evidence, null, or the wrong type is "evidence missing", never a pass.
  Booleans pass only on `true`; every numeric comparison is guarded with `is_number`.
- Organization-defined frequencies and periods compare the observed value with the organisation's ODP, as
  IR-2 and IR-3 already did.
- Organizational controls with no machine-checkable evidence (much of PM, PE and PS) require an attestation
  `{attested: true, by, date}` at `input.<fam>_controls.<name>.attestation`.
- New fact roots for collectors: `input.{at,ca,cp,ma,mp,pe,pl,pm,ps,pt,ra,sa,sr}_controls`. Each control's fact
  paths are documented above its rule. Until a collector supplies them, those controls report evidence missing.
- `compliance_report.coverage` reports 20 families, 266 ids and 249 base controls; the label "partial: 7 of 20
  families" is gone.

### Fixed — CIS Microsoft 365 v7: a control no longer passes on a missing field or a wrong shape

Nine defects found while checking the collector against the policy. Each let a control pass, or stay silent, when it should not.

- **Fail closed per field and per shape.** A collected value that is not a list, or a compared field that is absent or of the wrong type, is evidence missing for the controls that read it. Every control that is not a pass now has its own message naming its id; on empty input the module reports 160 violations (was 31) and `failed_controls == total_controls == 160`. A compliant tenant still reports 0.
- **`total_controls` and `failed_controls`** added to the main report. `controls_evaluated` and `evaluated_control_ids` now reflect the input; the static list moved to `implemented_control_ids`.
- **Attestations:** `observed` must be a boolean and `false` is a failure; only ledger ids can be attested (an attestation for any other id is a finding and changes nothing); `attested_on` must be a date that is not in the future.
- **Semantics corrected from Microsoft's documentation:** 2.1.2 / 2.1.11 read `FileTypes`; 6.3.2 reads the default OWA policy's personal-account settings; 5.1.5.1 counts only self-service permission-grant policies as user consent; 2.1.9 needs the DKIM signing configuration enabled, not only the published CNAMEs; 1.3.2 compares the timeout value; 2.4.2 needs enabled strict-preset rules; 5.1.3.4 treats an absent group setting as the permissive default; 8.2.1 reads the allow-list object Teams returns; 2.1.15 checks limits, action and notification.
- An unrecognised `unavailable` key is its own finding and is no longer attributed to a control.

**Breaking:** new fact paths (`defender.dkim_signing_configs`, `defender.atp_protection_rules`, malware-filter `FileTypes`, outbound-spam limits, timeout-policy `definition`, OWA `IsDefault` and personal-account fields) and `attestations[].observed` as a boolean; see the module README. Violation counts rise on tenants whose collector does not yet supply them.

**Count:** control-level checks fall by 76: 67 lookup-table rows had been counted as checks, 29 literal gap messages went, 20 checks were added.

### Fixed — CIS RHEL 9 / Rocky 9 / RHEL 8 / Rocky 8 / Amazon Linux 2023: audit-rule and file-sweep evidence

- A collected but empty audit-rules list fails the audit-rule controls (it was evidence missing).
- World-writable and unowned-file sweeps: files found fail whether or not the sweep finished; only "nothing found, sweep truncated" is evidence missing. An unfinished empty sweep no longer passes.

### Fixed — DISA STIG RHEL 9 V2R10: rules test what the check text tests

The external audit found `benchmarks/stig/rhel_9` id-accurate but check-inaccurate. All 104 rules were reviewed against
their full V2R10 check text: 73 changed (17 read the wrong fact, 11 were collector booleans, 13 had a wrong value or
direction, 18 were incomplete, 11 failed open, 3 mishandled Not Applicable), 31 matched. The module is now generated by
`tools/stig_generators/gen_rhel9.py` from the reviewed table `rhel9_rules.py`, with pass / fail / evidence-missing tests
per rule (621 tests). The input contract changed (new fact paths and `input.attest.<key>` attestations, listed in the
generator table); the collector must follow. `stamp_catalog.py rhel_9` is refused. The derived rhel_10 / Oracle Linux
modules are unchanged until they are regenerated.

### Added — per-control results: every control's outcome, passes included

Auditors asked for a record of what passed, not only what failed. `compliance_report` now carries `control_results`:
one object per recommendation, in id order, with `id`, `status`, `basis` (`evidence` or `attestation`), `in_scope`,
`profile` and `evidence` (the input paths the decision reads), plus `control_result_counts`.

| Status | Meaning |
|---|---|
| `pass` | evaluated from evidence and met, or attested |
| `fail` | evaluated and not met |
| `evidence_missing` | a fact the control needs was not collected |
| `not_attested` | a Manual recommendation with no attestation |
| `not_applicable` | outside the selected profile, level or role |

- **Modules:** CIS Windows Server 2016, 2019, 2022 and 2025, Windows 10 and 11; RHEL 9, Rocky Linux 9, RHEL 8 and Rocky
  Linux 8; Microsoft 365 Foundations v7. Generated at the source for the Windows and RHEL families.
- **Additive:** no existing report field or total changes. Generated tests hold the list to the benchmark's own
  enumeration (no id missing or duplicated), to `total_controls` and `failed_controls`, and to the violations; on empty
  input no control is a pass.
- **Microsoft 365:** `input.cis_profile {licence: "E3"|"E5", level: 1|2}` scopes the list (default E5 Level 2, all 160).
  The 16 controls the module does not evaluate from facts are `not_attested` until attested. Building the list showed
  that 93 controls raise no violation of their own when one of their facts is missing (the section-level message was
  the only signal); they are `evidence_missing` in the list. Five gates that let a control pass with its fact missing
  were closed (1.1.4, 1.2.2, 1.3.1, 1.3.3, 5.1.3.4).
- **Count unchanged:** the control counter skips the reporting constructs, so the headline stays at 29,297.

### Fixed — DISA STIG OpenShift 4 V2R7: every rule decided from its check text

The six controls that always reported Open (CNTR-OS-000010, 000030, 000320, 000560, 000720, 000860) are all decidable
from collectable facts and are now implemented: insecure registries in `openshift.image_config`, LDAP / OpenID identity
providers, `--loginuid-immutable`, `page_poison=1` plus the OpenShift Virtualization sharing settings, the execpriv audit
rules and NX protection, per node under `rhcos.nodes[]`. The other eight rules read collector booleans and now read what
their checks read (kernel arguments, per-node sshd and FIPS values, SCC subjects in `scc.items`, the 70 audit rules of
CNTR-OS-000930, sshd.service state). CNTR-OS-000090 is an organizational review: an attestation, Not_Reviewed until
attested, and Not_Reviewed counts as failed. Module V2R6 → V2R7, generated by `gen_openshift_stig.py`, 76 tests.

### Fixed — DISA STIG RHEL 10: V1R3, rebuilt from its own check text

`benchmarks/stig/rhel_10` moves from V1R2 to V1R3 and is generated by `gen_rhel9.py rhel_10` from `rhel10_rules.py`,
built against the V1R3 check text. 86 rules reuse reviewed RHEL 9 / OL 9 logic where the check is the same; 14 are
written from the RHEL 10 text: sshd keywords must be set first in a drop-in that sorts before 50-redhat.conf and agree
with `sshd -T` (`input.sshd_config_files`, `input.sshd_runtime`); the server MAC list must equal the check's list in
its order; fchmodat2 is audited with the chmod family; release key 4 joins the Red Hat keys; AIDE hash lines use
sha512 only; library ownership and mode cover every file the check's find lists. RHEL-10-200050, a V1R2 id absent from
V1R3, is dropped. 100 of 435 rules (was 98), 612 generated tests.

### Fixed — DISA STIG Oracle Linux 8 V2R10: rebuilt from its own check text

`benchmarks/stig/oracle_linux_8` had been derived by title from the derived Oracle Linux 9 module. Every rule was
matched against the OL 8 V2R10 check text: 62 rules reuse reviewed RHEL 9 or OL 9 logic where the check is the same,
33 have OL 8 logic written from its text. OL 8 reads audit rules from `/etc/audit/audit.rules` (new path
`input.audit_rules_file`), mounts from `/etc/fstab` (`input.fstab`, `input.home_dir_mount_points`), sshd and pwquality
settings from every file with conflicting values a finding (`input.sshd_config_lines`, `input.pwquality_values`);
the faillock rules apply to 8.2 and above (`input.os_release.version_id`) and fail_interval must be 900 or more as OL 8
words it; OCSP uses ocsp_dgst=sha1; the vendor key is the Oracle OSS group key. Six ids the derivation had attached
to another setting now read their own (sendmail package, sshd active, IPv6 source routing, OCSP status checking,
faillock fail_interval, sshd PermitEmptyPasswords). 95 of 378 rules (was 68), 587 generated tests.

### Fixed — DISA STIG Oracle Linux 9 V1R7: rebuilt from its own check text

`benchmarks/stig/oracle_linux_9` had been derived from the RHEL 9 modules by rule title and still carried the
pre-review RHEL 9 logic. Every rule the module implemented, and every reviewed RHEL 9 rule it could inherit, was
matched against the OL 9 V1R7 check text. 92 rules reuse the reviewed RHEL 9 logic where the OL check is the same
check; 22 have OL-specific logic written from the OL text (Oracle `release key 1` / `backup key 1` and their
fingerprints, `fips-mode-setup --check`, `install firewire-core /bin/true`, FIPS subpolicies and the "below 256"
hash clause, `update-crypto-policies --check && echo PASS`, gpgcheck / localpkg_gpgcheck equal to 1 only, the
sssd.conf-only smart-card and certmap facts, the dconf `removal-action` line, AIDE initialised, `systemctl cat tftp`,
banner file present, IPv6 rules with their Not Applicable clause). Eight ids the derivation had attached to
another setting now read their own (tuned package, firewalld package, sshd active, /etc/shadow and /etc/gshadow
owner, IPv6 source routing, OCSP certificate status checking, faillock fail_interval). 114 of 450 rules (was 93),
654 generated tests. The module is generated by `gen_rhel9.py oracle_linux_9` from `ol9_rules.py`; the input
contract follows the RHEL 9 one plus the OL paths listed in the table. `gen_oracle_linux.py` is retired (exits 1).

### Fixed — external audit of 2026-11-17: standards accuracy in the hand-written frameworks

An external read-only audit of `main` at `ea38b446` listed twenty findings. Each was reproduced before it was changed, and
every requirement, threshold, count or id changed here was checked against a public primary source (cited in the module).
Where a standard is licensed and its text could not be read, the module now claims less.

- **Post-quantum readiness (Critical).** The module reported compliant when the cryptographic inventory was omitted, and
  an asset whose algorithm matched neither list (`Dilithium3`) passed unseen. A missing, malformed or empty inventory is
  now a finding; every asset is classified (quantum-vulnerable, post-quantum, hybrid, symmetric or hash, known but not
  NIST-approved, unrecognised) by whole-name matching; an unrecognised name is a finding. RSA, DSA and DH below 2048 bits
  and ECC below 224 fail in every profile whatever the migration plan says (SP 800-131A Rev. 2). Algorithms that are not
  NIST-approved fail the `federal` and `nss` profiles only. The report gains `total_controls` and `failed_controls`.
- **NIST SP 800-53 Rev 5.** Withdrawn AC-15 and SC-19 no longer produce findings. AC-3 passes on any one evidenced
  access-control model. Organisation-defined parameters (AC-7, AC-11, AC-14, AU-11, IR-2, IR-3) are compared with the
  organisation's own values. Enhancements are evaluated as their own ids (SC-8(1), SC-28(1), ten AC enhancements, SC-45
  and SC-45(1)), so a base control cannot fail on an enhancement. FIPS validation is no longer hard-required here. The
  report declares what it evaluates: 109 ids (92 base controls and 17 enhancements of 1,014) in 7 of 20 families, and
  failed controls can no longer exceed the total. The label no longer says "all control families".
- **FedRAMP.** Baseline sizes corrected from the Rev 4 figures to Rev 5 (Low 156, Moderate 323, High 410). The report
  separates the baseline size from the 10 to 12 checks the module evaluates, and was undefined whenever the result was
  non-compliant. Citations and impact-level gating follow the Rev 5 profiles; RA-5 has the 30 / 90 / 180-day parameters
  and an optional known-exploited-vulnerabilities input; SHA-1 is judged by usage. Five evidence fields that passed when
  absent are now findings.
- **PCI DSS, relabelled v4.0.1.** 8.3.4 lockout is not more than 10 attempts (was 6). 8.3.9 applies only where a password
  is the sole factor and accepts dynamic analysis. Rules stricter than the standard no longer gate (a 30-day scan
  cadence, SAST/DAST, WAF rule sets, EDR, SIEM features and others); three frequencies come from the entity's targeted
  risk analysis; anti-malware log retention of 360 days no longer passes for 12 months. 8.2.8, 8.3.10.1 and 11.3.1.2 are
  added. Every numeric threshold in the family is type-checked: a string used to pass.
- **HIPAA.** Addressable implementation specifications can be met by implementing them or by a documented decision with
  an equivalent alternative (45 CFR 164.306(d)(3)). Periods, frequencies and mechanisms the regulation does not state
  (key rotation, password and session rules, TLS versions, backup cadences and many more) moved to a non-scoring
  `advisories` output that is not cited to the regulation.
- **CMMC.** Access control, configuration management and incident response fail closed when their inventories are
  missing. Practices are scored once each against one registry: 15 at Level 1 (FAR 52.204-21 ids per 32 CFR 170.14),
  110 at Level 2; Level 3 is reported as not evaluated. Eighteen hard-coded values became organisation-defined.
- **ISO/IEC 27001.** A.8.24 no longer requires a post-quantum plan or specific mechanisms (HSM storage, pinning, key
  escrow); those are advisories. Library-chosen numbers in eleven controls are compared with the organisation's values.
- **SOC 2.** The report scores Trust Services Criteria by id (12 common criteria, plus 16 for in-scope categories) and
  compares idle timeout, log retention and similar values with the entity's own commitments.
- **Tests and tooling.** Four tests that asserted `count(...) >= 0` now assert something that can fail; the smoke-test
  generator no longer treats a missing `compliant` field as fail-closed; the coverage stamp's `as_of` changes only when
  a module's numbers change and is checked; the repo-hygiene control takes its address denylist from input or data.
- **Removed.** The deprecated `cis.rhel_9` v1.0.0 module (six controls); use `cis_rhel9`.
- **Documentation.** Stale figures and versions in `docs/COMPARISON.md`, `COVERAGE.md`, `FRAMEWORKS.md`, `SCF_GAP.md` and
  `TEST_GENERATION.md` corrected. `docs/COMPARISON.md` states what the check count is and is not: a per-file measure,
  not a count of distinct requirements (CIS RHEL 9 contributes 746 and cites 352 recommendation ids).

### Breaking — inputs and report shapes changed by the audit fixes

PQC, NIST 800-53, FedRAMP, PCI DSS, HIPAA, CMMC, ISO 27001 and SOC 2 each read new inputs (organisation-defined values
and commitments, alternative-measure decisions, evidence that used to be optional) and report different totals. FedRAMP
`total_controls` now means checks evaluated, not baseline size. HIPAA, PCI DSS requirement 6 and SOC 2 report fewer
violations than before, because rules the standards do not contain no longer score. `data.cis.rhel_9` no longer
resolves. The repo-hygiene control fails when no address denylist is supplied. Each module's header lists its inputs.

### Added — Regal in CI, bugs category only

- `.regal/ci.yaml` turns every Regal category off except `bugs` and CI lints the library with it on the OPA 1.22.0 leg
  (Regal 0.36.1, pinned by checksum). The tree starts clean, so a new bug-class finding fails the pull request. The
  default `.regal/config.yaml` is unchanged and still reports every category for local use (about 28,000 findings,
  almost all style). Four hygiene rules with hundreds of existing instances are off in CI and named in the file with
  the reason; two generated patterns are excluded by path.

### Fixed — CI: the OPA 1.10.0 leg was killed before it ran the tests

- After batch 2 the runner was shut down during the per-class wasm build on the OPA 1.10.0 leg (main at `ea38b446` and
  the following pull request), so that leg's `opa test` never ran and the required check went red. The bundle build
  now runs on the 1.22.0 leg only; the round-trip and `dist/` staleness checks still run on both.

### Fixed — findings from the first full Regal run (2026-11-17)

- **SAP ABAP baseline, AUDIT-A_c.3b:** the check title carries a log-file pattern with literal percent signs, which
  `sprintf` read as verbs: the message printed `%!d(...)` fragments and lost the collected state. The importer
  (`scripts/import_sap_baseline.py`) now escapes percent signs in titles; a test fails if any message carries a
  broken verb.
- Removed two branches that only restated their rule's default (FedRAMP `total_controls` for moderate, the corporate
  90-day password age), and reworded a comment in the RHEL 9 and RHEL 10 STIG services modules that Regal read as a
  stray metadata annotation. No result changes.

### Added — sixteen CIS benchmarks rebuilt or added from their workbooks (batch 2, 2026-11-17)

Each module is generated from the benchmark's own workbook by a generator under `tools/cis_generators/` that aborts on any
count, id, status, profile or title-keyword mismatch. Every recommendation has a rule; Automated recommendations are decided
from collected facts and fail closed ("evidence missing") when a fact is absent; Manual ones are attestations unless their
audit procedure names an exact value. No benchmark text is copied.

| Benchmark | Version | Recommendations | Key / entrypoint | Was |
|---|---|---:|---|---|
| Red Hat Enterprise Linux 8 | v4.0.0 | 322 | `cis_rhel8` | hand-copied module |
| Rocky Linux 8 | v3.0.0 | 322 | `cis_rocky_linux_8` | hand-copied module (workbook identical to RHEL 8 v4.0.0) |
| Ubuntu Linux 22.04 LTS | v3.0.0 | 306 | `cis_ubuntu_2204` | hand-copied module |
| Windows Server 2025 | v2.1.1 | 428 | `cis_windows_server_2025` | new |
| SQL Server 2022 | v1.3.0 | 48 | `cis.sql_server_2022` | new |
| PostgreSQL 16 | v1.1.0 | 71 | `cis_postgresql_16` | new |
| PostgreSQL 18 | v1.0.0 | 72 | `cis_postgresql_18` | new |
| AWS Foundations | v7.1.0 | 94 | `cis_aws` | 19 hand-written controls |
| Azure Kubernetes Service | v2.1.0 | 50 | `cis_aks` | v1.8.0, 56 controls on a boolean contract |
| AKS Automatic | v1.0.0 | 33 | `cis_aks_automatic` | new |
| OpenShift Container Platform | v2.0.0 | 115 | `cis_openshift` | declared 156 controls |
| VMware ESXi 8.0 | v1.4.0 | 134 | `cis_vmware_esxi` | `cis_esxi_8`, 96 hand-written checks, no entrypoint |
| VMware ESXi 9.0 | v1.0.0 | 134 | `cis_vmware_esxi_9` | new (workbook identical to ESXi 8.0 v1.4.0) |
| Cisco IOS XE 17.x | v2.2.2 | 84 | `cis_cisco_ios_xe_17` | new |
| Apple iOS 27 | v1.0.0 | 105 | `cis.mobile.ios` | unversioned module, 24 checks |

PostgreSQL 17 was checked against its v1.1.0 workbook and already matched; the `cis_postgresql` key stays on 17. The
PostgreSQL generators now share one core (`gen_postgresql.py`).

Library size after this batch: 1,052 policies (2,388 `.rego` files including tests), 29,157 control-level checks,
36,142 tests, 190 OSCAL catalogs / 22,258 controls, XCCDF id export for 42 platforms.

### Breaking — input contract changes for collectors (batch 2)

- **`cis_aks`**: the `input.cis_aks.*` booleans are gone; the module reads `aks.cluster` (the `az aks show` object),
  `pod_security.*`, `service_accounts.unneeded_token_mounts` and the Kubernetes module's kubelet and file facts.
- **`cis_aws`**: there was no shared AWS fact contract; every path is new and is listed in the header of
  `cis_aws_foundations.rego`.
- **`cis_openshift`**: reads parsed operator configmaps and cluster resources under `openshift.*`, per-member etcd flags and
  per-node kubelet config; the old `input.openshift.master_node…` shape is gone.
- **`cis_rhel8`, `cis_rocky_linux_8`, `cis_ubuntu_2204`**: the audit-rule recommendations require the rule in both the
  on-disk rules (`auditd.rules`) and the running rules; RHEL 8 also needs `sshd -T` output evaluated with the crypto-policy
  options. New paths are listed in each module's README.
- **ESXi**: package `cis_esxi_8` is replaced by `cis_vmware_esxi` with a `.main` entrypoint and facts under `input.esxi`.
- **iOS**: `input.device_config` is replaced by `input.ios_profile` (configuration-profile payload keys, checked against
  Apple's device-management schema).
- **Cisco IOS XE**: `input.ios_xe_config` carries top-level lines, sections and banner text.

### Fixed — defects found while building batch 2

- **OpenShift**: the module reported the larger of 156 and the finding count; it now reports the 115 recommendations of
  v2.0.0. The default namespace allows exactly the two platform Services the audit names. Component flags match either
  the hyphen or the underscore spelling, so `--bind_address` no longer slips past a check written for `--bind-address`.
- **AWS Foundations**: 4.2 and 4.5 fail when the account has no CloudTrail trail (they passed with nothing to check).
- **Apple iOS**: the Safari cookie recommendation accepted the unrestricted setting and rejected "websites visited"; the
  lock-screen notifications check read a key Apple does not define.
- **Windows Server 2016, 2019, 2022 — deny rights (fail-open).** The member-server control "Deny log on through Remote
  Desktop Services" (2016 2.2.27; 2019 and 2022 2.2.26) is stated as an exact list, and the shared derivation read that as
  "only these principals", so a host that denied no one passed. Every named principal must now be denied; denying more is
  allowed. Each generator pins the ids this rule may affect and aborts on any other.
- **Windows Server 2016, 2019, 2022 — zero passed two thresholds.** The security log warning threshold (2016 18.5.12;
  2019 and 2022 18.5.11) accepted 0, which generates no warning. The LAPS password age (2016 18.3.6; 2019 and 2022
  18.9.26.6) accepted 0, which is outside the configurable range.
- **RHEL 9, Rocky 9 — audit log group (6.2.4.4)** accepted group `audit` and an unset `log_group`; both the file group and
  `log_group` must be root or adm.
- **RHEL 9, Rocky 9 — log file access (6.1.3.1)** lacked the service-account and package-manager classes of the v3.0.0
  table (a 0644 `dnf.log` failed wrongly; a service-account log was not classed). README, SSSD and gdm logs are no
  longer special cases.
- **Audit rules were checked in the running rule set only** on RHEL 9, Rocky 9, Amazon Linux 2023, Ubuntu 24.04 and 26.04,
  Debian 12 and 13 and SUSE 16, and several syscall checks ignored architecture. Each rule is now required on disk and
  running where the audit procedure reads both, and for b32 and b64 exactly where the procedure names both.
  RHEL 9 6.2.3.10 requires an execution rule with both auid filters for every privileged command.

### Breaking — audit-rule facts (RHEL 9 family, Ubuntu, Debian, SUSE, Amazon Linux 2023)

`auditd.rules` (the lines of `/etc/audit/rules.d/*.rules`) must be collected separately from `auditd.active_rules`
(`auditctl -l`). A collector that supplies only the running rules now gets "evidence missing" on the audit-rule
recommendations; one that fills both from the same text passes without proving the on-disk state. RHEL 9 and Rocky 9
6.1.3.1 also read `log_file_permissions.analysis[].owner_has_login_shell` and `.owner_primary_group`.
`examples/rhel9/facts.json` carries on-disk and 32-bit rules to match and still reports 25 of 352 controls failing.

### Added — ten CIS benchmarks rebuilt or added from their workbooks (batch 1, 2026-11-14)

Every module below is generated from the CIS workbook by a script in `tools/cis_generators/`. Each generator aborts on
any mismatch with the workbook in recommendation count, id, Automated/Manual status, profile or title keyword, writes
only files it generated, and carries no CIS text (ids and status only; our own wording). Automated recommendations are
decided from collected facts and fail closed with an "evidence missing" finding; judgement items are attestations.

| Module | Benchmark | Recommendations | Replaces |
|---|---|---|---|
| `benchmarks/cis/rocky_linux_9/` | CIS Rocky Linux 9 v3.0.0 | 352 | a copy of the Rocky 8 module |
| `benchmarks/cis/ubuntu_24_04/` | CIS Ubuntu Linux 24.04 LTS v2.0.1 | 332 | a copy of the Ubuntu 22.04 module |
| `benchmarks/cis/debian_12/` | CIS Debian Linux 12 v2.0.1 | 331 | new (`cis_debian_12`) |
| `benchmarks/cis/debian_13/` | CIS Debian Linux 13 v1.1.1 | 350 | new (`cis_debian_13`) |
| `benchmarks/cis/amazon_linux_2023/` | CIS Amazon Linux 2023 v1.0.0 | 243 | a six-control sample |
| `benchmarks/cis/kubernetes/` | CIS Kubernetes v2.1.0 | 134 | v1.10.0 label, under ten rules |
| `benchmarks/cis/docker/` | CIS Docker v1.9.0 | 117 | v1.8.0 label, a handful of rules |
| `benchmarks/cis/azure/` | CIS Microsoft Azure Foundations v7.0.0 | 128 | v3.0.0, far fewer rules than declared |
| `benchmarks/cis/network_devices/palo_alto/` | CIS Palo Alto Firewall 11 v1.2.1 | 79 | a handful of rules |
| `benchmarks/cis/windows_server_2016_modular/` | CIS Microsoft Windows Server 2016 v4.0.0 | 422 | `benchmarks/cis/windows_server_2016/` (about 45 checks), removed |

Framework keys and `.main.compliance_report` entrypoints are unchanged for every replaced module. Rocky Linux 9 and
RHEL 9 v3.0.0 are identical benchmarks, so `gen_rocky_linux_9.py` configures `gen_rhel_9.py` and aborts if the two
workbooks ever diverge. Debian 13 v1.1.1 and Ubuntu 26.04 v1.0.0 have the same 350 ids and titles and differ in one
audit procedure (6.2.3.2), so `gen_debian_13.py` overrides only that rule.

### Breaking — input contract changes for collectors

Replaced modules read new facts. Until a collector supplies them, those controls report "evidence missing" (they fail
closed; they never pass). New fact paths per module:

- **Ubuntu 24.04, Debian 12** (on top of the Ubuntu 26.04 contract): `initial_setup.motd_extra_files[]`,
  `ssh.openssh_version`, `packages.sudo-ldap`, `sudo.default_timestamp_timeout`, `netplan.dir_exists` (Ubuntu) /
  `auditd.netplan_dir_exists` (Debian); `auditd.tools` must include all six tools, `autrace` among them.
- **Amazon Linux 2023** (on top of the RHEL 9 contract): `firewall.nft_ruleset_raw`, `firewall.default_zone`,
  `ssh.crypto_policy_override_raw`, `pam.su_config_raw`, `pam.libuser_conf_raw`, `user_group.group_members`,
  `user_group.shadow_entries[].min_days`, `user_group.home_dotfiles[]`, `cron.{cron,at}_{allow,deny}_*`,
  `boot_security.kernel_args`, and `services["rpcbind.socket"]` / `services["systemd-journal-remote.socket"]` (Ansible's
  `service_facts` does not list socket units). The legacy `cis.amazon_linux_2023.compliance_summary` view the product's
  assessment playbook calls is kept and agrees with `.main`.
- **Kubernetes** (on top of the Kubernetes STIG contract): `api_server.authentication_config`, `etcd.member_count`,
  `kube_proxy.{flags,config}`, `files.{cni,kubelet_service,kubelet_config_dir}`, `service_accounts.default[]`,
  `network_policies.namespaces_without_policy[]`, `collection_status.{default_service_accounts,network_policies}`.
  Profile: `input.cis_profile.{level,role}`.
- **Docker**: everything under `input.docker` (docker info and version, effective daemon settings, inspect lists for
  networks, containers and images, daemon file ownership and modes, swarm state, `docker.policy`), plus the shared
  `auditd.active_rules[]`. Profile: `input.cis_profile.{level,swarm}`.
- **Azure**: per-service resource lists (identity and role assignments, diagnostic settings and alerts, NSGs,
  application gateways, Front Door, network watchers and flow logs, Defender pricings and contacts, VMs, Key Vaults with
  keys/secrets/certificates, Managed HSMs, Bastion, public IPs, storage accounts). None of the v3 paths is read.
- **Palo Alto**: `input.panos_config` is `show config running` converted to JSON, plus `licenses[]` and the operator
  lists `site.{untrusted_zones,internet_zones,url_block_categories}`. The old `mgt_config.users.entry` shape is not read.
- **Windows Server 2016**: the 2019/2022 modular contract (`registry`, `registry_users`, `audit_policy`, `secedit`,
  `attestations`, `cis_profile`). The product names the old directory in three places, which must point at
  `benchmarks/cis/windows_server_2016_modular` in the PR that bumps the library pin: `ansible/vars/framework_catalog.yml`,
  `ansible/playbooks/seed_framework_catalog.yml` and `ansible/playbooks/load_opa_policies.yml`. The framework key
  `cis_windows_server_2016` and its entrypoint are unchanged. No other product file reads a removed package; the
  Amazon Linux 2023 playbook's legacy `cis.amazon_linux_2023.violations` and `compliance_summary` paths still resolve.
- **Known naming drift, to settle before the collector is written:** Ubuntu 24.04 reads `netplan.dir_exists` and
  Debian 12 reads `auditd.netplan_dir_exists` for the same fact.

### Fixed — generators no longer delete files they did not write

- The CIS Windows generators removed every `.rego` in their directory before writing, which would have deleted the
  framework-key bridges `cis_windows_2019_key_main.rego` and `cis_windows_2022_key_main.rego`. They now delete and
  overwrite only files whose header names the generating script, and abort rather than touch anything else
  (`gen_windows_server_2022.py`, `_2019.py`, `_2016.py`, `gen_windows_10.py`, which Windows 11 reuses). Every generator
  in this batch follows the same rule.
- CIS Azure 9.2.4 accepts a TLS 1.3 storage minimum (it required exactly TLS 1.2).
- The XCCDF section export accepted bare recommendation numbers only from modules on a workbook-verified list,
  so five replaced platforms dropped out of it; the ten workbook-generated directories are now on the list (33
  platforms, 7,047 sections, was 29).
- `cis_debian_12` and `cis_debian_13` are in `tests/framework_keys/test_keys.rego`, so the per-key report contract
  covers them.

### Added — a first run that scans something real

- `examples/rhel9/facts.json`: facts for one fictional RHEL 9 web server that the CIS RHEL 9 benchmark evaluates
  to a mixed result (352 controls, 327 pass, 25 fail for ordinary reasons such as root SSH login, a short
  password length and an unscheduled AIDE check). The README's first command now evaluates it; the no-facts
  fail-closed run comes second. `examples/rhel9/check.sh` asserts the exact result so the sample cannot rot.

### Fixed — site figures, search metadata, FedRAMP page

- The homepage said 864+ policies because nothing ran its generator; `build_site.py` now runs it and takes every
  figure from the counted metrics. Every page carries a canonical link, Open Graph and Twitter tags; the
  homepage carries SoftwareSourceCode structured data; the sitemap has a date per page; FedRAMP has a standard
  page; the footer links the public AAC repository and `llms.txt`. `llms.txt` gains a quickstart, the
  entrypoint convention, the report fields and the bundle reference. Gatekeeper package metadata restamped to
  2.5.0.

### Fixed — metadata vocabulary covers SUSE 16, OPNsense and Intune Defender Antivirus

- `scripts/metadata_vocabulary.json` gains the domains `suse`, `opnsense`, `endpoint`, `intune` and `antivirus`,
  which 28 modules already used; `make metadata` now fails only on the two `enforcement/git/` files that have
  no METADATA block (a protected path, left for an approved commit).

## [2.5.0] - 2026-11-13

The November 2026 freshen-up: formatting sweep, every framework key resolves fail-closed and reports `total_controls` and `failed_controls`, a line-by-line semantic review of the 690 modules never reviewed (172 defects fixed, generators corrected at the source), DISA STIGs on the October 2026 library (RHEL 8/9/10, Ubuntu 22.04/24.04, Amazon Linux 2023, SLES 15, Windows 11, Server 2016/2019/2022/2025), CIS Windows 10/11 Enterprise, CIS Apache 2.4 v2.4.0, CIS MCP Server complete, SAP Security Baseline, AS9100D, the standards-registry sweep, regenerated exports. Entries below were collected under Unreleased since 2.4.2.

### Fixed — line-by-line semantic review of the 690 modules never reviewed (2026-11-13)

Seventeen reviewers read every policy module outside the October review (691 files, about 206,000 lines); 518
were clean. Of 186 findings, 172 were reproduced with a probe and fixed, each with a regression test (463 new
tests); the rest are recorded as decisions. Rules now fail closed: a control whose evidence is missing raises
an "evidence missing" finding. Counted checks rise from 23,776 to 24,009, almost all of it those rules.

- **CIS Linux.** SSH timeouts no longer accept 0 (RHEL 8, Rocky 8/9, Amazon Linux 2023, Ubuntu 20.04 to 24.04,
  Debian 11); the mail-agent local-only check treats 127.0.0.1 as loopback and 0.0.0.0 as open, and the rsyslog
  remote-receive check matches `imtcp` loaded with parameters (RHEL 9, SUSE 16, Ubuntu 26.04); the RHEL 8
  sudoers include-directory check can match; Ubuntu 22.04/24.04 and RHEL 8 apply the Level 2 profile;
  `failed_controls` counts distinct control ids in nine legacy mains.
- **CIS other.** Kubernetes 2.1, Docker 3.1 and PAN-OS 3.1 fire on either wrong value; Kubernetes file modes are
  compared as octal bits; Azure, AWS and Microsoft 365 checks fail closed on missing fields; Entra 5.2.2.3 and
  5.2.2.8, SharePoint sharing and Teams 8.5.8 corrected; Windows 10/11 "Disabled or Not Installed" service rows
  accept an absent service; Windows Server 2016 and the legacy 2022 module fail closed.
- **DISA STIG, Windows.** Legal-notice rules require a non-empty banner instead of comparing to placeholder text;
  polluted registry paths cleaned (four Windows 11 rules, one Server 2016 rule); multi-line values parsed, which
  corrects AllowTelemetry, DODownloadMode and ConsentPromptBehaviorAdmin. Fixed in `gen_windows.py`.
- **DISA STIG, Linux and databases.** RHEL 8/9/10 CAT I rules fail closed on missing facts; RHEL 10 `compliant`
  means no open finding at any category (`cat_i_compliant` is separate); ClientAliveCountMax 0 no longer passes;
  RHEL 8 ciphers and MACs must all be in the approved set. Oracle Linux 8/9: seven rules that decided on an
  unrelated setting now read the setting their title names. Provisional until rebuilt from DISA's XCCDF; twelve
  more rules there are flagged. OpenShift 4: six controls with no matching fact report Open.
- **Federal.** FedRAMP treats a missing impact level as a finding and runs the Moderate/High checks; eight CMMC
  domain files can no longer be compliant while a practice fails; NIST 800-53 AC-15/16/21/23/24/25 have
  violation rules; NIST 800-171 `failed_controls` counts distinct requirements.
- **Privacy, management, financial.** GDPR `compliant` covers all computed controls; HIPAA audit retention is
  2,190 days, TLS below 1.2 fails, numeric thresholds fail closed; SOC 2 produces its report on a failing run;
  PCI DSS `compliant` agrees with the overall flag; CIS Controls 15.3/15.4 are IG2; ISO 27001 weak-algorithm
  matching is normalised.
- **Critical infrastructure.** NERC CIP: a high- or medium-impact system with no ESP, PSP, access-point,
  physical-control or personnel records is not compliant, CIP-002/014/015 findings are listed, and records
  without an id keep their violation. IEC 62443: empty input scores 0 of 51 SRs (was 32). AMI, CRA, digital
  sovereignty and CFR Part 11 corrections.
- **Governance and enforcement.** A disabled AI system is denied; GEISA API checks fail closed; waiver matching
  respects control-id boundaries; provider sources must be https; crypto-miner and Ansible findings are no
  longer dropped when a name is missing.

### Fixed — generators reproduce the fixes (root cause)

- The defects above that sat in generated modules came from the generators' logic tables and templates, and a
  patched output is undone by the next regeneration. `gen_rhel_9.py`, `gen_suse_16.py`, `gen_ubuntu_26_04.py`,
  `gen_windows_10.py`, `gen_windows_11.py` (with `windows_lib.rego.tmpl`) and `tools/stig_generators/gen_windows.py`
  were fixed and re-run against their sources: each now reproduces the committed module. `import_sap_baseline.py`
  gains a per-check override table that aborts if SAP's upstream condition changes; both Oracle generators emit
  the corrected 6.1.2. Regression tests the generators would have deleted are emitted by the generators.
- Known and not yet fixed: the CIS Windows Server 2019/2022 generators delete every `.rego` in their directory,
  including the framework-key bridges, and `gen_oracle_linux.py` still derives rules by title.

### Fixed — six framework-key bridges dropped every finding (semantic review 2026-11-13)

- `cis_rhel10`, `cis_ubuntu_2004`, `cis_ubuntu_2204`, `cis_ubuntu_2404`, `cis_windows_2019` and `cis_windows_2022`
  read `compliant` and `violations` from their target package, which only defines them inside
  `compliance_report`. With facts supplied the bridged report showed `violations: []`, `violation_count: 0` and
  `compliant: false`, whatever the host looked like. They now read the target report's fields, and
  `tests/framework_keys/test_keys.rego` asserts each one carries its target's findings.

### Fixed — checks that passed silently when their evidence was missing

- In Rego `not f(input.missing)` is undefined, not true, so the rule never fires. All 164 such sites were
  classified by whether their control raises a finding on empty input: 59 were guarded by an evidence-missing
  rule, 39 sit in pass predicates that already fail closed, and 68 were silent. Those 68 now read the fact with
  `object.get` and fail closed: the auditd boot-parameter and log-retention checks (4.1.1.3, 4.1.1.4, 4.1.2.1,
  4.1.2.3) in CIS RHEL 8, Rocky 8/9, Amazon Linux 2023 and Ubuntu 20.04/22.04/24.04; rsyslog file-create mode
  and sudoers mode in Debian 11, RHEL 8 and Ubuntu 24.04; CIS OCI 1.4 and 1.5; five CIS Windows Server 2016
  advanced-audit entries; and the SLSA gate, where a verified signature with no signing identity, or
  provenance with no builder id, raised nothing.
- `csa_ccm` and `ncsc_caf` carried a hardcoded empty `violations` list, so a failing run stored no findings.
  csa_ccm now lists the sixteen domain modules' findings and ncsc_caf one finding per contributing outcome
  that is not achieved.

### Fixed — every framework key reports failed_controls, never above total_controls

- `total_controls` stays the control count. Findings can outnumber controls (fail-closed and input-contract
  notices are findings, not controls), which is why 32 keys showed more findings than controls on empty input.
  The 55 keys that had no `failed_controls` now report one, capped at `total_controls`; the other 35 already did.
  Consumers derive passed = `total_controls` - `failed_controls`, not total minus the finding count.
- `tests/framework_keys/test_keys.rego` asserts a numeric `failed_controls` between 0 and `total_controls` for
  all 90 keys. This closes the item left open under the `total_controls` entry below.

### Fixed — every framework key reports total_controls and a violations list

- The product's generic assessment playbook refuses a report without `total_controls` and derives
  passed = total - failed from it. Nineteen of the 90 framework keys returned a report without it (the ten
  `#275` bridges plus as9100d, digital_sovereignty, fisma, gdpr, hipaa, pci_dss, soc2, sox and tsa_pipeline),
  and gdpr, pci_dss and sox had no `violations` list at all, so a failing run stored zero findings. Every key
  now carries a numeric `total_controls` (the module's control universe, never below the finding count, the
  pattern #286 set for the AMI keys), a `violations` array and `violation_count`; the fail-closed default
  reports count as one control with one finding. gdpr and pci_dss name the failing module or requirement;
  hipaa lists every part's findings against the sum of the parts' control totals; sox lists the six sections'
  findings against its 35 attested checks; tsa_pipeline's `total_requirements_evaluated` is now the real
  rule count (153; the literal 112 was below the 129 findings an empty run raises).
- `tests/framework_keys/test_keys.rego` asserts the contract for every key on empty input, so a key that
  drops `total_controls` or `violations` fails CI by name. Still open: 32 keys (every STIG key, by its two
  input-contract notices; ccpa, eu_ai_act, iso27001, nist_800_171, swift_csp and others by more) raise more
  findings than their declared `total_controls` on empty input, so passed = total - failed goes negative
  there; flooring those modules at the finding count is the next change, after which the test gates it.

### Fixed — AMI framework-key bridges (#286)

- `ami_device`, `ami_headend` and `ami_nist_ir7628` carry `total_controls` (16 per device, 19, 32; floored at the finding
  count) and `ami_device.main` reads the module's `all_violations`, so a tampered meter no longer reports
  `compliant: false` with an empty findings list.

### Changed — README rewritten for people

- The front page is now 120 lines: what the library is, a two-minute try-out that shows the fail-closed result,
  how the entrypoint and report work, the eight-row inventory, a "find your way in" table and the links out. The
  framework coverage table and the CIS, IEC 62443, TSA and NERC-CIP sections moved unchanged to
  `docs/FRAMEWORKS.md`; the directory tree and loading options to `docs/TAXONOMY.md`; the list of other
  Rego projects to `docs/COMMUNITY.md`. Every figure CI checks stays on the page.

### Changed — generated site pages and converter exports caught up with main

- `scripts/build_site.py`, `make oscal`, `make crosswalk`, `make xccdf` and the Gatekeeper `build.py` were re-run so
  the committed site (new STIG and AS9100D pages, sitemap, llms.txt), the OSCAL/crosswalk dists and the Gatekeeper
  template match the modules on main; `make check-converters` passes again.

### Fixed — AS9100D evidence validation (external review, 2026-11-11)

- **Malformed, empty or incomplete evidence never counts as a pass** in `frameworks/management/as9100d/`. The
  review found four defects, all reproduced before the fix: (1) calibration and corrective-action rows passed with
  missing or unparseable dates (`{"id": "x"}` alone, `calibration_due: "bad"`, an open corrective action with no
  `due_on` all gave 70/70); (2) KPIs with no target were skipped (value 0, no target: 70/70); (3) empty records
  counted as evidence (blank traceability ids/serials, `validated: true` with no id or date, a baseline with an
  empty `approved_by`); (4) empty lists passed the sibling rows (no suppliers still passed 8.4.2/8.4.3, no
  measuring equipment 7.1.5.2, no nonconformances 8.7.2, no corrective actions 10.2.2). Now every required field
  is tested through `object.get`: absent, null, blank, wrong-typed or (for dates) unparseable values are evidence
  missing and the row fails naming the field; ids must be non-blank and unique within their list; dates parse and
  compare numerically; KPI targets are required and numeric; list rows need at least one record. A period with no
  nonconformances or corrective actions is declared, not implied: `nonconformance.none_occurred: true` /
  `corrective_actions.none_occurred: true` plus the row's attestation (`8.7.1`/`8.7.2`, `10.2.1`/`10.2.2`);
  the declaration alongside records is a contradiction. Suppliers and measuring equipment have no such case.
- **Coverage and wording.** 8.3.4.1 (design and development verification and validation testing, aerospace
  addition) is its own attested row; clause 9.1.2 keeps its single clause id and is decided two ways — on-time delivery
  and conformity KPIs from evidence, and customer feedback, complaints and corrective-action requests attested
  under `attestations["9.1.2"]` (a `9.1.2-feedback` companion id was tried and dropped: consumers expect real
  clause numbers). "Within the past year" is the twelve months ending on `as_of` via `time.add_date` (the same
  calendar date one year earlier counts; a 365-day count failed the exact anniversary across a leap day).
  The module header states the grouped model (7.5.3.1/.2 under 7.5.3, 8.2.3.1/.2 under 8.2.3), the past-year
  rule, the `none_occurred` keys, and that the exports' 88 controls are the 71 rows plus 17 template controls. `attestations: false` (or any non-object) now carries the contract violation
  in the report; an `as_of` that does not parse is a contract violation. 71 rows (18 fact, 53 attested);
  258 tests (43 new, one per finding and sub-case, each asserting the row fails and the message names the path).

### Added — SAE AS9100D aerospace quality management (`frameworks/management/as9100d/`)

- **First industry QMS standard in the library.** SAE AS9100 Rev D (IAQG 9100:2016, built on ISO 9001:2015) at
  clause granularity: **71 rows** across clauses 4–10 in seven self-contained clause packages (`as9100d.context`,
  `.leadership`, `.planning`, `.support`, `.operation`, `.performance`, `.improvement`) rolled up by `as9100d.main`
  at `/v1/data/as9100d/main/compliance_report`. Every aerospace addition is a row: 8.1.1 operational risk
  management, 8.1.2 configuration management, 8.1.3 product safety, 8.1.4 counterfeit parts, 8.3.4.1 verification and validation testing, 8.4.1–8.4.3 external
  providers and flow-down, 8.5.1.1 equipment/tools/software, 8.5.1.2 special processes, 8.5.1.3 first article
  inspection, 8.5.2 traceability, 8.5.3 customer property, 8.5.6 control of changes, 8.6 release, 8.7 nonconforming
  outputs, 9.1.2 on-time delivery and conformity, 9.2 internal audit, 9.3 management review, 10.2 root cause and
  human factors, 10.3 continual improvement. **18 rows are decided from evidence** AAC already collects
  (configuration baselines and drift dispositions, approved change records, SBOM/provenance against approved
  sources, supplier register with status, past-year performance review and flow-down acknowledgement, lot/serial
  traceability, validated tooling and software, calibration register with no overdue due dates, nonconformance
  dispositions incl. customer authorization for use-as-is/repair, corrective actions with root cause, human factors
  and overdue tracking, audit and management-review dates within the past year, OTD/conformity KPIs against
  targets); **53 are attested** (`input.as9100d.attestations["<clause>"] == true`; `input.as9100d.as_of` pins the
  date). Fail-closed: empty input fails all 72 rows with an explicit reason (`not attested` / `FAIL-CLOSED: no
  evidence at input.as9100d.<path>`), unknown clause ids and a non-object attestations container are flagged, and a
  clause module missing from the store is itself a violation. Clause numbers and short titles only — AS9100D and
  ISO 9001 are licensed and no requirement text is reproduced; sources in the module header. 258 tests (one pass
  and one fail case per row, evidence-missing and failing-evidence cases per fact row, full fixture, empty input,
  report shape, roll-up, framework key). Vocabulary: source `sae`, domains `aerospace` and `quality`. Registry row
  added: the successor is renamed IA9100 and follows ISO 9001:2026 (published 2026-09-16), no publication date yet.

### Changed — CIS Apache HTTP Server 2.4 Benchmark v2.4.0 (`benchmarks/cis/apache/`)

- **Rebuilt from the CIS workbook.** v2.3.0 is deprecated upstream (v2.4.0, October 2026). The previous module was
  hand-written with its own numbering: 142 checks over 8 invented sections (1.1 "installed from source", a section 1
  that duplicated section 3, ids such as 5.22 / 6.16 / 7.14 that the benchmark does not have). The module is now
  generated by `tools/cis_generators/gen_apache.py` (the `gen_nginx.py` pattern, shared `cis_genlib.py` emitter) from
  `dump_workbook.py` output: all **86 recommendations** (57 Level 1, 29 Level 2), ids, levels and Automated/Manual
  status read from the workbook, titles rewritten by `neutralize.py`. 6 judgement recommendations (1.1, 1.2, 1.3, 2.1,
  4.2, 5.13) are attestation booleans under `input.apache.attest`; the other 80 (43 Automated plus 37 Manual whose
  audit is a directive, permission or probe comparison) are decided from collected facts and fail closed with an
  evidence-missing message. Sections 11 (SELinux) and 12 (AppArmor) are selected by `input.apache.platform.mac`;
  absent means both apply. The package `cis.apache_2_4` and its entrypoints (`compliant`, `violations`,
  `compliance_report`, `findings`) are unchanged; the input contract is new and documented in the module header
  (directives as `{name: [values]}`, one entry per `<Directory>`, `httpd -M` module list, permission and probe facts).
- Tests: 292 (265 generated: pass, fail and evidence-missing per recommendation, plus applicability, proxy exception
  and 25 helper tests re-pointed from the 2026-10-17 regression file), up from 30 across two files.
- `STANDARDS_UPDATE_REGISTRY.md` gains a CIS Apache row; `tools/cis_generators/README.md` documents the generator.

### Added — CIS MCP Server Benchmark v1.0.0 sections 6, 8 and 9 completed

- The three sections were written from a partial PDF with bare `true` attestations. Checked against the CIS workbook
  (55/55 ids, levels and Automated/Manual status match), the seven Manual recommendations whose audit procedure
  confirms several components separately now take the structured attestation the other sections use
  (`_parts`, every part true, a bare `true` is rejected): 6.1 (4 parts), 6.3 (4), 8.1 (3), 8.2 (4), 8.3 (4),
  9.1 (5), 9.3 (5). The Automated checks 6.2 (secret scan, inline manifest secrets) and 9.2 (sentinel probes,
  MAC profile, denial logging) already matched the workbook audit and are unchanged. 21 new tests
  (bare-true rejected, each part required, pass per recommendation). `STANDARDS_UPDATE_REGISTRY.md`: the CIS MCP
  row is no longer PARTIAL.

### Removed

- `benchmarks/cis/web_servers/apache/` (`cis.server.apache`, `cis_web_servers`): a legacy hand-written Apache module
  that duplicated `benchmarks/cis/apache/` with 37 checks and no benchmark ids. Nothing in the repository referenced
  its package. `benchmarks/cis/web_servers/mysql/` stays.

### Changed — standards registry November 2026 sweep; CIS Controls citations harmonised to v8.1

- `STANDARDS_UPDATE_REGISTRY.md` v1.1 (2026-11-11): every row checked against its watch source. All eight
  "verify" flags cleared with the confirmed cadence (800-53 patch releases, ISO 27001, SOC 2 points of focus,
  IEC 62443 per-part, AI RMF profiles, HITRUST, TISAX ×2). Six "pending" rows had already shipped in 2.3.x–2.4.x
  and now say so (CISA CPG #179, EU AI Act #175, DORA #177, NY DFS #176, ITAR #178, FedRAMP 20x #180). Rows
  that moved: **CMMC** — Phase II (was 2026-11-10) suspended by DoW on 2026-07-13, no outcome yet; **COBIT 7**
  launch slipped from 2026-10-27 to "November 2026" (#194 stays open); **SWIFT CSP** — module pins CSCF v2024,
  upstream v2026 (attestation due 2026-12-31) and v2027 published; **HITRUST** — module v11.3.0, upstream v11.9.0
  (2026-09-24), v11.0–11.3 decommissioned; **TISAX** — module ISA 6, upstream VDA ISA2027 (applies to orders from
  2027-01-01); **MITRE ATLAS** v2026.10; **SCuBA** ScubaGear v2.0.0; **NERC CIP** CIP-003-9 / CIP-012-2 effective,
  CIP-015-2 approved 2026-08-10; **CIS** Sep/Nov 2026 releases (Kubernetes v2.1.0, Docker v1.9.0, AWS v7.1.0,
  AKS v2.1.0, ESXi 9, IOS XE) against the directory pins; **CIS EKS** row corrected to the v2.0.0 the module
  carries; **NIST SP 800-53** r5.2.0 (2025-08-27) additions noted as not yet in the module; **DPDP** Rule 4 in
  force 2026-11-13; **UK DCC** ISN 2026/01–02 and the 2026-12-31 L0 ask; **NIS2** CJEU referrals (2026-07-08);
  **EU AI Act** new Art. 5 prohibitions apply 2026-12-02. Rows added for **CIS Controls v8.1** and the **SAP
  Security Baseline v2.6**. None of the modules named above changed in this PR; the behind-upstream ones have no
  issue yet. The CIS MCP §6/8/9 PDF and the Cyber AI Profile public draft remain pending upstream.
- **CIS Controls citations harmonised to v8.1** (June 2024, the current release; v9 has no date). The 18
  `frameworks/management/cis_controls_v8/c*.rego` violation messages read "CIS Controls v8 %s (IG%d)" while the
  METADATA titles, the orchestrator's `framework` string and the safeguard tables were already v8.1; the four
  `governance/estate_continuity` messages that cite safeguards 1.1/1.2 and three docs
  (`docs/CONTROL_CORRELATION_PATTERN.md`, `docs/FRAMEWORK_ROADMAP.md`, `converters/exports/oscal/README.md`)
  likewise. Package names (`cis_controls_v8`) and directory names are unchanged; OSCAL `dist/` regenerated (which also
  picks up four "turned on on" → "turned on for" message fixes from #269 that the committed dist had missed:
  CIS Azure, FortiGate, OCI ×2 — and, after merging main, the seven `compliance_report` exposures from #275).

### Added — CIS Windows 10 Enterprise v5.0.0 and Windows 11 Enterprise v5.1.0, rebuilt from the CIS workbooks

- `benchmarks/cis/windows_10_modular/` (package `cis_windows_10`): all **501** recommendations of the Windows 10
  Enterprise v5.0.0 benchmark -- 499 evaluated from facts, 2 Manual (1.2.3, 2.3.11.6) by attestation; 337 Level 1,
  102 Level 2, 49 BitLocker and 13 Next Generation Windows Security (the last two opt-in through
  `input.cis_profile`). `benchmarks/cis/windows_11_modular/` (package `cis_windows_11`): all **535** recommendations
  of Windows 11 Enterprise v5.1.0 -- 533 evaluated, 2 Manual (1.2.3, 2.3.11.5); 373 Level 1, 117 Level 2, 45
  BitLocker. Both are generated by `tools/cis_generators/gen_windows_10.py` / `gen_windows_11.py`, the Windows
  Server 2022 generator with the workstation profile model (level, bitlocker, next_generation; no server role),
  on the same fact contract as the Windows Server modules (`registry`, `registry_users`, `audit_policy`,
  `secedit`, `attestations`). Per recommendation: registry checks derived from the audit procedure with the
  operator from the title (Windows 10: 396 single, 9 multi-value, 4 must-not-exist, 11 per-user, 1 numbered-values
  key; Windows 11: 430 / 9 / 4 / 11 / 1), 38 user rights, 27 audit subcategories, 13 secedit account-policy and
  security-option keys per benchmark. Fail-closed `main.compliance_report` entrypoint; a recommendation whose input
  was not collected is not assessed and counted as failed. 1,544 and 1,645 generated tests (a compliant
  workstation per benchmark, every recommendation broken in turn, every input removed in turn, profile scopes
  against the workbook counts). `check_cis_ids.py` and `check_cis_coverage.py` pass against the two new
  keyword-digest enumerations.

### Removed — the superseded single-file Windows 10 (v4.0.0, 11 checks) and Windows 11 (v5.0.1, 210 of 267) modules

- `benchmarks/cis/windows_10/` and `benchmarks/cis/windows_11/` (packages `cis_windows_10` -- the name is reused by
  the new module with a different contract -- and `cis.windows_11`). Nothing in this repository or in the
  compliance repo's playbooks referenced either package; the OSCAL, crosswalk and XCCDF exports, the site index,
  the coverage scan and the README counts are regenerated. Consumers of the old `cis_windows_10` package move to
  `cis_windows_10.main.compliance_report` with the Windows Server fact shape.

### Changed — Windows STIGs refreshed to the October 2026 DISA library

- `benchmarks/stig/windows_11` V2R8 → **V2R11** (30 Sep 2026): 117 of 257 rules generated (was 102 of 256; WN11-SO-000080
  left the catalog, 16 rules are new or newly derivable). `windows_server_2022` V2R9 → **V2R11**: 103 of 277 (was 104 of 279;
  WN22-SO-000140 left). `windows_server_2025` V1R2 → **V1R4**: 94 of 291 (was 95 of 292; WN25-SO-000140 left; WN25-DC-000320
  moved under an unchanged title — the check now reads `LDAPServerEnforceIntegrity = 1`, not `LDAPServerIntegrity = 2`).
  Rule titles are unchanged for every id kept on all three platforms.
- `windows_server_2016` **V2R10** (103 of 273) and `windows_server_2019` **V3R9** (104 of 282) are generated platforms again:
  both were marked sunset against the July 2026 compilation, but the October 2026 library ships them. Each replaces a
  5-finding hand-written stub that carried Windows Server 2022 rule ids. Package names (`stig.windows_server_2016`,
  `stig.windows_server_2019`, their `.main` aliases) are unchanged.
- `windows_10` removed: DISA's final release is V3R6 and the platform is absent from the library. Recorded in
  `benchmarks/stig/SUNSET.md` (new); the stub stays in git history. 23 STIG platforms, 182 OSCAL catalogs.
- `tools/stig_generators/gen_windows.py` reads the `parse_xccdf.py` catalogs (version/release/date fields, DISA's
  `high/medium/low` mapped to CAT I/II/III), emits the `# METADATA` block itself, drives every platform from one table,
  and stamps "October 2026 library, verified 2026-11-10" in the headers.

### Fixed — Windows registry derivation reads the whole Value line

- The generator took the first number of a DISA Value line and ignored the rest, which PR #248 had fixed by hand for one
  rule (WN22/WN25-CC-000130). It now reads the line as written, on all five platforms: `in {…}` for "X, Y, or Z"
  (DriverLoadPolicy 1/3/8, AllowTelemetry, HypervisorEnforcedCodeIntegrity 1/2, RequirePlatformSecurityFeatures 1/3);
  `<=` / `>=` for "(or less)" / "or greater" where it read `==` (MaximumPasswordAge 30, InactivityTimeoutSecs 900,
  BitLocker MinimumPIN 6) with `> 0` for "excluding 0"; a second rule body for "(or if the Value Name does not exist)"
  (7 rules per server platform, 8 on Windows 11) so an absent value is not a finding once registry facts exist; and
  `to_number(...)` for numeric REG_SZ values, which were compared to the literal prose (`== "10 (or less)"`,
  `== "1 (Lock Workstation) or 2 (Force Logoff)"`) and could never pass. Two-value rules under one registry path
  (Hardened UNC Paths NETLOGON + SYSVOL, VBS EnableVirtualizationBasedSecurity + RequirePlatformSecurityFeatures) now
  check both values; a rule whose Value Name count the parser does not fully read is refused rather than half-derived.
  The #248 tests are kept and copied to Server 2016/2019.

### Changed — Linux DISA STIGs refreshed to the October 2026 library (verified 2026-11-10)

- **Generated platforms regenerated** (`tools/stig_generators/gen_linux.py`, catalog id hard-gate green, no pin
  retired or renumbered): Ubuntu 22.04 V2R9 → **V2R10** (22 of 191 rules, was 22 of 188), Amazon Linux 2023
  V1R4 → **V1R5** (23 of 187), SLES 15 V2R8 → **V2R9** (27 of 220, was 27 of 218). Title drift is editorial
  (DoD → DoW, hyphenation). The generator now reads the current `parse_xccdf.py` catalog shape, emits each
  module's METADATA block itself and names the library and verification date in one place.
- **RHEL 9 re-stamped by what each rule checks** (`tools/stig_generators/stamp_catalog.py`, new): the modules
  carried ids that named a different DISA rule than the logic next to them (the defect recorded 2026-10-13).
  Every one of the 143 findings was reviewed against the V2R10 check text and keyed on its fact: 104 are kept
  with the V2R10 stig_id, vuln_id, severity and title (99 of them re-pointed to a different id than they
  carried), **39 are removed** because V2R10 has no rule for what they check or another block already covers
  it (rsh-server, ypserv, xinetd, cups, bind, dhcp-server, httpd, samba, squid, rsync-daemon, net-snmp, avahi;
  pwhistory, PASS_WARN_AGE, audit `-e 2`, audit log directory mode, SUID inventory, cron.allow mode,
  unsigned packages, MaxAuthTries, Compression, Protocol; six duplicates of the FIPS / crypto-policy /
  smart-card rules). RHEL 9 V2R2 → **V2R10: 104 of 445** (was 143 findings against V2R2, 108 mis-keyed).
  Rules a module checks only half of (`conf.all` without `conf.default`) are stamped on the `all` rule; the
  `default` rule is uncovered, not invented.
- **RHEL 8 the same way**: V1R13 → **V2R8: 53 of 369** (was 73 findings; 20 removed, among them the
  `/etc/passwd`, `/etc/shadow` and `/etc/group` mode rules and the sshd IgnoreRhosts / HostbasedAuthentication /
  UsePAM rules, which the RHEL 8 STIG does not carry). The firewall block's header and identifiers, which
  disagreed with each other, are normalised.
- Tests follow the ids: the seeded-violation tests name the V2R10 / V2R8 rule, retired-rule tests are gone,
  `test_audit_logging_fixes.rego` (RHEL 9, all about the retired log-directory rule) is deleted.
- `gen_oracle_linux.py` overrides are re-keyed to the stamped RHEL 9 ids (53 keys moved, 8 removed with their
  source blocks); the Oracle modules themselves are unchanged in this release.

### Added — RHEL 10 V1R2 and Ubuntu 24.04 LTS V1R7 STIGs

- **`benchmarks/stig/rhel_10/`** (98 of 434 rules): derived from the re-stamped RHEL 9 modules by DISA rule
  title (`gen_oracle_linux.py rhel_10`, 45 reviewed overrides for RHEL 10's rewording, 1 look-alike refused —
  RHEL 10 has no OpenSSL crypto-policy rule). The six RHEL 9 rules with no RHEL 10 counterpart (two auditd
  actions, the grub password, FireWire, smart-card removal lock, OpenSSL) are not emitted.
- **`benchmarks/stig/ubuntu_24_04/`** (22 of 195 rules, 15 CAT I): the Ubuntu 22.04 logic table re-keyed by
  title (`gen_linux.py`, `UBTU_22_TO_24`); only the sshd Ciphers and MACs values differ and are taken from the
  24.04 check text. Both platforms carry the fail-closed `.main` alias and smoke tests.

### Added — every framework key resolves at `/v1/data/<key>/main/compliance_report`

- 38 framework-key bridge modules, one per product key whose package was named differently (every
  `stig_*` key onto `stig.<platform>.main`, `cis_rhel10`, `cis_ubuntu_2004/2204/2404`,
  `cis_windows_2019/2022`, `cis_openshift`, `nist_800_53`, `nist_csf`, `nist_ai_rmf`, `iso27001`, `cmmc`,
  `nerc_cip`, `iec_62443`, `ami_device`, `ami_headend`, `ami_nist_ir7628`, `crypto_miner_detection`,
  `sentinel_*`, `ai_governance`). Each lives in its framework's own directory so it ships in that bundle,
  and fails closed: no facts → non-compliant with an explicit finding, and the report object is always
  defined. Seven mains that named their report differently (`hipaa`, `gdpr`, `digital_sovereignty`, `sox`,
  `fisma`, `pci_dss`, `soc2`) now also expose `compliance_report` with an explicit `compliant`.
- `tests/framework_keys/test_keys.rego`: one test per product key (89) asserting the entrypoint resolves
  on empty input, is an object and is not compliant. Keys with no library counterpart are not bridged and
  are left for the product map to drop: `cis_cloud`, `cis_vmware`, `corporate`.
- README counts restamped by `scripts/count_controls.py --check-readme` (22,661 checks, 922 policy files).

### Changed — PQC Readiness cites the final NIST IR 8547

- `frameworks/federal/pqc/pqc_main.rego`: NIST finalized IR 8547, "Transition to Post-Quantum Cryptography
  Standards", on 2026-10-27. The header and the report's `sources` list cited the November 2024 initial public
  draft; both now cite the final. No rule changes: the deprecate-after-2030 / disallow-after-2035 schedule the
  checks quote is the one the final carries. `STANDARDS_UPDATE_REGISTRY.md` row updated; what is left to watch
  is the CNSA 2.0 FAQ, the FAR proposed rule and CISA's CBOM minimum elements.

### Added — SAP Security Baseline Template v2.6, ABAP stack (`benchmarks/sap/abap/`)

- **First application-suite baseline.** SAP publishes its Baseline Template checks as Focused Run CSA policies
  (`SAP-samples/frun-csa-policies-best-practices`, Apache-2.0); `scripts/import_sap_baseline.py` reads the
  v2.6 ABAP set (43 policies, 355 distinct check ids, pinned to commit `888f3c53`) and writes the registry
  (`sap_abap_baseline_registry.rego`, every check with level, requirement and whether this library assesses
  it) and one translated rule per host-decidable check (`sap_abap_baseline_checks.rego`): 127 profile,
  transport, kernel and CommonCryptoLib parameter conditions compiled from SAP's own expressions (equality,
  case-folded equality, numeric and between, enumerations, SQL LIKE and regex, wildcard parameter names,
  dotted versions). 11 more are hand-written (`sap_abap_baseline_manual.rego`): the three gateway ACL files
  and the message-server ACL, kernel and CommonCryptoLib age, kernel patch level per release (Note 2083594).
  The other 217 checks need user tables, authorizations, audit slots or RFC destinations and are listed as
  not assessable with the store named — the report's coverage is the registry's, never implied.
- **Canonical id = SAP's check id.** `PWDPOL-A_a.1`, `RFCGW-A_a secinfo.2` ... are public, stable and what
  an SAP auditor recognises. Profiles `critical` / `standard` / `extended` follow SAP's p1/p2/p3 priorities.
  An absent parameter fails its check ("not set in the collected facts"): the kernel default is not evidence.
- **One catalog, three views.** `compliance_report.projections` derives per-framework views from the same
  results through data-only mapping tables: the Baseline's own requirements (from the registry), the DSAG
  S/4HANA audit guide (section numbers only — the guide is all-rights-reserved; 26 parameters placed by
  where the guide names them, 11 requirements by subject) and NIST CSF 2.0 (all 106 subcategories listed;
  the assignment is this library's reading). A reference with nothing assessable is listed as
  `not_assessable`, never dropped.
- Input contract (`input.sap.abap.*`) and regeneration steps in `benchmarks/sap/abap/README.md`; 62 tests;
  vocabulary gains source `sap` and domains `sap`, `erp`.

### Changed

- **No verbatim CIS Benchmark text in `benchmarks/cis`.** Violation messages and comments keep the control id and now use the library's own wording for what the Rego evaluates (`tools/cis_generators/neutralize.py` rewrites generator titles; `scripts/check_cis_verbatim.py` fails CI on a copied recommendation sentence, with `scripts/cis_verbatim_allowlist.txt` for the exceptions). Packages, rule names, input shapes and results are unchanged.
- **CI compiles and tests on OPA 1.10.0 and 1.22.0.** The validate job is a matrix over both releases; a `validate-all` job keeps the required check name "Check and Test Rego Policies" and passes only when every leg passed. `docs/ENGINE_COMPATIBILITY.md` records the floor and the newest release tested.
- **Engine portability, step 1: no `some k, v in` inside set or array comprehensions.** rego-cpp (regopy) rejects that form with "Invalid collection" and refuses to load the whole module; 87 policy modules were affected; 85 are rewritten here (the other two, `enforcement/aap/extra_vars_control.rego` and `frameworks/financial/mas_trm/mas_trm_main.rego`, fail the per-file pre-commit check on main because they use definitions from sibling files, and follow separately). 244 comprehensions now use equivalent forms: `some v in X` when the key is unused, `some k; _ = X[k]` when the value is unused, `some k; v := X[k]` otherwise. Each form was checked on both engines (objects, arrays, sets, destructured values, indexed call results). The Windows Server 2022 generator and template emit the new forms, and regenerating reproduces the committed files. OPA results are unchanged: 991 evaluations of every affected directory's packages, on 721 inputs harvested from the test files plus empty input, are identical before and after (live timestamps masked), and 4,713/4,713 tests pass. Under regopy 1.5.2, 781 of 797 modules load with this change (was 701). Test files are unchanged; rego-cpp cannot compile the test suite anyway (see docs/ENGINE_COMPATIBILITY.md).

### Fixed

- **Every module now loads on its own, and the library compiles on OPA 1.22.** The product loads this library
  with one `PUT /v1/policies` per non-test file into an empty OPA server (`docker.io/openpolicyagent/opa:latest`,
  1.22.0 today). OPA 1.22 types a literal empty `{}`, `set()` or `[]` as having no members and rejects every
  index or iteration over it as `rego_type_error: undefined ref`, so 22 modules were rejected on upload and
  their frameworks were silently absent from the product's OPA while CI (OPA 1.10, `opa check <dir>`) stayed
  green: HIPAA Part 160 and Part 162 (`fact_basis := {}` / `_fact_pass := set()`), the eight CIS MCP Server
  sections with no multi-part attestation (`_parts := {}`; two of them also `_evidence_key := {}` /
  `fail := set()`), CIS FortiGate (`_v_wireless := set()`), CIS M365 v7 attestation (`NOT_IMPLEMENTED := {}`),
  the Kubernetes and RKE2 STIG cores (`some p in []` in 12 attestation-only rules) and eight Oracle Linux 8/9
  STIG modules with no CAT I rule (`cat_i_findings := []`). Each empty table is now built with a builtin
  (`object.union({}, {})`, `set() | set()`, `array.concat([], [])`), or the dead iteration is replaced by the
  literal it always produced; values, rule names, report shapes and all 15,132 tests are unchanged. The
  Oracle Linux generator emits the new form. One more module failed for the other reason a per-file upload
  can fail: `enforcement/aap/extra_vars_control.rego` called `_aap_team_name` from `owner_scope.rego`, which
  sorts after it, so it was rejected until its sibling arrived; it now carries the two-line helper itself.
  `scripts/check_per_file_load.py` (`make check-per-file-load`, and a CI step) starts a throwaway OPA server,
  uploads every policy file one at a time in sorted order, as the product does, and lists every module
  that is rejected. It does not prove every `find` order: `frameworks/financial/mas_trm/mas_trm_main.rego`
  still depends on `mas_trm_controls_a.rego`, which happens to sort first.

- **Fix decisions (2026-10-19): the 84 judgment items left open by the 2026-10-17 validation, decided by the maintainer and implemented.** 90 policy modules change, each fix with a test that fails on the old code; 6,919/6,919 tests pass on OPA 1.10.
  - **STIG `compliant` means no open finding at any category** (34 modules: Oracle Linux 8/9, RHEL 8/9). The old CAT-I-only meaning is kept as `cat_i_compliant`, also in each `compliance_report`. Modules without CAT I rules no longer report compliant with CAT II/III findings open. **Behaviour change for consumers that gate on `compliant`.**
  - **Undeclared applicability fails closed** (CRA authorised representative, FOSS exclusion, online marketplace, OSS steward; NERC CIP-002, CIP-008; EU AI Act Art. 50; GDPR joint controllers and SCC+TIA): an absent deciding fact raises "applicability not determined"; an explicit `false` is still not applicable.
  - **Every required rule now feeds `compliant` and `violations`.** NERC CIP-003–CIP-014 gain the violations that were missing for rules `compliant` already required (43 in CIP-004–013, plus CIP-003 R3/R4 and CIP-006); GDPR cookies and Art. 26, sovereignty and Amazon Linux 2023 log permissions are wired in. Dead helpers with no input source are removed (Arista and others). New control ids: IS-018 (proprietary API, was a reused IS-013), IS-019, SS-017, SS-018.
  - **Totals are computed, not quoted:** CIS AWS Foundations (19 evaluated, was 69) and pfSense (16, was 22), in the modules and their `*_main` roll-ups. `cis_rhel_9.rego` and the Amazon Linux 2023 roll-up are marked `custom.deprecated` with `superseded_by` the `*_main` package; they stay loadable because consumers still query them.
  - **Data contracts follow the docs:** CIP-004 reads `risk_assessment_completed` / `risk_assessment_date` (the nested form still works); CIP-013 and CIP-014 accept ISO-8601 and nanosecond dates; `corporate/backup_policy` policy rules no longer start with `test_` (opa test was running them); `soc2_main` imports the infrastructure packages the files declare, so `infrastructure_scores` resolves.
  - **Security gates:** OIDC `token_valid` checks `iss`, `aud`, `exp`, `nbf`, and the signature when a JWKS is supplied; Kubernetes admission denies bare image names (they resolve to Docker Hub) unless `docker.io` is allowed; a `${{ env.X }}` in a CI/CD run script exempts only the secret it wraps; SENTINEL-TF-002 says `::/0` for IPv6 findings.
  - **Interpretation:** FISMA RMF-R requires an authorization, not just a documented decision; CMMC Level 1 uses Level-1 practice flags; Kubernetes 4.2.9 accepts 0 or at least 5; an absent `--insecure-port` passes; an absent sudo `timestamp_timeout` passes (default 5 minutes); Ubuntu 22.04 logrotate is its own count; Oracle 19c modes use octal comparison; Windows 11 reports evaluation time in `assessed_at` only.
  - **CIS RHEL 9, found while building the compliance collectors:** `inactive_days: -1` (lock disabled) now fails CIS 5.5.1.4 instead of passing; absent `certificates.ca_bundle_intact` is reported as evidence missing instead of "CA bundle modified" (every host without the field got that false finding); the network section counts the `ipv6` input (was misspelled `ipv`).
  - Still open for a decision: OL9 package-absent semantics, RHEL 9 cups/nfs package checks, SOX scope and `sox_main` input contract, SOC 2 overall flag. Apache and VyOS items wait for the benchmark text.
- **Git playbook documentation audit (`enforcement/git/playbook_documentation.rego`), seven defects from the 2026-10-17 library validation.**
  - The upper-case placeholders (TODO, FIXME, TBD) were compared against the lower-cased value, so they never matched.
  - `audit_passed` used `every` over `input.playbooks`. It was true for an empty or missing list, and it ignored the DOC-021 short-task and DOC-030 staleness violations that `non_compliant_playbooks` counts. It is now false without playbooks and agrees with the per-playbook reports.
  - Staleness was measured from a fixed 2026-03 reference date. It now uses today unless the input pins `audit_year` / `audit_month`.
  - An empty play name returned `true` instead of the DOC-010 message (`else if` without `:= msg`).
  - The DOC-020 coverage percentage printed as `%!d(float64=…)`.
  - Empty or blank metadata strings counted as present for DOC-001, DOC-004 and the metadata score.
  - Ten regression tests are added; eight of them fail on the old module.
  - The module is now strict-clean, so CI's strict step covers all of `enforcement/` again.
- **Library-wide validation and fixes (2026-10-17): 755 defects fixed in 286 policy files, each with a test that fails on the old code.**
  - **How the defects were found:**
    - Every package was evaluated against empty input. 45 packages reported compliant with no evidence, and 18 were wholly undefined.
    - Agents reviewed 269 files (everything flagged by that evaluation, plus every file under 50 % test coverage) and found 788 defects.
    - A random sample of 30 high-severity findings was re-verified: 24 real, 6 real but overstated, 0 false.
    - The existing unit tests could not catch these. Most were generated smoke tests that only assert that a package loads or returns an object.
  - **The recurring defects, now fixed wherever they appeared:**
    - **Missing evidence passed.** A section with no facts, or with `{}`, produced no violations. Each check now emits a `CIS x.y: evidence missing — … not collected` violation, in line with the documented contract that empty facts fail closed.
    - **Rules without defaults inside object or array literals.** A failing control made its section, score or findings object undefined, so the failure removed its own violation. Affected: OpenShift 4, PCI DSS (all 12 requirements), SOC 2, SOX ITGC, nginx, ESXi and vCenter.
    - **File modes and umasks compared as decimal numbers or exact strings.** umask `022` passed the `027` check, and `0604` key and log modes passed. There is now a shared, tested octal helper with bitwise "no more permissive than" checks.
    - **Config text matched by substring, comments included.** For example, `#PermitRootLogin no` masked `PermitRootLogin yes`, and `contains("TLSv1")` matched TLSv1.2. Only active directives are parsed now.
    - **`contains()` applied to array-shaped facts.** These checks never fired. Affected: Cisco, MySQL, Apache modules, and RHEL access_control and filesystem.
    - **Values used as keys.** AWS IAM CIS 1.2 and 1.3 always passed.
    - **Applicability filters inside `every`.** In NERC CIP-005, 006, 007, 010, 014 and 015, one low-impact system failed the rule.
    - **Inflated roll-ups.** RHEL 9, RHEL 10 and Amazon Linux 2023 reported 99.28 % on empty input from a hard-coded 278-control denominator. Totals are now computed from the controls actually evaluated.
    - **Runtime errors.** Two `eval_conflict_error`s (FISMA ATO and corporate backup retention), plus divisions by zero.
  - **Notable single fixes:**
    - The Terraform gate now flags protocol `-1` and IPv6 `::/0` open to the world, and it no longer allows `{}`.
    - The Kubernetes gates now cover initContainers, CronJob templates and Pod-level host namespaces.
    - SOX no longer reports FULLY_COMPLIANT when ITGC fails.
    - GDPR transfers: US recipients qualify only through a verified EU-US Data Privacy Framework (DPF) certification, not by country name.
    - The CRA `foss_exclusion` module's `compliant` can be false again.
  - **Changes to existing behaviour that consumers will see:**
    - **Many CIS Linux and STIG sections now report "evidence missing".** No collector in the compliance repository sends these facts yet; the per-key list is in the fix reports.
    - **PCI DSS scope flags.** A requirement now counts as not applicable only when `in_scope == false` is explicit.
    - **Two existing tests changed.** The `test_soc2_main.rego` assertions pinned the undefined-score bug and were updated. The `eu_ai_act_main` `clean_minimal` fixture now declares all ten Article 5 sections. No test was deleted.
    - **Placeholder control IDs.** Newly wired Cisco, Juniper and RHEL 10 checks carry `UNMAPPED-<platform>-N` IDs until they are mapped to the CIS benchmark.
  - **Counts:**
    - The control-level count rises from 19,173 to 19,735. Most of the +562 are the new evidence-missing checks (about 410 new message lines), not new standard coverage.
    - The OSCAL catalogs grow by 195 controls.
    - The test suite grows from 4,713 to 6,669 tests.
  - **84 judgment calls were left unchanged for the maintainer.** Examples: whether STIG `compliant` should count only CAT I findings, whether undeclared applicability means not applicable, and the OIDC token checks.
- **CIS M365 v7 attestations no longer accept null or blank evidence.** `attestation_validation.rego` tested `attested_by`, `attested_on` and `evidence_ref` by truthiness, which fails only on `false` or undefined, so an attestation with `"evidence_ref": null` (or `""`, or a number) counted as attested and the control left the violation list. Each field must now be a non-empty string, the rule the Windows Server 2022 module already uses. Two regression tests (null evidence; blank, whitespace and non-string provenance) fail on the old rule and pass now.
- **STIG Windows Server 2022 / 2025: boot-start driver policy (WN22-CC-000130, WN25-CC-000130).** The rules passed only on `DriverLoadPolicy == 1`. The DISA check text (V-254344, V-278091) accepts 1, 3 or 8, treats an absent value as not a finding (the default enforces 3) and flags 7 ("All"). A host on the default or on CIS 18.9.13.1's value 3 was reported Open. Now 1/3/8 pass, 7 and any other value stay open, and an absent value passes only when registry facts were collected. Five tests per platform. The CIS Windows Server 2022 README's STIG cross-check now reads 88 of 92.

### Added
- **Provider change gate (`enforcement/provider/`, package `provider_change.main`): the OPA decision behind the `aac.tfprovider` `resource` module, 21 control-level checks (22,507).** Input is the planned-diff document of aac-tfprovider `docs/CONTRACTS.md` §4: one planned change to one resource, as the provider planned it, with sensitive values already masked as `__SENSITIVE__`. Output is `decision = {allow, reasons, policy_version, evaluated_rules}`. `allow` defaults to false and is true only when the `deny` set is empty; a document without `kind`, `version`, `action` or `resource_type` is denied with a PC-000 reason, so an empty or wrong document never passes. Seven rules, each with a rule-scoped METADATA title and the resource types it applies to: PC-001 public S3 ACLs (a canned public ACL or a grant to AllUsers / AuthenticatedUsers on `aws_s3_bucket`, `aws_s3_bucket_acl`); PC-002 `aws_s3_bucket_public_access_block` with any of the four protections false or unset; PC-003 ingress from `0.0.0.0/0` or `::/0` (`aws_security_group` inline ingress, `aws_security_group_rule`, `aws_vpc_security_group_ingress_rule`, `azurerm_network_security_rule` inbound Allow from `*` / `Internet`, `google_compute_firewall` with a world source range and an `allow` block); PC-004 replace or delete of a resource whose prior `tags` / `tags_all` / `labels` carry `protected = "true"`; PC-005 `owner` and `environment` on create / update / replace of the taggable AWS, Azure and GCP types in the package's `taggable_resource_types` data set (overridable with `with data.provider_change.main.taggable_resource_types as ...`); PC-006 create of `aws_iam_user_login_profile`, or of an `aws_iam_user` whose config declares a login profile. A masked value is never compared with an expectation (a masked tag counts as present; a masked `protected` value does not protect) and never appears in a reason. `compliance_report` is exposed as well, so the compliance repository's framework-map validator and generic assessment read the package like any other. 49 §4 fixture documents under `tests/fixtures/<name>/input.json` (allow and deny cases for every rule, loadable as-is with `opa eval -i`) and 78 tests. Routing: the compliance repository adds `provider_change: compliance` to `opa_framework_map` and a `provider_change` loader key.
  - **Review fixes (CONTRACTS.md v1.2).** A rule whose governing attribute is listed in `unknown_paths` fails closed with `cannot evaluate: <attribute> unknown at plan time` (PC-001 `acl` / `access_control_policy`; PC-003 `ingress`, the rule CIDR fields, Azure direction / access / sources, GCP direction / disabled / allow / sources), while a null or absent attribute not listed as unknown is the provider default and is judged as before; a masked (`__SENSITIVE__`) `protected` tag on replace or delete now denies (`protected tag is masked; cannot prove the resource is unprotected`); `google_compute_firewall` INGRESS with an `allow` block and none of `source_ranges` / `source_tags` / `source_service_accounts` denies (GCP defaults the source to `0.0.0.0/0`); the `taggable_resource_types` override accepts a set or an array; the unused `well_formed` rule is removed; the test helper that decides each fixture is a partial object rule instead of a function so `opa build -t wasm` (`make wasm`) compiles the test file. 54 fixtures, 99 tests.
- **DISA Kubernetes STIG V2R6 (all 92 rules) and RGS RKE2 STIG V2R7 (all 21 rules), 24 STIG platforms (22,486 control-level checks):** `benchmarks/stig/kubernetes/` regenerated from 23 rules to every catalog rule, new `benchmarks/stig/rke2/` (package `stig.rke2`, `stig.rke2.main` bridge with the same fail-closed gate as `stig_kubernetes_main.rego`). `tools/stig_generators/gen_k8s.py` rewritten with a two-way catalog gate.
  - **Fail closed rule by rule.** Every finding lists the evidence it reads; if any is absent it is Open with `detail` "<STIG-ID>: evidence missing — <field> not collected". Absence checks (`--basic-auth-file` not set, etc.) require the collection itself — the old `not input.x.flags["y"]` passed when kubelet or API server facts were never collected. Organizational checks are `input.attest.<key> == true`. Findings gain `check_type` and `detail`.
  - Kubernetes: 84 machine-checked, 1 machine + attestation, 7 attestation-only. RKE2: 15 / 1 / 5. RKE2 has its own input contract (`input.rke2.config`, the component args RKE2 renders, audit and PSA files, the `/etc/rancher/rke2` and `/var/lib/rancher/rke2` file table).
  - **Fixed meaning of existing rules (same ids and titles):** CNTR-K8-002640 tested `--tls-cert-file`/`--tls-private-key-file` (CNTR-K8-001440's check); it now tests `--kubelet-client-certificate`/`--kubelet-client-key`. CNTR-K8-002001 read the admission plugin list; DISA checks the PodSecurity feature gate on the manifests and kubelet. CNTR-K8-001162 is now read from the encryption config (secrets covered, identity not first) instead of a boolean. CNTR-K8-000290, 002010, 003110 are machine-checked instead of booleans; 001161 and 002011 use named attestations.
  - **Parser differentials closed (security review):** a flag is read only when exactly one key normalises to its name (components treat `a_b`, `--a-b` and `a-b` alike), so duplicated, repeated (list) or non-string values fail instead of passing on one spelling; absence checks see every spelling; `--feature-gates` entries are parsed like Go's `ParseBool` (`AllAlpha=1` is on) and unparseable or conflicting entries fail; kubelet `featureGates` values must be typed booleans; the legacy flattened kubelet keys are read only when the real key is absent; the encryption config and the RKE2 audit policy are evaluated first-match, as the API server does; `--request-timeout`/`--secure-port` zero in any form (`0s`, `00`) fails; ValidatingAdmissionWebhook is read from `--enable-admission-plugins` itself. Second review round: version-gated passes need a parseable 1.x `cluster.version` (absent, list, `latest`, `v2` fail; `1.30.2+rke2r1` parses); an absent PodSecurity gate is accepted only on 1.25+, older clusters must set `PodSecurity=true` everywhere; KubeletConfiguration values and defaults count only when the kubelet runs with `--config`; file modes must be strings, duplicate entries are all checked, and named paths (control-plane manifests and confs, kubelet.conf, PKI ca/apiserver crt+key, etcd member, the RKE2 entries DISA lists) must be present; empty cluster lists count only with `collection_status.<query> == "ok"`; RKE2 `*-arg` entries in config.yaml (and `+` drop-in keys) must match the running value. 80 probe tests cover these inputs.
  - **Input contract change for consumers:** `namespaces.user_resources_in_dedicated`, `secrets.sensitive_data_in_secrets_only`, `etcd.encryption_provider_configured`, `pod_security.policy_enforced`, `pod_security.admission_config_file_set` and `manifests.owned_by_root` and `api_server.admission_plugins` are no longer read; see the `gen_k8s.py` docstring for their replacements. The flattened kubelet keys `authentication_anonymous_enabled` / `authorization_mode` are still accepted.
  - `gen_crosswalk.py` replaced every `CNTR-*` mapping when joining one CNTR platform (it keyed on the first id segment); it now replaces only that platform's family. 800-53 spine: CNTR-K8 92 of 92, CNTR-R2 20 of 21, CNTR-OS unchanged (3,807 rules).
- **Estate continuity (`governance/estate_continuity`, package `estate_continuity.main`).** Tells an asset retired on purpose from one that went quiet or disappeared. Each host record (inventory presence, provider state, hours since last evaluation, last attempt outcome, any decommission record or removal event) is classified into one of 16 states. Nine are findings: unexplained disappearance (`missing`, NIST CM-8 / CIS Controls 1.1), a machine the provider shows running that is in no inventory (`unmanaged_running`, CIS 1.1), removal by a named actor without a decommission record (`removed_unrecorded`), a retired asset that still answers (`zombie`, CIS 1.2), four kinds of stale evaluation (unreachable, failing, no evidence stored, never targeted; NIST CA-7), and a malformed record. Silence is never treated as retirement: a decommission record counts only when it names the reference, the person and the time. Powered-off hosts are flagged, not failed, unless configured out of scope. The provider is the authority on existence: an inventory sync that drops stopped instances does not turn them into disappearances. All ages arrive in hours, so the policy does no clock arithmetic. Empty, missing or malformed input reports non-compliant. 31 tests. While writing the input guard: in OPA 1.8, `not is_array(input.hosts)` is not true when `input.hosts` is undefined (a built-in on an undefined argument), so the guard uses a helper rule, and a test pins the no-input case.
- **CIS Microsoft Windows Server 2022 Benchmark v5.1.0, every recommendation, 171 net new control-level checks (19,166):** `benchmarks/cis/windows_server_2022_modular/` regenerated from the CIS workbook by `tools/cis_generators/gen_windows_server_2022.py`. All 408 recommendations: 406 evaluated (287 single registry values, 9 multi-value, 4 must-not-exist, 11 per-user, 13 account-policy / secedit, 48 user rights, 34 audit subcategories), the 2 Manual ones by attestation. Member server and domain controller, Level 1/2 and Next Generation profiles selected by `input.cis_profile`; a role-specific recommendation with no role supplied is not assessed and counted as failed. Fact contract shared with the Windows STIG modules (`input.registry[<path>][<value>]`); audit policy keyed by subcategory GUID with the `auditpol /backup` bitmask; `data/collector_manifest.json` lists every value read. Registry values cross-checked against the repository's Windows Server 2022 STIG: 87 of 92 shared settings agree, the five differences explained in the module README. Windows is now under `check_cis_ids.py` and `check_cis_coverage.py` in CI. 441 tests.
  - **Found:** the previous module claimed v5.0.0 but cited 179 ids, of which 87 do not exist in the benchmark and 22 named a different recommendation (section 5 cited 26 services where the benchmark has 2; the user-rights ids 2.2.x were offset from their titles). Its input shape (semantic booleans under `input.registry`) is replaced: the compliance repo's collector changes in step.
  - `benchmarks/cis/windows_server_2019_modular/` carries the same citations and is labelled **IDs unverified** in the README until it is rebuilt from the CIS Windows Server 2019 benchmark.
  - README, COMPARISON, SCF_GAP, COVERAGE_SCAN, COVERAGE.md, TEST_GENERATION, OSCAL / crosswalk / XCCDF dists and site pages restamped.
- **SCF parity, Phase 3 batch 1 (US federal remainder), 1,917 new control-level checks (18,995):** NISPOM 32 CFR 117 (599 rows, 18 gates), FAR 52.204-21 / -25 / -27, CISA TIC 3.0 catalog v3.3 (116 capabilities), DOE C2M2 v2.1 (356 practices, MIL gate), NRC 10 CFR 73.54 (34), USCG 33 CFR 101 Subpart F (105), CERT-RMM v1.2 (248 practices; ids, titles and own summaries under the SEI licence), CMS MARS-E 2.0 (352 controls; superseded by ARC-AMPE; 224 rows carry partial text because the catalogue renders list items as images), 45 CFR 155.260 (35), FTC Red Flags 16 CFR 681 + disposal 682 (12). Regulation text verbatim from GovInfo's CFR XML.
- Converters: 800-53 overlay catalogs (`OVERLAY_CATALOGS`, currently CMS MARS-E) are excluded from the `label-is-800-53` mapping in the crosswalk spine and the OSCAL baseline coverage, so an overlay that restates 800-53 cannot inflate what the library is said to evaluate (FedRAMP Moderate stays 109/181 base controls).

### Added
- **SCF parity, Phase 2 batch 1 (NIST risk and AI, resilience, OWASP), 388 new control-level checks (17,078):**
  - `frameworks/federal/nist/risk_management_framework/`: **SP 800-37 Rev 2**, all 47 RMF tasks (P-1 … M-7) with role, outputs, references and Outcomes-column CSF items as data; the 12 Categorize rules folded into C-1 … C-3 via a `legacy` table (consumer paths under `nist.rmf.categorize` unchanged); new entrypoint `nist.rmf.main`.
  - `frameworks/federal/nist/sp_800_39/`: **SP 800-39**, the 12 numbered risk-management tasks (frame / assess / respond / monitor).
  - `frameworks/federal/nist/ai_rmf/`: **AI RMF 1.0** completed to all 72 Core subcategories from NIST AI 100-1 (14 fact-decided, 58 attested; 22 old checks moved to `legacy`), and the **AI 600-1 Generative AI Profile** as `nist.ai_600_1.main`, 212 suggested actions on their parent subcategories with the 12 GAI risks, gated by `scope.generative_ai`.
  - `frameworks/federal/nist/sp_800_160v2/`: **SP 800-160 Vol 2 Rev 1**, 50 cyber-resiliency implementation approaches (14 techniques), Table E-1 mapping to 265 SP 800-53 controls as data only.
  - `governance/owasp_top10/`: **OWASP Top 10:2025**, 10 categories, 249 mapped CWEs; no OWASP prose (site licence CC BY 3.0).
  - `crosswalk/attack_800_53/data.json`: **MITRE ATT&CK 16.1 → SP 800-53 Rev 5** from the Center for Threat-Informed Defense (Apache 2.0): 109 controls, 470 techniques, 5,264 mitigates pairs. Data only: no checks, and it does not feed the OSCAL baseline coverage.

### Changed
- `scripts/count_controls.py --check-readme` (run by CI on every PR) now also verifies the README's policy-file counts, the seven What's-in-the-box category rows (measured per directory from the same file set as the count), the DISA STIG platform count and the OSCAL catalog / control figures against `dist/catalogs/index.json`, and names each drifted number. The category rows had drifted by up to 40 files across the Phase 1 batches before #239 corrected them by hand.

### Added
- **SCF parity, Phase 1 batch 4 (DORA RTS, UK DPA 2018, ISO 27002 numbering, CSWP 39), 644 new control-level checks (16,690):**
  - `frameworks/financial/dora/dora_rts_ict_risk.rego`: **Commission Delegated Regulation (EU) 2024/1774** (the DORA RTS on the ICT risk management framework), 308 rows from the EUR-Lex text (Title II 228, Title III simplified framework 80), one row per lettered point, gates for the simplified framework and for the duties the act addresses only to central counterparties, central securities depositories, trading venues and non-microenterprises; aggregated by `dora.main` (`total_controls` 91 → 399).
  - `frameworks/privacy/uk_dpa_2018/`: **UK Data Protection Act 2018** as at 2026-09-30 from the legislation.gov.uk XML, 151 duty subsections beyond the UK GDPR (Part 2 Chapter 2–3 and Schedules 1–3 gated by scope flags, Part 3 law-enforcement processing gated by `competent_authority`, s.164A); repealed sections excluded, Parts 4–7 listed out of scope with citations. New vocabulary source `uk-parliament`.
  - `frameworks/management/iso27001/`: every one of the **93 ISO/IEC 27001:2022 Annex A controls** under the 2022 numbering with an `iso27002` view, titles and the five 27002 attribute families as data (no standard text); 54 existing checks re-keyed from their 2013 ids via the 27002 Annex B correspondence (35 controls fact-decided, 58 attested); a `compliance_report` with per-theme rollups; the `iso27001_assessment` endpoint keeps its keys.
  - `frameworks/federal/pqc/cswp39_crypto_agility.rego`: **NIST CSWP 39-upd1** (June 2026 update) crypto-agility practices, 67 rows keyed by section with implementer and cloud gates; the December 2025 edition is recorded as superseded (Appendix C changed one history paragraph).
  - `docs/SCF_GAP.md` v1.5: 65 covered, 8 partial, 161 gap. Site pages regenerated.
- **SCF parity, Phase 1 batch 3 (C5:2026, 800-171A Rev 2, HIPAA Administrative Simplification), 669 new control-level checks (16,046):**
  - `frameworks/regional/bsi_c5/` re-keyed from C5:2020 to **BSI C5:2026** (v1.0.1, 2026-04-07): all 168 criteria in 17 subject areas under BSI's own ids (OIS-01 …), with each criterion's basic / sharpening / complementing subcriteria ids as data (623 subcriteria), the six General Conditions as disclosures, effective-date rules (§3.5) in the report; the 61 made-up ids of the old module are a `legacy` table whose attestation names the 2026 candidate.
  - `frameworks/federal/nist/sp_800_171a_r2/`: **SP 800-171A (June 2018)**, all 320 assessment objectives under the 110 Rev 2 requirements, two extraction modes cross-checked, zero unreadable; methods as data.
  - `frameworks/privacy/hipaa/` re-keyed to **45 CFR citations** from GovInfo's 2025 CFR XML: Security Rule 68 rows (22 standards, 24 required, 22 addressable; 48 fact-decided), Privacy Rule 110 rows, Breach Notification 17 rows, new Part 160 (8) and Part 162 (43) modules; every Security Rule row carries its **SP 800-66 Rev 2** section and key-activity numbers (the 800-53 mapping is no longer in the PDF and CPRT has no 800-66 export, so it is not carried). Scope roles (`input.hipaa.scope`) gate applicability; the old report sub-objects and input shape are gone (nothing in the product repos read them).
  - Converters: the 800-53 id pattern used by the crosswalk spine and the baseline coverage bridge now rejects zero-padded ids, so C5's `PS-01` can no longer masquerade as 800-53 `PS-1`.
  - Site pages under `standard/` regenerated (they had not been since batch 1). `docs/SCF_GAP.md` v1.4: 61 covered, 12 partial, 161 gap.
- **SCF parity, Phase 1 batch 2 (NIST, from NIST's own exports and PDFs), 150 new control-level checks (15,377):**
  - `frameworks/federal/nist/cybersecurity_framework_2.0/` completed to **all 106 CSF 2.0 subcategories** from the CPRT export (ids, text, 22 current categories, 363 implementation examples as data, 79 withdrawn CSF 1.1 subcategories listed with CPRT's destination); 29 subcategories decided by the existing fact checks (7 of them carried across a CSF 1.1 `moved_to`), 77 attested; the 72 legacy checks that no longer decide a 2.0 outcome are removed from the count and kept as a `legacy` lineage table (46 retired, 26 unmapped). Package paths and `compliance_report` unchanged; facts alone can no longer pass.
  - `frameworks/privacy/nist_privacy_framework/`: **NIST Privacy Framework 1.0**, all 100 subcategories (5 functions, 18 categories) with each row's CSF relationship tag.
  - `frameworks/critical_infrastructure/nist_800_82/`: the **SP 800-82 Rev 3 OT overlay** (Appendix F, Table 22) as a data table and impact gate: 424 SP 800-53 controls with Low / Moderate / High membership, 24 additions and 3 removals, PM controls marked org-wide; transcription verified against the 800-53B baseline sizes (149 / 287 / 370) with zero unreadable rows.
  - `benchmarks/supply_chain/scrm_800_161/`: the **SP 800-161 Rev 1 upd 1 C-SCRM control summary** (Appendix B, Table 6) as a data table and level gate: 297 controls with Baseline / Flow Down / Level 1 / 2 / 3 membership; the three places Appendix A disagrees with Table 6 are recorded in the header.
  - Counting note: a subcategory decided by facts contributes its row in the main module and its violation rule in the function module, so the CSF directory counts 150 for 106 controls; the overlay and tailoring tables are stored as row arrays so they add no checks. `docs/SCF_GAP.md` v1.3: 57 covered, 16 partial, 161 gap.
- **SCF parity, Phase 1 batch 1 (NIST CUI series and the federal split-outs), 909 new control-level checks (15,227):**
  - `frameworks/federal/nist/sp_800_171/` re-keyed to **SP 800-171 Rev 3** exactly as NIST's CPRT export spells it: all 97 requirements (17 families) with their 349 statements, 79 decided by the existing fact checks (22 of them folded into the Rev 3 slot that absorbed their Rev 2 requirement), 18 attested; the 33 withdrawn requirements listed with NIST's reason; 11 retired Rev 2 checks kept for lineage but no longer decide anything. Package path unchanged.
  - `frameworks/federal/nist/sp_800_171a/`: **SP 800-171A Rev 3**, all 422 determination statements as attested rows, rolled up per requirement; examine / interview / test methods carried as data.
  - `frameworks/federal/nist/sp_800_171_r2/`: **SP 800-171 Rev 2**, the 110 requirements DFARS 252.204-7012 and CMMC 2.0 Level 2 still assess, with CPRT's basic / derived classification.
  - `frameworks/federal/nist/sp_800_172/`: **SP 800-172 Rev 3 + 172A**, 137 enhanced-security-requirement statements and all 199 determinations; a statement is satisfied only when attested and every determination holds; 12 withdrawn listed.
  - `frameworks/federal/dfars_7012/`: **DFARS 252.204-7012** (clause of May 2024, DFARS change of 2026-05-07), 25 contractor obligations by paragraph behind 7 declared applicability flags, dated windows in the report.
  - `frameworks/federal/eo_14028/`: **EO 14028**, 43 directive rows from Secs. 2, 3, 4, 6, 7 and 8 by role (agency, FCEB agency, supplier), with the 15 Sec. 4(e) supplier practices; derived duties marked.
  - `frameworks/federal/cisa_ssdaf/`: **CISA Secure Software Development Attestation Form v1.0**, the 15 attestation items with the form's scope gates; each item carries its EO 4(e) subsection and SSDF tasks.
  - NIST text and identifiers come from the CPRT JSON exports (URL, sha256 and date in every header); DFARS from acquisition.gov; EO 14028 from the Federal Register record; the form from CISA's PDF. Nothing paraphrased, nothing typed by hand.
  - `docs/SCF_GAP.md` v1.2: 56 covered, 16 partial, 162 gap. README claim line now states the catalog count CI can verify (156 framework catalogs) instead of a hand-maintained "tracked standards" figure. CONTRIBUTING.md gains the three rules CI enforces and a "Where help is wanted" section. Vocabulary: domains `cui`, `assessment`.
- OSCAL baseline **profiles** (`converters/exports/oscal/dist/profiles/`): NIST SP 800-53 Rev 5 Low / Moderate / High / Privacy and FedRAMP Rev 5 Low / Moderate / High / LI-SaaS as OSCAL 1.2.3 profile documents importing the pinned NIST catalog with the source baseline's control selection copied verbatim (1,947 selections); sources pinned by commit and sha256 (NIST oscal-content; FedRAMP from the OSCAL Compass mirror, the GSA repository having been removed); profile schema vendored, validated and round-tripped in CI. Closes the 800-53B row of `docs/SCF_GAP.md` (49 covered, 22 partial).
- OSCAL **baseline coverage** (`dist/profiles/coverage.csv`, `coverage_summary.json`): for each imported baseline, which 800-53 controls at least one library check evaluates, from three authoritative mapping sources only (DISA CCI map per STIG rule, modules whose control ids are 800-53 ids, the 800-53 module's labelled checks; 24 topic rows excluded). FedRAMP Moderate: 109 of 181 base controls, 4 of 142 enhancements. The component-definition gains one control-implementation per baseline (730 implemented-requirements) with the checks and mapping source on each. README gains a "Continuous ATO" section and the fail-closed sentence on the claim line.
- `docs/SCF_GAP.md`: document-by-document comparison against the Secure Controls Framework 2026.3 (234 distinct documents: 48 covered, 23 partial, 163 gap) and the six-phase plan to close it; `docs/COMPARISON.md` SCF row refreshed to 2026.3 figures.

## [2.4.2] - 2026-10-13

### Fixed — exports map object-shaped findings to their controls

- `converters/exports/_lib/findings.py`: a violation that is an object (every STIG module emits
  `{vuln_id, stig_id, severity, rule_title, status}`) is rendered as `<id>: <title>` before the control lookup,
  so SARIF results, OSCAL assessment findings and OCSF events for the 23 STIG platforms now name the catalog
  control (`stig_oracle_linux_9-OL09-00-002413`) instead of `<framework>-unmapped` with a JSON blob as the
  message. Oracle Linux 9 on empty input: 77 of 78 results mapped; the one unmapped is the fail-closed notice.
- SARIF results carry the finding's own severity (`properties.severity`: `CAT I` / `CAT II` / `CAT III`) when the
  module states one.
- `scripts/rego_ast.py`: `rule_title` is a text key, so the OSCAL catalog statement of a STIG control is the DISA
  rule title (was "Implemented by a Rego rule in … see the rule body"). 23 STIG catalogs regenerated; control ids,
  uuids and counts unchanged (14,318).
- The SARIF and OSCAL round-trip tests evaluate a STIG module and assert the mapping, the severity and the title.

## [2.4.1] - 2026-10-13

### Added — CIS Oracle Cloud Infrastructure Foundations v3.1 and CIS Oracle Database 23ai

- `benchmarks/cis/oci/cis_oci_foundations.rego` (`cis_oci.main`): all 54 recommendations of the CIS OCI Foundations
  Benchmark v3.1 (ids and titles from the public Prowler mapping of v3.1.0; CIS lists 3.1.1 as current), each reading
  the OCI resource the audit procedure inspects — IAM policies and users, security lists and NSGs, compute
  instance options, Events rules and Notifications topics, Cloud Guard, KMS, Object/Block/File Storage,
  compartments. Level 2 recommendations are marked in the report. Green-tenancy, probe and all-54-fire tests.
- `benchmarks/cis/oracle/cis_oracle_23ai.rego` (`cis.oracle_23ai`): all 87 recommendations of the CIS Oracle
  Database 23ai Benchmark v1.0.0, generated from the benchmark's own audit SQL by
  `tools/cis_generators/gen_oracle_db_23ai.py` (78 Automated read the queried value or rows, 9 Manual are
  attestations). Input contract shared with the Oracle Database 19c STIG module.
- Count 14,175 → **14,318**; 770 policy files; suite 3,658 tests.
- Two findings for the owner: the existing `cis_oracle_19c.rego` cites recommendation ids and titles that are not the
  CIS 19c benchmark's (its "2.3 ADMIN_RESTRICTIONS" is the benchmark's 2.1.4, and sections 3.x–8.x are invented);
  the 23ai generator is the template for re-stamping it from the 19c PDF. And the OCI module's Events rule
  event-type lists are written from the benchmark text's intent; verify against a tenancy before quoting them.

## [2.4.0] - 2026-10-13

### Added — DISA STIGs for the Oracle platforms (October 2026 library)

- `benchmarks/stig/oracle_linux_9` (OL09 V1R7, 93 rules), `oracle_linux_8` (OL08 V2R10, 68 rules),
  `oracle_database_19c` (O19C V1R6, all 96 rules), `oracle_mysql_8` (MYS8 V2R3, all 100 rules). The Linux
  modules are derived from the RHEL 9 modules by DISA rule title with reviewed overrides; the database modules
  read the value DISA's check queries where there is one and carry a named attestation where the check is a
  review. Each platform has the fail-closed `main` alias, a green-fixture test that closes every finding, and
  a probe test that opens one. All four join the 800-53 spine (3,787 STIG rules mapped, was 2,767).
- Count 13,778 → **14,175** control-level checks; 768 policy files (was 740); suite 3,645 tests.
- `tools/stig_generators/parse_xccdf.py`, `gen_oracle_linux.py`, `gen_oracle_db.py`, `gen_crosswalk.py`.
- **Found on the way:** the RHEL 9 STIG modules' ids disagree with the current catalog for 108 of 143 findings
  (the title beside the logic names a different rule than the id). Documented in `benchmarks/stig/README.md`;
  re-stamping by title is the next STIG item. The October 2026 library no longer ships RHEL 8, WebLogic 12c or
  Oracle HTTP Server (RHEL 10 V1R3 appears); noted, not yet acted on.

## [2.3.7] - 2026-10-13

### Fixed — no module in the library is fail-open on empty input

- The coverage scan's unguarded list goes from 9 to **0** (`docs/COVERAGE_SCAN.md`: 577 self, 25 by
  orchestrator, 0 none, 138 n/a). Array-style benchmarks (nginx, OpenShift, ESXi, vCenter) take their facts as a
  precondition of `compliant`; set-style modules (RHEL 9 legacy PAM section, m365 Exchange section, crypto-miner
  detection) raise a `FAIL-CLOSED` notice when no facts are supplied. Crypto-miner detection keeps
  `default compliant := true` for a host whose facts show no indicator; a host with no facts at all is no longer
  reported clean. Each module has a hand-written regression test.
- **`not is_object(input.x)` never fired.** When `input.x` is missing, a builtin call on it is undefined and `not`
  of an undefined call stays undefined, so the GEISA "missing or not an object" notices (adm ×2, vee, lee, api ×2)
  were silent exactly when they mattered; `geisa_api` reported compliant on `{}`. They now test
  `object.get(input, ..., null)`. The same shape in mas_trm, meti_csm, dcc, fedramp_20x and pqc is guarded by a
  presence check first and means "present but wrong type", so it is left as is.
- The stamper reads a report's own `violations` / `violation_count` when the module publishes no top-level
  `violations` (the m365 v7 orchestrator, which deliberately carries no `compliant` key, now scores `self` on
  its 31 empty-input violations). `scripts/gen_tests.py` emits the fail-closed test for modules with a bare
  `compliant` rule and no report, so future generated suites measure what the scan measures.
- Count 13,775 → **13,778** (the three new notices are checks like the eighteen added in 2.3.5).

### Security — Kubernetes admission registry allowlist anchored on the host (#228)

- `kubernetes.admission.from_approved_registry` matched `startswith(image, registry)`, so an image from
  `quay.io.evil.example/...` satisfied the `quay.io` entry. The match is now anchored on the host component
  (`registry + "/"`, a trailing slash in the policy's own list is tolerated). Images with no registry prefix
  are still admitted as cluster-local, as documented in the module. Regression tests in
  `enforcement/kubernetes/tests/test_registry_allowlist.rego`; the Gatekeeper `k8saacadmission` template is
  rebuilt from the module.

### Changed — CIS GCP lives in one directory; the guard reads bare `compliant` rules (#227)

- `cis_gcp_main.rego` (57 checks, `cis_gcp.main`) moves from the legacy `benchmarks/cis/cloud/gcp/` tree to
  `benchmarks/cis/gcp/`, next to the foundations and Level 2 modules it belongs with, mirroring the AWS and Azure
  layout. Its smoke test moves with it; package, endpoint and count are unchanged. `benchmarks/cis/gcp` now
  reads as one benchmark (3 modules, 109 checks) and `cis_gcp_foundations` is judged as a section of it rather
  than as a sparse module on its own.
- `cis_gcp_foundations` fails closed: `default compliant := false` and `input.iam_users` as a precondition, the
  pattern the other array-style modules received in 2.3.5.
- The coverage stamper read `compliant` only from a report object, so a module with a bare `compliant` rule
  and no report was scored on its `violations` count alone. It now falls back to the bare rule. Effect on
  the scan: `cis_gcp_foundations` and the Amazon Linux 2023 user/group section (caught by its orchestrator,
  whose bare `compliant` is false on empty input) leave the unguarded list, which goes from 11 to 9. The nine
  that remain report `compliant` true, or nothing, on empty input with no orchestrator above them, and are
  the next fail-closed work item: nginx, OpenShift, the RHEL 9 legacy PAM module, m365 exchange, m365 v7
  complete, ESXi, vCenter, GEISA api, crypto-miner detection. (`docs/TEST_GENERATION.md` reported zero
  because its fail-closed test is only generated for modules with a report object.)
- `COVERAGE.md` regenerated: 732 of 740 policy files have tests (it still said 235 from before the generated
  suite). OSCAL and crosswalk dists rebuilt for the new path.
- Makefile: the generator targets are declared `.PHONY`; `make crosswalk` was a no-op because the `crosswalk/`
  policy directory satisfied the target.

## [2.3.6] - 2026-10-12

### Changed — citations read from every message shape; the last six fail-open modules

- The control-id reader now sees `sprintf` built messages in a rule head (`violations contains sprintf("CIS
  4.1.3.x: ...", [x]) if`) and object-valued violations (`v := {"standard": "CIP-002", "requirement": ...}`,
  `{"control_id": ..., "finding": ...}`), citing them from the id the module already carries. Uncited violation
  rules fall from 1,272 to 803 with no policy edited; cited controls rise from 8,966 to 9,354. The 803 left either
  build their message from data at evaluation time or carry no standard reference by design (GEISA, OWASP LLM,
  admission gates). Count: 13,775.
- Six modules whose reports were undefined until 2.3.5 turned out to be fail-open once they evaluated (the Amazon
  Linux filesystem and network sections, the RHEL 8 and Rocky 8 and 9 network sections, the Oracle legacy
  user-account module). Each now carries the fail-closed notice; `docs/TEST_GENERATION.md`: undefined reports 1,
  unguarded fail-open 0; suite 3520 tests.
- **Declared totals from the standards' own text** (`standard_total` in the report literal, compared in control
  ids, cited to where the number was counted): CIS Controls v8.1 **153 safeguards** — 153 of 153 cited, full;
  NIST CSF 2.0 **106 subcategories** (NIST CSWP 29: GV 31, ID 21, PR 22, DE 11, RS 13, RC 8) — 87 cited, partial,
  19 to write; NIST SP 800-171 **Rev 2, 110 requirements** (the numbering the module cites; Rev 3 has 97 active
  `03.xx.yy` ids, 130 in the text with 33 withdrawn, migration pending) — 88 cited, partial. Both NIST gaps are
  named in `KNOWN_GAPS` so CI keeps judging them; 45 of 49 declaring modules are within 10 %.

## [2.3.5] - 2026-10-12

### Fixed — the fail-closed contract, module by module

- **58 reports that were undefined on empty input now evaluate.** Three causes, each fixed at the source: CIS
  section reports echoed raw `input.x.y` facts (any missing fact voided the whole report) — every echo inside a
  report or summary literal is now `object.get(input, [...], null)`, `[]` where it is counted or iterated; NERC CIP
  reports embedded boolean rules that were undefined rather than false — each gets `default := false`; counted
  collections assigned from input get `default := []`. The one left is `enforcement/git/playbook_documentation.rego`,
  a protected path for its owner.
- **The 18 unguarded fail-open modules fail closed.** Modules with a `violations` set gain a `FAIL-CLOSED` notice
  when the facts they key on are absent; modules that aggregate arrays make those facts a precondition of
  `compliant` with a `false` default; CMMC's `compliant` gains the default it lacked; GEISA VEE's "not required"
  answer now needs a discovery response to say so. The test generator now asserts fail-closed for them
  (`docs/TEST_GENERATION.md`: undefined reports 1, unguarded fail-open 6; suite 3514 tests).
- **Strict mode is clean.** 31 `opa check --strict` errors fixed (unused imports, arguments, assignments; FinOps
  `is_past_date` now compares the date instead of `year < 2025`); every tree except `enforcement/git` (pending its
  owner) passes `opa check --strict`. The CI step that enforces it follows in its own PR.
- Control-level checks: 13,758 → 13,771 (the fail-closed notices are cited checks).


## [2.3.4] - 2026-10-12

### Added — a smoke test for every module, roles and a measured fail-closed guard in the coverage scan

- `scripts/gen_tests.py` wrote a smoke test for every module that had none (554 files under `tests/`). Each
  asserts only what its module was proven to do on empty input: it evaluates without a runtime error; its report
  is an object; its report is not compliant (fail-closed); its violations are non-empty. The suite grows from
  1,954 to 3375 tests; the CI discovery floor is ratcheted to 3,000.
- The coverage scan stamps roles — `section` (a small module an orchestrator in the same tree aggregates),
  `orchestrator`, `overlay` (supply-chain scoring, crosswalk), `gate` (enforcement and governance decisions) —
  and a measured **`guard`**: one evaluation of the whole tree on empty input says, per module, whether
  fail-closed is enforced by the module itself (`self`, 543), by a fail-closed orchestrator that references it
  (`orchestrator`, 24), by nothing (`none`, 35) or does not apply (`n/a`). Of the 165 modules that looked sparse
  by size, 147 are one of those roles by design; 18 are genuinely thin and `docs/COVERAGE_SCAN.md` names them.
- `docs/TEST_GENERATION.md` lists what the generator could **not** assert, classified by guard. The findings
  worth acting on: **60 modules whose report is undefined on empty input** (the `{}` collapse the contract
  forbids: a member of the report literal is undefined without facts, so a consumer gets nothing); **18
  modules that report compliant on empty input with no orchestrator guarding them** (fail-open); 19 that are
  compliant alone but guarded by their orchestrator (by design); 2 whose report says compliant while the
  module emits violations (the report's `compliant` is computed from a subset of the checks).

## [2.3.3] - 2026-10-12

### Changed — a check is a distinct check, not a distinct citation: 13,758, validated against 47 declared totals

Trying to fill the "sparse" modules showed they were not sparse. NIS2 holds 35 checks and declares 34; the SEC
rule module holds 23 and declares 22; FDA Part 11 holds 42 and declares 43; GLBA 34 and declares 33. The 2.3.2
rule reported 14, 8, 30 and 26 because it folded every check citing the same article paragraph into one
("Art.21(2)(c): BCP not documented" and "Art.21(2)(c): BCP not tested annually" became one control). A check is
now a distinct (control id, text) pair per module; a row re-listed with identical text is still one.

The rule is now validated by evidence outside itself: 47 modules declare their own total in their report
literal, and 45 are within 10 % of it under this rule (NSA/CISA Kubernetes 43/43, PostgreSQL 15 172/172, CSA CCM
185/197 across its domain modules ...). The two below are licensed texts we could only partly transcribe
(ISO/IEC 27701 67/134, CIS Windows 11 210/267) and are named in `scripts/coverage_stamp.py`; `make
check-coverage` fails if any other declaring module falls below 90 %, so a counter regression cannot pass CI.

| | checks |
|---|---|
| 2.2.0 regex | 7,867 |
| 2.3.0 AST, one shape | 7,560 |
| 2.3.1 AST, six shapes | 11,645 |
| 2.3.2 exclusion fix | 11,693 |
| **2.3.3 distinct checks, validated** | **13,758** |

11,693 module-level controls and 11,124 distinct controls across 143 frameworks are unchanged; the OSCAL
catalogs, crosswalk CSV and XCCDF table are keyed on controls and do not move.


## [2.3.2] - 2026-10-12

### Changed — verification pass on the 2.3.1 count: 11,693

Re-checking 2.3.1 by hand against seven modules of different shapes found one defect: the check-map shape dropped
names that merely *contained* a plumbing word (`shared_accounts_managed` matched `count`). The exclusion list is
now anchored on whole words; 48 checks return. 2.3.1's stamping also left a second, misplaced `coverage:` block at
the end of every stamped module (harmless to OPA, wrong all the same); the stamper now removes every existing
block before writing one, and `make check-coverage` fails unless exactly one sits inside `custom:`.

Reproducibility, on today's tree: the 2.2.0 counter says 7,912, the 2.3.0 counter says 7,560, the 2.3.1 counter
says 11,645, this one says 11,693. Each earlier number is what its rule could see, not a different library.


## [2.3.1] - 2026-10-12

### Changed — the count reads every policy shape: 11,645 control-level checks

2.3.0 fixed *how* the counter read a line; this release fixes *what* it looks for. The 2.3.0 rule saw only
violation sets named `violations`/`deny` and top-level control tables, so 233 real modules counted as zero:
every STIG core module (`findings := [finding_r_<id>, ...]`), the PostgreSQL / MySQL / Oracle / Windows 11
benchmarks (`<section>_violations := [v | arrays := [["1.1: ..." | not check], ...]]`), the sectioned CIS host
modules (`config_violations contains "CIS 4.1.1: ..." if`), the SOC 2 and CAF modules (check maps
`findings := {"mfa_for_privileged_access": mfa_for_privileged_access, ...}`), the CMMC practice tables and the
Sentinel gates (`violation_df_003 contains msg if`). `scripts/rego_ast.py` now reads all six shapes from OPA's AST
and counts, per module, every distinct control id it evaluates plus each check that carries no id. Report
plumbing (`compliance_summary`, `total_controls`, section aggregates) is excluded by name.

| | 2.2.0 | 2.3.0 | 2.3.1 |
|---|---|---|---|
| control-level checks | 7,867 (regex, over- and under-counted) | 7,560 (AST, one shape) | **11,645 (AST, every shape)** |
| modules counted as zero | 233 | 233 | 55 (42 orchestrators, 13 pure-boolean modules) |

### Added — coverage stamped into every module's METADATA

`make coverage` (`scripts/coverage_stamp.py`) scans every module and writes `custom.coverage` into its
`# METADATA` block: checks, cited ids, the total the module itself declares, density (`full` / `partial` /
`sparse` against a declared total; `sized` / `sparse` / `stub` by size; `orchestrator`; `unrecognised`),
whether a test file exists, the entrypoint, and the library version of the scan. `make check-coverage` (in CI)
fails when a stamp is stale, so density and gaps are validated on every change instead of rediscovered.
`docs/COVERAGE_SCAN.md` is the human report: distribution, per-family totals, modules below their own declared
total (the provable missing controls), sparse modules without a declared total, unrecognised shapes, untested
modules.


## [2.3.0] - 2026-10-12

### Changed — the control-level count is now exact, and lower

**7,560 control-level checks** (was 7,867 at 2.2.0). No policy changed; the counter did. The old `make count`
read source lines with regular expressions and had two faults that partly cancelled: it counted the fields inside
multi-line table rows (`"text": "..."`) and the rows of report scaffolding (`report := Ellipsis`) as checks (+945),
and it missed every violation rule whose set element is a string literal or an object rather than a bare
variable (`violations contains "CIS L2 1.5: ..." if`, `deny contains {"msg": m} if`) (−638). The count now comes
from OPA's own parser (`scripts/rego_ast.py`, `opa parse --format json`): a multi-value violation rule, a leaf
object row of a top-level table, or a string row of a check table is one check; fields and scaffolding never are.
`scripts/inventory_controls.py` reads the same AST under the same rule, so the exports and the published number
cannot drift (7,560 checks → 6,076 distinct controls across 121 frameworks with controls).

We say "largest executable compliance library anyone can verify" and that claim must be exact; the next largest
public rule set we measured, Azure Policy built-ins, holds 5,130 definitions.

### Added
- **OSCAL 1.2.3 catalog export** (`converters/exports/oscal`): one catalog per framework (121) built from the new shared control inventory `scripts/inventory_controls.py` (7,560 checks → 6,076 distinct controls); committed under `dist/catalogs/`, combined `all.json` attached to releases, every catalog validated against the NIST schema in CI with a round-trip test proving no control is lost or invented.
- **SARIF 2.1.0 and OCSF 1.9.0 exports** (`converters/exports/sarif`, `converters/exports/ocsf`): convert any `compliance_report` output (an `opa eval -f json` file) into SARIF results for GitHub code scanning and every SARIF viewer, and into OCSF `compliance_finding` events for Security Lake, Splunk and Sentinel. Both use the OSCAL control id as the rule / finding uid, read one shared findings reader (`converters/exports/_lib/findings.py`), and are schema-validated with round-trip tests in CI.
- **Crosswalk CSVs** (`converters/exports/crosswalk_csv/dist`): `controls.csv` (every control with its OSCAL id), `stig_to_800_53.csv` (2,767 STIG rules), `framework_to_800_53.csv`, and `spine_800_53.csv`, the SCF-style pivot on the 800-53 spine (baseline membership, STIG rules per platform, library controls). **CIS-CAT / XCCDF join table** (`converters/exports/xccdf_ids/dist/cis_xccdf_ids.csv`): 1,126 CIS sections on 15 platforms with the XCCDF rule-id prefix to join CIS-CAT results on. Both committed, round-trip tested, kept fresh by CI.
- **OSCAL component-definition and assessment-results** (`converters/exports/oscal`): `dist/component-definition.json` (one implemented-requirement per catalog control) and `build_assessment_results.py` (from `compliance_report` output: one finding and observation per distinct violation targeting the catalog statement; controls without a finding are not asserted satisfied). Schema-validated and round-trip tested with the catalogs.

_Nothing yet._

---

## [2.2.0] - 2026-10-12

The Asia-Pacific release. **740 policy files** (996 including tests, counted at main 2026-10-12),
**7,867 control-level checks** (`make count`, new in this release; 7,104 at 2.1.1). 1,945 tests pass. No policy is removed or renamed; `enforcement/aap` is unchanged. Eleven new
frameworks in one day: the CCPA 2025 regulations (three modules) and seven Asia-Pacific regimes —
Singapore, India (two), Japan, Australia, Hong Kong, Malaysia — each written from the regulator's own
text, each an attestation module that fails closed and reports gaps by chapter or section.
Metadata vocabulary gains sources `mas`, `cert-in`, `meity`, `meti`, `apra`, `hkma`, `bnm` and domains
`singapore`, `india`, `japan`, `hong-kong`, `malaysia`.

### Added
- **Bank Negara Malaysia — Risk Management in Technology (RMiT), 25 September 2026** —
  `frameworks/financial/bnm_rmit/`, `bnm_rmit.main`, written from BNM/RH/PD 028-98 as published: one control
  per mandatory **S paragraph of Part B §§8–15 (99 standards)** — governance, technology risk management,
  technology operations, cybersecurity management, digital services, technology audits, external party
  assurance, awareness. Cloud, third-party, NCII and digital-services paragraphs are gated by flags that must
  be declared true or false. The report carries the 2027 dated obligations and the 4-hour / 120-minute
  availability targets. 11 tests. Vocabulary gains source `bnm` and domain `malaysia`.
- **HKMA Supervisory Policy Manual TM-G-1 General Principles for Technology Risk Management + TM-C-1
  Supervisory Approach on Cyber Risk Management (Hong Kong)** — `frameworks/financial/hkma_trm/`,
  `hkma_trm.main`, written from the HKMA texts: one control per TM-G-1 paragraph that sets an expectation
  across IT governance, security management, system development and change, information processing,
  communications networks and service providers (62), plus the five duties TM-C-1 (29 Nov 2024, statutory)
  places on AIs: proportionate framework, prompt incident reporting to the HKMA, regular C-RAF assessments,
  Secure Tertiary Data Backup, CISP intelligence sharing. WLAN, technology outsourcing and overseas-IT
  paragraphs are gated by flags that must be declared true or false. 9 tests. Vocabulary gains source
  `hkma` and domain `hong-kong`.
- **APRA Prudential Standard CPS 234 Information Security (Australia, July 2019)** —
  `frameworks/financial/apra_cps234/`, `apra_cps234.main`, written from the APRA text: one control per
  requirement paragraph 13–36 (24 controls) across roles, capability, policy framework, classification,
  controls, incident management, testing, internal audit and APRA notification. The four paragraphs that
  condition on related-party or third-party management of information assets (16, 22, 28, 34) are gated by
  `third_party_managed_assets`, which must be declared true or false. The 72-hour incident and
  10-business-day control-weakness notification clocks are in the report. 8 tests. Vocabulary gains source `apra`.
- **METI Cybersecurity Management Guidelines Ver. 3.0 (Japan, 2023)** — `frameworks/regional/meti_csm/`,
  `meti_csm.main`, written from the METI/IPA English text: Appendix A-1 (the three principles
  management must recognise, 9 items) and A-2 (the ten directions, 40 items), **49 items** each carrying
  the NIST CSF subcategory references the Guidelines print beside it. Attestation shape with a
  per-principle / per-direction gap report. Fail-closed; nothing can be scoped out. 10 tests.
  Vocabulary gains source `meti` and domain `japan`.
- **India — Digital Personal Data Protection Act, 2023 + DPDP Rules, 2025** — `frameworks/privacy/dpdp_india/`,
  `dpdp.main`, written from the Act and the Rules as gazetted (G.S.R. 846(E), 13 November 2025):
  s.4 lawful basis, s.5/Rule 3 notice, s.6 consent, s.8 general obligations, **Rule 6 reasonable security
  safeguards** (encryption/masking/tokens, access control, access logs, backups, one-year log retention,
  processor contracts), **Rule 7 breach intimation** (Data Principals without delay; Board without delay and
  the detailed report within 72 hours), Rule 8 retention and Third Schedule three-year erasure with the
  48-hour notice, s.9/Rules 10–12 children (verifiable parental consent with identity due diligence, no
  tracking or targeted ads), s.10/Rule 13 Significant Data Fiduciary (DPO in India, independent auditor,
  annual DPIA and audit, algorithmic due diligence, data-localisation of notified data), ss.11–14/Rule 14
  rights, s.16/Rule 15 transfers, Rule 23 Government requests. Four scope flags must be declared true or
  false. The report carries the phased commencement dates (substantive duties 2027-05-13) and the Schedule
  penalty tiers. 10 tests. Vocabulary gains source `meity`.
- **CERT-In Directions under s.70B(6) of the IT Act (India, 28 April 2022)** — `frameworks/regional/cert_in/`,
  `cert_in.main`. Directions (i)–(vi) and Annexures I–III from the CERT-In text: NIC/NPL time
  synchronisation, **6-hour incident reporting** with all **twenty Annexure I incident types** as
  individual checks, CERT-In orders and the Annexure II Point of Contact, **180-day rolling logs kept
  within India**, subscriber registration (7 fields, 5-year retention) for data centre / VPS / cloud /
  VPN providers, and KYC + reconstructable transaction records for virtual asset service providers.
  The two sector flags must be declared true or false; undeclared is a violation. 12 tests. Vocabulary
  gains source `cert-in` and domain `india`.
- **MAS Technology Risk Management Guidelines (Singapore, January 2021)** — `frameworks/financial/mas_trm/`,
  `mas_trm.main`. One control per Guidelines paragraph that states a "should": **237 controls across
  chapters 3–15** (governance, TRM framework, project management and security-by-design, software
  development, IT service management, IT resilience, access control, cryptography, data and
  infrastructure security, cyber security operations, cyber security assessment, online financial
  services, IT audit), attested from the FI's evidence as `input.mas_trm.controls["<paragraph>"]`.
  Per-chapter report with gaps; chapter 14 is scoped out by `online_financial_services=false` and
  nothing else can be excluded. Fail-closed on absent/non-true attestations, unknown ids and a
  malformed container. 14 tests. First Asia-Pacific framework beyond ACSC Essential Eight; metadata
  vocabulary gains source `mas` and domain `singapore`.
- **CCPA — the 2025 CPPA regulations (effective 2026-01-01)** as three new modules under
  `frameworks/privacy/ccpa/`, written from the OAL-approved text (approved 2025-09-22):
  - `ccpa.cybersecurity_audits` — Article 9, §§7120–7124: §7120 applicability thresholds
    (with a contradiction check when a business declares itself out of scope), §7121 first-report
    deadlines by revenue tier (2028/2029/2030-04-01, date-gated), §7122 auditor qualification and
    independence (internal-auditor reporting line), all **18 §7123(c) components** (each may be
    recorded not-applicable by the auditor), the §7123(e) report contents, and §7124 certification
    to the Agency. 44 checks.
  - `ccpa.risk_assessments` — Article 10, §§7150–7157: the six §7150(b) triggering activities
    (each must be declared in_use true/false — undeclared is a violation), §7151 stakeholder
    involvement, the nine §7152(a) report requirements plus the ADMT logic/output requirement,
    §7153 provider duties, §7155 timing (three-year review, 45-day material-change update, legacy
    processing by 2027-12-31, five-year retention) and §7157 submission to the Agency. 26 checks.
  - `ccpa.admt` — Article 11, §§7200–7222: Pre-use Notice contents (§7220), the opt-out right
    with the three §7221(b) exceptions and their conditions, sixteen §7221 opt-out mechanics
    (two methods, named link, no cookie-banner-only, no verification, 15-business-day cessation,
    service-provider notification), and the §7222 access right. Compliance date 2027-01-01 is
    reported, and gaps are reported before it. 36 checks.
  - `ccpa.main` now orchestrates 7 modules (was 4). 27 new tests in
    `frameworks/privacy/ccpa/tests/test_ccpa_2026_regulations.rego`.

### Changed
- `STANDARDS_UPDATE_REGISTRY.md`: CCPA row moved from "rulemaking ongoing" to implemented;
  COBIT row records COBIT 7's publication (ISACA, Foundation cutover 2026-10-27) and that the
  module stays COBIT 2019 until the COBIT 7 content is published and regenerated.

---

## [2.1.1] - 2026-10-10

Two days after 2.1.0, for the first consumer's second finding. **729 policy files**
(977 including tests, counted at main 2026-10-10). 1,845 tests pass. No policy is
removed or renamed; `enforcement/aap` is unchanged.


### Added
- **Package-scoped `# METADATA` on every policy.** All 729 policy files now resolve to an OPA
  annotation block carrying `title` and `custom.{class, framework, source, domains}`, so a
  consumer classifies a policy from `opa inspect -a` instead of parsing directory names. `class`
  is a closed set (`security`, `compliance`, `ot`, `governance`, `enforcement`,
  `threat-detection`) that maps to the OPA container; `source` and `domains` come from the
  controlled vocabulary in `scripts/metadata_vocabulary.json`. `scripts/check_metadata.py`
  (`make metadata`, now part of `make check`) fails when a block is missing or off-vocabulary.
  `scripts/backfill_metadata.py` is the directory-driven bootstrap for new trees. OPA permits one
  package-scoped block per package, so the two multi-file packages (`aac.aap.policy`,
  `supply_chain.slsa`) have one owning file and pointer comments in the rest.

### Fixed
- **`eu_ai_act` reported compliant on empty input (fail-open, #186).** A missing classification
  was given the strictest tier and then judged on the absence of evidence: no prohibited-practice
  fact is `true`, so the module has zero violations and `overall_compliant` was `true` on `{}`.
  `eu_ai_act.main` now carries the same fail-closed gate as `cis_rhel9.main`: `input.eu_ai_act`
  must be a non-empty object and `system_classification.risk_tier` one of the five tiers before
  anything can pass; each failure is an explicit `FAIL-CLOSED:` violation. The report gains a
  `compliant` key (one key across frameworks), `facts_supplied` and `classified`; `violations`,
  `violation_count` and `total_violations` now carry the real aggregate instead of the literal
  `[]` / `0` they were hard-coded to. Tests: `governance/eu_ai_act/tests/test_eu_ai_act_main.rego`.
- **DISA STIG RHEL 8 / RHEL 9 were unreachable from the uniform entrypoint.** Both bundles
  exposed only `stig_assessment` and had no `stig.<platform>.main` alias, so a caller using the
  library-wide `data.<package>.main.compliance_report` contract got `undefined` back. Added the
  uniform `compliance_report` contract to `stig_rhel8_complete.rego` / `stig_rhel9_complete.rego`
  and the fail-closed `stig.rhel_8.main` / `stig.rhel_9.main` aliases
  (`benchmarks/stig/rhel_8/stig_rhel_8_main.rego`, `benchmarks/stig/rhel_9/stig_rhel_9_main.rego`),
  matching the other 13 STIG platforms: empty input reports `compliant=false`,
  `facts_supplied=false`, 0% with an explicit FAIL-CLOSED CAT I finding. `total_controls` is derived
  from the module finding arrays (73 for RHEL 8 V1R13, 143 for RHEL 9 V2R2), not hard-coded.
  Tests: `tests/test_stig_rhel_8_main.rego`, `tests/test_stig_rhel_9_main.rego`.

---

## [2.1.0] - 2026-10-08

Seventeen days of additions since 2.0.0, and the first release consumed by Red Hat's AAP
Policy as Code in a live environment (ericcames/sales.demos#841). The library grew from 638 to
**729 policy files** (976 including tests, counted at main 2026-10-08). 1,837 tests pass.

### Fixed — fail closed, everywhere it was not
- **CIS RHEL 9 sections fail closed on missing facts** (#183). `filesystem`, `network` and
  `user_group` reported compliant with no facts at all, so `cis_rhel9/compliance_assessment`
  scored 21.4% with 3/14 sections compliant on empty input. Each now emits a `FAIL-CLOSED`
  violation per missing required fact object; `{}` reports `compliant=false, score=0, 0/14`.
  The guard clears when the fact objects are supplied and names each missing key. Reported by
  Eric Ames while attaching the policy to AAP.
- **STIG RHEL 8 / RHEL 9 gain `.main` aggregators** (#182), so `stig.rhel_8.main` (73 rules)
  and `stig.rhel_9.main` (143 rules) answer the uniform `compliance_report` entrypoint and fail
  closed on `{}` (every rule failed, 0%). They were previously unreachable by key.
- **AAP Policy as Code: AAP 2.7's team objects accepted** (#161), with a real AAP 2.7 input
  document captured from a live decision log as a test fixture.
- `is_object` guard on `_attest` in the CJIS, Zero Trust and Essential Eight orchestrators (#143);
  governance time-box clamp, approval expiry enforced, registry shape guard (#138).

### Added — new frameworks
- **AI governance:** ISO/IEC 42005:2025 AI impact assessment and the OWASP LLM Top 10 (2026)
  with a MITRE ATLAS crosswalk (#181); governance self-protecting MCP gate, load-bearing agent
  identity, crown-jewels tier (#136); group-membership read tools approved for agent inventory
  lookups (#146).
- **Federal:** FedRAMP 20x Key Security Indicators, 46 KSIs with Class B/C profiles (#180);
  PQC Readiness — FIPS 203/204/205, EO 14412, CNSA 2.0 (#165); FBI CJIS Security Policy, 13
  policy areas (#135); Zero Trust — CISA ZTMM v2.0 + NIST SP 800-207 (#132); IRS Publication
  1075, 8 safeguard areas (#140).
- **Regional:** UK MoD DCC — DEF STAN 05-138 Issue 4, all 148 controls (#166); BSI C5:2020
  (#142); UK Cyber Essentials (Willow) (#141); ACSC Essential Eight Maturity Model (#133).
- **Benchmarks:** CIS MCP Server Benchmark v1.0.0, 46/55 recommendations (#145).
- **Supply chain:** SSDF-GenAI, NIST SP 800-161 and S2C2F on a shared spine with a measured
  collapse metric (#111).
- **DORA level-2 RTS modules:** subcontracting (2025/532) and TLPT (2025/1190) (#177).

### Changed — reconciled with the standards as published
- EU AI Act: Digital Omnibus Reg. (EU) 2026/1744 dates and new Art. 5 prohibitions (#175).
- CRA: reconciled with the final Regulation (EU) 2024/2847 text (#167). ITAR: 2025–2026 final
  rules, §120.54 cites, AUKUS §126.7 (#178). NY DFS second amendment final tranche: universal
  MFA, 500.13(a) asset inventory (#176). CISA CPG titles aligned to the 2025-12-11 publication
  (#179). Standards registry 2026-10 sweep triage (#174).

### Changed — distribution and CI
- The bundle declares explicit roots so a consumer can compose site config beside it (#164).
- CI tests on OPA 1.10.0, the version the bundle publishes for (#163), and `opa check` runs
  package-aware per directory (#162). `actions/checkout` v7 (#134).
- A pre-merge Rego review skill tuned to this library's failure classes (#137, #139).

### Known limitations
- Seven `.main` entrypoints still answer `{}` on empty input: `digital_sovereignty`, `fisma`,
  `gdpr`, `hipaa`, `pci_dss`, `soc2`, `sox`. A consumer must treat an empty report as a failed
  assessment, never as a pass.
- The CIS RHEL 9 input is a custom document (about 60 top-level keys), not raw Ansible facts
  or OpenSCAP output; no shipped collector produces all of it yet. The section-level guards
  above make a partial input report what it did not evaluate.

---

## [2.0.0] - 2026-09-21

Six months of additions since the initial extraction. The library grew from 327 to
**638 policy files** (796 including tests), roughly doubling framework coverage and adding a
production distribution path, Level 2 hardening profiles, and a standards-update registry.

### Added — new frameworks
- **AI governance:** EU AI Act (Regulation 2024/1689) suite (`governance/eu_ai_act/`) and
  ISO/IEC 42001:2023 AIMS (`governance/iso_42001/`), completing the AI trio with NIST AI RMF.
- **Privacy:** ISO/IEC 27701:2019 PIMS; CCPA / CPRA; FERPA (20 U.S.C. §1232g) and
  COPPA (16 CFR Part 312) — 53 controls across the two education/children's-privacy rules.
- **Federal:** NIST SP 800-171 Rev 3 (14 families, 110 CUI requirements); CISA CPG 2.0
  (34 goals across the six CSF-2.0 functions incl. GOVERN).
- **Management:** CSA CCM v4.0 (16 domains, 197 controls); COBIT 2019 governance-system attestation.
- **Security program:** **CIS Controls v8.1** — the 18 Critical Security Controls / 153 safeguards,
  Implementation-Group tiered (cumulative IG1 ⊆ IG2 ⊆ IG3 scoring) with a fail-closed report
  (`frameworks/management/cis_controls_v8/`). Distinct from the CIS *Benchmarks* the library already ships.
- **SaaS security posture:** CISA SCuBA Microsoft 365 Secure Configuration Baselines — 104 policies
  across 7 products (Entra ID, Exchange Online, SharePoint/OneDrive, Teams, Defender, Power Platform,
  Power BI).
- **Financial:** GLBA Safeguards Rule (16 CFR 314).
- **Regulatory:** ITAR (22 CFR 120–130) data-safeguarding slice; DORA; NIS2.
- **Critical infrastructure:** NERC-CIP **CIP-015 INSM**; TSA Pipeline Security Directives
  (SD Pipeline-2021-01G/02G, 112 requirements); NCSC CAF 4.0 (23 Cyber Outcomes).

### Added — platform coverage
- **DISA STIGs expanded from 8 to 19 current platforms** — RHEL 8/9, Ubuntu 20.04/22.04,
  Amazon Linux 2023, SLES 15, Windows 10/11, Windows Server 2016/2019/2022/2025, SQL Server 2016,
  PostgreSQL 16, Apache 2.4, Cisco IOS-XE Router, Kubernetes, OpenShift 4, and VMware vSphere 8 —
  with XCCDF-verified rule IDs and fail-closed entrypoints.
- **Kubernetes hardening** — CIS managed-Kubernetes benchmarks (EKS v1.8.0, AKS v1.8.0,
  GKE v1.9.0; 145 controls), the NSA/CISA Kubernetes Hardening Guide v1.2 (43 controls), and
  Pod Security Standards (baseline + restricted profiles).
- **CIS Level 2 hardening profiles** for RHEL 9, Ubuntu 22.04, and Windows Server 2022.
- CIS benchmark content refreshed to May 2026 releases; added CIS Microsoft 365 (SaaS),
  PostgreSQL, and additional network devices.

### Added — distribution & governance
- **OCI bundle distribution** via GitHub Container Registry
  (`ghcr.io/ynotbhatc/rego_policy_libraries`) — pull and load without cloning.
- **`STANDARDS_UPDATE_REGISTRY.md`** — pinned version, upstream revision cadence, and watch URL
  per standard, so modules regenerate when a standard changes instead of drifting silently.
- Enforcement: CI/CD pipeline gating, SLSA supply-chain governance, and a broad Terraform plan
  **pre-apply** ruleset (`enforcement/terraform/`) that blocks non-compliant plans before apply.
- Governance: OIDC token validation, FinOps tagging, GEISA (API / ADM / LEE / VEE).
- Waiver / exceptions handling across frameworks.

### Changed
- Documented the uniform entrypoint convention: `data.<package>.main.compliance_report` for every
  framework, so a caller evaluates one by name without learning its internal layout.
- README rewritten with per-standard coverage tables, reproducible count commands, and fail-closed
  documentation.

### Corrected
- **CIS RHEL 9 coverage claim corrected** from the 1.0.0 "338/338 (100%)" to the reproducible,
  defensible figure: **224+ distinct CIS control IDs**, counted from the violation messages the
  modules emit (a floor — one rule can satisfy multiple controls). The library now publishes the
  number it can prove rather than a headline percentage.

### Notes
- All policies remain Rego v1 (`import rego.v1`), vendor-neutral, Apache 2.0.

---

## [1.0.0] - 2026-03-26

### Added
- Initial extraction from [ynotbhatc/compliance](https://github.com/ynotbhatc/compliance) AAC project
- 327 Rego policy files reorganized into a three-axis taxonomy:
  - `benchmarks/` — CIS Benchmarks (200+ files) and DISA STIGs (8 files)
  - `frameworks/` — Regulatory frameworks (NIST, FISMA, FedRAMP, CMMC, ISO 27001,
    SOC 2, PCI-DSS, SOX, GDPR, HIPAA, NERC-CIP, IEC 62443, AMI/NIST IR 7628,
    Digital Sovereignty)
  - `enforcement/` — Gate-style enforcement (Ansible, Terraform, Dockerfile,
    Kubernetes, Git)
  - `governance/` — AI governance and MCP tool-call enforcement
  - `threat_detection/` — Crypto miner detection
- README with taxonomy explanation and OPA usage examples
- Makefile with `test`, `lint`, `check` targets
- GitHub Actions CI: `opa check` on every PR and push to main

### CIS Coverage at v1.0.0
| Platform | Controls |
|----------|----------|
| RHEL 9 | 338/338 (100%) |
| RHEL 8 | Full |
| Ubuntu 22.04 | Full |
| Ubuntu 20.04 | Full |
| Ubuntu 24.04 | Full |
| Debian 11 | Full |
| Rocky Linux 8 | Full |
| Rocky Linux 9 | Full |
| Amazon Linux 2023 | Full |
| Windows Server 2016/2019/2022 | Full (modular) |
| Windows 10/11 | Full |
| AWS/Azure/GCP Foundations | Full |
| Docker, Kubernetes, OpenShift | Full |
| MySQL, Oracle, PostgreSQL | Full |
| Apache, Nginx | Full |
| Cisco, Juniper, Palo Alto, Fortinet, Arista | Full |
