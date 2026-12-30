# crosswalk — the 800-53 control spine

Joins the library's standards onto a shared NIST SP 800-53 substrate so a
control is **assessed once and reported against every standard that inherits
it**. See `docs/CONTROL_CORRELATION_PATTERN.md` for the measured pattern this
implements, and `docs/SPINE.md` for the summary: what is measured, where the library uses the spine and where
it does not yet.

- `stig_800_53/data.json` — `stig_id → [800-53 control]` for 60 STIG
  platforms (6,800 rules) (loads at `data.crosswalk.stig_800_53`). Provenance in `.meta`.
  - `map` is keyed by rule id. DISA reuses rule ids within a product family (35 ids are in both the Cisco IOS XE
    Router NDM and the NX-OS Switch NDM STIG, four with different CCIs), so `overrides[<benchmark>][<rule id>]`
    holds a STIG's own controls where they differ from the map's. `crosswalk.correlation` reads `overrides` for a
    report or finding that names its benchmark in a string field `benchmark` (the STIG's framework key, for
    example `stig_cisco_nx_os_switch_ndm`), and the map otherwise. A test fails if a STIG with overrides does not
    name itself in its report.
  - `meta.benchmarks[<framework key>]` records, for each STIG joined with
    `tools/stig_generators/gen_crosswalk.py --add`, its title and release, how many rules map, and the rule ids it
    owns in `map`. STIGs joined before December 2026 are recorded in `meta.platforms`, keyed by rule-id prefix.
  - `meta.joined_from[<framework key>]` is the release whose CCIs were read for each STIG. `make
    check-spine-releases` compares it with the release in `standards.yaml`.
- `correlation.rego` (`package crosswalk.correlation`) — given
  `input.findings` (any stig aggregator's finding list), emits
  `control_status[<800-53>] = "satisfied" | "gap"` (absent = not evaluated)
  and a `summary`. Gap wins; unassessed controls are never reported as passed.
  It also accepts `input.reports` (whole STIG `compliance_report` objects, read from `rule_results`), and
  `control_status` can be `not_reviewed` or `not_applicable` as well.
- `framework_overlay.rego` (`package crosswalk.framework_overlay`) reports the frameworks in
  `framework_maps/data.json` from the same spine (authoritative maps only).
- `framework_maps/data.json` (loads at `data.crosswalk.framework_maps`): `maps.<key>.map` is
  `framework control id → [800-53 ids]`; `catalog_800_53` lists every control and enhancement id of the
  NIST SP 800-53 Rev 5.2.0 catalog (1,014 active, 182 withdrawn) so a mapped id can be checked against it.

## What is in `framework_maps`, and what is not

| Map key | Framework ids | Pairs | Source | Status |
|---|---|---|---|---|
| `nist_800_53b_low` / `_moderate` / `_high` | 131 / 177 / 188 base controls | identity | NIST OSCAL baseline profiles | authoritative |
| `fedramp_rev5_low` / `_moderate` / `_high` / `_li_saas` | 156 / 323 / 410 / 156 | identity | FedRAMP OSCAL baseline profiles (below) | authoritative |
| `nist_csf_2_0` | 106 Subcategories | 736 | NIST OLIR informative reference 186, CSF 2.0 → SP 800-53 Rev 5.2.0 (posted 2025-11-17) | authoritative |
| `nist_800_171_r3` | 97 requirements | 157 | NIST CPRT export of SP 800-171 Rev 3: each requirement's source controls (published May 2024) | authoritative |
| `iso_27001_2022` | 91 Annex A controls + 30 clauses | 643 | NIST OLIR informative reference 155, SP 800-53 Rev 5 → ISO/IEC 27001:2022, inverted (posted 2023-11-13) | authoritative |
| `cmmc_l2_via_800_171_r3` | 104 of 110 CMMC Level 2 practices | 217 | **composed** from NIST files: the SP 800-171 Rev 2 → Rev 3 change analysis (May 2024), then `nist_800_171_r3`; eight practices from SP 800-171 Rev 2 Appendix D | authoritative (each hop); the composition is the library's |
| `irs_1075_2021` | 376 controls of Pub 1075 Section 4.0 (186 base, 190 enhancements) | identity | IRS Publication 1075 (Rev. 11-2021), Section 4.0, pages 88 to 187 | authoritative |
| `cms_mars_e_2_0_via_r4_r5` | 337 of 352 MARS-E 2.0 rows | 368 | each row is a SP 800-53 **Rev 4** control (CMS); Rev 4 → Rev 5 from NIST's comparison workbook and NIST's Appendix J mapping | authoritative (NIST's statement per row); CMS states no Rev 5 control |
| `cis_controls_v8` | 0 shipped | 0 | CIS Controls v8.1 → SP 800-53 Rev 5 workbook, CC BY-NC-ND 4.0 | **pending**: not redistributable here; build it locally (below) |
| `pci_dss_v4` | 0 | 0 | none whose licence allows it | **pending** |

The three NIST-published maps and the composed CMMC map are written by `scripts/gen_nist_framework_maps.py`:
download, verify against a pinned sha256, parse, write. Nothing in them is typed by hand or recalled. Each map's `meta` records the source
URL, its sha256, the publication date, the publisher and licence (works of NIST, a US government agency), the
relationship NIST states, the counts, and a `map_sha256` over the map itself. `make check-generated` runs the
script with `--check`: offline it fails when a map no longer matches its `map_sha256` (a hand edit) or the pins;
when the verified sources are in the local cache it also rebuilds and compares the whole file. A source that
changes upstream no longer matches its pin and stops the build until someone reviews it.

What the generator does with the sources, so the numbers can be checked against them:

- **CSF 2.0.** Subcategory rows only. Nine rows are not carried and are listed in `meta.not_carried`: three
  Subcategory references to a whole 800-53 family (`GV.OC-03 → PT`, `PR.IR-03 → CP`, `PR.IR-03 → IR`) and six
  Category-level rows (`RS.MA`, `RC.RP`). One reference is to a control the catalog marks withdrawn
  (`DE.AE-06 → RA-4`); it is listed in `meta.withdrawn_references_not_carried` and is not redirected to the
  control that replaced it, because NIST's file does not say that. The OLIR catalog records a different sha256
  for this reference than the file NIST serves; the file's Subcategory pairs were checked equal to the
  "SP 800-53 Rev 5.2.0" references in NIST's CSF 2.0 Reference Tool export (2026-11-24). Both hashes are in `meta`.
- **SP 800-171 Rev 3.** The 97 current requirements (`03.01.01` … `03.17.03`); the 33 withdrawn ones are not in
  the map. The export references SP 800-53 Rev 5.1.1; every id is also active in the 5.2.0 catalog.
- **CMMC Level 2 (`cmmc_l2_via_800_171_r3`), composed.** CMMC Level 2 practices are the 110 SP 800-171 **Rev 2**
  requirements (`AC.L2-3.1.1` = Rev 2 3.1.1). NIST's change analysis
  (`sp800-171r2-to-r3-analysis.xlsx`, sheet "Change Analysis 800-171 R2-R3") marks each Rev 2 requirement No
  Significant Change, Significant Change, Minor Change or Withdrawn (with New ODP where parameters were added), and
  for a withdrawn one gives NIST's reason. The practice takes the source controls of the Rev 3 requirement(s) it is
  carried into: 69 carried under the same number, 1 renumbered (3.12.4 → 03.15.02), 21 "Incorporated into" one or
  two requirements, 5 "Addressed by" one to seven (a union: `SC.L2-3.13.3` reads the source controls of 03.01.01 …
  03.01.07). Six are withdrawn with no successor (3.5.6, 3.5.8, 3.5.9 "Consistency with SP 800-53"; 3.7.1, 3.13.2
  "Recategorized as NCO"; 3.13.14 "Technology-specific"): they are in `not_joined` with the reason and never get a
  verdict. **Eight practices are not read through Rev 3** (3.1.1, 3.3.1, 3.3.2, 3.3.3, 3.3.7, 3.4.8, 3.5.1, 3.5.2):
  the Rev 3 requirement with the same number states a different duty (Rev 2 3.3.3 is reviewing logged events, Rev 3
  03.03.03 is generating audit records). They take the controls NIST prints for the Rev 2 requirement in SP 800-171
  Rev 2, Appendix D. Those tables give 3.1.1/3.1.2, 3.3.1/3.3.2 and 3.5.1/3.5.2 one shared list per pair, so each
  practice takes the whole list. 3.1.2 shares the cell of 3.1.1 and is still read through Rev 3: its Rev 3 requirement
  states the same duty and names AC-3. The tables use Rev 4 ids; AU-2(3) and AU-8(1) are carried to AU-2 and SC-45(1), as
  NIST's Rev 4 to Rev 5 comparison states. The entry's `chain` keeps, per practice, the Rev 2 id, the Rev 3 id(s) and NIST's label, and
  `meta.chain_sha256` covers it. The withdrawal texts are checked against the CPRT export's: they differ for 03.01.13
  (workbook "Incorporated into 03.01.12.", CPRT "Addressed by 03.13.08."; the map follows the workbook, the hop the
  library chose, and carries the CPRT text on the chain as `final_rev3_cprt_withdraw_reason`) and 03.08.06 (same
  target, verb differs). Three defects of the workbook (a row for 03.12.04 labelled "3.11.4", 3.13.2 marked both
  Minor Change and Withdrawn, a "03.02 01" typo) are handled as `meta.source_notes` states; its free-text summary
  column is not read. Any other difference stops the build. Level 1 reads the map through its Rev 2 requirements; the
  24 Level 3 (SP 800-172) practices have no map.
- **ISO/IEC 27001:2022.** NIST's table runs 800-53 control → ISO element; the map is that table inverted. Keys are
  written as NIST writes them: `A.5.1` … `A.8.33` for Annex A, `4.1` … `10.2` for clauses. NIST maps no 800-53
  control to `A.7.6` or `A.8.34`, so 91 of the 93 Annex A controls have an entry. The file carries ISO
  identifiers only: no ISO text is in the source and none is reproduced. NIST's own caution applies and is kept in
  `meta.relationship`: the mappings are not always one-to-one and control equivalency must not be assumed. The
  file's sha256 equals the hash the OLIR catalog records for it.
- **IRS Publication 1075 (`irs_1075_2021`).** Written by `scripts/gen_irs_1075_framework_map.py` from
  `scripts/irs_1075_controls.json` (ids and provenance only), which `--from-pdf` extracts from the publication
  (sha256 pinned, retrieved 2026-12-16). Section 4.0 prints one heading per NIST SP 800-53 Rev 5 control and, under
  it, the enhancements the IRS selected ("NIST control enhancements are identified with a CE designation"). An id
  is in the map only because Section 4.0 prints it, and the body's headings are checked against the publication's
  own table of contents. Sections 1.0 to 3.0 and the exhibits state requirements with no control id; they are not
  in the map, and neither are the module's own requirement ids (`RK-1`, `CS-1`, `IR-1`, ...), for which the IRS
  states no control.
- **CMS MARS-E 2.0 (`cms_mars_e_2_0_via_r4_r5`).** Written by `scripts/gen_mars_e_framework_map.py` from
  `scripts/nist_800_53_r4_to_r5.json`, which `--from-xlsx` extracts from two files NIST publishes with SP 800-53
  Rev 5 (sha256 pinned, retrieved 2026-12-16): the Rev 4 to Rev 5 comparison workbook (prepared by MITRE for ODNI)
  and the Appendix J privacy mapping. A MARS-E row is a Rev 4 control, so the hop is per row: 293 are carried under
  the same id; 19 were withdrawn in Rev 5 and map to the controls NIST names ("Incorporated into IA-2(1) and
  IA-2(2)", "Moved to SC-45(1)"); 25 Appendix J privacy controls map to the Rev 5 controls NIST points to. 15 rows
  are in `not_joined` with the reason and never get a verdict: three CMS-defined rows (`MP-CMS-1`, `SC-ACA-1`,
  `SC-ACA-2`), `SC-19` (withdrawn, no successor named), `AR-7` (NIST: no specific control) and 10 Appendix J
  enhancements (NIST's mapping has no row for them). `chain` keeps NIST's statement per row and `meta.chain_sha256`
  covers it. MARS-E 2.0 is superseded by ARC-AMPE 1.0 (compliance date 2026-03-04); CMS states no Rev 5 control
  for a MARS-E row, so the Rev 5 step is NIST's and the entry says so.
- **CJIS Security Policy (not shipped).** v6.1 numbers its controls as SP 800-53 Rev 5 does, and `cjis.main` reports
  those ids. No map has been built; one would have to say that CJIS sets its own values in many controls. The FBI's
  site refuses automated downloads, so its files have to be downloaded by hand.
- **CIS Controls v8.1 (not shipped).** The workbook's "License for Use" sheet states CC BY-NC-ND 4.0:
  non-commercial redistribution only, and modified material may not be distributed. An id map extracted from it is
  a derivative, and this repository is Apache-2.0, so the map is not vendored. Download the workbook from CIS
  yourself (the entry's `source` has the page) and build a local copy of the data file:

  ```bash
  python3 scripts/gen_nist_framework_maps.py --cis-file <workbook.xlsx> --out /somewhere/outside/the/repo/data.json
  ```

  Load that file at `data.crosswalk.framework_maps` in place of the shipped one. The script refuses an `--out`
  inside the repository. On the workbook CIS served on 2026-11-24 it gives 143 of 153 Safeguards mapped, 367 pairs.
- **PCI DSS v4 (pending).** PCI SSC publishes no PCI DSS → SP 800-53 mapping. The one PCI DSS 4.0.1 → CSF 2.0
  reference in NIST's OLIR catalog (id 183) is from an independent submitter, not PCI SSC or NIST; chaining it
  through CSF to 800-53 would be a derived mapping from a non-authoritative source, so it is not used.

### Reading a non-identity map

The baselines and FedRAMP maps are the identity. The NIST-published maps send one framework id to several 800-53
controls **and enhancements**, and the STIG spine is at base-control granularity. The overlay's rules do not
change, and that has consequences worth knowing before a framework module leans on them:

- One **gap** among the mapped controls is a gap on the framework id. This is the verdict a module can act on.
- **Satisfied** needs every mapped id evaluated and satisfied. A mapped enhancement is never evaluated, so an id
  that maps to one reads `not_covered`, with the satisfied base controls under `spine` and the rest under
  `not_evaluated`. `03.01.08 → [AC-7]` can be satisfied; `03.01.01 → [AC-2, AC-2(3), AC-2(5), AC-2(13)]` cannot.
- A mapping is the publisher's statement that the controls *relate* to the framework id (informative reference,
  source control, or NIST's ISO table). It is not a statement that they are the whole of it. Benchmark results
  never turn a framework control into a pass.

`framework_overlay.inherited_by[<key>][<800-53 id>]` is the reverse index (the framework ids a spine verdict lands
on) and `framework_overlay.map_info[<key>]` is the map's citation (name, source, granularity, `meta`) for a
module to print beside the verdicts it takes.

Worked example (asserted in `tests/test_framework_maps_nist.rego` against the shipped data): the RHEL 9 STIG
account-lockout rule `RHEL-09-411075` maps to `AC-7` (DISA). `AC-7` is the source control of 171 requirement
`03.01.08`, an informative reference of CSF `PR.AA-03`, and one of four controls NIST maps to ISO `A.8.5`.

| `RHEL-09-411075` is | `03.01.08` | `PR.AA-03` | `A.8.5` |
|---|---|---|---|
| Open | gap | gap | gap |
| Not_a_Finding | satisfied (AC-7 is all it maps to) | not_covered: AC-7 satisfied, 9 controls not evaluated | not_covered: AC-7 satisfied, 3 not evaluated |

Measured reach (shipped maps, 2026-12-30; the spine's 6,800 STIG rules reach 74 base controls):

| Map | Framework ids | reached by at least one STIG rule | can read satisfied (every mapped id is a spine control) |
|---|---|---|---|
| `nist_csf_2_0` | 106 | 38 | 2 |
| `nist_800_171_r3` | 97 | 44 | 26 |
| `iso_27001_2022` | 121 | 49 | 12 |
| `cmmc_l2_via_800_171_r3` | 104 (of 110 practices) | 57 | 27 |
| `irs_1075_2021` | 376 | 60 | 60 |
| `cms_mars_e_2_0_via_r4_r5` | 337 (of 352 rows) | 64 | 63 |

Reach is not compliance: it counts framework ids a rule can speak to, not ids that are met.

**Wired and not wired.** All three NIST-published maps and the composed CMMC map are read by their framework modules, with the same
combination rule: a benchmark gap on any mapped control fails the framework control, and a satisfied verdict is
recorded on its row and never makes it pass.

- SP 800-171 Rev 3 (`nist_800_171.main`, key `nist_800_171`) reads `nist_800_171_r3` per requirement
  (`tests/crosswalk_800_171`).
- CSF 2.0 (`nist.csf.main`, key `nist_csf`) reads `nist_csf_2_0` per Subcategory (`tests/crosswalk_csf`). The
  map's keys are exactly the module's 106 Subcategory ids (`tests/crosswalk_framework_maps`).
- ISO/IEC 27001:2022 (`iso27001`, key `iso27001`) reads `iso_27001_2022` per Annex A control
  (`tests/crosswalk_iso27001`, which checks the join). The 91 Annex A keys are controls of the module. The 30
  clause keys (`4.1` … `10.2`) are not, because the module does not evaluate ISMS clauses: their verdicts are listed
  under `benchmark_evidence.clauses_not_evaluated_by_module` and are never findings. Clause keys such as `5.1` are
  not the module's `iso27002` view key `5.1` (which is `A.5.1`) and are never joined to it. `A.7.6` and `A.8.34`
  have no entry, so no benchmark result reaches them. NIST's caution is printed in
  `benchmark_evidence.mapping_caution`, and a gap also makes `iso27001_assessment` non-compliant.
- CMMC (`cmmc`, key `cmmc`) reads `cmmc_l2_via_800_171_r3` per Level 2 practice (`tests/crosswalk_cmmc`, which
  audits every entry against its two hops and checks that the map and `not_joined` together are exactly the 110
  practices). A gap also fails every Level 1 practice that carries the same Rev 2 requirement. Each gap finding
  prints the chain (`NIST SP 800-171 Rev 2 3.1.8 -> Rev 3 03.01.08 (Significant Change; ...) -> source controls`).
  `benchmark_evidence.scope` says the 24 Level 3 practices are not covered.
- IRS Publication 1075 (`irs_1075.main`, key `irs_1075`) reads `irs_1075_2021` per Section 4.0 control
  (`tests/crosswalk_irs_1075`). The module's 57 requirements are its own and keep their totals; the report gains
  one row per Section 4.0 control (`control_results`: `fail` on a gap, otherwise `not_evaluated`, never a pass),
  and a gap finding reads `IRS 1075 Section 4.0 <id>: ...` so that it is not taken for the module's own `IR-1` or
  `RA-1`.
- CMS MARS-E 2.0 (`cms_mars_e.main`, key `cms_mars_e`) reads `cms_mars_e_2_0_via_r4_r5` per row
  (`tests/crosswalk_mars_e`, which audits every entry against NIST's statement and checks that the map and
  `not_joined` together are exactly the 352 rows). Each gap finding prints NIST's statement for the row.

## The editorial lane: benchmarks with no publisher map

Some benchmarks have no publisher map to 800-53. SAP issues none for the Security Baseline Template. Such a
benchmark reaches the spine through a map the library wrote itself, and its results stay in a separate lane.

| | Publisher lane | Editorial lane |
|---|---|---|
| Map written by | DISA (CCI list), NIST | this library |
| Data | `stig_800_53/data.json`, `framework_maps/data.json` | `editorial_800_53/data.json` (`"status": "editorial"`) |
| Reader | `correlation.rego`, `framework_overlay.rego` | `editorial.rego` |
| Entry point | `data.crosswalk.correlation`, `data.crosswalk.framework_overlay` | `data.crosswalk.editorial.report` |

Rules of the lane:

- The publisher readers never load the editorial data. A SAP report in `input.reports` changes nothing in
  `crosswalk.correlation` or `crosswalk.framework_overlay` (tested).
- Every editorial result carries `"lane": "editorial"`, the map's basis and its sources.
- The combination rule is the publisher lane's own: `editorial.rego` calls `crosswalk.correlation` with the
  editorial map in place of the STIG map. One failing check is a gap; a check that could not be assessed keeps
  its control from reading satisfied; a check outside the chosen profile makes no row.
- `report.framework_coverage` reads the frameworks that inherit from 800-53 from the editorial control status.
  The framework maps under it are publisher maps; the SAP to 800-53 step is editorial, and the report says so.

Shipped today: `sap_abap_baseline`, 21 Baseline requirements to 23 base controls. The assignment is made per
requirement, from its title and its checks, and is data: correct the table in `editorial_800_53/data.json`, not
the rules. To report both lanes, evaluate both entry points on the same input and show them side by side.


## The post-quantum readiness lane

`pqc_readiness.rego` (`data.crosswalk.pqc_readiness.report`) places the findings of `pqc.main` beside the 800-53
controls they concern. It is a lane of its own, like the editorial lane, with one more restriction: it never
states a control's verdict.

| | |
|---|---|
| Input | `input.reports`, with the `pqc.main.compliance_report` object as one entry (it carries `benchmark`, `evaluated_control_ids` and `failed_control_ids`) |
| Data | `editorial_800_53/data.json`, map `pqc_readiness`: `components` (NIST CSWP 48 ipd, Table 2, "Supports" rows as printed), `by_control` (the library's assignment of each `pqc.main` control to a capability and to controls NIST lists for it), `not_mapped` (three controls, with the reason) |
| Output | `control_readiness` (`ready` / `not_ready` per base control), `failed_pqc_controls_by_control`, `pqc_controls_by_control`, `framework_readiness` (per framework that inherits from 800-53: requirements reached, ready and not ready), `unmapped_controls`, `summary` |

- A control is `not_ready` when one `pqc.main` control that speaks to it failed, and `ready` when every one that
  was evaluated passed. A control no evaluated `pqc.main` control reaches is absent.
- A `pqc.main` control outside the profile the assessment chose (general, federal, nss) gives no row.
- A PQC report whose lists are missing, empty or not lists of strings is counted in `summary.unreadable_reports`
  and is not evidence. A failed id the report did not list as evaluated still counts.
- A control id the map does not know is reported in `unmapped_controls`.
- `tests/test_pqc_readiness_lane.rego` proves that every assigned control is one NIST lists for the capability,
  that every control of `pqc.main` is placed or stated, and that a PQC report leaves the publisher lane unchanged.

## Framework modules read the spine

A framework module can take a control's technical verdict from benchmark results instead of only from declared
evidence. NIST SP 800-53 (`frameworks/federal/nist/sp_800_53`, key `nist_800_53`) is the first to do so; FedRAMP
Rev 5 follows through its baseline maps (below).

The input is the framework's usual input plus benchmark results in the two shapes above, and no other:

```json
{
  "ac_controls": { "...": "the framework's own facts" },
  "reports":  [ { "facts_supplied": true, "rule_results": [ {"rule": "RHEL-09-255010", "status": "Open"} ] } ],
  "findings": [ {"stig_id": "RHEL-09-411075", "status": "Not_a_Finding"} ]
}
```

What a module reads:

| Rule | Gives |
|---|---|
| `correlation.control_evidence[<800-53 id>]` | `{status, rules, open_rules, not_reviewed_rules}`: the verdict with the rule ids behind it |
| `framework_overlay.control_evidence[<map key>][<framework control id>]` | `{status, spine, not_evaluated}` through `framework_maps`: `gap`, `satisfied` or `not_covered`, the evaluated 800-53 controls with their rules, and the mapped controls nothing spoke to |
| `correlation.evidence_supplied` | whether the input carries `reports` or `findings` at all |
| `correlation.spine_loaded` | whether the map is present in `data` |
| `correlation.unmapped_rules`, `correlation.reports_without_facts` | what could not be used |
| `correlation.unreadable_reports`, `correlation.unreadable_rows` | reports that gave no readable rule row, and rows with no rule id |
| `correlation.fail_closed` | every reason the supplied results cannot be read as a clean result, as text; each framework module reports them as `FAIL-CLOSED` findings |

The combination rule, as NIST SP 800-53 implements it:

1. A benchmark **gap** fails the control, whatever its declared evidence or attestation says.
2. A benchmark **satisfied** verdict is recorded on the control and changes nothing else. The control's own
   evidence and attestation still apply, so benchmark results never turn a control into a pass.
3. A control no supplied rule maps to stays **not evaluated** and is shown as such.
4. With no benchmark results in the input, the framework's report is what it was before.

Fail closed: a report with `facts_supplied: false` counts every rule in it as Open; a row with an unknown
status, or with no status at all, counts as Open; a rule id the map does not know speaks to no control. Benchmark
results that cannot be read, or that arrive when this package or its data is not loaded, are a `FAIL-CLOSED`
finding in the framework's report. That holds for a part of the results too: one report with no readable rule row
beside others that are readable (a report wrapped one level too deep, an empty one), or one row with no rule id,
is a `FAIL-CLOSED` finding, because whatever it held was not counted. A report whose `benchmark` an editorial map
names belongs to the editorial lane and is not counted as unreadable here.

The conditions are written once, in `correlation.fail_closed`, and the six framework modules that read the spine
(SP 800-53, FedRAMP, SP 800-171, CSF 2.0, ISO/IEC 27001, CMMC), and IRS Publication 1075 and CMS MARS-E 2.0 after
them, report each entry under their own prefix. Only "the crosswalk is not loaded" is stated by each module
itself, since nothing in this package can be evaluated then (`tests/crosswalk_fail_closed` runs all eight). Verdicts are carried through the maps as they are. Nothing here
scores, weights or ranks.

Loading: a framework module refers to `data.crosswalk.correlation` by reference only, so it still loads and
evaluates without this directory. To use benchmark results, load `correlation.rego` into the same OPA as the
framework and the map at `data.crosswalk.stig_800_53` (from the repository root `opa eval -d .` does that; for a
single file use `-d crosswalk.stig_800_53:crosswalk/stig_800_53/data.json`, or `PUT /v1/data/crosswalk/stig_800_53`
on a server). The map is at base-control granularity: an enhancement such as AC-2(1) never gets a verdict.

### FedRAMP Rev 5 reads the spine through its baseline maps

FedRAMP (`frameworks/federal/fedramp`, key `fedramp`) is the second module, and the first to go through
`framework_maps`. `framework_maps/data.json` carries one map per FedRAMP Rev 5 baseline (`fedramp_rev5_low`,
`fedramp_rev5_moderate`, `fedramp_rev5_high`, `fedramp_rev5_li_saas`). FedRAMP selects NIST SP 800-53 Rev 5
controls under the catalog's own ids, so each map is the identity (`"AC-7": ["AC-7"]`) for exactly the controls
and enhancements the baseline's OSCAL profile selects: 156, 323, 410 and 156 ids. The maps are generated by
`scripts/gen_fedramp_framework_maps.py` from `converters/exports/oscal/dist/profiles/fedramp_rev5_*.json`; each
cites the pinned source profile (URL, commit, sha256) and is `authoritative`. `make check-generated` fails when
they no longer match the profiles. Do not edit them by hand.

```json
{
  "impact_level": "moderate",
  "authorization": { "...": "the FedRAMP module's own facts" },
  "reports":  [ { "facts_supplied": true, "rule_results": [ {"rule": "RHEL-09-211010", "status": "Open"} ] } ],
  "findings": [ {"stig_id": "RHEL-09-411075", "status": "Not_a_Finding"} ]
}
```

`fedramp.main.compliance_report` reads `framework_overlay.control_evidence["fedramp_rev5_<level>"]` for the
declared impact level (the High baseline until a level is declared) and applies the same combination rule:

- A gap fails the baseline control: a `FedRAMP <id>: benchmark results show a gap ...` finding, `compliant: false`,
  the id in `failed_control_ids`. This holds for a control the module has its own check for (CA-2, RA-5, ...)
  and for one it has none for (AC-7, CM-6, ...).
- Satisfied, not reviewed and not applicable are recorded on the control's row and change nothing. No control
  passes on benchmark results.
- A spine verdict on a control the baseline does not select (AC-6 at Low, for example) is not a FedRAMP finding
  at that level. It is listed under `benchmark_evidence.controls_not_in_baseline`, and under
  `gap_not_in_baseline` when it is a gap.
- Fail closed, as above. "Not loaded" here means any of `correlation.rego`, `framework_overlay.rego`,
  `stig_800_53/data.json` or the baseline's map in `framework_maps/data.json`.

With benchmark results the report gains `benchmark_evidence`, `control_results` and `control_result_counts`.
The FedRAMP module evaluates 10 to 13 checks of its own, not the baseline, so its rows are its own: one per
control of the baseline plus one per check, in natural id order, each `{id, status, checked, findings,
benchmark}`. `status` is `pass` (a check of the module with no finding), `fail` (a finding names the control: the
module's own or a benchmark gap) or `not_evaluated` (the module has no check for the control and the benchmark
found no gap; never a pass). `total_controls`, `failed_controls` and `area_summary` keep their meaning: the
module's own checks. Without benchmark results the report has none of the three additions and is unchanged.
For per-control results from 800-53 evidence across a FedRAMP baseline, use the NIST SP 800-53 module's
`baseline_results.fedramp_*`; FedRAMP 20x (`fedramp_20x`) is indicator-based and does not read the spine.

Measured reach (shipped maps, 2026-11-22): the RHEL 9 STIG V2R10 module's 445 rules all map, to 47 base controls
of 800-53. Of those:

| FedRAMP Rev 5 baseline | ids selected | base controls | reached by the RHEL 9 STIG | reached, outside the baseline |
|---|---|---|---|---|
| Low (and LI-SaaS) | 156 | 135 | 27 | 20 |
| Moderate | 323 | 181 | 41 | 6 |
| High | 410 | 191 | 45 | 2 (AU-14, SC-11) |

Reach is the number of baseline controls at least one rule maps to, not a share of the baseline that is met: a
reached control is only as covered as the rules DISA maps to it, and no enhancement is reached.
`tests/crosswalk_fedramp` asserts these figures against the shipped data.

Loading for FedRAMP adds two things to the list above: `framework_overlay.rego`, and the maps at
`data.crosswalk.framework_maps` (`-d crosswalk.framework_maps:crosswalk/framework_maps/data.json`, or
`PUT /v1/data/crosswalk/framework_maps`).

### Where the data lands in a bundle

The modules read `data.crosswalk.stig_800_53` and `data.crosswalk.framework_maps`. From the repository root
(`opa eval -d .`, `opa test .`, `opa build -b .`) the data files land there by their path. Passing the directory
by itself (`-d crosswalk`, `opa build crosswalk`) roots them at `data.stig_800_53` and `data.framework_maps`,
the crosswalk reads as not loaded, and a framework given benchmark results reports `FAIL-CLOSED`. Use the
prefixed form, `-d crosswalk:crosswalk`. The wasm bundles (`converters/packaging/wasm/build.py`) do, and check it
on every build; `make check-converters` runs the same check without the wasm compile
(`build.py --check-data-paths`). The bundle published to GHCR does not carry `crosswalk/` yet: its build step still
passes `--ignore crosswalk` and `--ignore '*.json'` (`.github/workflows/publish-ghcr.yml`). Built without those two
flags the bundle carries the three data files under the `crosswalk` root the manifest already declares.

Add a standard: ship its `<id> → 800-53` map in the same shape, then the
overlap analysis in the pattern doc §7 applies unchanged.
