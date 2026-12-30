# The Compliance Spine

**Version:** v1.4
**Date:** 2026-12-30
**Authors:** Tim Coulter (Red Hat) with Claude (Anthropic)

A technical check is run once, on the system it applies to. Its result is then reported against every standard
that asks for the same control. The join that makes this possible is a shared set of NIST SP 800-53 controls, and
this library calls that set **the spine**.

This page says what the spine is, what is measured about it, where the library already uses it, and where it does
not yet. Detail lives in two other places and is not repeated here:

- [`crosswalk/README.md`](../crosswalk/README.md): the data files, the Rego packages, the input shapes, the
  fail-closed rules and the provenance of every map.
- [`CONTROL_CORRELATION_PATTERN.md`](CONTROL_CORRELATION_PATTERN.md): the measurement that found the pattern
  (September 2026) and the reasoning behind the design.

## What it is

Every DISA STIG rule carries one or more Control Correlation Identifiers (CCIs), and DISA's CCI list maps each CCI
to a NIST SP 800-53 control. Following that chain for every STIG rule in the library gives a table of
`STIG rule id → 800-53 controls`. Nothing in the table is written by hand: it is generated from DISA's XCCDF files
and CCI list, and the sources are recorded in the data file's `meta`.

Frameworks then attach to the same controls through maps their own publishers issue: NIST's baselines, the FedRAMP,
GovRAMP and TX-RAMP baselines, and NIST's published mappings for the Cybersecurity Framework 2.0, SP 800-171 Rev 3
and ISO/IEC 27001:2022. CMMC Level 2 attaches through a composed map: NIST's SP 800-171 Rev 2 to Rev 3 change
analysis, then the Rev 3 map.

```
STIG rule result  →  800-53 control  →  every framework control that maps to it
RHEL-09-411075       AC-7                NIST 800-53 AC-7, FedRAMP AC-7, 800-171 03.01.08,
(account lockout)                        CSF PR.AA-03, ISO 27001 A.8.5, CMMC AC.L2-3.1.8
```

## What is measured

Counted from `crosswalk/` on 2026-12-30: 37 STIGs were added on 2026-12-05, and two Windows Server 2022 rules that V2R11
no longer holds were taken out on 2026-12-30. The same day the map was re-joined with DISA's CCI list of 2026-12-14:
17 rules lost a control and 4 PostgreSQL rules left the map, which takes CA-3 and IA-4 off the spine. These 21 rules
still carried Rev 4 references from the first join; the change is not one DISA made to the list. Then seven platforms were re-joined from the STIG release their module implements:
9 rules joined the spine and 6 left it. `make check-spine-releases` now fails when a module and the spine differ.

| Measure | Value |
|---|---|
| STIG rules on the spine | 6,800 |
| STIG platforms | 60 (Linux, Windows, macOS, directory and DNS, databases, containers, network, virtualisation, web and application servers, browsers and office software, automation) |
| Distinct 800-53 base controls those rules reach | 74, in 10 control families |
| Rule-to-control pairs | 8,294: 8,289 in the main table and 5 held per benchmark, where two STIGs give one rule id different controls (892 rules map to more than one control) |
| Controls checked on 20 or more of the 60 platforms | 36 |
| Controls checked on 40 or more | 6: CM-6 (53), CM-7 (51), IA-5 (45), AU-3 (45), AU-12 (44), SC-5 (42) |
| Controls checked on all 60 platforms | none |
| Controls with the most rules | CM-6 (1,271), AU-12 (904), CM-7 (669), AU-3 (415), IA-5 (405), MA-4 (397) |

The set of controls is small, and it grows slowly. The first measurement, in September 2026, covered 2,767 rules on
15 platforms and found 65 controls (the 2,749 of those rules still on the spine reach 63 when joined on Rev 5 references alone). Eight more platforms and 1,843 more rules, all operating systems, databases and
containers, added none. The 37 STIGs added in December 2026 brought 2,193 more rules and eleven more controls,
because they cover technology the earlier ones did not: DNS servers (SC-20, SC-21), routers (SC-47), intrusion
prevention (SI-4), browsers and office software (SC-18), and six controls with one to nine rules each (AC-23, AC-24,
CM-1, CM-8, SI-13, SI-17). So the pattern is this: STIGs for one kind of technology check the same controls, and a
new kind of technology adds a few.

DISA reuses rule ids within a product family. Where two STIGs give one id different controls, the second STIG's
mapping is held under its own name and read for reports that name their benchmark; see
[`crosswalk/README.md`](../crosswalk/README.md).

Framework maps on the spine (`crosswalk/framework_maps/data.json`), each generated from the publisher's own files
and pinned by sha256 (the CMMC map from two NIST files, chained):

| Framework | Map keys | Ids mapped |
|---|---|---|
| NIST SP 800-53B baselines | `nist_800_53b_low`, `_moderate`, `_high` | 131 / 177 / 188 |
| FedRAMP Rev 5 | `fedramp_rev5_low`, `_moderate`, `_high`, `_li_saas` | 156 / 323 / 410 / 156 |
| GovRAMP | `govramp_low`, `_moderate`, `_high` and the Ready and Core sets | 153 / 319 / 406 |
| TX-RAMP | `txramp_level_1`, `txramp_level_2` | 117 / 223 |
| NIST SP 800-171 Rev 3 | `nist_800_171_r3` | 97 requirements |
| NIST CSF 2.0 | `nist_csf_2_0` | 106 Subcategories |
| ISO/IEC 27001:2022 | `iso_27001_2022` | 91 Annex A controls and 30 clauses |
| CMMC Level 2 (composed: SP 800-171 Rev 2 → Rev 3 → source controls) | `cmmc_l2_via_800_171_r3` | 104 of 110 practices |
| IRS Publication 1075 (Rev. 11-2021), Section 4.0 | `irs_1075_2021` | 376 controls and enhancements (186 base controls) |
| CMS MARS-E 2.0 (Rev 4 ids, carried to Rev 5 by NIST's comparison) | `cms_mars_e_2_0_via_r4_r5` | 337 of 352 rows |

A separate lookup, `crosswalk/attack_800_53`, maps 109 controls to the 470 MITRE ATT&CK Enterprise techniques they
mitigate (Center for Threat-Informed Defense, ATT&CK v16.1). The 74 spine controls reach all 470.

## Where the library uses it today

| Use | Where | What it does |
|---|---|---|
| One control status from STIG results | `crosswalk/correlation.rego` | Takes STIG findings or whole STIG reports and gives `control_status[<800-53 id>]`: `satisfied`, `gap`, `not_reviewed` or `not_applicable`. Gap wins. A control no rule spoke to has no status. |
| Framework verdicts from the same results | `crosswalk/framework_overlay.rego` | Carries each control status through a framework map and gives `gap`, `satisfied` or `not_covered` per framework control, with the rules behind it. |
| NIST SP 800-53 | `frameworks/federal/nist/sp_800_53` (`nist_800_53`) | A benchmark gap fails the control, whatever is declared. |
| FedRAMP Rev 5, GovRAMP, TX-RAMP | `frameworks/federal/fedramp`, `govramp`, `txramp` | The same rule, applied to the controls the declared baseline selects. |
| NIST SP 800-171 Rev 3 | `frameworks/federal/nist/sp_800_171` (`nist_800_171`) | The same rule, per requirement, through the source controls NIST lists for it. A requirement whose sources include an enhancement can show a gap but never reads satisfied. |
| NIST CSF 2.0 | `frameworks/federal/nist/cybersecurity_framework_2.0` (`nist.csf.main`, key `nist_csf`) | The same rule, per Subcategory, through NIST's informative references (OLIR 186). All 106 Subcategory ids join. |
| ISO/IEC 27001:2022 | `frameworks/management/iso27001` (`iso27001`, key `iso27001`) | The same rule, per Annex A control, through NIST's 800-53 to ISO table (OLIR 155, inverted); NIST's caution, a relationship and not an equivalence, is printed in the report. The map's 30 ISMS clause keys are listed, never findings: the module does not evaluate clauses. A gap also makes `iso27001_assessment` non-compliant. |
| CMMC Level 2 (and Level 1 through it) | `frameworks/federal/cmmc` (`cmmc`, key `cmmc`) | The same rule, per practice, through a composed map: NIST's Rev 2 → Rev 3 change analysis names the Rev 3 requirement(s) each practice is carried into, and their source controls join. A gap also fails every Level 1 practice that carries the same requirement. Each finding prints the chain. 6 practices NIST withdrew with no successor are not joined; the 24 Level 3 (SP 800-172) practices are not covered. |
| IRS Publication 1075 (Rev. 11-2021) | `frameworks/federal/irs_1075` (`irs_1075.main`, key `irs_1075`) | The same rule, per control of Section 4.0, which prints the NIST SP 800-53 Rev 5 controls the IRS selected. The module's own requirements carry no control id in the publication and take no benchmark verdict. 60 of the 186 base controls are on the spine. |
| CMS MARS-E 2.0 | `frameworks/privacy/cms_mars_e` (`cms_mars_e.main`, key `cms_mars_e`) | The same rule, per row. A row is a Rev 4 control; the Rev 5 control it reads is the one NIST's Rev 4 to Rev 5 comparison gives, and each finding prints NIST's statement. 15 rows NIST names no Rev 5 control for are not joined. MARS-E 2.0 is superseded by ARC-AMPE. |
| STIG reports | every `benchmarks/stig/*/..._complete.rego` | Each report carries `rule_results`, every rule's DISA status, which is the shape the spine reads. A STIG report goes in as it comes out. |
| Written policies | [`policy_documents/`](../policy_documents/README.md) | Each policy statement traces to 800-53 controls, and through them to the checks. |
| OSCAL exports | `converters/exports/oscal/`, `converters/exports/crosswalk_csv/` | Baseline coverage and a framework-to-800-53 CSV built from the same maps. |

A worked run, with input and expected output: [`examples/nist_800_53/`](../examples/nist_800_53/README.md).

## The rule for combining results

The same four statements hold in every module that reads the spine.

1. A benchmark **gap** fails the control, whatever its declared evidence or attestation says.
2. A benchmark **satisfied** result is recorded on the control and changes nothing else. Benchmark results never
   turn a framework control into a pass, because a technical check is seldom the whole of a control.
3. A control no supplied rule maps to stays **not evaluated** and is shown as such.
4. With no benchmark results in the input, the framework's report is what it was before.

Unreadable results, or results supplied when the spine is not loaded, produce a `FAIL-CLOSED` finding. So does
any part of the results that cannot be read: a report with no readable rule row beside readable ones, or a row with
no rule id. A row with no status counts as Open.

## What the spine does not do

- **It does not cover a framework.** The STIGs reach 74 base controls. The NIST Moderate baseline has 177 base
  controls, and the spine addresses 58 of them. The rest are policy, process, personnel and physical controls that
  need other evidence.
- **It works at base-control level.** An enhancement such as AC-2(1) never gets a verdict from STIG results.
- **A mapping is a relationship, not an equivalence.** NIST says so of its own ISO table, and the library keeps
  that caution in the map's `meta`.
- **The CMMC map is composed, not published.** NIST publishes the Rev 2 → Rev 3 change analysis and the Rev 3
  source controls; neither states the composition. A Rev 3 requirement, and a set of requirements NIST says
  "addresses" a withdrawn one, is broader than the Rev 2 requirement, so a gap can come from a part of the control
  the practice does not ask for. Eight practices whose Rev 3 counterpart states a different duty read NIST's controls
  for the Rev 2 requirement instead (SP 800-171 Rev 2, Appendix D). The map's `chain` lets a reader check each link.
- **The MARS-E map crosses a revision.** MARS-E 2.0 tailors SP 800-53 Rev 4, and CMS states no Rev 5 control. The
  step to Rev 5 is NIST's own comparison, row by row, and NIST marks most carried controls as changed. A Rev 5
  control relates to the MARS-E row; it is not its equivalent.
- **CJIS is not on it yet.** CJIS Security Policy v6.1 numbers its controls as SP 800-53 Rev 5 does, and the module
  reports those ids, but CJIS sets its own values in many of them. No map has been built.
- **CIS benchmarks are not on it yet.** CIS publishes a CIS Controls v8.1 to 800-53 workbook, but its licence
  (CC BY-NC-ND 4.0) does not allow the map to be shipped here. `crosswalk/README.md` shows how to build it locally
  from your own copy.
- **PCI DSS is not on it.** No publisher issues an authoritative PCI DSS to 800-53 map.

## The editorial lane

A benchmark whose publisher issues no map to 800-53 can still be read on the spine, through a map the library
writes and labels as its own. The SAP Security Baseline Template (ABAP) is the first: its 21 requirements are
assigned to 23 base controls in `crosswalk/editorial_800_53/data.json`, and `crosswalk/editorial.rego` reports
the result under `"lane": "editorial"`. The publisher lane does not read that data, so a figure in the
"What is measured" section above never includes an editorial assignment. Details: `crosswalk/README.md`.

## The post-quantum readiness lane

The PQC Readiness module (`pqc.main`) assesses how far a system has moved to quantum-resistant cryptography. Its
findings concern what the cryptographic and inventory controls of 800-53 protect, so
`crosswalk/pqc_readiness.rego` places them beside those controls, for every framework that inherits them. A
report can then say, for example, that SC-13 is met on the benchmark evidence and that what it protects is not
ready for the move, with the failed PQC controls named.

Three rules keep this lane apart:

- **It never changes a control's verdict.** SP 800-53 Rev. 5 does not require post-quantum algorithms. A system
  can meet SC-13 in full and hold only quantum-vulnerable algorithms; the federal obligation comes from OMB
  M-26-15 and EO 14412, which `pqc.main` cites. The statuses are `ready` and `not_ready`, and the report
  carries `"lane": "pqc_readiness"` and `"affects_control_verdict": false`.
- **It runs one way.** A benchmark result never counts towards readiness. The STIG rules on SC-13 and SC-8 check
  for FIPS-validated or approved algorithms, which may be classical: passing them says nothing about post-quantum
  readiness.
- **The publisher lane does not read it.** A PQC report in `input.reports` changes nothing in
  `crosswalk.correlation` or `crosswalk.framework_overlay`.

The map has two steps, and the report states both. NIST CSWP 48 (initial public draft, September 2025) says which
800-53 controls each capability of the NCCoE Migration to PQC project supports. Which capability a control of
`pqc.main` belongs to is this library's assignment. 24 of the 27 controls are placed, on 10 base controls (CM-8,
CP-2, RA-3, RA-5, RA-7, SC-8, SC-12, SC-13, SC-28, SI-7; CP-2 is the base control of CP-2(8), the enhancement
NIST lists); the three about suppliers and contracts are not, and the
report says why. The map is to be revised when NIST publishes the final. Details: `crosswalk/README.md`.

## Reach of the non-identity maps, and what is not yet wired

Every framework map in `crosswalk/framework_maps/data.json` is now read by its framework module. Measured reach of
the NIST-published maps and the composed CMMC map:

| Map | Framework ids | Reached by at least one STIG rule | Can read satisfied | Module reads it |
|---|---|---|---|---|
| `nist_800_171_r3` | 97 | 44 | 26 | yes |
| `iso_27001_2022` | 121 | 49 | 12 | yes, the 91 Annex A ids; the 30 clause ids are listed only |
| `nist_csf_2_0` | 106 | 38 | 2 | yes |
| `cmmc_l2_via_800_171_r3` | 104 (of 110 practices) | 57 | 27 | yes; 6 practices not joined |

Reach counts the framework ids a rule can speak to. It is not a count of ids that are met.

Not yet wired: frameworks with no map on the spine.

| Module | Control ids it reports | What a join needs |
|---|---|---|
| CJIS (`frameworks/federal/cjis`) | CJIS v6.1 ids, numbered as in 800-53 Rev 5 (`AC-2`, `IA-2(1)`, ...); sections `5.1.1` and `5.20.x` have no 800-53 id | An identity map for the controls, stating that a benchmark result does not prove the CJIS-specific values |
| IRS Publication 1075 (`frameworks/federal/irs_1075`) | the library's own ids (`CS-1`, ...) naming an 800-53 family | Per-control rows under Pub 1075's 800-53 Rev 5 ids before any map can join |
| CMS MARS-E 2.0 (`frameworks/privacy/cms_mars_e`) | 800-53 Rev 4 ids (`AC-11 (1)`, ...) | A Rev 4 to Rev 5 step, or a module for ARC-AMPE, which replaces MARS-E |

Two ISO Annex A controls, `A.7.6` and `A.8.34`, are in no NIST mapping, so benchmark results never reach them.

## Further reading

Two articles describe the spine for a general reader. Their figures are counts on the dates given and will differ
from this page as the library grows; this page and the data files are the current reading.

- [The Compliance Spine](https://www.linkedin.com/feed/update/urn:li:activity:7534673775280418817/), 4 December
  2026: the security view, one list of controls for the whole estate.
- [The Compliance Spine, Part 2](https://www.linkedin.com/feed/update/urn:li:activity:7535755468166660097/),
  7 December 2026: the compliance view, what one assessment reaches in each framework and where it stops.

## Prior work

The idea of a common control set is not new. DISA's CCI list is what makes this join possible. MITRE SAF,
ComplianceAsCode and the common-control libraries in GRC products work from related ideas. What this library adds
is the join as executable policy over one open rule set, with the counts published so they can be checked.
