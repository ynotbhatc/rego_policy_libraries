# The Compliance Spine

**Version:** v1.0
**Date:** 2026-12-04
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
and ISO/IEC 27001:2022.

```
STIG rule result  →  800-53 control  →  every framework control that maps to it
RHEL-09-411075       AC-7                NIST 800-53 AC-7, FedRAMP AC-7, 800-171 03.01.08,
(account lockout)                        CSF PR.AA-03, ISO 27001 A.8.5
```

## What is measured

Counted from `crosswalk/` at library main on 2026-12-04.

| Measure | Value |
|---|---|
| STIG rules on the spine | 4,610 |
| STIG platforms | 23 (Linux, Windows, databases, containers, network, virtualisation, web) |
| Distinct 800-53 base controls those rules reach | 65, in 11 control families |
| Rule-to-control pairs | 5,738 (675 rules map to more than one control) |
| Controls checked on 20 or more of the 23 platforms | 14 |
| Controls checked on all 23 platforms | 3: AU-12, CM-7, IA-5 |
| Controls with the most rules | CM-6 (917), AU-12 (733), CM-7 (410), MA-4 (319), AU-3 (309), IA-5 (302) |

The first measurement, in September 2026, covered 2,767 rules on 15 platforms and also found 65 controls. Adding
eight platforms and 1,843 rules did not add a control. That stability is the pattern: STIGs for very different
technologies check the same small set of controls.

Framework maps on the spine (`crosswalk/framework_maps/data.json`), each generated from the publisher's own file
and pinned by sha256:

| Framework | Map keys | Ids mapped |
|---|---|---|
| NIST SP 800-53B baselines | `nist_800_53b_low`, `_moderate`, `_high` | 131 / 177 / 188 |
| FedRAMP Rev 5 | `fedramp_rev5_low`, `_moderate`, `_high`, `_li_saas` | 156 / 323 / 410 / 156 |
| GovRAMP | `govramp_low`, `_moderate`, `_high` and the Ready and Core sets | 153 / 319 / 406 |
| TX-RAMP | `txramp_level_1`, `txramp_level_2` | 117 / 223 |
| NIST SP 800-171 Rev 3 | `nist_800_171_r3` | 97 requirements |
| NIST CSF 2.0 | `nist_csf_2_0` | 106 Subcategories |
| ISO/IEC 27001:2022 | `iso_27001_2022` | 91 Annex A controls and 30 clauses |

A separate lookup, `crosswalk/attack_800_53`, maps 109 controls to the 470 MITRE ATT&CK Enterprise techniques they
mitigate (Center for Threat-Informed Defense, ATT&CK v16.1). The 65 spine controls reach 467 of those 470.

## Where the library uses it today

| Use | Where | What it does |
|---|---|---|
| One control status from STIG results | `crosswalk/correlation.rego` | Takes STIG findings or whole STIG reports and gives `control_status[<800-53 id>]`: `satisfied`, `gap`, `not_reviewed` or `not_applicable`. Gap wins. A control no rule spoke to has no status. |
| Framework verdicts from the same results | `crosswalk/framework_overlay.rego` | Carries each control status through a framework map and gives `gap`, `satisfied` or `not_covered` per framework control, with the rules behind it. |
| NIST SP 800-53 | `frameworks/federal/nist/sp_800_53` (`nist_800_53`) | A benchmark gap fails the control, whatever is declared. |
| FedRAMP Rev 5, GovRAMP, TX-RAMP | `frameworks/federal/fedramp`, `govramp`, `txramp` | The same rule, applied to the controls the declared baseline selects. |
| NIST SP 800-171 Rev 3 | `frameworks/federal/nist/sp_800_171` (`nist_800_171`) | The same rule, per requirement, through the source controls NIST lists for it. A requirement whose sources include an enhancement can show a gap but never reads satisfied. |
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

Unreadable results, or results supplied when the spine is not loaded, produce a `FAIL-CLOSED` finding.

## What the spine does not do

- **It does not cover a framework.** The STIGs reach 65 base controls. The NIST Moderate baseline has 177 base
  controls, and the spine addresses 54 of them. The rest are policy, process, personnel and physical controls that
  need other evidence.
- **It works at base-control level.** An enhancement such as AC-2(1) never gets a verdict from STIG results.
- **A mapping is a relationship, not an equivalence.** NIST says so of its own ISO table, and the library keeps
  that caution in the map's `meta`.
- **CIS benchmarks are not on it yet.** CIS publishes a CIS Controls v8.1 to 800-53 workbook, but its licence
  (CC BY-NC-ND 4.0) does not allow the map to be shipped here. `crosswalk/README.md` shows how to build it locally
  from your own copy.
- **PCI DSS is not on it.** No publisher issues an authoritative PCI DSS to 800-53 map.

## Not yet wired

The maps for NIST CSF 2.0 and ISO/IEC 27001:2022 are shipped and tested, and the overlay answers for them, but
those two framework modules do not yet read benchmark results. Their reports are unchanged by STIG findings today.
Measured reach of the shipped maps, with SP 800-171 Rev 3 (wired) for comparison:

| Map | Framework ids | Reached by at least one STIG rule | Can read satisfied | Module reads it |
|---|---|---|---|---|
| `nist_800_171_r3` | 97 | 42 | 26 | yes |
| `iso_27001_2022` | 121 | 38 | 11 | not yet |
| `nist_csf_2_0` | 106 | 30 | 2 | not yet |

Reach counts the framework ids a rule can speak to. It is not a count of ids that are met.

## Prior work

The idea of a common control set is not new. DISA's CCI list is what makes this join possible. MITRE SAF,
ComplianceAsCode and the common-control libraries in GRC products work from related ideas. What this library adds
is the join as executable policy over one open rule set, with the counts published so they can be checked.
