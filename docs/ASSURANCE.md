# Assurance: how this library is checked

**Version:** v1.2
**Date:** 2026-12-29
**Authors:** Tim Coulter (Red Hat) with Claude (Anthropic)

This page is for someone deciding whether to rely on the library. It lists the gates every change passes, the
reviews the library has been through with what each found, and what has not been verified. Every figure is dated
and can be reproduced from the repository with the command beside it.

The library is maintained by a small team and written with AI assistance. It has no foundation behind it. What it
offers in place of a name is evidence that can be checked.

## What runs on every change

A pull request merges only when the required check **Check and Test Rego Policies** is green. On a pull request it
runs on the newest pinned OPA (1.23.3); after every merge it runs again on main with the oldest supported one (1.10.0)
as well. A weekly job runs the newest OPA release.

| Gate | What it proves | Reproduce |
|---|---|---|
| Unit tests | Every test in the tree passes, and the build fails if the number discovered drops below the floor (`MIN_TESTS` in `.github/workflows/opa-test.yml`). The current number is printed by each [run](https://github.com/ynotbhatc/rego_policy_libraries/actions/workflows/opa-test.yml) | `opa test . --ignore .github --ignore converters` |
| Strict compile on two OPA versions | Every module compiles, including on its own with no other package loaded | `make lint`, `make check-per-file-load` |
| Bad-input harness | About 70,000 generated cases: a fact that is missing, null, wrongly typed or a string where a boolean is expected never produces a pass | `make check-bad-input` |
| Empty input | Every framework entrypoint reports `compliant: false` with a `FAIL-CLOSED` reason when given no facts | `make check-no-data` |
| Numeric guards | A number is type-checked before it is compared, so a string cannot satisfy a threshold | `python3 scripts/check_numeric_guards.py --check` |
| Boolean rule | A yes/no fact passes only as boolean `true` | `make check-boolean-rule` |
| Regal | The Rego linter runs with the CI configuration in `.regal/ci.yaml` | `regal lint --config-file .regal/ci.yaml ...` |
| Counts | The figures on the README are recounted from the tree and the build fails if they differ | `python3 scripts/count_controls.py --check-readme` |
| Generated files | OSCAL catalogs, crosswalk exports, schemas and coverage stamps match the policy source | `make check-generated` |
| Published bundle | The OPA bundle is built and its tests run against the built bundle | `make check-bundle` |
| No copied benchmark text | CIS recommendation text is not reproduced | `make check-cis-verbatim` |

Each framework key has a generated JSON Schema for the facts it reads (277 under [`schemas/input/`](../schemas/input/)),
so a caller can validate its input before evaluation.

## Reviews and what they found

Reviews are run by parties that did not write the code under review. Findings are reproduced before they are
fixed, each fix carries a regression test, and the same defect is then searched for in the rest of the library.

| Date | Reviewer | Scope | Result | Fix |
|---|---|---|---|---|
| 2026-11-13 | Line-by-line read by reviewers that did not write the modules | 691 modules, about 206,000 lines | 186 findings, 172 reproduced and fixed; generators corrected at the source | [#292](https://github.com/ynotbhatc/rego_policy_libraries/pull/292) |
| 2026-11-13 | Second engine | 21 gating policies, 6,296 adversarial inputs, OPA against another Rego engine | Engine differences recorded; other engines are not supported | [ENGINE_COMPATIBILITY.md](ENGINE_COMPATIBILITY.md) |
| 2026-11-17 | External audit (Grok, read-only) | Whole library | 20 findings: one fail-open, accuracy in NIST 800-53, FedRAMP, PCI DSS, HIPAA, CMMC, ISO 27001, SOC 2 | [#298](https://github.com/ynotbhatc/rego_policy_libraries/pull/298) |
| 2026-11-22 | External review (Gemini) and comparison with ComplianceAsCode | Library and its first consumer | Seven recommendations; STIG RHEL 9 completed (445 rules), input schemas, benchmark results joined to NIST 800-53 and FedRAMP | [#349](https://github.com/ynotbhatc/rego_policy_libraries/pull/349), [#351](https://github.com/ynotbhatc/rego_policy_libraries/pull/351), [#355](https://github.com/ynotbhatc/rego_policy_libraries/pull/355), [#357](https://github.com/ynotbhatc/rego_policy_libraries/pull/357) |
| 2026-11-23 | Independent weekly audit | Whole library | Counts, missing-evidence gates, citations, NERC CIP versions | [#359](https://github.com/ynotbhatc/rego_policy_libraries/pull/359) |
| 2026-11-24 | Independent weekly audit | Whole library | A class of fail-open: string booleans and missing facts could pass. Closed across the library | [#361](https://github.com/ynotbhatc/rego_policy_libraries/pull/361), [#360](https://github.com/ynotbhatc/rego_policy_libraries/pull/360) |
| 2026-11-30 | Independent weekly audit | Whole library | CSA CCM control ids and IEC 62443-3-2 numbering wrong | [#376](https://github.com/ynotbhatc/rego_policy_libraries/pull/376) |
| 2026-12-04 | Threshold review against source documents | Numeric thresholds across the library | About 73 findings, concentrated in older modules and regulatory frameworks | Closed in 2.8.0: [#439](https://github.com/ynotbhatc/rego_policy_libraries/pull/439) |
| 2026-12-05 | Independent re-read against DISA check text | 37 new STIGs: every high-severity rule and a seeded sample of the rest | About 74 defects, fixed at the generators before release | [#391](https://github.com/ynotbhatc/rego_policy_libraries/pull/391) |
| 2026-12-06 | Multi-agent code review (Claude Code ultrareview) | The 800-53 spine: crosswalk, generators and the six modules that read it | 8 findings, all fixed | [#395](https://github.com/ynotbhatc/rego_policy_libraries/pull/395) |
| 2026-12-07 | Independent weekly audit | Whole library; six frameworks sampled for the first time | 23 NYCRR 500 cited pre-amendment paragraphs with the two retention periods reversed; Cyber Resilience Act citations; the public site two releases behind; seven CSA CCM checks under the wrong control; test timeouts on the oldest OPA | [#398](https://github.com/ynotbhatc/rego_policy_libraries/pull/398) |
| 2026-12-14 | Independent weekly audit | Whole library | NIST SP 800-171 Rev 3 duties read from Rev 2, HITRUST ids, NY DFS and DORA inventory evidence | [#412](https://github.com/ynotbhatc/rego_policy_libraries/pull/412), [#439](https://github.com/ynotbhatc/rego_policy_libraries/pull/439) |
| 2026-12-19 | Grade against a written rubric by a reviewer that did not write the code | Whole repository | Seven Medium findings: release archives without a licence file, CI steps that could hide a failure, claims the labels did not support, eight CMMC practices joined to the wrong duty | [#457](https://github.com/ynotbhatc/rego_policy_libraries/pull/457), [#458](https://github.com/ynotbhatc/rego_policy_libraries/pull/458), [#459](https://github.com/ynotbhatc/rego_policy_libraries/pull/459) |
| 2026-12-20 | Passing inputs written for every framework, then mutated by the harness | 50 framework keys | Policies that passed on missing evidence, and a report that counted controls it does not check (AI governance, AMI, SAP, digital sovereignty, CIS RHEL 10) | [#461](https://github.com/ynotbhatc/rego_policy_libraries/pull/461) |
| 2026-12-20 | Second grade against the rubric, a different reviewer | Whole repository | Reports that counted controls nobody assessed as passed, although the verdict was "not compliant"; a Terraform change gate that allowed a write without its planned state; numbers sent as `true` or null | CHANGELOG, Unreleased |

The full account of each fix is in [CHANGELOG.md](../CHANGELOG.md), which marks every change that makes a result
stricter.

## What is not verified

- **Some ids and thresholds.** The threshold review of 2026-12-04 is closed, but a few modules still wait for their source
  document: the numbers in NISTIR 7628 ([#432](https://github.com/ynotbhatc/rego_policy_libraries/issues/432)), the section layout of IRS Publication 1075
  ([#433](https://github.com/ynotbhatc/rego_policy_libraries/issues/433)) and two SWIFT CSCF controls ([#436](https://github.com/ynotbhatc/rego_policy_libraries/issues/436)). In CI, control ids are compared with
  the publisher's own list for three CIS benchmarks only.
- **Most frameworks on real evidence.** [COVERAGE.md](../COVERAGE.md) labels each framework key validated, partial or
  experimental; most are experimental, which means tested against written inputs and not yet against a real system.
- **Runs against live systems.** The tests in this repository evaluate fixtures. Evaluation of facts gathered from
  a live system happens in a consumer; the first is
  [Ansible Automated Compliance](https://github.com/Ansible-Automated-Compliance/aac), which gathers the facts with
  Ansible. Live runs made in that consumer so far (their output is kept there, not in this repository) include CIS RHEL 9, the STIG RHEL 9 FIPS rule with FIPS mode off and on
  (2026-11-20), and PQC Readiness on RHEL 10 (2026-12-03). The 37 STIGs added in December 2026 have not been run
  against a live device; each module header names the Ansible module or command that returns its facts.
- **Mappings the library assigned.** Where a publisher issues no mapping to NIST 800-53, the library's own
  mapping is kept in a separate editorial lane and labelled as such ([SPINE.md](SPINE.md)).
- **No third-party certification.** No accredited body has certified the library. It is not a substitute for an
  assessor; it produces evidence for one.

## How to check it yourself

```bash
git clone https://github.com/ynotbhatc/rego_policy_libraries && cd rego_policy_libraries
opa test . --ignore .github --ignore converters      # the full suite
opa test benchmarks/cis/rhel_9 -v --coverage         # one benchmark, with coverage
make check-bad-input                                 # the fail-closed harness
```

Then evaluate the module you plan to use against facts from one of your own systems, and compare a sample of
results with the benchmark text. A wrong result is a bug we want to hear about; a pass that should have failed is
a security report ([SECURITY.md](../SECURITY.md)).
