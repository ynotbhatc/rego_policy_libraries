# Contributing to Rego Policy Libraries

Thank you for contributing! This library grows by community submissions. Whether you're adding a new framework, extending coverage of an existing one, or fixing a bug — contributions are welcome.

---

## Your first pull request

You need `git`, `curl` and Python 3.9 or newer. No lab, no account, no `sudo`.

```bash
# 1. Fork the repository on GitHub, then:
git clone https://github.com/<you>/rego_policy_libraries.git && cd rego_policy_libraries
make dev                                  # .venv with OPA and the script dependencies, then one module's tests
source .venv/bin/activate

# 2. See a policy work
opa eval -d benchmarks/cis/rhel_9 -i examples/rhel9/facts.json -f pretty 'data.cis_rhel9.main.compliance_report'

# 3. Make one change on a branch, and test the directory you changed
git checkout -b fix/the-thing             # or feat/, docs/
opa test benchmarks/cis/rhel_9 -v         # your module's directory
git commit -s -m "fix(cis_rhel_9): what was wrong"
git push origin fix/the-thing
gh pr create                              # or open the pull request in the browser
```

**Test one directory, not the tree.** About twenty modules (CMMC, NIST SP 800-53, FedRAMP, the Cyber Resilience Act
and others) read another package, and `opa test <directory>` fails on them although nothing is wrong. Use
`make test-module MODULE=<directory>` there: it loads what the module reads and nothing else. `make test` loads every policy at once and needs several
gigabytes of memory. CI runs the whole suite, and every check in the list below, on your pull
request; a red check there tells you what to fix and is not a mark against you.

**Good first changes** do not have to be new policies: tests for a policy that has few (the
"Add tests for an existing policy" issue form), a control whose id, title or threshold does not
match its standard, a document that is wrong or unclear, or running a module against facts from a
system you operate and reporting what happened. Open issues labelled
[`good first issue`](https://github.com/ynotbhatc/rego_policy_libraries/labels/good%20first%20issue)
and [`help wanted`](https://github.com/ynotbhatc/rego_policy_libraries/labels/help%20wanted) are
sized for this. To take one, comment `/claim` on it: the issue is assigned to you and marked
`signed out`, so two people do not do the same work. Comment `/release` to give it back. You can hold two
at a time, and an item with no activity for 14 days goes back on the list by itself (you get a reminder
at 7 days).

**What to expect.** A maintainer replies to a new pull request or issue within 48 hours (two
working days around weekends and holidays). If you hear nothing in that time, comment again: that
is a fault on our side.

**Sign your work.** Every commit carries a `Signed-off-by:` line, which `git commit -s` adds. By
adding it you state that you wrote the change or otherwise have the right to submit it under the
Apache-2.0 licence, as set out in the
[Developer Certificate of Origin 1.1](https://developercertificate.org/). No contributor licence
agreement is required. If your employer has a policy on contributing to open-source projects,
follow it.

**Using an AI assistant.** Welcome. You remain responsible for the change: read what it wrote,
check every control id and threshold against the standard itself, run the tests, and say in the
pull request what you verified. A policy that cites a control the standard does not contain is
the most common fault of generated policy code.

**Questions** go to [Discussions](https://github.com/ynotbhatc/rego_policy_libraries/discussions).
Everyone whose change has merged is listed in [CONTRIBUTORS.md](CONTRIBUTORS.md).

---

## Three rules CI enforces

1. **Rego v1 only.** Every file carries `import rego.v1` and passes `opa check --strict`.
   Every module must also compile **on its own**: the product uploads one file at a time into an empty OPA
   server, so a rule used by a module lives in that module (or in a package loaded before its directory),
   and an empty table is written `object.union({}, {})`, `set() | set()` or `array.concat([], [])`, never a
   literal `{}` / `set()` / `[]` that is later indexed or iterated (OPA >= 1.22 rejects that as an undefined
   ref). `make check-per-file-load` proves it (`OPA_IMAGE=docker.io/openpolicyagent/opa:latest` runs the
   server from the product's image with podman).
2. **Fail closed.** A framework given no facts, or facts it cannot interpret, reports `compliant: false` with an
   explicit `FAIL-CLOSED` reason. Silence is never a pass; a lack of facts is non-compliance.
3. **Metadata is the source of the documentation.** The `# METADATA` block on every package feeds the counts,
   the coverage scan and the OSCAL catalogs, profiles and component definition under
   [`converters/exports/oscal/`](converters/exports/oscal/), all derived from OPA's parse of the policy tree and
   validated against the OSCAL 1.2.3 schemas on every merge. A file without the block, or with values outside
   `scripts/metadata_vocabulary.json`, fails `make metadata`.
4. **No verbatim CIS benchmark text.** This repository is Apache-2.0. CIS benchmark
   recommendation titles, rationale, and remediation text are not reproduced.
   A check is cited by its control id plus a short original description of what
   the Rego evaluates (the pattern in `benchmarks/cis/saas/m365_v7/`). Do not
   paste the benchmark's "Ensure …" sentence into a message, a comment, a
   `title` field, a test, or a generator. `tools/cis_generators/neutralize.py`
   is what the generators use instead. `scripts/check_cis_verbatim.py` fails CI
   if that sentence shape shows up again under `benchmarks/cis/`.

---

## Quick contribution guide

### 1. Adding a new framework

**Taxonomy:** place your policy in the matching subdirectory:

| Type | Location |
|------|----------|
| CIS Benchmark | `benchmarks/cis/os/linux/`, `benchmarks/cis/cloud/`, etc. |
| DISA STIG | `benchmarks/stig/` |
| Federal (NIST, FISMA, FedRAMP, CMMC) | `frameworks/federal/` |
| Management (ISO, SOC 2, NCSC CAF) | `frameworks/management/` |
| Financial (PCI-DSS, SOX, SWIFT) | `frameworks/financial/` |
| Privacy (GDPR, HIPAA) | `frameworks/privacy/` |
| Critical infrastructure (NERC-CIP, IEC 62443) | `frameworks/critical_infrastructure/` |
| Regulatory (DORA, NIS2) | `frameworks/regulatory/` |
| Enforcement (Ansible, Terraform, K8s) | `enforcement/` |
| AI / Governance | `governance/` |

**Required structure:**

```rego
# METADATA
# title: "<Framework Name> — <section or control group>"
# custom:
#   class: compliance            # security | compliance | ot | governance | enforcement | threat-detection
#   framework: <framework_slug>  # e.g. cis_rhel_9, nist_sp_800_53, nerc_cip
#   source: <authority>          # from scripts/metadata_vocabulary.json
#   domains: [<tag>, <tag>]      # from scripts/metadata_vocabulary.json
package <framework>.<module_name>

import rego.v1

# ---------------------------------------------------------------------------
# <Framework Name> — <section or control group>
# Reference: <link to standard or source document>
# ---------------------------------------------------------------------------

default compliant := false

violations contains msg if {
    # condition
    msg := "<control-id>: <human-readable description of violation>"
}

compliant if { count(violations) == 0 }

compliance_report := {
    "framework":      "<framework name>",
    "section":        "<section name>",
    "total_controls": <N>,
    "violations":     violations,
    "compliant":      compliant,
}
```

**Rules:**
- The `# METADATA` block is mandatory and checked by `make metadata` (`scripts/check_metadata.py`). Values for `source` and `domains` come from `scripts/metadata_vocabulary.json`; add new ones there in the same PR. One block per *package*: if your package already exists in another file, that file owns the block (see CLAUDE.md, *Skill: policy metadata*)
- `import rego.v1` is mandatory — no exceptions
- Every policy must export a `compliance_report` rule with at minimum: `compliant`, `violations`
- Violation messages must include a control identifier (e.g., `"CIS 1.1.1: ..."`, `"CIP-007 R2: ..."`)
- `default compliant := false` is required — without it, a rule that never fires is `undefined`, which breaks aggregation

### 2. Extending an existing framework

Open a PR against the specific `.rego` file. Include:
- Which control(s) you're adding or fixing
- A reference link to the source standard

### 3. Writing tests

OPA tests live alongside policies. Name your test file `<policy_name>_test.rego`:

```rego
package <framework>.<module_name>_test

import rego.v1

test_violation_fires_when_control_missing if {
    result := violations with input as {"some_fact": false}
    count(result) > 0
}

test_compliant_when_all_controls_pass if {
    result := compliant with input as {"some_fact": true, ...}
    result == true
}
```

Run tests locally:
```bash
opa test benchmarks/cis/rhel_9 -v
make test-module MODULE=frameworks/federal/cmmc   # when the module or its tests read another package
```

The CI pipeline (`.github/workflows/opa-test.yml`) runs all tests on every PR.

To check that the tests check something, run `make mutation MODULE=<dir>` (on demand, not in CI). It flips
comparisons and booleans, drops a `not` or a rule-body line, and lists every change the tests missed. Where the
standard's text may be reused (NIST SP 800-53, DISA STIG check text), add golden cases built from that text. Both
are described in [docs/testing/MUTATION_AND_GOLDEN.md](docs/testing/MUTATION_AND_GOLDEN.md).

Tests go in a test file (`tests/`, `test_*.rego` or `*_test.rego`) in a package of their own. A rule named
`test_*` in a policy file is run by `opa test` and published with the library; `make check-no-library-tests`
(part of `make check-coverage`) rejects it.

#### Tests are not removed by accident (`make check-test-floor`)

CI fails when a policy package that had unit tests loses all of them, or falls below half of its recorded
count. The counts (test rules per tested package) are in
[`scripts/test_floor_baseline.txt`](scripts/test_floor_baseline.txt), generated by
`scripts/check_test_floor.py`; its docstring says how a test file is matched to the package it tests. The check
is static and takes about a second. When a change removes tests on purpose (a policy is deleted, tests move to
another package, a module is rewritten with fewer, broader tests), run
`python3 scripts/check_test_floor.py --update` and commit the baseline in the same pull request, so the reviewer
sees which modules lost tests. After adding tests, `--update` protects them too (the check only reports packages
that are not in the baseline yet).

The bad-input harness has a floor of its own: `make check-bad-input` fails when a whole run finds fewer
entrypoints or builds fewer cases than `MIN_ENTRYPOINTS` and `MIN_CASES` in
`scripts/check_bad_input_fails.py`. CI runs it in eight parts side by side (`make check-bad-input SHARD=2/8`), each
with a floor of its own in `SHARD_MIN_CASES`. Lower them only in the change that removes entrypoints.

#### Bad input never passes (`make check-bad-input`)

`scripts/check_bad_input_fails.py` evaluates every `compliance_report` entrypoint on input that is empty, null
or wrongly typed, and on mutated copies of the module's own all-pass test fixtures (a boolean as `"true"`,
`"false"`, `"no"`, null or missing; a number as a string; a field dropped; and at every depth each object, list
and text dropped, null or in the wrong shape, and each kind of row in a list null, a text or `{}`). A report that
still passes is a failure. It runs on the framework entrypoints (`<key>/main/compliance_report`), on every other
library package that exposes `compliance_report`, `report` or `compliant` (section entrypoints: a framework report
does not show a section's own verdict), and on every rule that only returns a decision (`allow`, `approved`,
`valid`, `*_compliant`, or an object with such a key), listed as `<package>/<rule>`. For a gate, the inputs its
tests write inline (`with input as {...}`) are fixtures too: write one open request per kind of request. A section's fixtures come from the test files that name `data.<package>`.
The script's docstring is the full description; what a contributor needs:

- **Give the module an all-pass fixture.** Any object-valued rule in the module's tests on which the entrypoint
  reports a pass is found by evaluation. When a module has levels or profiles (CIS Level 1 and 2, FedRAMP
  Low / Moderate / High), write one all-pass object per level: up to four distinct fixtures are used. The
  largest is the primary; each further one gets cases for the facts it holds with a value the earlier ones do
  not, named `<case>@<rule name>`. Do not name an all-pass object `bad_*`, `missing_*`, `invalid_*` and the
  like; such names are read as failing cases.
- **A fixture should hold only facts its level reads.** When a mutated fact still passes, the check tries the
  same fact at an honestly bad value (the opposite boolean; a number at 0 and at plus or minus 10^9; a list or
  object with its content flipped, unknown, emptied, or as another test of the module has it, so a failing test
  input makes the check sharper). If that passes too, the fixture does not depend on the fact. The case is then not counted when the module's own
  report shows the fact feeds advisory output only (`unscored`), or when another all-pass fixture depends on
  the fact and fails the mutation (`scoped`). Otherwise it is an *unscored fact*: not a failure, but counted
  per package under a ceiling in
  [`scripts/bad_input_unscored_ceiling.txt`](scripts/bad_input_unscored_ceiling.txt) that only goes down. A package
  over its ceiling fails the check: score the fact, add the fixture that reads it, or take it out of the fixture.
  A package under it fails too: run `--only <package> --lower-ceilings` and commit the file with the fix. A new
  module whose fixture holds facts it only reports needs `--raise-ceilings`, and the pull request says why.
- **A fact that selects must be readable.** The check also damages one fact and gives a fact beside it an honestly
  bad value: when `has_password: null` takes a user out of the password-age check, the detail says `hides another
  fact`. The same holds for a row that only counts: `[null]` is not one access point.
- **Two lists, never the same case in both.**
  [`scripts/bad_input_known_failures.txt`](scripts/bad_input_known_failures.txt) (framework entrypoints) and
  [`scripts/bad_input_section_known_failures.txt`](scripts/bad_input_section_known_failures.txt) (section
  entrypoints) are generated (`--write-known`) and are the list to fix. They only shrink: a failure that is not
  listed fails the check, and so does a listed entry that no longer fails. When you fix a module, run
  `--write-known` in the same change. [`scripts/bad_input_accepted.txt`](scripts/bad_input_accepted.txt)
  is written by hand and holds behaviour that was reviewed and is right, one
  `<package> <case>: <reason>` per line. The reason is mandatory and must say why: the rule id, audit
  procedure or collector contract that makes a string, a missing fact or an unscored fact correct ("by design"
  is refused). A family may be accepted with `*` in the case, and then the reason must cite a document (a URL
  or a file in this repository). An accepted entry whose case no longer fails, or no longer exists, fails the
  check, so the list cannot outlive what it describes. Check the file's form without running OPA with
  `python3 scripts/check_bad_input_fails.py --lint-accepted`.
- Fail-open behaviour that is documented and waits for the owner's decision is in
  [`scripts/bad_input_pending_decision.txt`](scripts/bad_input_pending_decision.txt), in the form of the accepted
  list. Do not add to it without the owner.
- **Quick local run:** `python3 scripts/check_bad_input_fails.py --base origin/main --check` runs only the packages
  whose policy, test or fixture files differ from `origin/main` (uncommitted changes included), with the report of
  their module directory. Packages elsewhere that import a changed one are not in it; CI always runs everything.
- `--only <package> --verbose` prints, for one module, the fixtures used, every known entry that still fails,
  and every accepted and excused case with its reason.

#### Yes/no facts (`make check-boolean-rule`)

Only the boolean `true` passes a yes/no fact. The product loads the library one file at a time, so a policy file
cannot import a shared helper: every package carries its own small copy of the helper that reads a fact
(boolean `false` is the plain finding; missing or null is "evidence missing ... not collected"; any other type is
"evidence invalid ... is not a boolean (got <type>)"). The copies are kept honest by
[`scripts/check_boolean_rule.py`](scripts/check_boolean_rule.py) against the reviewed templates in
`scripts/boolean_rule_templates/` (`manifest.json` says which file carries which template).

To add a yes/no fact to a module that has a helper, call the helper; never write `not input.x` or a bare
`input.x`. To add the helper to a new package:

1. Copy a template from `scripts/boolean_rule_templates/` (`unmet__cra_authorised_representative` is the one
   most modules use: `_unmet` appends the evidence note to a finding, `_problem` names it). Rename the helper's
   rules and variables freely; the field paths are arguments.
2. Run `python3 scripts/check_boolean_rule.py --write` to register the file, then `--check`. A helper that
   matches no template becomes a new reviewed template in the same diff; a registered copy that changed is
   refused unless you pass `--accept-changes`, and the diff of the template shows what changed.
3. Give the module an all-pass fixture ([Bad input never passes](#bad-input-never-passes-make-check-bad-input)).
   The probe in `make check-boolean-rule` sends HITRUST, CSA CCM, CCPA, SWIFT CSP, NYDFS and the EU CRA every
   yes/no fact as `"false"`, `"true"`, `"no"` and null and fails if one of them is compliant, has fewer findings
   than boolean `false`, or does not name the problem.

---

## Pull request checklist

- [ ] `# METADATA` block present on every new package and `make metadata` passes
- [ ] `import rego.v1` present in every new `.rego` file
- [ ] `default compliant := false` present
- [ ] `compliance_report` rule exported
- [ ] Violation messages include a control identifier and original wording (no verbatim CIS benchmark text)
- [ ] Tests added for new controls (or existing tests still pass)
- [ ] `make check-test-floor` passes (if you removed tests on purpose, `--update` and commit the baseline)
- [ ] `make check-per-file-load` passes (every module uploads on its own into an empty OPA server)
- [ ] `make check-bad-input` reports no new failure for the module (`--only <package> --verbose`); nothing was added to `scripts/bad_input_accepted.txt` without a reason that cites the rule or contract
- [ ] PR title follows the pattern: `feat(<framework>): add <description>` or `fix(<framework>): <description>`
- [ ] `make check-converters` passes (the OSCAL, SARIF and crosswalk exports rebuild and validate; commit the regenerated `dist/` files)

---

## array.concat() — the most common Rego v1 mistake

`array.concat()` takes **exactly 2 arrays**. For 3+ arrays, nest the calls:

```rego
# WRONG — 3-argument concat does not exist in Rego v1
all := array.concat([a], [b], [c])

# CORRECT — nested 2-argument calls
ab   := array.concat([a], [b])
all  := array.concat(ab, [c])
```

---

## Where help is wanted

The gap we are closing is breadth. [`docs/SCF_GAP.md`](docs/SCF_GAP.md) lists every document the Secure
Controls Framework maps, which ones this library covers, and the order we are working in; pick any row marked
`gap` or `partial`. Three kinds of help move it fastest:

- **A framework from its public text**, written the way the existing modules are (one control per obligation,
  the document's own identifiers, fail-closed, tested). The phase order in the gap document is a suggestion,
  not a queue.
- **Source documents we cannot fetch.** Some rows need a licensed or login-gated document (PCI DSS SAQs,
  CSA CCM 4.1.0, SWIFT CSCF; for ISO/IEC 27701:2025 the ids are in the library from public pages, a licence holder can check the requirement wording). If you hold a licence that lets you contribute the control
  list, say so in the issue.
- **Collectors and mappings.** The library evaluates facts; it does not gather them. An Ansible or Graph API
  collector that produces the input a module declares (for example a Microsoft 365 tenant dump for the CIS
  M365 and SCuBA modules), or an authoritative crosswalk that maps a module's controls to NIST SP 800-53 at
  enhancement granularity, widens what the OSCAL baseline coverage can claim.

---

## Requesting a framework

Open an issue using the **"Framework request"** template. Include:
- Framework name and version (e.g., "CIS Amazon Linux 2023 v1.0.0")
- Link to the source document (public PDF or webpage)
- Your use case (optional but helps prioritize)

---

## License

By contributing, you agree that your contributions will be licensed under the [Apache 2.0 License](LICENSE).
