# Documentation

Everything in this folder, grouped by what you want to do. The project's front page is the
[repository README](../README.md).

## Start here

- [QUICKSTARTS.md](QUICKSTARTS.md): one sample input per platform, with the result explained.
- [INTEGRATIONS.md](INTEGRATIONS.md): use the library in CI in about sixty seconds.
- [ci-examples/](ci-examples/): the script (`evaluate.sh`) and the empty input (`empty-facts.json`) for a CI gate.
- [videos/](videos/README.md): short walk-through videos.

## Reference

- [LOOKUP.md](LOOKUP.md): find a policy set by standard or version (generated). [lookup.json](lookup.json) is the
  same data for scripts.
- [FRAMEWORKS.md](FRAMEWORKS.md): frameworks and benchmarks in the library.
- [INPUT_SCHEMAS.md](INPUT_SCHEMAS.md): the JSON Schema of the facts each framework key reads.
- [TAXONOMY.md](TAXONOMY.md): repository layout and loading options.
- [SPINE.md](SPINE.md): how one technical result is reported against many standards through NIST SP 800-53.
- [CONTROL_CORRELATION_PATTERN.md](CONTROL_CORRELATION_PATTERN.md): the pattern behind the spine.
- [GLOSSARY_COUNTS.md](GLOSSARY_COUNTS.md): what each published count means and why they differ.
- [metrics.json](metrics.json): the figure behind the README badge (generated).

## Assurance

- [ASSURANCE.md](ASSURANCE.md): what every change passes, past reviews, and what has not been verified.
- [ENGINE_COMPATIBILITY.md](ENGINE_COMPATIBILITY.md): which OPA versions and engines are supported.
- [COVERAGE.md](COVERAGE.md): pointer to the generated test coverage report at the repository root.
- [COVERAGE_SCAN.md](COVERAGE_SCAN.md): what the parser finds in every module (generated).
- [TEST_GENERATION.md](TEST_GENERATION.md): what the generated smoke tests prove.
- [testing/](testing/): [mutation and golden tests](testing/MUTATION_AND_GOLDEN.md) and the
  [phase 1 findings](testing/phase1-findings.md).
- [REGAL_FEEDBACK.md](REGAL_FEEDBACK.md): experience of running the Regal linter on this library.

## Comparisons and roadmap

- [COMPARISON.md](COMPARISON.md): how big the library is, measured, against other projects.
- [HOW_BIG.md](HOW_BIG.md): moved to COMPARISON.md.
- [SCF_GAP.md](SCF_GAP.md): coverage gap against the Secure Controls Framework.
- [FRAMEWORK_ROADMAP.md](FRAMEWORK_ROADMAP.md): frameworks and benchmarks not yet in the library.
- [sweeps/](sweeps/README.md): monthly checks of upstream standards releases.

## Contributing and community

- [CONTRIBUTING.md](../CONTRIBUTING.md): first pull request, rules CI enforces, checklist.
- [COMMUNITY.md](COMMUNITY.md): other Rego policy work on GitHub.
- [SECURITY.md](../SECURITY.md): how to report a security problem.

## Releases

- [CHANGELOG.md](../CHANGELOG.md): every change, with those that make a result stricter marked.
- [Releases](https://github.com/ynotbhatc/rego_policy_libraries/releases): tagged versions and their assets.
- [STANDARDS_UPDATE_REGISTRY.md](../STANDARDS_UPDATE_REGISTRY.md): the pinned version of each standard.
