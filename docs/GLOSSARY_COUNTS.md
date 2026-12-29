# What each count means

The repository and its site state several counts. They differ because they count different things. This page
defines each one and says where the current figure is; it quotes no figures itself, so it cannot go stale.

| Unit | What is counted | Where it is stated | Produced by |
|---|---|---|---|
| **Policy file** | A `.rego` file that is not a test (no `test_*` or `*_test.rego`, nothing under `tests/` or `converters/`) | [README](../README.md), site homepage, [COVERAGE.md](../COVERAGE.md) | `scripts/count_controls.py` |
| **`.rego` file including tests** | Every tracked `.rego` file | README | `scripts/count_controls.py` |
| **Control-level check** | Per policy file, each distinct control id it evaluates, plus each violation rule or check entry with no id | README, site homepage, [COMPARISON.md](COMPARISON.md) | `scripts/count_controls.py` (`make count`) |
| **Framework catalog** | One OSCAL catalog per `custom.framework` slug in the module METADATA that has at least one countable control in a module not marked `oscal_export: false` | README, [the catalog index](../converters/exports/oscal/dist/catalogs/index.json), [llms.txt](../llms.txt), largest-library and comparison pages | `make oscal` |
| **Policy set** | One `framework` entry of [`standards.yaml`](../standards.yaml): a standard or benchmark version that can be found and downloaded on its own | [LOOKUP.md](LOOKUP.md), the site's [find page](https://ynotbhatc.github.io/rego_policy_libraries/find.html) | `scripts/policy_lookup.py build` |
| **Framework key** | A package that exposes a report entrypoint you can query, written `data.<key>.main.compliance_report` (the `.main` is not part of the key). Aliases of one module tree count separately | [COVERAGE.md](../COVERAGE.md), [coverage labels page](https://ynotbhatc.github.io/rego_policy_libraries/coverage-labels.html), [`schemas/input/`](../schemas/input/) | `scripts/coverage_report.py` |
| **Standard page** | A policy directory holding four or more policy files (and a few named smaller ones) that has its own page on the site | [standard pages](https://ynotbhatc.github.io/rego_policy_libraries/standard/), llms.txt | `scripts/build_site.py` |
| **Policy directory** (homepage) | One card row in the homepage catalog: each sub-directory of a section, plus a row for files that sit directly in a section's directory | [site homepage](https://ynotbhatc.github.io/rego_policy_libraries/) | `scripts/gen_pages_catalog.py` |
| **DISA STIG platform** | A directory under `benchmarks/stig/` | README, site homepage | `scripts/count_controls.py --check-readme` |

## Why they differ

- **Catalogs and policy sets** come from two sources. Catalogs are built from the METADATA of modules that have
  countable controls; policy sets are the entries of `standards.yaml`. An entry whose modules hold no countable control
  has a policy set and no catalog, and a module slug that `standards.yaml` does not list has a catalog and no set.
- **Framework keys** are query paths, not standards. One standard can have several (a second spelling kept so that
  callers do not break, or separate entrypoints for parts of a standard).
- **Standard pages and policy directories** follow the folder layout. One standard can span folders (for example one
  per operating system version), and a small folder has no page of its own.

None of these is a count of standards in the sense of published documents, and none should be compared with
another. What the control-level check count is and is not is set out in
[COMPARISON.md](COMPARISON.md#what-the-count-is-and-is-not).
