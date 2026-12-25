# `cis.azure.iam` — deprecated

**Status:** deprecated (2026-12-25, validation decision 3). Not deleted.

`azure_iam.rego` uses control ids and titles of its own that do not follow the published benchmark, so its results cannot be
matched to it. It is kept, unchanged in its ids, so that existing callers keep working.

**Replacement:** `cis_azure.main` in `benchmarks/cis/azure/` (CIS Microsoft Azure Foundations Benchmark v7.0.0).

No caller was found (frameworks registry, crosswalks, compliance and aac repos), so it is left out of the OSCAL export (`oscal_export: false`).
