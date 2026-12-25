# `cis_windows_server_2022_legacy` — deprecated

**Status:** deprecated (2026-12-25, validation decision 3). Not deleted.

`cis_windows_server_2022.rego` uses control ids and titles of its own that do not follow the published benchmark, so its results cannot be
matched to it. It is kept, unchanged in its ids, so that existing callers keep working.

**Replacement:** `cis_windows_server_2022.main` in `benchmarks/cis/windows_server_2022_modular/` (CIS Windows Server 2022 Benchmark v5.1.0).

It stays in the OSCAL export for now, because the compliance repo still refers to it (examples, docs or deployment playbooks).
