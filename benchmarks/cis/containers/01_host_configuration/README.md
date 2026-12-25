# `cis.docker.host` — deprecated

**Status:** deprecated (2026-12-25, validation decision 3). Not deleted.

`host_config.rego` uses control ids and titles of its own that do not follow the published benchmark, so its results cannot be
matched to it. It is kept, unchanged in its ids, so that existing callers keep working.

**Replacement:** `cis_docker.main` in `benchmarks/cis/docker/` (CIS Docker Benchmark v1.9.0).

It stays in the OSCAL export for now, because the compliance repo still refers to it (examples, docs or deployment playbooks).
