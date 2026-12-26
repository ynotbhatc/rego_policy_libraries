# `cis_rhel9.ssh_validation`, `cis_rhel9.pam_validation`, `cis_rhel9.user_accounts_validation` — deprecated

**Status:** deprecated (2026-12-25, validation decision 3). Not deleted.

The modules in `modules/` carry control ids that follow no verified edition of the CIS Red Hat Enterprise Linux 9
Benchmark: several are v3.0.0 numbers that name other recommendations there (for example 5.1.21, which is
PermitRootLogin in v3.0.0), and some thresholds are stricter than the benchmark's. Their results cannot be matched to
the benchmark. They are kept, unchanged in their ids, so that existing callers keep working.

**Replacement:** `cis_rhel9.main` in `benchmarks/cis/rhel_9/` (CIS Red Hat Enterprise Linux 9 Benchmark v3.0.0,
generated from the workbook).

No caller was found in the compliance, Portal or demos repos, so these modules are left out of the OSCAL export
(`oscal_export: false`).
