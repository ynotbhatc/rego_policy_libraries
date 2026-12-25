# `cis_vcenter_8` — deprecated

**Status:** deprecated (2026-12-25, validation decision 3). Not deleted.

`cis_vcenter_8.rego` uses control ids and titles of its own that do not follow the published benchmark, so its results cannot be
matched to it. It is kept, unchanged in its ids, so that existing callers keep working.

**Replacement:** none yet: the library has no module built from a CIS vCenter benchmark text.

It stays in the OSCAL export for now, because the compliance repo still refers to it (examples, docs or deployment playbooks).
