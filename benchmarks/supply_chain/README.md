# Software Supply-Chain — spine substrate + framework mappings

A scaffold that expresses the major software-supply-chain frameworks in Rego on a
**shared control substrate**, so that:

- **one assessment** (the `baseline`) checks the invariant supply-chain controls — the
  "default check" any supply-chain effort runs;
- each framework (`slsa`, `ssdf`, …) **maps its requirements to the substrate** rather
  than re-implementing logic — so the count of shared substrate rules referenced across
  the frameworks is the **empirical measure of the collapse** (the supply-chain analogue
  of "2,767 STIG rules → 65 controls");
- an artifact's **spine footprint** drives an evaluation-depth triage (`coverage`).

Vendor-neutral: SLSA and SSDF are public standards; nothing here is AAC-specific.

## Layout

```
_substrate/     the 7 invariant control themes (SR/SA/CM anchors + centrality weights)
baseline/       the default check — the supply-chain spine (compliance_report)
slsa/           SLSA v1.2 build track            -> substrate
ssdf/           NIST SSDF (SP 800-218)           -> substrate
ssdf_genai/     NIST SSDF for GenAI (SP 800-218A)-> substrate + AI-contribution attestation
scrm_800_161/   NIST SP 800-161r1 (C-SCRM)       -> substrate
s2c2f/          OpenSSF S2C2F v1.1 (consumption) -> substrate
coverage/       spine-footprint -> evaluation-depth triage
metrics/        the collapse, measured (framework references vs distinct themes)
tests/          opa test — incl. the collapse tests
```

**The collapse, measured** (`data.supply_chain.metrics.collapse_report`): **5 frameworks → 20
framework-to-theme references collapsing onto 7 distinct themes.** That ratio is the supply-chain
analogue of the original spine's "2,767 rules → 65 controls".

## The seven invariant themes

| Theme | 800-53 anchor | Note |
|---|---|---|
| Component inventory / SBOM | SR-3, SR-4 | |
| Build provenance / attestation | SR-4, SA-15 | |
| Artifact & source integrity / signing | SR-11, SI-7 | |
| Source & change control | **CM-5**, CM-3 | shared "CM seam" with the OS-hardening spine |
| Dependency trust & vetting | SR-3, SR-5, SR-6 | |
| Vulnerability management | RA-5, SR-6 | |
| Build-environment hardening | **CM-6, CM-7** | shared "CM seam" |

## Input contract (supply-chain facts)

Fail-closed: any missing/unshaped fact reports its control unsatisfied.

One contract since 2026-12-16. The substrate, the five overlays and the SLSA governance gate
(`enforcement/supply_chain/slsa_governance.rego`, package `supply_chain.slsa_governance`) read the same fact
names, so one document feeds all of them. The substrate reads the first block; the gate also reads the second.

```json
{
  "sbom":            { "present": true, "format": "CycloneDX-1.5", "components": [ ... ] },
  "provenance":      { "present": true, "signed": true, "unforgeable": true },
  "signing":         { "artifacts_signed": true },
  "source":          { "branch_protection": true, "required_reviews": 1, "code_owner_review": true, "signed_commits": true },
  "dependencies":    { "pinned": true, "vetted": true, "unresolved_purls": 0 },
  "vulnerabilities": { "kev_hits": 0, "osv_hits": 0, "unaddressed": 0 },
  "build":           { "hardened": true, "isolated": true, "hosted": true, "ephemeral": true },
  "artifact":        { "name": "authlib", "capabilities": ["auth","crypto","config"] }   // for coverage/
}
```

Facts the governance gate adds (same objects, more keys):

```json
{
  "policy":       { "required_slsa_level": 3, "expected_source_uri_prefix": "https://github.com/org/", "enforce_license_compliance": true },
  "provenance":   { "predicate_type": "https://slsa.dev/provenance/v1",
                    "build_definition": { "external_parameters": { "source_uri": "https://github.com/org/app", "ref_type": "tag" } },
                    "run_details": { "builder": { "id": "..." } } },
  "build":        { "scripted": true, "service_generated_provenance": true },
  "source":       { "version_controlled": true, "verified_history": true },
  "signing":      { "signature_verified": true, "identity": { "issuer": "https://token.actions.githubusercontent.com" } },
  "artifact":     { "is_release": true },
  "sbom":         { "document_namespace": "...", "creation_timestamp": "...",
                    "components": [ { "name": "a", "purl": "pkg:npm/a@1.0.0", "license_declared": "MIT" } ] },
  "dependencies": { "packages": [ { "name": "a", "version": "1.0.0", "vulnerabilities": [ { "cve_id": "...", "cvss_score": 3.1, "severity": "low" } ] } ] }
}
```

| Fact | SLSA v1 requirement it answers | Where it comes from |
|---|---|---|
| `provenance.present` | Provenance Exists | a verified attestation was found for the artifact digest |
| `provenance.signed` | Provenance is Authentic | the verifier accepted the signature on the provenance |
| `provenance.unforgeable` | Provenance is Unforgeable | the organization attests it for the builder id |
| `build.hosted` | Hosted | the builder id, or the organization |
| `build.isolated` | Isolated | the organization attests it for the builder id |
| `build.hardened` | Build L3 "Hardened builds" | the organization attests it for the builder id |
| `build.scripted` | producer: "Follow a consistent build process" | the organization |
| `build.service_generated_provenance` | part of Provenance is Authentic (generated by the platform) | the builder id, or the organization |
| `provenance.predicate_type`, `provenance.run_details.builder.id` | provenance fields | the verified statement |
| `provenance.build_definition.external_parameters.source_uri`, `.ref_type` | none: collector-normalised | derived from the provider's own external parameters |

SLSA Build level, the same in the overlay (`supply_chain.slsa`) and in the gate (`supply_chain.slsa_governance`):
L1 is `provenance.present`; L2 adds `provenance.signed` and `build.hosted`; L3 adds `provenance.unforgeable`,
`build.isolated` and `build.hardened`. `build.hosted` and `provenance.unforgeable` have no substrate theme; the
SLSA overlay reads them itself. Artifact signing, `build.scripted`, `build.service_generated_provenance` and the
two `source.*` facts of the gate are reported beside the level and do not decide it.

Requirement names: <https://slsa.dev/spec/v1.2/build-requirements>. `source_uri` and `ref_type` are not SLSA field
names; no provider emits them. The collector derives them. How to fill every fact above from a GitHub, Google
Cloud Build or GitLab attestation: [PROVENANCE_MAPPING.md](PROVENANCE_MAPPING.md).

Trusted builders. `provenance.run_details.builder.id` must be a builder the organization trusts. The organization
sends its own lists in `policy.trusted_builder_ids` (whole ids) and `policy.trusted_builder_prefixes` (`https://`
URLs ending in `/`); when it sends either, only its lists count. With neither, the default set is: Google Cloud
Build's `https://cloudbuild.googleapis.com/GoogleHostedWorker`; a GitHub workflow ref
(`https://github.com/<owner>/<repo>/.github/workflows/<file>@<ref>`) or a GitLab runner URL
(`https://gitlab.com/<group>/<project>/-/runners/<id>`) inside `policy.expected_source_uri_prefix`. A builder id
that matches nothing is a finding. Provenance with `predicate_type` `https://slsa.dev/provenance/v0.2`
(slsa-github-generator) is reported as not supported.

How the URIs are compared. `policy.expected_source_uri_prefix` must be an `https://` URL (or `git+https://`) that
names at least an owner below the host (`https://github.com/org`); a host or a scheme alone is refused with a
finding, matches no source and trusts no builder. The source URI must be that value, or continue it after `/` or
`@`, so `https://github.com/org` does not cover `https://github.com/org-other`. A source URI or builder id that
holds a `..` or `.` segment, an empty path segment, `%`, `?` or `#` is reported and matches nothing, through the
default set or through a list. A list that is not an array trusts nothing. The runner-kind id that GitHub artifact
attestations carried from February to June 2024 (`https://github.com/actions/runner/github-hosted`, `.../self-hosted`)
is not in the default set and gets a finding of its own; list it in `policy.trusted_builder_ids` to accept it.

Retired names (2026-12-16). There is no period in which both names count. The gate reports an input that still
carries one as `SLSA: evidence invalid - input.<old> was renamed input.<new>`, and the old value never satisfies a
check.

| Retired | Send instead |
|---|---|
| `provenance.exists` | `provenance.present` |
| `build.hardened_platform` | `build.hardened` |
| `build.isolated_environment` | `build.isolated` |
| `build.build_service_used` | `build.hosted` |
| `build.non_falsifiable_provenance` | `provenance.unforgeable` |
| `artifact.signed` | `signing.artifacts_signed` |
| `artifact.signature_verified` | `signing.signature_verified` |
| `artifact.signing_identity` | `signing.identity` |
| `dependencies` as a top-level array | `dependencies.packages` (array) inside the `dependencies` object |

The NIST SSDF module (`frameworks/federal/nist_ssdf`) reads `signing.artifacts_signed` and `provenance.present` under
these names too (2026-12-29); it reports its own two retired names, `provenance.artifacts_signed` and
`release_management.provenance_recorded`, the same way.

## Run

```bash
opa test benchmarks/supply_chain/ -v
opa eval -d benchmarks/supply_chain -I 'data.supply_chain.baseline.compliance_report' < fixtures/sample_input.json
opa eval -d benchmarks/supply_chain -I 'data.supply_chain.coverage.report' < fixtures/sample_input.json
```

## Status — scaffold / proof

Five frameworks mapped (SLSA, SSDF, SSDF-GenAI, 800-161, S2C2F) + the baseline + the coverage
triage + the collapse metric. Follow-ons: fuller per-requirement mappings, and the supply-chain
**facts collectors** (SBOM, provenance/attestation, repo-governance, KEV/OSV) that produce the
input contract above.
