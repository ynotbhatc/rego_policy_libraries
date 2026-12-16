# Filling the supply-chain facts from a provider's SLSA provenance

The library evaluates facts; a collector fills them from an attestation it has verified. This page maps the
fields each provider documents to the fact names in [README.md](README.md). Cells marked *(inferred)* are not
stated on the provider's page; they follow from the documented fields. Provider pages were read on 2026-12-16.

## The statement every provider wraps

| Layer | Fields | Source |
|---|---|---|
| in-toto Statement v1 | `_type` = `https://in-toto.io/Statement/v1`, `subject[]` (`name`, `digest`), `predicateType`, `predicate` | <https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md> |
| SLSA provenance v1 | `predicateType` = `https://slsa.dev/provenance/v1`; `buildDefinition` (`buildType`, `externalParameters`, `internalParameters`, `resolvedDependencies[]`); `runDetails` (`builder.id`, `builder.version`, `metadata.invocationId`, `metadata.startedOn`, `metadata.finishedOn`, `byproducts`) | <https://slsa.dev/spec/v1.2/build-provenance> |

The JSON is lowerCamelCase. The facts under `input.provenance` use the snake_case of the SLSA v1 proto
(`predicate_type`, `build_definition`, `run_details`); the collector converts. The specification says of
`builder.id` that it is "intended to be the sole determiner of the SLSA Build level", and it leaves the content of
`externalParameters` to each `buildType`. So no statement carries a field that says hosted, isolated, hardened or
unforgeable: those facts come from what the organization trusts about a builder id.

## What each provider emits

| | GitHub artifact attestations | Google Cloud Build | GitLab runner metadata |
|---|---|---|---|
| How it is produced | `actions/attest-build-provenance` (a wrapper on `actions/attest`) | generated for builds that push images or artifacts | `RUNNER_GENERATE_ARTIFACTS_METADATA: "true"` |
| `_type` | `https://in-toto.io/Statement/v1` | `https://in-toto.io/Statement/v1` | `https://in-toto.io/Statement/v0.1` |
| `predicateType` | `https://slsa.dev/provenance/v1` | `https://slsa.dev/provenance/v1` (a v0.1 statement is stored as well) | `https://slsa.dev/provenance/v1` |
| `buildType` | `https://actions.github.io/buildtypes/workflow/v1` | `https://cloud.google.com/build/gcb-buildtypes/google-worker/v1` | `https://gitlab.com/gitlab-org/gitlab-runner/-/blob/{GITLAB_RUNNER_VERSION}/PROVENANCE.md` |
| `externalParameters` | `workflow.ref`, `workflow.repository`, `workflow.path` | `buildConfigSource.ref`, `.repository`, `.path`, `.pathAutoDetect`; `sourceToBuild.ref`, `.repository`, `.dir`; `buildConfig`; `substitutions` | `source`, `entryPoint`, and the names of CI/CD variables with empty values |
| `internalParameters` | `github.event_name`, `github.repository_id`, `github.repository_owner_id`, `github.runner_environment` (`github-hosted` or `self-hosted`) | `triggerUri`, `systemSubstitutions` | `name`, `executor`, `architecture`, `job` |
| `runDetails.builder.id` | `github.server_url + "/" + github.job_workflow_ref`, for example `https://github.com/octocat/builders/.github/workflows/builder_go_slsa3.yml@refs/tags/v1.0.0` | `https://cloudbuild.googleapis.com/GoogleHostedWorker` | the runner's page, for example `https://gitlab.com/gitlab-com/www-gitlab-com/-/runners/3785264` |
| Signature | Sigstore bundle (public-good instance for public repositories, GitHub's instance for private ones) | DSSE envelope, `payloadType` `application/vnd.in-toto+json`, key id under `projects/verified-builder/.../cryptoKeys/google-hosted-worker` | none described for the runner file; signing is a separate SLSA CI/CD component |
| Build level the provider states | "Artifact attestations by itself provides SLSA v1.0 Build Level 2"; Build Level 3 with a reusable workflow | "build provenance that meets Supply-chain Levels for Software Artifacts (SLSA) level 3 assurance" | "a SLSA level 2 compliant provenance statement"; level 3 attestations are an experiment behind a feature flag |
| Provider page | <https://github.com/actions/buildtypes/tree/main/workflow/v1>, <https://docs.github.com/en/actions/concepts/security/artifact-attestations> | <https://cloud.google.com/build/gcb-buildtypes/google-worker/v1>, <https://cloud.google.com/build/docs/securing-builds/view-build-provenance> | <https://docs.gitlab.com/ci/runners/configure_runners/#artifact-provenance-metadata>, <https://docs.gitlab.com/ci/pipeline_security/slsa/> |

## Provider field to library fact

| Library fact | GitHub | Google Cloud Build | GitLab runner |
|---|---|---|---|
| `provenance.present` | an attestation for the artifact digest was found and verified | same | the metadata file for the artifact is present |
| `provenance.signed` | the Sigstore bundle verifies | the DSSE signature verifies against the `google-hosted-worker` key | true only when the statement was signed by the SLSA component or is a level 3 attestation *(inferred)* |
| `provenance.predicate_type` | `predicateType` | `predicateType` | `predicateType` |
| `provenance.run_details.builder.id` | `predicate.runDetails.builder.id` | `predicate.runDetails.builder.id` | `predicate.runDetails.builder.id` |
| `provenance.build_definition.external_parameters.source_uri` | `externalParameters.workflow.repository` | `externalParameters.sourceToBuild.repository`, else `externalParameters.buildConfigSource.repository`, without the `git+` prefix | `externalParameters.source` |
| `provenance.build_definition.external_parameters.ref_type` | from `externalParameters.workflow.ref`: `refs/tags/` is `tag`, `refs/heads/` is `branch` | from `sourceToBuild.ref` or `buildConfigSource.ref`, same rule; the ref can also be a commit SHA | not among the documented fields; read it from the pipeline *(inferred)* |
| `build.hosted` | `internalParameters.github.runner_environment` is `github-hosted` | the builder id is Google's hosted worker | from `internalParameters.executor` and who operates the runner *(inferred)* |
| `build.service_generated_provenance` | true for a verified artifact attestation: GitHub generates and signs it *(inferred from the Build Level 2 statement)* | true for the hosted worker *(inferred from the level 3 statement)* | true: "produced by the runner itself" |
| `signing.identity.issuer` | the issuer in the signing certificate, `https://token.actions.githubusercontent.com` (from the bundle, not the predicate) | not applicable: the signature is made with a Google-held KMS key | `https://gitlab.com` when Sigstore is used *(inferred)* |

## Facts no provenance carries

The organization attests these, usually once per builder id it trusts, from the provider's own statement of the
level it meets:

- `build.scripted`, `build.isolated`, `build.hardened`, `provenance.unforgeable`
- `source.version_controlled`, `source.verified_history`, `source.branch_protection`, `source.required_reviews`,
  `source.code_owner_review` (repository settings, read with the provider's API)
- every `policy.*` value, `artifact.is_release`, the `sbom.*`, `dependencies.*` and `vulnerabilities.*` facts
  (from the SBOM and the scanners)

## Other providers

- **slsa-github-generator** (archived; its README recommends GitHub artifact attestations). The generic and
  container generators emit `_type` `https://in-toto.io/Statement/v0.1` and `predicateType`
  `https://slsa.dev/provenance/v0.2`, with `predicate.builder.id`, `predicate.invocation.configSource.uri` and
  `predicate.invocation.environment.github_ref_type`. The governance gate reads SLSA provenance v1 only.
  <https://github.com/slsa-framework/slsa-github-generator/blob/main/internal/builders/generic/README.md>
- **Azure DevOps.** Microsoft's Zero Trust workshop guidance says: "In Azure DevOps, there is no native equivalent
  to GitHub artifact attestations." Provenance is generated in the pipeline with tooling the organization chooses,
  and the facts are filled from that statement.
  <https://microsoft.github.io/zerotrustassessment/docs/workshop-guidance/devsecops/DS_023>
- **AWS CodeBuild, CodePipeline, Signer, ECR.** No AWS page describing SLSA provenance emitted by these services
  was found (searched 2026-12-16); AWS's DevOps guidance links the SLSA specification as related reading.
  Provenance is generated in the build with tooling the organization chooses.
  <https://docs.aws.amazon.com/wellarchitected/latest/devops-guidance/ag.acg.9-integrate-software-provenance-tracking-throughout-the-development-lifecycle.html>
