# METADATA
# title: "CI/CD Pipeline Security Governance"
# custom:
#   class: enforcement
#   framework: enforcement_cicd
#   source: aac
#   domains: [cicd]
#   coverage:
#     checks: 27
#     cited: 0
#     density: gate
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: n/a
#     as_of: v2.5.0
package cicd.pipeline

# CI/CD Pipeline Security Governance
#
# Validates CI/CD pipeline configurations for security best practices.
# Supports: GitHub Actions, GitLab CI, Jenkins, generic pipeline metadata.
#
# Key controls:
#   - Action/step version pinning to full commit SHA
#   - No plaintext secrets in environment variables
#   - Workflow permissions minimized (no write-all)
#   - OIDC credential federation (no long-lived cloud tokens)
#   - Required approvals for production deployments
#   - No curl|bash or wget|sh patterns
#   - Container images pinned to digest in prod
#   - Self-hosted runner governance
#
# OPA endpoint: POST http://localhost:8181/v1/data/cicd/pipeline
# Input: parsed pipeline configuration (GitHub Actions workflow JSON or equivalent)
#
# Read as GitHub reads a workflow (https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax):
#   uses        of a step (an action) and of a job (a reusable workflow). owner/repo[/path]@ref needs a full commit
#               SHA. ./path and $/path are files of the same repository and take no ref. docker://image is an image
#               and follows the image rules, where a digest or a version tag is accepted.
#   container   an image name, or a mapping with `image`
#   env         of a step, of a job and of the workflow

import rego.v1

default compliant := false

compliant if count(violations) == 0

# Evidence gate: a pipeline with no jobs is not evidence of anything. An empty or
# mis-keyed input (parser failure, wrong top-level key) must not report compliant.
violations contains "Evidence: no jobs found in pipeline input — nothing was evaluated" if {
	count(_jobs) == 0
}

# The input document, or {} when there is none: with no input document at all `input` is undefined, and an
# object.get(input, ...) inside the report would leave the whole report undefined instead of not compliant.
default _input := {}

_input := input if is_object(input)

# The jobs to evaluate: input.jobs when it is a mapping of job name to job, else none. count() of a string is its
# length and count(null) is an error, so `jobs: "true"` and `jobs: null` both got past the gate above.
default _jobs := {}

_jobs := input.jobs if is_object(input.jobs)

violations contains sprintf("Evidence: input.jobs is not a mapping of job name to job (got %s) — nothing was evaluated", [type_name(jobs)]) if {
	some key, jobs in _input
	key == "jobs"
	not is_object(jobs)
}

# A malformed job is refused by name: every rule below reads job.steps and job["runs-on"], and a rule that
# iterates a missing or mistyped field is silently skipped, which the gate would report as a clean job.
#   - a job is a mapping
#   - it runs steps (a non-empty list of mappings), or calls a reusable workflow (`uses: <string>`)
#   - a GitHub Actions job that runs steps names its runner: runs-on is a string, a list of strings, or a mapping
#   - a step's `uses` and `run`, when present, are strings
violations contains sprintf("Evidence: job '%s' is not a mapping (got %s) — it was not evaluated", [job_name, type_name(job)]) if {
	some job_name, job in _jobs
	not is_object(job)
}

_calls_reusable_workflow(job) if {
	is_string(job.uses)
	trim_space(job.uses) != ""
}

violations contains sprintf("Evidence: job '%s' has no steps — steps is missing, not a list, or empty, so nothing in the job was evaluated", [job_name]) if {
	some job_name, job in _jobs
	is_object(job)
	not _calls_reusable_workflow(job)
	not _has_steps(job)
}

_has_steps(job) if {
	is_array(job.steps)
	count(job.steps) > 0
}

violations contains sprintf("Evidence: job '%s' step %d is not a mapping (got %s) — it was not evaluated", [job_name, i, type_name(step)]) if {
	some job_name, job in _jobs
	is_array(job.steps)
	some i, step in job.steps
	not is_object(step)
}

violations contains sprintf("Evidence: job '%s' step %d: %s is not a string (got %s) — the step was not evaluated", [job_name, i, key, type_name(step[key])]) if {
	some job_name, job in _jobs
	is_array(job.steps)
	some i, step in job.steps
	some key in ["uses", "run"]
	key in object.keys(step)
	not is_string(step[key])
}

_github_actions if object.get(_input, ["_metadata", "pipeline_type"], "github_actions") == "github_actions"

violations contains sprintf("Evidence: job '%s' has no runs-on — the runner is missing or is not a string, a list of labels or a {group, labels} mapping, so runner governance was not evaluated", [job_name]) if {
	_github_actions
	some job_name, job in _jobs
	is_object(job)
	not _calls_reusable_workflow(job)
	not _runs_on_valid(job)
}

_runs_on_valid(job) if {
	is_string(job["runs-on"])
	trim_space(job["runs-on"]) != ""
}

_runs_on_valid(job) if {
	is_array(job["runs-on"])
	count(job["runs-on"]) > 0
	every label in job["runs-on"] {
		is_string(label)
	}
}

_runs_on_valid(job) if {
	is_object(job["runs-on"])
	count(job["runs-on"]) > 0
}

# =============================================================================
# GITHUB ACTIONS — ACTION VERSION PINNING
# =============================================================================

# Actions must be pinned to a full 40-character commit SHA, not a branch or
# mutable tag. A compromised action tag can inject malicious code.

# Every `uses` that names something outside this repository: [job name, kind, reference].
_external_uses contains [job_name, "Action", step.uses] if {
	some job_name, job in _jobs
	some step in job.steps
	is_string(step.uses)
	not _same_repository(step.uses)
	not startswith(step.uses, "docker://")
}

_external_uses contains [job_name, "Reusable workflow", job.uses] if {
	some job_name, job in _jobs
	is_string(job.uses)
	not _same_repository(job.uses)
}

_same_repository(uses) if startswith(uses, "./")

_same_repository(uses) if startswith(uses, "$/")

violations contains sprintf("Pinning: %s '%s' in job '%s' uses mutable ref '%s' — pin to full SHA (e.g. uses: %s@<sha>)", [kind, uses, job_name, ref, name]) if {
	some [job_name, kind, uses] in _external_uses
	at := indexof(uses, "@")
	at >= 0
	name := substring(uses, 0, at)
	ref := substring(uses, at + 1, -1)
	not is_full_sha(ref)
}

violations contains sprintf("Pinning: %s '%s' in job '%s' has no ref — pin to full SHA (uses: %s@<sha>)", [kind, uses, job_name, uses]) if {
	some [job_name, kind, uses] in _external_uses
	not contains(uses, "@")
}

is_full_sha(ref) if {
	count(ref) == 40
	regex.match(`^[0-9a-f]{40}$`, ref)
}

# Note: a "# sha" annotation next to a mutable tag is only a comment; the `uses:`
# ref itself must be the full commit SHA, so there is no annotation exemption.

# =============================================================================
# GITHUB ACTIONS — WORKFLOW PERMISSIONS
# =============================================================================

violations contains "Permissions: Workflow uses 'permissions: write-all' — minimize to least privilege" if {
	input.permissions == "write-all"
}

violations contains sprintf("Permissions: Job '%s' uses 'permissions: write-all' — minimize to least privilege", [job_name]) if {
	some job_name, job in _jobs
	job.permissions == "write-all"
}

violations contains "Permissions: Workflow grants 'contents: write' at workflow level — restrict to job level" if {
	input.permissions.contents == "write"
}

violations contains "Permissions: Workflow grants 'packages: write' without attestation workflow justification" if {
	input.permissions.packages == "write"
	not input._metadata.is_attestation_workflow == true
}

violations contains sprintf("Permissions: Job '%s' does not define explicit permissions (inherits workflow-level — should be explicit)", [job_name]) if {
	input.permissions
	some job_name, job in input.jobs
	object.get(job, "permissions", null) == null
	not input._metadata.permissions_set_at_workflow_level_intentionally == true
}

# =============================================================================
# SECRETS AND CREDENTIAL HYGIENE
# =============================================================================

# Detect patterns that look like hardcoded secrets or tokens
secret_patterns := [
	`[A-Za-z0-9+/]{40,}={0,2}`,
	`ghp_[A-Za-z0-9]{36}`,
	`ghs_[A-Za-z0-9]{36}`,
	`AKIA[0-9A-Z]{16}`,
	`-----BEGIN (RSA|EC|OPENSSH) PRIVATE KEY-----`,
	`[0-9a-f]{32}:[0-9a-f]{32}`,
]

# A commit id or a checksum under a name that says so (GITLEAKS_SHA256) is published information.
_digest(name, value) if {
	regex.match(`(?i)(^|_)(sha|sha1|sha256|digest|checksum|commit)$`, name)
	regex.match(`^(sha256:)?([0-9a-f]{40}|[0-9a-f]{64})$`, value)
}

violations contains sprintf("Secrets: Potential hardcoded secret found in job '%s' step '%s' env var '%s'", [job_name, step_name, env_key]) if {
	some job_name, job in input.jobs
	some step in job.steps
	step_name := object.get(step, "name", "unnamed")
	some env_key, env_val in object.get(step, "env", {})
	not startswith(env_val, "${{")
	not _digest(env_key, env_val)
	some pattern in secret_patterns
	regex.match(pattern, env_val)
}

violations contains sprintf("Secrets: Potential hardcoded secret found in %s env var '%s'", [place, env_key]) if {
	some [place, env] in _shared_env
	some env_key, env_val in env
	not startswith(env_val, "${{")
	not _digest(env_key, env_val)
	some pattern in secret_patterns
	regex.match(pattern, env_val)
}

_shared_env contains ["the workflow's", input.env] if is_object(input.env)

_shared_env contains [sprintf("job '%s'", [job_name]), job.env] if {
	some job_name, job in _jobs
	is_object(job.env)
}

violations contains sprintf("Secrets: Job '%s' passes secret '%s' as a positional argument — use env var instead", [job_name, secret_ref]) if {
	some job_name, job in input.jobs
	some step in job.steps
	step.run
	secret_ref := regex.find_all_string_submatch_n(`\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\}`, step.run, -1)[_][0]
	contains(step.run, secret_ref)
	not is_safe_secret_usage(job, step, secret_ref)
}

# A `${{ env.X }}` expression in the script exempts a secret ONLY when X is
# bound (step, job or workflow env) to that same `${{ secrets.Y }}` expression
# (decisions 2026-10-19). An unrelated env expression, or the bare substring
# "env." (".env.example", "venv."), no longer suppresses the check.
is_safe_secret_usage(job, step, secret_ref) if {
	some x in env_names_in_script(step.run)
	bound := env_binding(job, step, x)
	normalise_expr(bound) == normalise_expr(secret_ref)
}

env_names_in_script(script) := {m[1] | some m in regex.find_all_string_submatch_n(`\$\{\{\s*env\.([A-Za-z0-9_]+)\s*\}\}`, script, -1)}

env_binding(job, step, x) := v if {
	v := step.env[x]
} else := v if {
	v := job.env[x]
} else := v if {
	v := input.env[x]
}

normalise_expr(e) := regex.replace(sprintf("%v", [e]), `\s+`, "")

# =============================================================================
# SHELL INJECTION AND DANGEROUS PATTERNS
# =============================================================================

violations contains sprintf("Injection: Job '%s' step '%s' uses curl|bash/wget|sh pattern — download and verify before executing", [job_name, step_name]) if {
	some job_name, job in input.jobs
	some step in job.steps
	step_name := object.get(step, "name", "unnamed")
	step.run
	dangerous_pipe_pattern(step.run)
}

# An interpreter that executes what it reads, optionally through sudo, env or a path.
_interpreter := `(?:(?:sudo|env|exec)\s+(?:-\S+\s+)*)*(?:\S*/)?(?:(?:ba|z|k|da|a|fi)?sh|python[0-9.]*|perl|ruby|node)\b`

# curl ... | bash, also through a filter in between (curl | tee x | sh); "||" is not a pipe
dangerous_pipe_pattern(script) if {
	joined := regex.replace(script, `\\[ \t]*\r?\n`, " ")
	regex.match(sprintf(`\b(?:curl|wget)\b[^|;\n]*(?:\|&?[^|;\n]+)*\|&?\s*%s`, [_interpreter]), joined)
}

# bash <(curl ...), sh -c "$(wget ...)", eval `curl ...`
dangerous_pipe_pattern(script) if {
	joined := regex.replace(script, `\\[ \t]*\r?\n`, " ")
	regex.match("\\b(?:(?:ba|z|k|da|a|fi)?sh|eval|source)\\b[^|;\n]*(?:<\\(|\\$\\(|`)\\s*(?:curl|wget)\\b", joined)
}

violations contains sprintf("Injection: Job '%s' step '%s' interpolates GitHub context expression into shell run — use env var to avoid script injection", [job_name, step_name]) if {
	some job_name, job in input.jobs
	some step in job.steps
	step_name := object.get(step, "name", "unnamed")
	some script in _scripts(step)

	# anywhere in the expression, in dot or index form; github.event_name is set by GitHub and is no free text
	regex.match(`\$\{\{(?:(?:[^}]|\}[^}])*?[^.\w])?(github\s*\.\s*(event|head_ref|base_ref)\b|github\s*\[|inputs\s*[.\[])`, script)
}

# the text a step executes: `run`, and the `script` input of actions/github-script
_scripts(step) := {script |
	some script in [object.get(step, "run", null), object.get(step, ["with", "script"], null)]
	is_string(script)
}

# =============================================================================
# CLOUD CREDENTIAL FEDERATION (OIDC)
# =============================================================================

violations contains sprintf("Credentials: Job '%s' uses long-lived AWS access key — migrate to OIDC federation (aws-actions/configure-aws-credentials with role-to-assume)", [job_name]) if {
	some job_name, job in input.jobs
	some step in job.steps
	step.uses
	startswith(lower(step.uses), "aws-actions/configure-aws-credentials")
	step["with"]["aws-access-key-id"]
}

violations contains sprintf("Credentials: Job '%s' uses long-lived GCP service account key JSON — migrate to Workload Identity Federation", [job_name]) if {
	some job_name, job in input.jobs
	some step in job.steps
	step.uses
	startswith(lower(step.uses), "google-github-actions/auth")
	step["with"].credentials_json
}

violations contains sprintf("Credentials: Job '%s' uses long-lived Azure service principal secret — migrate to federated identity credentials", [job_name]) if {
	some job_name, job in input.jobs
	some step in job.steps
	step.uses
	startswith(lower(step.uses), "azure/login")
	some key in ["client-secret", "creds"] # creds is the JSON that holds the client secret
	step["with"][key]
}

# =============================================================================
# PRODUCTION DEPLOYMENT GATES
# =============================================================================

violations contains sprintf("Deployment: Job '%s' deploys to production environment without required reviewer approval (environment.reviewers must be configured)", [job_name]) if {
	some job_name, job in input.jobs
	is_production_deployment(job)
	not job.environment
}

violations contains sprintf("Deployment: Job '%s' targets production environment but no required reviewers configured", [job_name]) if {
	some job_name, job in input.jobs
	is_production_deployment(job)
	job.environment
	not job.environment.url
	not has_required_reviewers(environment_name(job))
}

# The environment a job targets: `environment: name` or `environment: {name: ...}`.
environment_name(job) := job.environment if is_string(job.environment)

environment_name(job) := job.environment.name if is_object(job.environment)

# An environment that names nothing (an object without a name, or a value that is neither string nor object) has
# no reviewers on record. environment_name would be undefined for it, and `not has_required_reviewers(...)` then
# drops the job from the finding. "" matches no environment, so the job is reported.
environment_name(job) := "" if {
	is_object(object.get(job, "environment", null))
	object.get(job, ["environment", "name"], null) == null
}

environment_name(job) := "" if {
	not is_string(object.get(job, "environment", null))
	not is_object(object.get(job, "environment", null))
}

is_production_deployment(job) if {
	env_name := lower(object.get(job, ["environment", "name"], object.get(job, "environment", "")))
	env_name in {"production", "prod", "prd"}
}

is_production_deployment(job) if {
	some step in job.steps
	step["with"].environment
	lower(step["with"].environment) in {"production", "prod"}
}

has_required_reviewers(env_name) if {
	some env in input._metadata.environments
	env.name == env_name
	count(env.reviewers) > 0
}

# =============================================================================
# SELF-HOSTED RUNNER GOVERNANCE
# =============================================================================

# `runs-on` may be a string, a list of labels, or an object {group, labels}.
runs_on_labels(job) := [job["runs-on"]] if is_string(job["runs-on"])

runs_on_labels(job) := job["runs-on"] if is_array(job["runs-on"])

runs_on_labels(job) := labels if {
	is_object(job["runs-on"])
	labels := object.get(job["runs-on"], "labels", [])
	is_array(labels)
}

runs_on_labels(job) := [job["runs-on"].labels] if {
	is_object(job["runs-on"])
	is_string(job["runs-on"].labels)
}

uses_self_hosted(job) if {
	some label in runs_on_labels(job)
	lower(label) == "self-hosted"
}

has_runner_group(job) if {
	is_object(job["runs-on"])
	job["runs-on"].group
}

violations contains sprintf("Runners: Job '%s' uses self-hosted runner without runner group restriction — specify runs-on with a named group", [job_name]) if {
	some job_name, job in input.jobs
	uses_self_hosted(job)
	not has_runner_group(job)
}

violations contains sprintf("Runners: Job '%s' uses self-hosted runner for PR from fork — potential privilege escalation (restrict to github-hosted or require approval)", [job_name]) if {
	some job_name, job in input.jobs
	uses_self_hosted(job)
	input._metadata.trigger in {"pull_request", "pull_request_target"}
	input._metadata.is_fork_pr
}

# =============================================================================
# CONTAINER IMAGE PINNING
# =============================================================================

# The images a job runs its steps in: [job name, label, image]. `container: node:20` is short for {image: node:20}.
_job_images contains [job_name, "container", job.container] if {
	some job_name, job in _jobs
	is_string(job.container)
	job.container != ""
}

_job_images contains [job_name, "container", job.container.image] if {
	some job_name, job in _jobs
	is_string(job.container.image)
	job.container.image != ""
}

_job_images contains [job_name, "action", substring(step.uses, count("docker://"), -1)] if {
	some job_name, job in _jobs
	some step in job.steps
	is_string(step.uses)
	startswith(step.uses, "docker://")
}

violations contains sprintf("Images: Job '%s' %s '%s' uses 'latest' tag — pin to digest for reproducibility", [job_name, label, image]) if {
	some [job_name, label, image] in _job_images
	is_latest_image(image)
}

violations contains sprintf("Evidence: job '%s' has a container that names no image (a string, or a mapping with image) — its image was not evaluated", [job_name]) if {
	some job_name, job in _jobs
	is_object(job)
	container := object.get(job, "container", null)
	container != null
	not _names_image(container)
}

_names_image(container) if is_string(container)

_names_image(container) if is_string(container.image)

# `:latest`, or no tag and no digest at all (which resolves to latest).
is_latest_image(image) if endswith(image, ":latest")

is_latest_image(image) if {
	not contains(image, "@")
	segments := split(image, "/")
	not contains(segments[count(segments) - 1], ":")
}

violations contains sprintf("Images: Job '%s' service '%s' uses 'latest' tag — pin to digest", [job_name, svc_name]) if {
	some job_name, job in input.jobs
	some svc_name, svc in object.get(job, "services", {})
	is_latest_image(object.get(svc, "image", ""))
	object.get(svc, "image", "") != ""
}

violations contains sprintf("Images: Job '%s' %s image '%s' is from unapproved registry", [job_name, label, image]) if {
	input._metadata.environment == "production"
	some [job_name, label, image] in _job_images
	not approved_registry(image)
}

approved_registry(image) if startswith(image, "ghcr.io/")
approved_registry(image) if startswith(image, "quay.io/")
approved_registry(image) if startswith(image, "registry.access.redhat.com/")
approved_registry(image) if startswith(image, "registry.redhat.io/")
approved_registry(image) if regex.match(`^[0-9]+\.dkr\.ecr\.[a-z0-9-]+\.amazonaws\.com/`, image)

# =============================================================================
# DEPENDENCY REVIEW (PIPELINE-LEVEL)
# =============================================================================

violations contains "Dependencies: No dependency-review or SBOM generation step found in CI workflow" if {
	input._metadata.has_dependency_changes
	not has_dependency_review_step
}

has_dependency_review_step if {
	some _job_name, job in input.jobs
	some step in job.steps
	step.uses
	startswith(lower(step.uses), "actions/dependency-review-action")
}

has_dependency_review_step if {
	some _job_name, job in input.jobs
	some step in job.steps
	step.uses
	startswith(lower(step.uses), "anchore/sbom-action")
}

has_dependency_review_step if {
	some _job_name, job in input.jobs
	some step in job.steps
	step.uses
	startswith(lower(step.uses), "cyclonedx/gh-cyclonedx-action")
}

# =============================================================================
# COMPLIANCE REPORT
# =============================================================================

violations_by_category := {
	"pinning": [v | some v in violations; contains(v, "Pinning:")],
	"permissions": [v | some v in violations; contains(v, "Permissions:")],
	"secrets": [v | some v in violations; contains(v, "Secrets:")],
	"injection": [v | some v in violations; contains(v, "Injection:")],
	"credentials": [v | some v in violations; contains(v, "Credentials:")],
	"deployment": [v | some v in violations; contains(v, "Deployment:")],
	"runners": [v | some v in violations; contains(v, "Runners:")],
	"images": [v | some v in violations; contains(v, "Images:")],
	"dependencies": [v | some v in violations; contains(v, "Dependencies:")],
	"evidence": [v | some v in violations; contains(v, "Evidence:")],
}

compliance_report := {
	"framework": "CI/CD Pipeline Security Governance",
	"standard": "cicd.pipeline",
	"compliant": compliant,
	"violation_count": count(violations),
	"violations": [v | some v in violations],
	"violations_by_category": violations_by_category,
	"pipeline_type": object.get(_input, ["_metadata", "pipeline_type"], "github_actions"),
}
