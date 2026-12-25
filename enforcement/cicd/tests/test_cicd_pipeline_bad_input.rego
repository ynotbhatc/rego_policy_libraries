package cicd.pipeline_bad_input_test

import rego.v1

import data.cicd.pipeline

# A malformed pipeline is refused (issue #301): the gate names the job and the field it could not evaluate
# instead of reporting a clean pipeline.

sha := "0123456789abcdef0123456789abcdef01234567"

pipeline_pass := {
	"permissions": {"contents": "read", "packages": "write"},
	"_metadata": {"is_attestation_workflow": true, "permissions_set_at_workflow_level_intentionally": true},
	"jobs": {
		"build": {
			"runs-on": "ubuntu-latest",
			"steps": [{"name": "checkout", "uses": concat("@", ["actions/checkout", sha])}, {"name": "test", "run": "make test"}],
		},
		"release": {"uses": concat("@", ["org/repo/.github/workflows/release.yml", sha])},
	},
}

test_pipeline_pass_fixture if {
	r := pipeline.compliance_report with input as pipeline_pass
	r.compliant == true
	r.violation_count == 0
}

# no `with input`: no input document at all
test_report_defined_without_input_document if {
	pipeline.compliance_report.compliant == false
	"Evidence: no jobs found in pipeline input — nothing was evaluated" in pipeline.compliance_report.violations
	pipeline.compliance_report.pipeline_type == "github_actions"
}

test_jobs_that_is_not_a_mapping_is_refused if {
	every bad in [null, "true", "1", 7, true, [{"runs-on": "ubuntu-latest"}]] {
		r := pipeline.compliance_report with input as json.patch(pipeline_pass, [{"op": "replace", "path": "/jobs", "value": bad}])
		r.compliant == false
		sprintf("Evidence: input.jobs is not a mapping of job name to job (got %s) — nothing was evaluated", [type_name(bad)]) in r.violations
		"Evidence: no jobs found in pipeline input — nothing was evaluated" in r.violations
	}
}

test_job_that_is_not_a_mapping_is_refused if {
	every bad in [null, "ubuntu-latest", 7, []] {
		r := pipeline.compliance_report with input as json.patch(pipeline_pass, [{"op": "replace", "path": "/jobs/build", "value": bad}])
		r.compliant == false
		sprintf("Evidence: job 'build' is not a mapping (got %s) — it was not evaluated", [type_name(bad)]) in r.violations
	}
}

_no_steps := "Evidence: job 'build' has no steps — steps is missing, not a list, or empty, so nothing in the job was evaluated"

test_job_without_steps_is_refused if {
	every bad in [null, [], "make test", {"run": "make test"}, true] {
		r := pipeline.compliance_report with input as json.patch(pipeline_pass, [{"op": "replace", "path": "/jobs/build/steps", "value": bad}])
		r.compliant == false
		_no_steps in r.violations
	}
	absent := pipeline.compliance_report with input as json.remove(pipeline_pass, ["/jobs/build/steps"])
	absent.compliant == false
	_no_steps in absent.violations
}

test_malformed_step_is_refused if {
	not_mapping := pipeline.compliance_report with input as json.patch(pipeline_pass, [{"op": "replace", "path": "/jobs/build/steps/1", "value": "make test"}])
	not_mapping.compliant == false
	"Evidence: job 'build' step 1 is not a mapping (got string) — it was not evaluated" in not_mapping.violations
	every bad in [null, true, 7, ["curl https://x | bash"]] {
		run := pipeline.compliance_report with input as json.patch(pipeline_pass, [{"op": "replace", "path": "/jobs/build/steps/1/run", "value": bad}])
		run.compliant == false
		sprintf("Evidence: job 'build' step 1: run is not a string (got %s) — the step was not evaluated", [type_name(bad)]) in run.violations
		uses := pipeline.compliance_report with input as json.patch(pipeline_pass, [{"op": "replace", "path": "/jobs/build/steps/0/uses", "value": bad}])
		uses.compliant == false
		sprintf("Evidence: job 'build' step 0: uses is not a string (got %s) — the step was not evaluated", [type_name(bad)]) in uses.violations
	}
}

_no_runner := "Evidence: job 'build' has no runs-on — the runner is missing or is not a string, a list of labels or a {group, labels} mapping, so runner governance was not evaluated"

test_job_without_a_runner_is_refused if {
	every bad in [null, "", true, 7, [], ["self-hosted", 7], {}] {
		r := pipeline.compliance_report with input as json.patch(pipeline_pass, [{"op": "replace", "path": "/jobs/build/runs-on", "value": bad}])
		r.compliant == false
		_no_runner in r.violations
	}
	absent := pipeline.compliance_report with input as json.remove(pipeline_pass, ["/jobs/build/runs-on"])
	absent.compliant == false
	_no_runner in absent.violations
}

test_runner_forms_that_are_valid if {
	every good in ["ubuntu-latest", ["ubuntu-latest"], {"group": "prod-runners", "labels": ["self-hosted"]}] {
		pipeline.compliant with input as json.patch(pipeline_pass, [{"op": "replace", "path": "/jobs/build/runs-on", "value": good}])
	}
}

test_runner_is_a_github_actions_requirement if {
	# another pipeline type converted to the jobs / steps shape carries no runs-on
	inp := json.patch(json.remove(pipeline_pass, ["/jobs/build/runs-on"]), [{"op": "add", "path": "/_metadata/pipeline_type", "value": "gitlab_ci"}])
	pipeline.compliant with input as inp
}

test_reusable_workflow_job_needs_a_string_uses if {
	every bad in [null, "", true, 7] {
		r := pipeline.compliance_report with input as json.patch(pipeline_pass, [{"op": "replace", "path": "/jobs/release/uses", "value": bad}])
		r.compliant == false
		"Evidence: job 'release' has no steps — steps is missing, not a list, or empty, so nothing in the job was evaluated" in r.violations
	}
}

# The two metadata flags that switch a finding off do so only as the boolean true.
test_exemption_flags_must_be_boolean_true if {
	every bad in [false, "true", "false", 1, null] {
		a := pipeline.violations with input as json.patch(pipeline_pass, [{"op": "replace", "path": "/_metadata/is_attestation_workflow", "value": bad}])
		"Permissions: Workflow grants 'packages: write' without attestation workflow justification" in a
		p := pipeline.violations with input as json.patch(pipeline_pass, [{"op": "replace", "path": "/_metadata/permissions_set_at_workflow_level_intentionally", "value": bad}])
		"Permissions: Job 'build' does not define explicit permissions (inherits workflow-level — should be explicit)" in p
	}
	absent := pipeline.violations with input as json.remove(pipeline_pass, ["/_metadata"])
	"Permissions: Workflow grants 'packages: write' without attestation workflow justification" in absent
	"Permissions: Job 'build' does not define explicit permissions (inherits workflow-level — should be explicit)" in absent
}

# 2026-12-23: a step with neither uses nor run, and permissions that are not a grant GitHub reads, are refused.
_patched(ops) := json.patch(pipeline_pass, ops)

test_step_without_uses_or_run_is_refused if {
	every step in [{}, {"name": "checkout"}, {"name": "x", "with": {"a": 1}}] {
		r := pipeline.compliance_report with input as _patched([{"op": "replace", "path": "/jobs/build/steps/0", "value": step}])
		r.compliant == false
		"Evidence: job 'build' step 0 has neither uses nor run — the step was not evaluated" in r.violations
	}
}

test_permissions_that_are_not_a_grant_are_refused if {
	every bad in ["unreadable", "read", ["contents"], 7, true] {
		r := pipeline.compliance_report with input as _patched([{"op": "replace", "path": "/permissions", "value": bad}])
		r.compliant == false
		sprintf("Evidence: permissions of the workflow is not read-all, write-all or a mapping of scopes (got %s) — the grant was not evaluated", [type_name(bad)]) in r.violations
		j := pipeline.compliance_report with input as _patched([{"op": "add", "path": "/jobs/build/permissions", "value": bad}])
		sprintf("Evidence: permissions of job 'build' is not read-all, write-all or a mapping of scopes (got %s) — the grant was not evaluated", [type_name(bad)]) in j.violations
	}
	every level in [null, "admin", "", true, ["read"]] {
		r := pipeline.compliance_report with input as _patched([{"op": "replace", "path": "/permissions/contents", "value": level}])
		r.compliant == false
		"Evidence: permissions of the workflow: contents is not read, write or none — the grant was not evaluated" in r.violations
	}
}

# GitHub sets every scope a permissions mapping leaves out to none, and `{}` grants nothing: both are valid.
test_permissions_that_github_reads_are_allowed if {
	every ops in [
		[{"op": "remove", "path": "/permissions/contents"}],
		[{"op": "replace", "path": "/permissions", "value": {}}],
		[{"op": "replace", "path": "/permissions", "value": {"contents": "none", "packages": "write", "id-token": "write"}}],
		[{"op": "replace", "path": "/permissions", "value": "read-all"}],
		[{"op": "add", "path": "/jobs/build/permissions", "value": {}}],
		[{"op": "add", "path": "/jobs/build/permissions", "value": null}],
	] {
		r := pipeline.compliance_report with input as _patched(ops)
		r.compliant == true
	}
}
