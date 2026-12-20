# What a workflow refers to (actions, reusable workflows, images) and the forms GitHub accepts for it: each unsafe
# form is denied, and the valid ones next to it are allowed.
package cicd.pipeline_references_test

import rego.v1

import data.cicd.pipeline

_sha := "0123456789abcdef0123456789abcdef01234567"

_job(extra) := {"jobs": {"a": object.union({"runs-on": "ubuntu-latest", "steps": [{"run": "make test"}]}, extra)}}

_step(step) := _job({"steps": [step]})

_allowed(doc) if {
	r := pipeline.compliance_report with input as doc
	r.compliant == true
	r.violations == []
}

_denied(doc, category) if {
	r := pipeline.compliance_report with input as doc
	r.compliant == false
	count(r.violations) == 1
	startswith(r.violations[0], category)
}

# ── pinning: H10 and L11 ─────────────────────────────────────────────────────
test_reusable_workflow_on_a_mutable_ref_is_denied if {
	every ref in ["main", "v1", "refs/heads/main", "0123456", "main@0123456789abcdef0123456789abcdef01234567", ""] {
		_denied({"jobs": {"a": {"uses": concat("@", ["evil/repo/.github/workflows/x.yml", ref])}}}, "Pinning: Reusable workflow")
		_denied(_step({"uses": concat("@", ["evil/action", ref])}), "Pinning: Action")
	}
}

test_reference_without_a_ref_is_denied if {
	_denied({"jobs": {"a": {"uses": "evil/repo/.github/workflows/x.yml"}}}, "Pinning: Reusable workflow")
	_denied(_step({"uses": "evil/action"}), "Pinning: Action 'evil/action' in job 'a' has no ref")
	_denied(_step({"uses": ""}), "Pinning: Action")
}

test_pinned_and_local_references_are_allowed if {
	every uses in [concat("@", ["org/repo/.github/workflows/x.yml", _sha]), "./.github/workflows/x.yml", "$/.github/workflows/x.yml"] {
		_allowed({"jobs": {"a": {"uses": uses}}})
	}
	every uses in [concat("@", ["actions/checkout", _sha]), concat("@", ["org/repo/path/to", _sha]), "./.github/actions/x", "./actions/v1@2", "$/.github/actions/x"] {
		_allowed(_step({"uses": uses}))
	}
}

# ── images: docker:// actions and the short form of container ────────────────
test_docker_action_follows_the_image_rules if {
	_allowed(_step({"uses": "docker://ghcr.io/org/tool@sha256:24454f830cdb571e2c4ad15481119c43b3cafd48dd869a9b2945d1036d1dc68d"}))
	_allowed(_step({"uses": "docker://alpine:3.20"}))
	_denied(_step({"uses": "docker://alpine:latest"}), "Images:")
	_denied(_step({"uses": "docker://alpine"}), "Images:")
	_denied(object.union(_step({"uses": "docker://evil.example/tool:1"}), {"_metadata": {"environment": "production"}}), "Images: Job 'a' action image 'evil.example/tool:1' is from unapproved registry")
}

test_container_in_both_forms if {
	every form in ["short", "long"] {
		_allowed(_job({"container": _container(form, "ghcr.io/org/app:1.2")}))
		_denied(_job({"container": _container(form, "node:latest")}), "Images: Job 'a' container 'node:latest' uses 'latest'")
		_denied(_job({"container": _container(form, "node")}), "Images:")
		_denied(object.union(_job({"container": _container(form, "evil.example/app:1")}), {"_metadata": {"environment": "production"}}), "Images:")
	}
	_allowed(_job({"container": null}))
	every bad in [{}, {"image": null}, {"options": "--cpus 1"}, 7, ["node:latest"]] {
		_denied(_job({"container": bad}), "Evidence: job 'a' has a container that names no image")
	}
}

_container("short", image) := image

_container("long", image) := {"image": image}

# ── permissions ──────────────────────────────────────────────────────────────
test_job_permissions if {
	_denied(_job({"permissions": "write-all"}), "Permissions: Job 'a' uses 'permissions: write-all'")
	_allowed(_job({"permissions": "read-all"}))
	_allowed(object.union(_job({"permissions": {}}), {"permissions": {"contents": "read"}}))
	_denied(object.union(_job({"permissions": null}), {"permissions": {"contents": "read"}}), "Permissions: Job 'a' does not define explicit permissions")
}

# ── secrets and credentials ──────────────────────────────────────────────────
test_secret_in_job_or_workflow_env_is_denied if {
	secret := {"KEY": concat("", ["AKIA", "ABCDEFGHIJKLMNOP"])}
	_denied(_job({"env": secret}), "Secrets: Potential hardcoded secret found in job 'a' env var 'KEY'")
	_denied(object.union(_job({}), {"env": secret}), "Secrets: Potential hardcoded secret found in the workflow's env var 'KEY'")
	_allowed(object.union(_job({"env": {"KEY": "${{ secrets.KEY }}", "N": 3}}), {"env": {"LANG": "C.UTF-8"}}))
}

test_checksum_under_its_name_is_no_secret if {
	digest := "24454f830cdb571e2c4ad15481119c43b3cafd48dd869a9b2945d1036d1dc68d"
	_allowed(object.union(_job({"env": {"TOOL_SHA256": digest}}), {"env": {"COMMIT": _sha}}))
	_allowed(_step({"run": "make", "env": {"TOOL_SHA256": digest}}))
	_denied(_job({"env": {"KEY": digest}}), "Secrets:")
	_denied(_job({"env": {"TOOL_SHA256": concat("", ["ghp_", substring(digest, 0, 36)])}}), "Secrets:")
}

test_long_lived_credentials_in_any_case if {
	_denied(_step({"uses": concat("@", ["AWS-Actions/Configure-AWS-Credentials", _sha]), "with": {"aws-access-key-id": "${{ secrets.ID }}"}}), "Credentials:")
	_denied(_step({"uses": concat("@", ["azure/login", _sha]), "with": {"creds": "${{ secrets.AZURE }}"}}), "Credentials:")
	_allowed(_step({"uses": concat("@", ["azure/login", _sha]), "with": {"client-id": "${{ secrets.ID }}", "tenant-id": "t"}}))
}

# ── scripts ──────────────────────────────────────────────────────────────────
test_context_text_in_a_script_is_denied_in_every_form if {
	every expression in ["github.event.issue.title", "github.head_ref", "github['event'].issue.title", "toJSON(github.event.issue)", "format('{0}', inputs.name)", "inputs['name']"] {
		script := sprintf("echo '${{ %s }}'", [expression])
		_denied(_step({"run": script}), "Injection:")
		_denied(_step({"uses": concat("@", ["actions/github-script", _sha]), "with": {"script": script}}), "Injection:")
	}
	every expression in ["github.event_name", "github.sha", "env.TITLE", "steps.inputs.outputs.x"] {
		_allowed(_step({"run": sprintf("echo '${{ %s }}' github.event.x", [expression])}))
	}
}

test_download_piped_to_an_interpreter if {
	every script in ["curl -s https://x | sudo -E bash -", "wget -qO- https://x | /bin/sh", "curl https://x \\\n | sh", "curl https://x | perl", "bash <(curl -s https://x)", "sh -c \"$(wget -qO- https://x)\""] {
		_denied(_step({"run": script}), "Injection:")
	}
	every script in ["curl -f https://x -o x || sh fallback.sh", "curl -s https://x | jq .tag", "curl -o x https://x\nsha256sum -c x.sum", "curl https://x -o a; ls | sh-lint"] {
		_allowed(_step({"run": script}))
	}
}

# ── runners ──────────────────────────────────────────────────────────────────
test_self_hosted_label_written_as_a_string_is_seen if {
	_denied(_job({"runs-on": {"labels": "self-hosted"}}), "Runners:")
	_allowed(_job({"runs-on": {"group": "prod", "labels": "self-hosted"}}))
	fork := {"_metadata": {"trigger": "pull_request_target", "is_fork_pr": true}}
	_denied(object.union(_job({"runs-on": {"group": "prod", "labels": ["self-hosted"]}}), fork), "Runners: Job 'a' uses self-hosted runner for PR from fork")
}
