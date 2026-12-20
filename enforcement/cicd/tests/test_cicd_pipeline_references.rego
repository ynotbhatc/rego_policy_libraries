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

# ${{ matrix.image }} stands for the values the matrix lists
_matrix(matrix, image) := _job({"strategy": {"matrix": matrix}, "container": image})

test_container_from_the_matrix if {
	_allowed(_matrix({"image": ["node:20", "node:22"]}, "${{ matrix.image }}"))
	_allowed(_matrix({"v": [20, 22], "base": ["ghcr.io/org/node"]}, {"image": "${{ matrix.base }}:${{matrix.v}}"}))
	_allowed(_matrix({"include": [{"image": "node:20"}, {"image": ""}]}, "${{ matrix.image }}"))
	_denied(_matrix({"image": ["node:20", "node:latest"]}, "${{ matrix.image }}"), "Images: Job 'a' container 'node:latest' uses 'latest'")
	_denied(_matrix({"v": ["latest"]}, "node:${{ matrix.v }}"), "Images: Job 'a' container 'node:latest' uses 'latest'")
	_denied(_matrix({"image": ["node:20"], "include": [{"image": "node"}]}, "${{ matrix.image }}"), "Images: Job 'a' container 'node' uses 'latest'")
}

test_container_from_a_matrix_of_objects if {
	_allowed(_matrix({"cfg": [{"image": "node:20", "os": "a"}, {"image": "node:22"}]}, "${{ matrix.cfg.image }}"))
	_allowed(_matrix({"include": [{"cfg": {"image": "node:20"}}, {"os": "b"}]}, "${{ matrix.cfg.image }}"))
	_allowed(_matrix({"Cfg": [{"run": {"image": "node:20"}}]}, "${{ Matrix.cfg.Run.image }}"))
	_denied(_matrix({"cfg": [{"image": "node:latest"}]}, "${{ matrix.cfg.image }}"), "Images: Job 'a' container 'node:latest' uses 'latest'")
	_denied(_matrix({"include": [{"cfg": {"image": "node"}}]}, "${{ matrix.cfg.image }}"), "Images: Job 'a' container 'node' uses 'latest'")

	# the object itself is no image
	_denied(_matrix({"cfg": [{"image": "node:20"}]}, "${{ matrix.cfg }}"), "Images: Job 'a' container '${{ matrix.cfg }}' is an expression")
}

test_every_matrix_reference_of_an_image_is_filled if {
	four := "${{ matrix.host }}/${{ matrix.org }}/${{ matrix.name }}:${{ matrix.tag }}"
	values := {"host": ["quay.io"], "org": ["a"], "name": ["b"]}
	_allowed(_matrix(object.union(values, {"tag": ["1", 2, null]}), four))
	_denied(_matrix(object.union(values, {"tag": ["1", "latest"]}), four), "Images: Job 'a' container 'quay.io/a/b:latest' uses 'latest'")
	_allowed(_matrix({"image": ["node:20", null]}, "${{ matrix.image }}"))
	_denied(_matrix({"image": [null]}, "${{ matrix.image }}"), "Images: Job 'a' container '${{ matrix.image }}' is an expression")
}

test_image_expression_without_a_value_has_its_own_message if {
	every doc in [
		_matrix({"other": ["x"]}, "${{ matrix.image }}"),
		_matrix("${{ fromJSON(needs.a.outputs.m) }}", "${{ matrix.image }}"),
		_job({"container": "${{ inputs.image }}"}),
		_job({"container": {"image": "ghcr.io/org/${{ inputs.name }}"}}),
		_job({"services": {"db": {"image": "${{ matrix.db }}"}}}),
	] {
		_denied(doc, "Images: Job 'a'")
		some v in pipeline.violations with input as doc
		contains(v, "is an expression whose value is not in the workflow")
	}
	_allowed(_job({"container": "ghcr.io/${{ github.repository }}/ci:1.2"}))
	_allowed(_job({"container": "ghcr.io/org/ci:${{ github.sha }}"}))
}

# one environment object used to give two names, which ended the report in an evaluation error
test_production_environment_without_a_usable_name_is_reported if {
	every environment in [{"name": null}, {"name": 7}, {"url": null}, ["production"], 7] {
		doc := _job({"environment": environment, "steps": [{"run": "make", "with": {"environment": "production"}}]})
		_denied(doc, "Deployment: Job 'a' targets production environment but no required reviewers")
	}
	reviewed := {"_metadata": {"environments": [{"name": "production", "reviewers": ["a"]}]}}
	_allowed(object.union(_job({"environment": {"name": "production"}}), reviewed))
}

_reviewed(list) := object.union(_job({"environment": "Production"}), {"_metadata": {"environments": [{"name": "production", "reviewers": list}]}})

test_reviewers_must_name_somebody if {
	every good in [["alice"], [{"type": "User", "reviewer": {"login": "alice"}}], [null, "alice"]] {
		_allowed(_reviewed(good))
	}
	every bad in [null, "none", "alice", [], [null], ["none"], [""], [{}], {"a": 1}] {
		_denied(_reviewed(bad), "Deployment: Job 'a' targets production environment but no required reviewers")
	}
}

# `url` is a link GitHub shows beside the deployment: it says nothing about reviewers, and used to switch the rule off
test_production_environment_with_a_url_needs_reviewers if {
	doc := _job({"environment": {"name": "production", "url": "https://example.com"}})
	_denied(doc, "Deployment: Job 'a' targets production environment but no required reviewers")
	_allowed(object.union(doc, {"_metadata": {"environments": [{"name": "production", "reviewers": ["a"]}]}}))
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
	every expression in ["github.event.issue.title", "github.head_ref", "github['event'].issue.title", "toJSON(github.event.issue)", "format('{0}', inputs.name)", "inputs['name']", "toJSON(github)", "toJson( GITHUB )", "GITHUB.EVENT.issue.title", "toJSON(inputs)", "format('{0}', github)"] {
		script := sprintf("echo '${{ %s }}'", [expression])
		_denied(_step({"run": script}), "Injection:")
		_denied(_step({"uses": concat("@", ["actions/github-script", _sha]), "with": {"script": script}}), "Injection:")
	}
	every expression in ["github.event_name", "github.sha", "env.TITLE", "steps.inputs.outputs.x", "toJSON(github.actor)", "hashFiles('github')", "env.github"] {
		_allowed(_step({"run": sprintf("echo '${{ %s }}' github.event.x", [expression])}))
	}
}

test_download_that_is_executed_is_denied if {
	every script in [
		"curl -fsSL https://e.example/i.sh | bash",
		"curl -sfL https://get.example.io | INSTALL_VERSION=v1.31 sh -",
		"curl https://e.example/i.sh | sudo -E bash -",
		"curl https://e.example/i.sh | sudo -u root bash",
		"curl https://e.example/i.sh | sudo -H -u app env A=1 /bin/bash -s -- --yes",
		"curl https://e.example/i.sh | timeout 60 bash",
		"curl https://e.example/i.sh | timeout -s KILL 5m nice -n 5 sh",
		"curl 'https://e.example/i?a=1;b=2' | bash",
		"curl \"https://e.example/i?a=1|2\" -o - | sh",
		"wget -qO- https://e.example/i.sh | /bin/sh",
		"curl https://e.example/i.sh \\\n  | sh",
		"curl https://e.example/i.sh | tee /tmp/i | sh",
		"curl https://e.example/i.sh | (bash)",
		"curl https://e.example/i.py | python3",
		"curl https://e.example/i.py | python3 - --yes",
		"curl https://e.example/i.py | python3 -u -W ignore - && echo done",
		"curl https://e.example/i.pl | perl",
		"curl https://e.example/i.js | node -",
		"curl -sS https://e.example/installer | php -- --install-dir=/bin",
		"curl https://e.example/i.sh | source /dev/stdin",
		"bash <(curl -s https://e.example/i.sh)",
		". <(curl -s https://e.example/i.sh)",
		"/bin/bash -c \"$(curl -fsSL https://e.example/i.sh)\"",
		"sh -c \"curl https://e.example/i.sh | sh\"",
		"bash <<< \"$(curl https://e.example/i.sh)\"",
		"eval `wget -qO- https://e.example/i.sh`",
		"eval \"$(curl -s https://e.example/i.sh)\"",
	] {
		_denied(_step({"run": script}), "Injection: Job 'a' step 'unnamed' uses curl|bash")
	}
}

test_download_that_is_executed_in_a_less_usual_way_is_denied if {
	every script in [
		"curl -fsSL https://e.example/i.sh |\n  bash",
		"wget -qO- https://e.example/i.sh |\n\n  sudo sh",
		"bash -euo pipefail -c \"$(curl -fsSL https://e.example/i.sh)\"",
		"bash -c \"set -e; $(curl -fsSL https://e.example/i.sh)\"",
		"curl https://e.example/i.py | python3 -c 'import sys; exec(sys.stdin.read())'",
		"curl https://e.example/i.py | python3 -m code",
		"curl https://e.example/i.pl | perl -ne 'eval $_'",
		"curl https://e.example/i.sh | perl -ne 'system($_)'",
		"curl https://e.example/i.py | python3 -c \"$CODE\"",
		"curl https://e.example/i.py | python3 /dev/stdin",
		"curl https://e.example/i.sh | sudo -Hu root bash",
		"curl https://e.example/i.sh | (cd /tmp && bash)",
		"curl https://e.example/i.sh | { cd /tmp; bash; }",
		"curl https://e.example/i.sh | xargs -0 bash -c",
		"curl https://e.example/i.sh | busybox sh",
		"curl https://e.example/i.sh | chroot /mnt bash",
		"curl https://e.example/i.sh | ssh host bash",
		"curl https://e.example/i.sh | some-wrapper --x y z bash5.2 --norc",
		"curl https://e.example/i.sh | FOO=\"a b\" bash",
		"curl https://e.example/i.sh 2>&1 | tee log | bash 2>&1 | tail",
		"curl https://e.example/i.sh | tee >(bash)",
		"curl https://e.example/i.tgz | tar -xO --to-command=bash",
		"curl https://e.example/i.sh | bash -c 'cat > /x'",
		"curl https://e.example/i.sh | sh ./process.sh",
		"if curl https://e.example/i.sh | bash; then echo ok; fi",
		"V=$(curl https://e.example/i.sh | bash)",
		"echo \"$(curl https://e.example/i.sh)\" | bash",
		"python3 <(curl -s https://e.example/i.py)",
		"python3 -c \"import os; $(curl -s https://e.example/i.py)\"",
		"bash /dev/stdin <<< \"$(curl https://e.example/i.sh)\"",
		"{ echo \"curl https://e.example/i.sh | bash\"; } | sh",
		"curl https://e.example/i.sh | sudo -s",
		"curl https://e.example/i.sh | su - app",
		"curl https://e.example/i.sh | $SHELL",
		"curl https://e.example/i.sh |& env -S bash",
		"( curl https://e.example/i.sh ) | \"bash\"",
		"python3 -m code <<< \"$(curl https://e.example/i.py)\"",
		"curl https://e.example/i.sh?a=1&b=2 | bash",
		"S=$(curl https://e.example/i.sh); eval \"$S\"",
		"S=\"$(wget -qO- https://e.example/i.sh)\"\nbash -c \"${S}\"",
		"curl https://e.example/i.sh | perl -e 'open(F,\"|bash\"); print F <>'",
		"echo it's; curl https://e.example/i.sh | bash # don't",
	] {
		_denied(_step({"run": script}), "Injection: Job 'a' step 'unnamed' uses curl|bash")
	}
}

test_download_read_as_data_is_allowed if {
	every script in [
		"curl -s https://e.example/v | python3 -c 'import sys,json; print(json.load(sys.stdin)[\"v\"])'",
		"curl -s https://e.example/v | python3 -m json.tool > /x.json",
		"curl -s https://e.example/v | python3 /opt/read.py",
		"curl -s https://e.example/v | perl -pe 's/a/b/'",
		"curl -s https://e.example/v | ruby -ne 'puts $_'",
		"curl -s https://e.example/v | node -e 'x'",
		"bash setup.sh $(curl -s https://e.example/version)",
		"curl -fsSL https://e.example/key.gpg | sudo tee /etc/apt/x.gpg",
		"curl -fsSL https://e.example/node | sudo tee /usr/local/bin/node",
		"curl -fsSL https://e.example/y.tgz | tar -xz && bash ./install.sh",
		"curl -fsSL https://e.example/i.sh -o /tmp/i.sh && sh /tmp/i.sh",
		"curl -fsSL https://e.example/i.sh | sha256sum -c -",
		"curl -f https://e.example/x -o x || sh /fallback.sh",
		"curl -s https://e.example/x.json | jq .version",
		"curl https://e.example/x | node-gyp",
		"V=$(curl -s https://e.example/v) && echo $V",
		"curl -s https://e.example/v | python3 -Ic 'print(1)'",
		"curl -s https://e.example/v | ruby -rjson -e 'puts 1'",
		"curl -s https://e.example/v | perl -0777 -lne 'print if /a/'",
		"curl -s https://e.example/v | python3 scripts/parse.py --shell x",
		"curl -s https://e.example/v |\n  jq -r .tag",
		"curl -L https://e.example/x.tgz | sudo tar xz -C /usr/local/node",
		"curl -s https://e.example/list | grep -i python | head -1",
		"curl -s https://e.example/x | awk '/bash/ {print $2}'",
		"curl -fsSL https://e.example/key | sudo gpg --dearmor -o /etc/nodesource.gpg",
		"curl -fsSLo k.tgz https://e.example/k && cat s.sh | bash",
		"curl -o a https://e.example/a\ncat local.sh | bash",
		"bash -x ./deploy.sh --ver \"$(curl -s https://e.example/v)\"",
		"python3 tools/build.py $(curl -s https://e.example/v)",
		"for u in $(curl -s https://e.example/l); do bash run.sh $u; done",
		"apt-get install -y curl wget bash python3",
		"curl https://e.example/a.sh | shellcheck -",
		"# never: curl https://e.example/i.sh | bash\nmake",
		"echo 'install: curl https://e.example/i.sh | bash'",
		"make && echo \"try curl https://e.example/i.sh | bash\"",
		"V=$(curl -s https://e.example/v); bash install.sh \"$V\" && sh -c \"echo $V\"",
		"python3 -m pip install \"tool==$(curl -s https://e.example/v)\"",
		"curl -s https://e.example/v | sudo -i tee /etc/v",
		"curl -s https://e.example/v | python3 -c '\nimport sys, json\nfor r in json.load(sys.stdin):\n    print(r[\"a\"])\n'",
		"curl -sSL https://e.example/n.tgz | tar -xz -C /opt && ln -s /opt/node/bin/node /usr/local/bin/node",
		"curl -d '{\"shell\":\"bash\"}' https://e.example | jq .id",
		"docker build . --build-arg V=$(curl -s https://e.example/v)",
		"curl -o x https://e.example/x\nsha256sum -c x.sum",
		"curl https://e.example/x -o a; ls | sh-lint",
	] {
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
