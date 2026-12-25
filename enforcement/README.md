# AAC Enforcement Policies

Policy-as-Code gates for Ansible playbooks, Terraform plans, Dockerfiles, Kubernetes manifests and admission
requests, CI/CD workflows, AAP job launches, provider changes and software supply chain evidence.

A gate answers allow or deny with the findings. It denies what it cannot read: an empty document, a wrong type or a
missing part is a finding, never a pass. Each module's header lists its input in full.

| Gate | File | Package | Ask for |
|---|---|---|---|
| Ansible playbook | `ansible/sentinel_ansible.rego` | `sentinel.ansible` | `sentinel/ansible/result` |
| Terraform plan, short rule set | `terraform/sentinel_terraform.rego` | `sentinel.terraform` | `sentinel/terraform/result` |
| Terraform plan, full rule set | `terraform/terraform_plan_validation.rego` | `enforcement.terraform.plan` | `enforcement/terraform/plan/compliance_report` |
| Dockerfile | `dockerfile/sentinel_dockerfile.rego` | `sentinel.dockerfile` | `sentinel/dockerfile/result` |
| Kubernetes manifest | `kubernetes/sentinel_kubernetes.rego` | `sentinel.kubernetes` | `sentinel/kubernetes/result` |
| Kubernetes admission | `kubernetes/kubernetes_admission.rego` | `kubernetes.admission` | `kubernetes/admission/compliance_report` |
| CI/CD workflow | `cicd/cicd_pipeline.rego` | `cicd.pipeline` | `cicd/pipeline/compliance_report` |
| Provider change | `provider/provider_change.rego` | `provider_change.main` | `provider_change/main/decision` ([README](provider/README.md)) |
| AAP job launch | `aap/` | `aac.aap.policy` | one path per control ([README](aap/README.md)) |
| SLSA and SBOM | `supply_chain/slsa_governance.rego` | `supply_chain.slsa_governance` | `supply_chain/slsa_governance/compliance_report` |

The commands below run from the repository root against a local OPA that holds these policies. In an AAC deployment
they are in the opa-compliance container, on the same port:

```bash
opa run --server --addr localhost:8182 --ignore tests enforcement
```

`sentinel.ansible`, `sentinel.terraform` and `enforcement.terraform.plan` answer with `allow`; `sentinel.dockerfile`
and `sentinel.kubernetes` answer with `compliant`.

---

## Sentinel — Ansible Enforcement

Evaluates an Ansible playbook, converted to JSON.

### What it checks

| Rule ID | Check |
|---------|-------|
| `SENTINEL-ANS-000` | The document is a readable playbook: a list of plays with hosts and well-formed vars, task lists and tags (`import_playbook` entries need no hosts) |
| `SENTINEL-ANS-001` | Every play has a non-empty `name` (`import_playbook` entries need none) |
| `SENTINEL-ANS-002` | A production play does not target every host: `all`, `*`, `groups['all']`, or a variable that defaults to them. An index or a filter that takes some of them (`groups['all'] \| first`) is not every host |
| `SENTINEL-ANS-003` | No hardcoded secret in the `vars` of a play, block or task (password, token, secret, key patterns) |
| `SENTINEL-ANS-004` | Every task has tags, its own or those of its block or play (handlers need none) |

Tasks are read from `tasks`, `pre_tasks`, `post_tasks` and `handlers`, and inside `block`, `rescue` and `always`.

### Input format

```json
{
  "input": {
    "sentinel_environment": "production",
    "plays": [
      {
        "name": "Configure web servers",
        "hosts": "web_servers",
        "vars": {},
        "tasks": [
          {
            "name": "Install nginx",
            "tags": ["web", "nginx"],
            "ansible.builtin.package": {"name": "nginx", "state": "present"}
          }
        ]
      }
    ]
  }
}
```

`sentinel_environment` is one of `development`, `dev`, `test`, `testing`, `qa`, `uat`, `staging`, `stage`, `sandbox` or
`lab`, in any case. Any other value, or none, is judged as production. (It is not called `environment`, which is a keyword in
Ansible.)

### Example query

```bash
# Convert the playbook to JSON (needs PyYAML), then evaluate
python3 -c "import yaml,json; print(json.dumps({'input': {'sentinel_environment': 'production', 'plays': yaml.safe_load(open('site.yml'))}}))" \
  | curl -s -X POST http://localhost:8182/v1/data/sentinel/ansible/result \
         -H 'Content-Type: application/json' -d @- | jq '.result'
```

`yaml.safe_load` does not know the `!vault` tag; a playbook with values encrypted in place needs a loader that does.

### Example response

```json
{
  "allow": false,
  "policy": "Sentinel — Ansible Playbook",
  "violation_count": 1,
  "violations": [
    "SENTINEL-ANS-003: Play 'Deploy app' has potential hardcoded secret in var 'db_password' — use Ansible Vault"
  ]
}
```

### AAP EDA integration

The `sentinel_github_webhook.yml` rulebook of the AAC product repository listens on port **5003** for GitHub push
events and starts the job template that sends a pushed playbook to this gate.

```
GitHub push → EDA :5003 → AAP job template → OPA :8182 → ALLOW / DENY
```

---

## Terraform Enforcement

Two gates read the same document, the plan JSON of `terraform show -json`, before `apply`. `sentinel.terraform` is a
short rule set with plain messages. `enforcement.terraform.plan` covers more and returns findings with an id, a
severity and the resource.

| Check | `sentinel.terraform` | `enforcement.terraform.plan` |
|---|---|---|
| The plan is readable and did not fail | `SENTINEL-TF-000` | `AAC-TF-000` |
| Required tags `Environment`, `Owner`, `CostCenter` (exact case), on resource types that have tags | `SENTINEL-TF-001` | `AAC-TF-010` |
| No ingress from the whole internet, IPv4 or IPv6, to ports 22, 3389, 5432, 3306, 1433, 6379, 27017 | `SENTINEL-TF-002` | `AAC-TF-006` |
| Approved regions only | `SENTINEL-TF-003` | `AAC-TF-011` |
| No public S3 bucket ACL or grant | `SENTINEL-TF-004` | `AAC-TF-002` |
| S3, EBS and RDS storage is encrypted | — | `AAC-TF-001`, `003`, `004` |
| RDS is not publicly accessible | — | `AAC-TF-005` |
| EC2 requires IMDSv2 and asks for no public IP | — | `AAC-TF-007`, `008` |
| No IAM policy that allows every action on every resource | — | `AAC-TF-009` |
| The attributes these rules read are known at plan time | `SENTINEL-TF-005` | `AAC-TF-012` |

Neither gate reads an environment name, and neither restricts which resource types may be used.

**Which providers are judged.** The tag rule reads three providers by their own conventions, and any other resource that
has a `tags` argument as AWS. The other rules read AWS resources only: the region or location, the firewall rules and the
storage of a Google or Azure resource are not judged by these two gates.

| | AWS (`aws_`) | Azure (`azurerm_`) | Google (`google_`) |
|---|---|---|---|
| Required tags | `tags`, `tags_all`, `tag` blocks; exact case | `tags`; any case | `labels`, `effective_labels`, `terraform_labels`, `resource_labels`, `settings.user_labels`, `node_config.resource_labels`; without case, `_` and `-` (`CostCenter` is `costcenter`, `cost_center` or `cost-center`). Network `tags` are not tags |
| Region | `region`, or the region of the provider configuration; types the provider documents as global have none | not judged (`location`) | not judged |
| Ingress, S3, EBS, RDS, EC2, IAM rules | judged | not judged | not judged |

The provider change gate judges ingress of all three; see its [README](provider/README.md).

**Values Terraform does not know yet.** A plan leaves them out of `after` and marks them in `after_unknown`. When a rule
needs one, the gate denies and names the attribute. An argument that nobody set is marked the same way when the provider
computes it (the `acl` of a new bucket, the `ingress` of a new security group). The plan's `configuration` shows that
nobody set it, so send the whole plan document; without `configuration` the gate denies. A `configuration` that is
sent must have the shape Terraform writes (a `root_module` object; in each module a list of `resources` with an address,
and `module_calls` with a `module` object each) and hold every resource the plan creates or updates; otherwise the plan
is unreadable (AAC-TF-000, SENTINEL-TF-000).

**Values the document lost.** An argument that nobody set is judged by the provider's documented default: a new bucket is
private, a group without `ingress` has no inline rule, a volume without `encrypted` is not encrypted. An argument without
a default that is missing makes the plan unreadable: the source, protocol or ports of an ingress rule, or both `acl` and
`access_control_policy` of an `aws_s3_bucket_acl`. So does an argument that `configuration` sets and the plan does not
show, except on an update that leaves the value as it is (`lifecycle { ignore_changes }`); the value that stays is judged.
An ingress block whose source lists are all there and empty admits nobody and is allowed. A plan without `resource_changes` is accepted only as Terraform writes it when nothing changes: with
`format_version`, `terraform_version` and a `planned_values.root_module` without resources.

**Regions.** A resource without a `region` is judged by the region of its provider configuration, when the plan shows it as
a constant or a root variable. A region taken from the environment (`AWS_REGION`) is not in the plan and has no finding.

An IAM policy that interpolates the ARN of a resource created in the same plan is unknown as a whole. Written as
`jsonencode({...})` it is denied until the ARN is known. Written as a `data.aws_iam_policy_document` its statements are
in the plan, and the gate judges those:

```hcl
data "aws_iam_policy_document" "read" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.logs.arn}/*"]
  }
}

resource "aws_iam_policy" "read" {
  policy = data.aws_iam_policy_document.read.json
}
```

The plan shows which document a policy refers to, not the expression around it. A policy that changes the document on the
way is therefore judged by the unchanged statements: `replace(data.aws_iam_policy_document.read.json, ...)`, or
`jsonencode(...)` around `jsondecode(data.aws_iam_policy_document.read.json)`. The report of `enforcement.terraform.plan`
lists every policy judged by a document under `advisory_notes`, so that a person can look at the configuration. The notes
are no findings and do not change the decision.

### Example query

The plan document is the input itself:

```bash
terraform plan -out=tfplan.bin
terraform show -json tfplan.bin \
  | jq '{input: .}' \
  | curl -s -X POST http://localhost:8182/v1/data/sentinel/terraform/result \
         -H 'Content-Type: application/json' -d @- | jq '.result'
```

For the full rule set, send the same body to `/v1/data/enforcement/terraform/plan/compliance_report`.

A plan holds sensitive values in clear text. Send it only to an OPA you trust, and do not log the request.

---

## Sentinel — Dockerfile Enforcement

Evaluates the instructions of a Dockerfile, in file order: approved and pinned base images, a non-root user, a health
check, no secrets in `ENV`, `ARG` or `RUN`, no remote `ADD` without a checksum, pinned packages, no setuid modes, no
privileged ports and no download piped to a shell. Keywords are read in any case, `FROM` with its flags and stage
names, and `USER` and `HEALTHCHECK` from the stages the image is made of.

```bash
curl -s -X POST http://localhost:8182/v1/data/sentinel/dockerfile/result \
     -H 'Content-Type: application/json' -d '{
  "input": {
    "approved_base_images": ["registry.access.redhat.com/ubi9/ubi-minimal"],
    "instructions": [
      {"cmd": "FROM", "value": "registry.access.redhat.com/ubi9/ubi-minimal:9.5"},
      {"cmd": "COPY", "value": "app /opt/app"},
      {"cmd": "USER", "value": "1001"},
      {"cmd": "HEALTHCHECK", "value": "CMD /opt/app --health"}
    ]
  }
}' | jq '.result'
```

---

## Kubernetes Enforcement

`sentinel.kubernetes` evaluates a manifest before it is merged or applied. `kubernetes.admission` evaluates an
AdmissionReview; it is also packaged for Gatekeeper and Kubewarden in `converters/packaging/`. Both judge every
built-in kind that carries a pod spec (Pod, Deployment, StatefulSet, DaemonSet, ReplicaSet, ReplicationController, Job,
CronJob, PodTemplate), and its init and ephemeral containers.

```bash
# One manifest per request (needs PyYAML). existing_policies lists the NetworkPolicies of the cluster's namespaces.
python3 -c "import yaml,json; m = yaml.safe_load(open('deployment.yml')); print(json.dumps({'input': {'kind': m['kind'], 'manifest': m, 'existing_policies': [{'namespace': 'shop', 'name': 'default-deny'}]}}))" \
  | curl -s -X POST http://localhost:8182/v1/data/sentinel/kubernetes/result \
         -H 'Content-Type: application/json' -d @- | jq '.result'
```

---

## Running Sentinel in CI/CD

Add this step to a pipeline to stop it when a playbook is denied. It also stops when OPA does not answer:

```bash
#!/bin/bash
# sentinel_check.sh <playbook.yml> — fail the build unless OPA returns allow=true
set -euo pipefail
OPA_URL="${OPA_URL:-http://localhost:8182}"

RESULT=$(python3 -c 'import sys,yaml,json; print(json.dumps({"input": {"sentinel_environment": sys.argv[2], "plays": yaml.safe_load(open(sys.argv[1]))}}))' \
    "$1" "${ENV:-production}" \
  | curl -sf -X POST "$OPA_URL/v1/data/sentinel/ansible/result" -H 'Content-Type: application/json' -d @-)

if [ "$(echo "$RESULT" | jq -r '.result.allow')" != "true" ]; then
  echo "Sentinel DENY — policy violations detected:"
  echo "$RESULT" | jq .
  exit 1
fi
echo "Sentinel ALLOW"
```

---

## Provider change gate — aac.tfprovider resource changes

**File:** `provider/provider_change.rego`  
**Package:** `provider_change.main`  
**OPA container:** `:8182` (opa-compliance), `opa_framework_map` key `provider_change`

Evaluates one planned change to one resource, as the Terraform provider planned it through the
`aac.tfprovider` `resource` module (no Terraform CLI, no plan JSON: the input is the module's
planned-diff document). Denies public S3 ACLs, S3 public-access-block protections turned off,
ingress from the whole internet (AWS, Azure, GCP), replace or delete of a `protected = "true"`
resource or of one whose prior state is missing, missing `owner` / `environment` tags, and IAM user console access; fails closed on a
malformed document. Input, decision shape, rules and fixtures: [`provider/README.md`](provider/README.md).

---

## Related AAP Job Templates

These live in the AAC product repository.

| Template | Purpose |
|----------|---------|
| `AAC_Comply_AnsibleDeny` | Validate playbook → expected DENY result (non-compliant demo) |
| `AAC_Comply_AnsibleAllow` | Validate playbook → expected ALLOW result (compliant demo) |
| `AAC_Comply_TerraformDeny` | Validate Terraform plan → DENY |
| `AAC_Comply_TerraformAllow` | Validate Terraform plan → ALLOW |
| `AAC_Comply_RuntimeBlock` | OPA intercepts live execution at runtime |
| `AAC_Comply_SeedEDA` | Seed EDA Sentinel GitHub webhook activation on port 5003 |
