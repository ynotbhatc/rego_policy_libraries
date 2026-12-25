# Provider change gate — `provider_change.main`

The OPA decision behind the `aac.tfprovider` `resource` module. Ansible drives a Terraform
provider directly over its plugin protocol; before anything is applied, the module sends the
provider's planned change here and applies it only when this package answers `allow: true`.

There is no Terraform CLI and no plan JSON in this path. The input is the module's own
planned-diff document, defined in aac-tfprovider `docs/CONTRACTS.md` §4.

| | |
|---|---|
| **File** | `enforcement/provider/provider_change.rego` |
| **Package** | `provider_change.main` |
| **Query** | `POST /v1/data/provider_change/main` with `{"input": <document>}` → `result.decision` |
| **OPA container** | opa-compliance (`class: enforcement`) |
| **AAC routing** | `opa_framework_map` key `provider_change: compliance`, loader key `provider_change` (compliance repository) |
| **Policy version** | `policy_version` in the decision, `1.3.0` |

## Input: the planned-diff document

One document per planned change to one resource. The `resource` module builds it from the
provider's `PlanResourceChange` answer; a policy author never writes one by hand except as a
test fixture. The fields this package reads are marked.

```json
{
  "kind": "provider_change",                        // read: must be exactly this
  "version": 1,                                     // read: must be 1
  "environment": "lab",
  "address": "aws_s3_bucket.evidence",              // read: named in every reason
  "resource_type": "aws_s3_bucket",                 // read: selects the rules that apply
  "provider": {"source": "registry.terraform.io/hashicorp/aws", "version": "6.70.0", "protocol": 6},
  "action": "update",                               // read: create | update | replace | delete | no-op
  "requires_replace": ["bucket"],
  "prior_state": {...},                             // read: tags of the resource as it exists (PC-004); required for delete and replace; null on create
  "planned_state": {...},                           // read: what the provider will apply; required for create, update and replace; null on delete
  "config": {...},                                  // read: every argument the author set; stands in for a planned value that unknown_paths lists
  "changes": [{"path": "acl", "before": "private", "after": "public-read", "unknown": false}],
  "unknown_paths": ["arn"],                         // read: a list of strings, required for create, update and replace ([] when everything is known)
  "sensitive_paths": ["secret"],                    // not read: a masked value is recognised by its marker
  "tainted": false,
  "options": {"force_replace": false, "prevent_destroy": false, "ignore_changes": [], "create_before_destroy": false},
  "context": {"job_id": "1234", "operator": "tim", "playbook": "provider_apply.yml", "task": "evidence bucket"}
}
```

The rules look at the **effective** resource: `planned_state` where the provider already knows
the value, `config` where the planned value is unknown until apply (`null`, and its path is in
`unknown_paths`). A governing attribute that `config` sets and `planned_state` neither shows nor
lists as unknown was lost, and is denied. Where both state a value and the values differ, the rules
judge both, so the open one decides. `prior_state` is read only to find out what the resource is
today (protected tags).

**Sensitive values.** The module replaces every value at `sensitive_paths` with the string
`"__SENSITIVE__"` in `prior_state`, `planned_state`, `config` and `changes`. This package never
compares a masked value with an expectation and never writes one into a reason. A masked tag
counts as *present* (the value exists, it is only not visible here). Where a decision rests on the
value, a masked one is a deny: a masked ACL, CIDR, direction, access or rule block (`cannot
evaluate: ingress.0.cidr_blocks is masked as sensitive`), and on a replace or delete a masked
`protected` tag or a masked tag map. Tests assert that no reason, for any fixture, contains the
marker.

**Unknown values.** `unknown_paths` lists the paths (`acl`, `ingress.0.cidr_blocks` or
`ingress[0].cidr_blocks`) whose planned value the provider cannot know until apply. A rule whose
governing attribute is listed there denies with `cannot evaluate: <attribute> unknown at plan time`.
Parts of a block that no rule reads do not count: the id of a source security group created in the
same run (`ingress.0.security_groups`), a computed `grantee.0.display_name`. Nor does the source of
an egress, outbound, deny or disabled rule. A `null` or absent attribute that is *not* listed is the
provider default and is judged as such (no `acl` is private, no `ingress` is no ingress).

A provider also lists an argument nobody set when it computes the value: `acl` of a new
`aws_s3_bucket`, `ingress` of a new `aws_security_group`, `security_rule` of a new
`azurerm_network_security_group`. `config` tells the two apart. It holds every argument the author
set, so an unknown attribute that is absent or `null` there, and of which `planned_state` shows
nothing either, was set by nobody and is judged as the provider default. The gate denies when
`config` is missing or empty, when `planned_state` shows part of the attribute, and when a
stand-alone rule has no source argument at all in `config`: then the document lost what the author
wrote. `self: false`, an empty list and blank text name no source. An ingress block inside a group
whose source lists are all in `planned_state` and empty is allowed: the AWS provider documents that it
admits nobody.

**Ignored changes.** An attribute in `options.ignore_changes` (or `all`) that `planned_state` shows as
`prior_state` does is not compared with `config`; the value that stays is judged.

**Spelling.** `config` is sent after the conversion to the provider's types. Text that Ansible would
convert to the value `planned_state` shows (`"yes"` for `true`, `"10.0.0.0/8"` for a list of one) is
read as that value; any other text where the rule needs a boolean or a list is denied.

## Output: the decision

```json
{
  "allow": false,
  "reasons": ["PC-001: aws_s3_bucket aws_s3_bucket.evidence grants public access through its ACL (acl=public-read)"],
  "policy_version": "1.3.0",
  "evaluated_rules": 3
}
```

| Field | Meaning |
|---|---|
| `allow` | `default false`; true only when the `deny` set is empty |
| `reasons` | every reason the `deny` rules contributed, sorted, each prefixed with its rule id |
| `policy_version` | the version of this policy that decided |
| `evaluated_rules` | how many catalog rules were in scope for this document's `resource_type` and `action` (PC-000 always is) |

`compliance_report` (`compliant`, `violations`, `violation_count`, `decision`, ...) is exposed as
well, so the library's `compliance_report` convention and the compliance repository's
framework-map validator read this package like any other. `decision` is the contract.

## Fail closed

- `allow` defaults to false. An undefined rule, an evaluation error or an OPA that does not hold
  this package cannot produce `true`; the `resource` module treats an undefined decision, a
  non-200, a timeout or an absent `allow` as a deny with reason `policy evaluation failed: <why>`.
- A document that is not a `provider_change` version 1 with a valid `action` and a non-empty
  `resource_type` is denied by PC-000 with one reason per missing or wrong field. Empty input
  gives four reasons and `allow: false`.
- A create, update or replace without a non-empty `planned_state`, and a delete or replace without
  a non-empty `prior_state`, is denied by PC-000. So is a create, update or replace whose
  `unknown_paths` is not a list of strings, and a `config` that is not an object.
- An ingress rule without any source (CIDR, security group, prefix list, `self: true`), a CIDR list
  that is text, AWS source text that is not a CIDR, a grant that does not say whom it admits, an
  `aws_s3_bucket_acl` with neither `acl` nor `access_control_policy`, and a firewall with neither
  `allow` nor `deny` are denied with `cannot evaluate`.
- A governing attribute of a type the rule does not read (`acl: ["public-read"]`), and a missing
  `direction`, `access` or `type` that the provider requires, is denied with `cannot evaluate`.
- A `direction`, `access` or rule `type` that the provider does not accept (Azure `Inbound`/`Outbound` and
  `Allow`/`Deny`, also in the `security_rule` blocks of a group; GCP `INGRESS`/`EGRESS`; `aws_security_group_rule`
  `ingress`/`egress`; any case) is denied with `cannot evaluate: <attribute> is not one of ...`, in `config` and in
  `planned_state`, whatever the source of the rule is (since 1.3.0).
- A flag whose safe value is `true` (the four S3 public-access-block protections) is denied when
  it is absent or unknown, not only when it is `false`.
- A rule whose governing attribute the author set and is unknown at plan time (its path is in
  `unknown_paths`, and `config` holds it or is missing) is denied with `PC-00n: <type> <address> cannot evaluate: <attribute> unknown at plan time`. The
  `governing_attributes` table in the package names them per rule and resource type: `acl` and
  `access_control_policy` for PC-001; `ingress`, the rule CIDR fields, `direction` / `access` /
  source prefixes, and the GCP `direction` / `disabled` / `allow` / source fields for PC-003.
  A `null` or absent attribute that is not listed as unknown, or that nobody set, is the provider
  default and is judged normally; a `google_compute_firewall` without `direction` is `INGRESS`.
- A rule that cannot see what it needs never turns a deny into an allow. A masked tag can
  satisfy a presence check (PC-005) but cannot satisfy a value check. On a replace or delete,
  PC-004 denies a masked `protected` tag, a tag map that is masked or is not a map, and a
  `taggable_resource_types` resource whose `prior_state` shows no tag argument at all (an untagged
  one shows `tags: null`).

## Rules

Each rule is its own `deny contains reason if` statement with a rule-scoped `# METADATA` block
naming it and the resource types it applies to. The `rule_catalog` object in the package is the
single list of rule ids, titles, resource types and actions, and is what `evaluated_rules` counts.

| Id | Resource types | Actions | Denies when |
|---|---|---|---|
| PC-000 | any | any | `kind` is not `provider_change`; `version` is not 1; `action` is not one of create, update, replace, delete, no-op; `resource_type` is missing or empty; `planned_state` is missing or empty on create, update, replace; `prior_state` is missing or empty on delete, replace; `unknown_paths` is not a list of strings on create, update, replace; `config` is not an object |
| PC-001 | `aws_s3_bucket`, `aws_s3_bucket_acl` | create, update, replace | `acl` is `public-read`, `public-read-write` or `authenticated-read`; or an `access_control_policy` (`aws_s3_bucket_acl`) or `grant` (`aws_s3_bucket`) names the AllUsers or AuthenticatedUsers group; or one of them is set and unknown at plan time, masked or of the wrong type |
| PC-002 | `aws_s3_bucket_public_access_block` | create, update, replace | any of `block_public_acls`, `block_public_policy`, `ignore_public_acls`, `restrict_public_buckets` is false, absent or unknown (one reason per flag) |
| PC-003 | `aws_security_group` and `aws_default_security_group` (inline `ingress`), `aws_security_group_rule` (`type: ingress`), `aws_vpc_security_group_ingress_rule` (`cidr_ipv4` / `cidr_ipv6`), `azurerm_network_security_rule` and the inline `security_rule` blocks of `azurerm_network_security_group` (`direction: Inbound`, `access: Allow`, source `*`, `Internet`, `0.0.0.0/0` or `::/0` in `source_address_prefix` or `source_address_prefixes`), `google_compute_firewall` (not EGRESS, not disabled, `allow` is non-empty, and `source_ranges` holds a world CIDR or none of `source_ranges`, `source_tags`, `source_service_accounts` is set, which GCP treats as `0.0.0.0/0`) | create, update, replace | ingress is open to `0.0.0.0/0` or `::/0` in any spelling (a prefix length of 0), or to a large part of it (`/1`, `/2`, `2000::/3`, `::ffff:0:0/96`); or the governing attribute (`ingress`, `security_rule`, the CIDR fields, direction / access / sources) is set and unknown at plan time, masked, of the wrong type, or required and missing |
| PC-004 | any | replace, delete | a tag argument of `prior_state` (`tags`, `tags_all`, `labels`, `effective_labels`, `resource_labels`, the `tag` blocks of an Auto Scaling group, Cloud SQL `settings.user_labels`, GKE `node_config.resource_labels`) carries `protected` = `"true"` (case-insensitive key and value, boolean `true` accepted), or carries a masked (`"__SENSITIVE__"`) `protected` value, or cannot be read |
| PC-005 | the `taggable_resource_types` set (AWS `tags` / `tags_all`, Azure `tags`, GCP `labels`) | create, update, replace | `owner` or `environment` is absent or empty across the tag arguments named in PC-004 of the effective resource (keys matched case-insensitively; one reason per missing tag) |
| PC-006 | `aws_iam_user_login_profile`, `aws_iam_user` | create | an `aws_iam_user_login_profile` is created, or an `aws_iam_user` is created with a non-empty `login_profile` in its config |

`taggable_resource_types` is data, not logic: extend the set in the package, or override it per
site with `with data.provider_change.main.taggable_resource_types as [...]`; the override may be
a set or an array (a JSON/YAML document is an array), both are normalised. The rule is defined in
the package, so a data document loaded *at that path* conflicts with it; override through `with`
(tests, `opa eval`) or edit the set. `required_tags`, `world_cidrs`, `public_acls`,
`azure_internet_sources` and `governing_attributes` are the same kind of table (since 1.1.0
`governing_attributes` maps each attribute to the type it is read as).

## How AAC routes to it

1. The compliance repository maps the key: `provider_change: compliance` in `opa_framework_map`
   (`ansible/vars/site_config.yml`), with a `provider_change` entry in the OPA loader and the
   framework catalog so the package is loaded into opa-compliance.
2. A playbook sets `framework: provider_change` and includes `ansible/tasks/resolve_opa_url.yml`,
   which sets `opa_server_url` to the compliance OPA service. No playbook holds a literal OPA URL.
3. The `resource` task passes `policy: {mode: enforce, url: "{{ opa_server_url }}"}`. The module
   POSTs the §4 document to `<url>/v1/data/provider_change/main` and reads `result.decision`.
   `mode: audit` records the decision and continues; `mode: off` skips the gate.
4. The decision is stored on the change-log row with the outcome (`applied`, `denied`, ...), so
   the evidence of *why* a change was allowed or stopped lives next to the change.

## Fixtures and tests

`tests/fixtures/<name>/input.json` holds one complete §4 document per case, at least one allow
and one deny per rule. The directory name ends in `_allow` or `_deny`: the decision the gate
must return. Each fixture can be sent to OPA as-is:

```bash
opa eval -d enforcement/provider -i enforcement/provider/tests/fixtures/s3_public_acl_deny/input.json \
  -f pretty 'data.provider_change.main.decision'
```

The tests load the fixtures as OPA data, so run them from the repository root or from the
`enforcement` or `enforcement/provider` tree (the fixture loader knows those three mount points):

```bash
opa check --strict enforcement
opa test enforcement/provider -v
opa test . --ignore .github --ignore converters --timeout 30s    # what CI runs
opa fmt --diff enforcement/provider
make wasm                                                       # CI builds enforcement/ to wasm, tests included
```

The fixture decisions are a partial object rule (`decisions[name]`), not a function: `opa build
-t wasm` cannot plan a function whose body carries `with input as`, and `make wasm` compiles the
test files along with the package.

`test_every_fixture_decides_as_named` evaluates every fixture against its suffix, so a new
fixture is tested the moment it exists; the per-rule tests pin the exact reason text.

## Adding a rule

1. Add a `rule_catalog` row: id, title, `resource_types` (a set or `"*"`), `actions`.
2. Write the `deny contains reason if` rule with its `# METADATA` block; guard it with
   `"PC-00n" in applicable_rules`; start the reason with the id; name `_type` and `_address`;
   read attributes through `_attr` / `_effective` (planned, then config) and never echo a value
   you have not checked with `_visible`. If the rule's decision rests on an attribute the
   provider may not know at plan time, add it with its type to `governing_attributes` (and the
   parts of a block to `_judged_parts`) so an unknown, masked or mistyped value fails closed.
3. Add an allow and a deny fixture and a test that pins the reason.
4. Bump `policy_version` when a decision can change for an input that already exists.
