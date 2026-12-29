# rego_policy_libraries — CLAUDE.md

## Purpose

This repository is the **shared Rego policy library** consumed by every AAC (Ansible Automated Compliance) deployment and by the AAC Customer Portal. Every Rego policy here gets loaded into one of three OPA containers and queried by Ansible playbooks (AAC repo) or directly by the portal API.

This is a **library**, not an application. It produces no binaries, runs no servers, and ships no playbooks. Its only deliverable is a tree of `.rego` files plus the unit tests that prove they evaluate correctly.

Consumers pull this repo as a git submodule at a pinned commit. Today there are two consumers in the AAC ecosystem:

- **`Ansible-Automated-Compliance/aac`** → submodule at `policies/`
- **`ynotbhatc/AAC_Customer_Portal`** → reads policies via the loader playbook

## Repository structure

```
benchmarks/                    Per-platform configuration baselines
├── cis/                       CIS Benchmarks (200+ files)
│   ├── rhel_9/ rhel_8/        RHEL by version, modules per section
│   │   rhel_10/               (os/linux/ holds only legacy/simple variants)
│   ├── ubuntu_20_04/          Ubuntu, one directory per version
│   │   ubuntu_22_04/ ubuntu_24_04/
│   ├── debian_11/ rocky_linux_8/ rocky_linux_9/ amazon_linux_2023/
│   ├── windows_server_2016/   Windows, one directory per version;
│   │   windows_server_2019_modular/  *_modular are the current ones
│   │   windows_server_2022/ windows_server_2022_modular/
│   │   windows_10_modular/ windows_11_modular/
│   ├── cloud/                 AWS / Azure / GCP foundations
│   ├── container/             Docker / Kubernetes
│   ├── saas/                  M365 (this is where the SaaS pattern lives)
│   ├── network/cisco/         Network device baselines
│   └── mobile/ios/            Mobile platforms
├── stig/                      DISA STIGs — one directory per platform (sunset ones: stig/SUNSET.md)
├── scuba/m365/                CISA SCuBA M365 baselines (109 policies, 7 products, ScubaGear v2.0.0)
├── nsa_cisa/kubernetes/       NSA/CISA K8s Hardening Guidance v1.2 (43 controls)
└── pss/kubernetes/            K8s Pod Security Standards (baseline + restricted)

frameworks/                    Regulatory + management frameworks
├── federal/                   NIST 800-53, NIST 800-171, NIST CSF, NIST RMF,
│                              FISMA, FedRAMP, CMMC, NIST AI RMF, NIST SSDF,
│                              Zero Trust, CJIS, IRS Pub 1075, PQC Readiness
├── financial/                 PCI-DSS, SOX, DORA, NY DFS, SEC Cyber,
│                              SWIFT CSP
├── management/                ISO 27001, SOC 2, HITRUST-style healthcare checks, TISAX, CSA CCM,
│                              corporate, technical_debt
├── privacy/                   GDPR, HIPAA, ISO 27701, CCPA, FERPA, COPPA
├── compliance/                NCSC CAF, NIS2
├── critical_infrastructure/   NERC-CIP, AMI/NIST IR 7628, IEC 62443,
│                              NIST 800-82, TSA Pipeline Security Directives
├── regulatory/                CFR Part 11
├── regional/                  ACSC Essential Eight, UK Cyber Essentials, BSI C5, UK MoD DCC (DEF STAN 05-138)
└── sovereignty/               Digital Sovereignty

governance/                    Cross-cutting governance
├── ai/                        AI governance controls
├── eu_ai_act/                 EU AI Act (amended by Reg. 2026/1744)
├── iso_42005/                 ISO/IEC 42005:2025 AI impact assessment
├── owasp_llm/                 OWASP LLM Top 10 (2026) + ATLAS crosswalk
├── finops/                    FinOps governance
├── geisa/                     Grid Edge Interoperability + Security
├── mcp/                       MCP tool-call governance
└── oidc/                      OIDC enforcement

enforcement/                   Policy-as-Code gatekeepers (Sentinel-style)
├── ansible/                   Block bad Ansible playbooks
├── terraform/                 Block bad Terraform plans
├── dockerfile/                Block bad Dockerfiles
├── kubernetes/                Block bad K8s manifests
├── aap/                       AAP job gating — Policy as Code decision set
│                              (maintenance windows, owner scope, labels,
│                              extra_vars, naming, source control)
└── git/                       Git change approval policy (used for repo
                               protection — see Approved-By convention)

golden/                        The golden benchmark: checks by 800-53 control and platform at the stricter of
                               the STIG and CIS values (golden/CONTRACT.md; run with -d golden:golden)

threat_detection/              Behavioral threat patterns
└── crypto_mining/             Crypto-miner indicators

converters/                    Rego → X (own section): packaging, interchange exports,
                               per-engine generators. One dir per target, each with status,
                               coverage and a round-trip test (converters/CONTRACT.md)
```

Headline count: the policy-file and control-level figures are on the README count line and in `docs/metrics.json`, and CI (`scripts/count_controls.py --check-readme`) fails when they differ from the tree. Count it, do not quote it: total minus test-named files (tests/ dirs, test_*, *_test.rego).
Count it, never quote it — `git ls-tree -r HEAD --name-only | grep '\.rego$' | grep -vcE '(^|/)(test_|.*_test\.rego$)'` — the number drifts with every merge. Control-level checks (one file holds one to a few hundred): `make count` (`scripts/count_controls.py`, which reads OPA's parser via `scripts/rego_ast.py` and restamps `docs/metrics.json`); CI fails if README or metrics.json disagree. 13,771 at 2.3.5 (13,758 at 2.3.3 (distinct (id,text) checks per module, validated against 47 modules' own declared totals; 11,693 at 2.3.2 folded same-article checks) (7,560 at 2.3.0 read one policy shape; 7,867 at 2.2.0 was a regex count). `make coverage` stamps `custom.coverage` into every module's METADATA; `make check-coverage` (CI) fails on stale stamps; report in docs/COVERAGE_SCAN.md.

## Skill: Rego v1 syntax (MANDATORY)

Every policy in this library **MUST** use Rego v1. The mandatory shape:

```rego
package <domain>.<section>

import rego.v1

default compliant := false

violation contains msg if {
    condition
    msg := "control_id: description — what's wrong"
}

compliant if { count(violation) == 0 }

compliance_report := {
    "section": "1.1",
    "name": "Initial Setup",
    "controls_evaluated": <int>,
    "violations": violation,
    "violation_count": count(violation),
    "compliant": compliant,
}
```

### Critical Rego v1 rules

1. `import rego.v1` at top of every file
2. Use `if` keyword on rule heads: `compliant if { ... }`
3. Use `contains` for partial sets: `violation contains msg if { ... }`
4. Use `in` for iteration: `some item in collection`
5. `default rule := false` is **required** — without it, a never-firing rule is `undefined`, and an `undefined` field in an object literal turns the entire object into `{}` at the endpoint
6. `array.concat()` takes **exactly 2 arrays** — for 3+ arrays, nest:

   ```rego
   # ✗ WRONG
   all := array.concat([v | some v in a], [v | some v in b], [v | some v in c])

   # ✓ CORRECT — nested
   ab := array.concat([v | some v in a], [v | some v in b])
   all := array.concat(ab, [v | some v in c])
   ```

7. Set → array: `[v | some v in <set>]` (sets and arrays aren't interchangeable)

## Skill: policy metadata (MANDATORY)

Every package carries a package-scoped OPA [`# METADATA`](https://www.openpolicyagent.org/docs/latest/annotations/)
block directly above `package`. It is how consumers classify a policy without
parsing directory names: `opa inspect -a -f json .` returns every block as data,
and `scripts/check_metadata.py` (`make metadata`) fails the build when one is
missing or uses a value outside the controlled vocabulary.

```rego
# METADATA
# title: "CIS RHEL 9 Benchmark v2.0.0 - Section 1.6: SELinux"
# custom:
#   class: security
#   framework: cis_rhel_9
#   source: cis
#   domains: [linux, rhel]
package cis_rhel9.selinux
```

| key | rule |
|---|---|
| `title` | One line, quoted. What the module covers, usually the standard + section. |
| `custom.class` | **Closed set**: `security`, `compliance`, `ot`, `governance`, `enforcement`, `threat-detection`. Decides the OPA container (see `container_for_class` in the vocabulary). |
| `custom.framework` | Slug `[a-z0-9_]+` naming the standard the module implements (`cis_rhel_9`, `stig_rhel_9`, `nist_sp_800_53`, `nerc_cip`, `enforcement_aap`). Same for every module of one standard. |
| `custom.source` | Issuing authority, from the vocabulary (`cis`, `disa`, `cisa`, `nist`, `iso`, `eu`, `aac` for internal policy, ...). |
| `custom.domains` | One or more platform / sector tags from the vocabulary (`linux`, `rhel`, `kubernetes`, `cloud`, `saas`, `ot`, `energy`, `privacy`, `ai`, ...). |

Rules:

1. The vocabulary is `scripts/metadata_vocabulary.json`. Need a new `source` or
   `domain`? Add it there in the same PR, with the policy that uses it. `class` does
   not grow without a new OPA container to back it.
2. **OPA allows one package-scoped block per package.** When a package spans several
   files (`enforcement/aap/*.rego` all declare `aac.aap.policy`), exactly one file
   owns the block and the others carry a one-line pointer comment to it.
   `scripts/backfill_metadata.py` picks the owner deterministically.
3. If the line above `package` is already a comment, leave a blank line before
   `# METADATA`, or OPA parses the old header as part of the annotation.
4. Framework-to-control mapping (STIG id to 800-53, etc.) is **not** a tag. That lives
   in `crosswalk/`.
5. New directory? Add its row to the table in `scripts/backfill_metadata.py`, run it
   with `--only <dir>`, review the titles, commit.

## Skill: testing locally

```bash
# Test a single policy + its tests
opa test benchmarks/cis/rhel_9/pam_validation.rego \
         benchmarks/cis/rhel_9/tests/test_pam.rego -v

# Test an entire framework
opa test benchmarks/cis/rhel_9/ -v --coverage

# Full repo (ignore the .github/ directory that lives inside the
# benchmarks tree — opa tries to parse the YAML otherwise)
opa test . --ignore .github -v
```

Tests live next to the policies they exercise (e.g., `benchmarks/cis/saas/m365/tests/test_identity_validation.rego`).

## Skill: file + package naming

- File: `<section>_validation.rego` (e.g., `pam_validation.rego`)
- Package: `<framework>.<section>` (e.g., `cis_rhel9.pam`)
- Test file: `tests/test_<section>_validation.rego`
- Test package: `<framework>.<section>_test`

## Skill: writing a violation message

Every violation message includes:
- The control identifier (`CIS 1.1.1`, `NIST SC-28`, etc.)
- A short description
- The specific failure detail when possible

```rego
violation contains msg if {
    not input.filesystem.tmp_nodev
    msg := "CIS 1.1.6: /tmp must be mounted with nodev — currently mounted without it"
}
```

Don't write generic "compliance check failed" — auditors read these messages, not the source.

## Skill: input contract

Every policy file documents its input shape at the top in a header comment. Inputs come from one of:

- **Ansible fact-gathering modules** (AAC repo) for host-level benchmarks (CIS RHEL, STIG, etc.)
- **The aac.m365 collection** (AAC repo, Microsoft Graph) for the SaaS benchmarks
- **AAP REST API extracts** for ansible/terraform enforcement
- **The portal's policy_ingestion pipeline** for tenant-uploaded policies

The policy doesn't care where the facts came from — only that the shape matches. Don't reach into a policy and rewrite to match a new fact source; add a transformation step in the Ansible side or document a coverage gap.

## Skill: master orchestrators

Each multi-section framework has a master file that aggregates per-section reports:

- `benchmarks/cis/rhel_9/cis_rhel9_complete.rego` — RHEL 9
- `frameworks/critical_infrastructure/nerc_cip/nerc_cip_main.rego` — NERC-CIP
- `frameworks/management/iso27001/iso27001_policy.rego` — ISO 27001 ISMS
- `frameworks/financial/sox/sox_main.rego` — SOX ITGC

When you add new sections, also wire them into the master orchestrator's `violations` aggregation (remember the 2-arg `array.concat` rule).

## Conventions

- **Naming**: `cis_<distro>_<version>` for CIS OS benchmarks; `<framework>_main` for orchestrators
- **Versions**: pin the benchmark version (e.g., "CIS RHEL 9 v2.0.0") in a comment at the top of the orchestrator; bump explicitly when migrating
- **Violations as messages, not severity**: violations are currently a list of strings. There's no per-violation severity field. If a control is critical, say so in the message ("CRITICAL: ...")
- **No execution**: Rego files do not produce side effects. If you find yourself wanting `http.send` or similar, that logic belongs in the Ansible playbook calling OPA, not in policy

## CI

`.github/workflows/opa-test.yml` runs `opa check` per tree, `opa test . --ignore .github`, a
test-count tripwire and the CIS-id checks on every PR. `make check` runs the same set locally
plus `make metadata` (`scripts/check_metadata.py`); wiring that script into the workflow is a
protected-path change and needs the `Approved-By` trailer. PRs are merged when CI is green.

The AAC repo has its own CI that validates the submodule pointer; bumping the submodule there pulls in this library at the SHA you committed.

## Conventions for new contributions

1. Every new package carries the `# METADATA` block (see *Skill: policy metadata*); `make metadata` must pass
2. New benchmark version: add as a new directory (`benchmarks/cis/rhel_10/`); do NOT mutate the previous version
3. New framework: pick a parent under `frameworks/` (federal / financial / management / privacy / compliance / sovereignty / critical_infrastructure / regulatory) and ship a `<framework>_main.rego` master
4. Always update the consumer side: bumping a policy doesn't help anyone until the AAC repo's submodule pointer advances and the loader playbook references it

## Cross-cutting conventions (apply across all AAC repos)

- **podman not docker** — every container example here uses `podman`. If a vendor README says `docker run`, translate to `podman run`. No exceptions.
- **RHEL not Ubuntu/Debian** — when a test fixture or example needs a host OS, default to RHEL 9 unless the policy specifically targets another distro.
- **No lab IPs in policies or tests** — the private addresses of a maintainer's lab must never appear in:
  - Rego sample inputs (`sample_*_facts.json`)
  - Test fixtures
  - README examples
  Use `<host>`, `192.0.2.x` (RFC 5737 documentation block), or `localhost` instead. The lab, demo (RHPDS), and customer environments are strictly separated; bleed-over of any one's specifics into another is a bug.

## Generated document handling

If you produce a customer-facing or auditor-facing document from this repo (compliance report, policy attestation, etc.):

1. Write the canonical version to the repo location it belongs in
2. Save a copy to `~/Downloads/<name>.md` AND a second timestamped copy to `~/Downloads/<name>-<YYYY-MM-DD>.md` so the operator has both the current version and a dated snapshot
3. **ALWAYS also save a DOCX with the version number in the filename** — required for every generated document, not only customer-facing ones: `~/Downloads/<name>-v<X.Y>.docx` and `~/Downloads/<name>-v<X.Y>-<YYYY-MM-DD>.docx`. Generate with pandoc: `pandoc <name>.md -o <name>-v<X.Y>.docx`.

## Documentation pointers

- **OPA Rego language reference**: https://www.openpolicyagent.org/docs/latest/policy-language/
- **OPA testing docs**: https://www.openpolicyagent.org/docs/latest/policy-testing/
- **Rego v1 migration guide**: https://www.openpolicyagent.org/docs/latest/opa-1/
- **Consumer (AAC repo)**: https://github.com/Ansible-Automated-Compliance/aac
- **Consumer (portal repo)**: https://github.com/ynotbhatc/AAC_Customer_Portal
