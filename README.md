# Rego Policy Libraries

Ready-to-run compliance checks for [Open Policy Agent](https://www.openpolicyagent.org/), written in Rego. Give a framework your system facts and it tells you which controls pass, which fail, and why. No agent, no orchestrator, no vendor runtime: clone it or pull the bundle, load it into OPA, query it.

It covers the benchmarks and regulations most teams are asked about: CIS Benchmarks and DISA STIGs for Linux, Windows, cloud, containers, databases and network gear; NIST, ISO 27001, SOC 2, PCI DSS, HIPAA, GDPR, NERC CIP, IEC 62443, FedRAMP, CMMC, the EU AI Act, and regional rules from the UK, EU, India, Japan, Singapore, Malaysia, Hong Kong and Australia. The full list is in [docs/FRAMEWORKS.md](docs/FRAMEWORKS.md).

**1,269 Rego policies** (3,811 including tests) holding **35,155 control-level checks** across 240 framework catalogs. CI recounts these numbers on every merge and fails if this line drifts. The check count is a per-file measure, not a count of distinct requirements in the standards: [what it is and is not](docs/COMPARISON.md#what-the-count-is-and-is-not). How that compares with other open libraries: [docs/COMPARISON.md](docs/COMPARISON.md), and why the framework counts on this page and the site differ: [what each count means](docs/GLOSSARY_COUNTS.md). Most frameworks have not yet been run against real systems. [COVERAGE.md](COVERAGE.md) gives each one a label (validated, partial or experimental) and lists the policy files that still have no unit tests; treat the results of an experimental framework as unverified.

[![control-level checks](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fynotbhatc%2Frego_policy_libraries%2Fmain%2Fdocs%2Fmetrics.json)](docs/COMPARISON.md)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![Rego](https://img.shields.io/badge/Rego-v1-green)](https://www.openpolicyagent.org/docs/latest/policy-language/)

## Find a policy

Looking for one standard or one version? **[Open the search page](https://ynotbhatc.github.io/rego_policy_libraries/find.html)**, or search from a terminal and take only that set.

```bash
python3 scripts/policy_lookup.py find rhel 9              # standard, platform, publisher or key; every word must match
python3 scripts/policy_lookup.py find stig --version V2R10
python3 scripts/policy_lookup.py get stig_rhel_9 --out ./policies    # only the files that key needs
python3 scripts/policy_lookup.py gaps                     # what is missing or unfinished
```

- **Search in a browser:** the [search page](https://ynotbhatc.github.io/rego_policy_libraries/find.html) finds a policy set by standard, version, platform or publisher as you type, and gives the command that downloads only that set. A search can be linked, for example [`find.html?q=rhel+9`](https://ynotbhatc.github.io/rego_policy_libraries/find.html?q=rhel+9). The same index as a plain page: [docs/LOOKUP.md](docs/LOOKUP.md).
- **Download one set without cloning:** save [`scripts/policy_lookup.py`](scripts/policy_lookup.py) (one file, Python 3.9 or later) and run `python3 policy_lookup.py get <key> --ref main --out ./policies`. Each set carries the modules and data it reads from elsewhere in the library, and CI proves it compiles on its own.
- **Not there, or not finished?** [Gaps that can be filled](docs/LOOKUP.md#gaps-that-can-be-filled) lists what is open, and a [framework request](https://github.com/ynotbhatc/rego_policy_libraries/issues/new?template=framework_request.yml) asks for a standard that is missing.

## Try it in two minutes

```bash
git clone https://github.com/ynotbhatc/rego_policy_libraries.git
cd rego_policy_libraries

# Evaluate one sample RHEL 9 server against the CIS RHEL 9 benchmark
opa eval -d benchmarks/cis/rhel_9 -i examples/rhel9/facts.json -f pretty 'data.cis_rhel9.main.compliance_report'
```

The sample is a fictional web server, `web01.example.com`, that is mostly hardened and has the gaps a real host tends to have. The report says so (trimmed):

```
"compliance_percentage": 92.898,
"compliant": false,
"failed_controls": 25,
"passed_controls": 327,
"profile": "level2_server",
"total_controls": 352,
"violations": [
  "1.4.1: not met — bootloader password must be set",
  "2.1.12: not met — rpcbind services must not be running",
  "5.1.21: not met — sshd PermitRootLogin must be turned off",
  "5.3.3.2.2: not met — password length must be explicitly configured",
  "6.2.3.21: not met — an audit rule must record successful file system mounts",
  "6.3.2: not met — filesystem integrity must be regularly checked",
  "7.1.11: not met — world writable files and directories must be secured",
  ...
]
```

Every violation starts with the control id, so the list is the to-do list. What is in the sample and how to change it: [examples/rhel9/](examples/rhel9/). Point `-i` at your own facts file to assess your own host.

Now run it with no facts at all:

```bash
opa eval -d benchmarks/cis/rhel_9 -f pretty 'data.cis_rhel9.main.compliance_report'
```

```
"compliant": false,
"failed_controls": 352,
"profile": "unrecognised",
"total_controls": 352,
"violations": [
  "1.1.1.1: evidence missing — disabled_filesystem_modules.modules[cramfs] not collected",
  ...
  "FAIL-CLOSED: no facts supplied for cis_rhel9 — the assessment could not be evaluated. This is NOT a passing result; check that fact collection ran and produced input."
]
```

That is the one rule every framework here follows: no facts means non-compliant with a reason, never a silent pass. (There is no default profile. With no `profile` in the input every recommendation is in scope, all 352, and the report says `"profile": "unrecognised"`. Send `"profile": "level1_server"` to get the 263 Level 1 server recommendations; the sample sends `level2_server`.)

Prefer a running server? Pull the pre-built bundle instead of cloning:

```bash
oras pull ghcr.io/ynotbhatc/rego_policy_libraries:latest
podman run -d --name opa -p 8181:8181 -v "$(pwd)/bundle.tar.gz:/bundle.tar.gz:ro" \
  openpolicyagent/opa:1.10.0 run --server --addr :8181 --bundle /bundle.tar.gz
# the data API wants the facts wrapped as {"input": ...}; the sample file is in this repository
curl -s -X POST http://localhost:8181/v1/data/cis_rhel9/main/compliance_report \
  -H 'Content-Type: application/json' -d "{\"input\": $(cat examples/rhel9/facts.json)}"
```

Wiring it into a CI job, Conftest, Gatekeeper or Kubewarden: [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md).

## How it works

- **One entrypoint per framework.** For nearly every framework it is `data.<key>.main.compliance_report`, where `<key>` is the framework's name (`cis_rhel9`, `stig_rhel9`, `nist_800_53`, `pci_dss`, `as9100d` …). You do not need to know how a framework is organised inside. [docs/LOOKUP.md](docs/LOOKUP.md) gives the exact entrypoint of each one, including the few that differ.
- **One report shape.** `compliant`, counts of passed and failed controls, a percentage, and a `violations` list that names each control. Sections are reported separately when a framework has them.
- **Facts in, decisions out.** Policies read only their input. They perform no I/O, call no services and need no data documents, so they run the same in OPA, Enterprise OPA, Conftest, Gatekeeper, Kubewarden and Trivy.
- **Fails closed.** Missing facts fail. A control whose evidence is absent fails with an "evidence missing" violation rather than passing by default. The gate catches empty input; sparse or wrongly shaped input still evaluates, so send what the module header asks for.
- **A schema for the input.** Each framework key has a generated JSON Schema for the facts it reads, under [`schemas/input/`](schemas/input/), and `python3 scripts/validate_input.py <framework key> facts.json` checks a document before evaluation: required evidence that is missing, wrong types, and misnamed keys (`sshd.permit_root_login` where the rule reads `ssh_config.PermitRootLogin`). Schemas are derived from the rule tables, the collector manifests or the policy sources, and each one says which; [docs/INPUT_SCHEMAS.md](docs/INPUT_SCHEMAS.md) explains how far to trust each level.
- **Loadable in any slice.** Load one benchmark, one directory or the whole tree. Nothing references another instance.

A typical report:

```json
{
  "compliant": false,
  "total_controls": 352,
  "passed_controls": 301,
  "failed_controls": 51,
  "compliance_percentage": 86,
  "violations": [
    "1.1.1.1: evidence missing — disabled_filesystem_modules.modules[cramfs] not collected",
    "5.1.7: X11Forwarding is yes; expected no"
  ],
  "section_results": { "1": {"compliant": false, "...": "..."}, "...": "..." }
}
```

## The compliance spine

A technical check is run once and its result is reported against every standard that asks for the same control. The join is a shared set of NIST SP 800-53 controls, the **spine**, built from DISA's own identifiers and each publisher's own mapping. The library adds no judgement of its own to it: where no machine-readable file exists (eight CMMC practices, from a NIST table), the rows are copied from the publisher's document and the document is pinned.

- **6,803 STIG rules on 60 platforms reach 76 base controls** in 11 families. The set grows slowly: 23 platforms of operating systems, databases and containers reached 65 controls, and 37 more STIGs for network devices, DNS, directories, browsers and application servers added eleven.
- **The same controls recur across very different technology:** CM-6 is checked on 53 of the 60 platforms and CM-7 on 51, and 36 controls are checked on at least 20.
- **Frameworks on the spine:** NIST SP 800-53 baselines, FedRAMP Rev 5, GovRAMP, TX-RAMP, NIST SP 800-171 Rev 3, NIST CSF 2.0, ISO/IEC 27001:2022, IRS Publication 1075, CMS MARS-E 2.0 and CMMC Level 2, through the maps their publishers issue. CMMC and MARS-E each chain two published documents; [docs/SPINE.md](docs/SPINE.md) says how.
- **One rule in every module that reads it:** a failed benchmark check fails the framework control, whatever is declared; a passed check is recorded and never turns a control into a pass.
- **It is not full coverage.** The spine addresses 60 of the 177 base controls in the NIST Moderate baseline. The rest need evidence a configuration check cannot give.

```
RHEL-09-411075 (account lockout)  →  AC-7  →  NIST 800-53 AC-7 · FedRAMP AC-7 · 800-171 03.01.08 · CSF PR.AA-03 · ISO 27001 A.8.5
```

What is measured, which modules use it today and which do not yet: [docs/SPINE.md](docs/SPINE.md). Data, packages and provenance: [`crosswalk/README.md`](crosswalk/README.md).

## What's inside

| Domain | Policies | Coverage |
|--------|----------|----------|
| **CIS Benchmarks + DISA STIGs** | 750 | CIS for Linux, Windows, cloud, containers, managed Kubernetes, databases, web servers, network devices, VMware and Microsoft 365, with Level 2 profiles; DISA STIGs — 62 platforms on the October 2026 library |
| **Federal & K8s hardening baselines** | 20 | CISA SCuBA M365, NSA/CISA Kubernetes Hardening, Kubernetes Pod Security Standards |
| **Application suite baselines** | 7 | SAP Security Baseline Template v2.6 (ABAP) |
| **Regulatory Frameworks** | 424 | NIST (800-53, 800-171, CSF 2.0, AI RMF, SSDF, Zero Trust), ISO 27001 and 27701, SOC 2, PCI DSS, SOX, HIPAA, GDPR, CCPA, NERC CIP, IEC 62443, FedRAMP, GovRAMP (formerly StateRAMP), TX-RAMP, CMMC, CJIS, DORA, NIS2, NY DFS, SWIFT CSP, HITRUST, TISAX, COBIT, CIS Controls v8.1, UK Cyber Essentials, BSI C5, Essential Eight, MAS TRM, APRA CPS 234, HKMA, BNM RMiT, DPDP, CERT-In, METI, SAE AS9100D, and more |
| **Enforcement** | 22 | Gates for Ansible, Terraform, Dockerfiles, Kubernetes admission, Git approvals, AAP jobs, CI/CD pipelines, SLSA supply chain |
| **Governance** | 28 | AI agent authorisation, MCP tool calls, EU AI Act, ISO/IEC 42001 and 42005, OIDC tokens, FinOps tagging, estate continuity |
| **Crosswalks** | 4 | The [compliance spine](docs/SPINE.md): STIG ↔ NIST 800-53 and framework-to-framework maps |
| **Threat Detection** | 2 | Cryptocurrency miner indicators |
| **Golden benchmark** | 12 | [One check set per 800-53 control](docs/GOLDEN_BENCHMARK.md), at the stricter of the STIG and CIS values, with your own values visible; RHEL 9 first |

All documentation is indexed in [docs/README.md](docs/README.md). Every framework, its path and what it covers: [docs/FRAMEWORKS.md](docs/FRAMEWORKS.md). The directory layout and ways to load it: [docs/TAXONOMY.md](docs/TAXONOMY.md). Which version of each standard is implemented and when it is next expected to change: [STANDARDS_UPDATE_REGISTRY.md](STANDARDS_UPDATE_REGISTRY.md).

## Find your way in

| You are | Start here |
|---|---|
| Running OPA and want checks for a platform | [docs/FRAMEWORKS.md](docs/FRAMEWORKS.md), then `opa eval` as above |
| Trying a framework other than RHEL 9 | [docs/QUICKSTARTS.md](docs/QUICKSTARTS.md): Windows Server 2022, M365, NIST 800-53, PCI DSS, Kubernetes and AWS, each with an input and the expected result |
| Judging how far to trust a framework | The label table in [COVERAGE.md](COVERAGE.md): validated, partial or experimental, with the evidence |
| Gating CI, Terraform, containers or Ansible | [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md) and [`enforcement/`](enforcement/) |
| Writing or fixing a policy | [CONTRIBUTING.md](CONTRIBUTING.md), [CLAUDE.md](CLAUDE.md) for the house rules, `make test` |
| Reporting one assessment against several standards | [docs/SPINE.md](docs/SPINE.md): the shared 800-53 control spine, what it reaches and what it does not |
| Deciding whether to rely on it | [docs/ASSURANCE.md](docs/ASSURANCE.md): the gates every change passes, the reviews so far and what each found, and what is not yet verified |
| Preparing an audit or an authorisation package | [docs/FRAMEWORKS.md](docs/FRAMEWORKS.md) for scope, the OSCAL exports below for evidence |
| Using it from another engine or format | [`converters/`](converters/) |
| Adopting a written policy (access control, incident response and more) | [`policy_documents/`](policy_documents/README.md): reference policies whose statements trace to NIST SP 800-53 controls, and through them to the checks above |

For language models and other tools that read plain text, the site publishes a short summary of the library: [llms.txt](https://ynotbhatc.github.io/rego_policy_libraries/llms.txt).

## Machine-readable outputs

The evaluation output and the policy source generate the artefacts an authorisation package needs, validated in CI against the OSCAL 1.2.3 schemas and committed under [`converters/exports/oscal/dist/`](converters/exports/oscal/): catalogs (one per framework, 240 catalogs, 28,392 controls, each with the Rego file that evaluates it), NIST and FedRAMP profiles, a component definition, and assessment results built from any `compliance_report` run. SARIF and OCSF exports sit beside them. Control mappings come only from authoritative tables (DISA's CCI map, NIST's baselines), never by hand. [`converters/README.md`](converters/README.md) lists every packaging target and interchange format and says which ones ship. Shipping today: the OPA bundle (unsigned), WASM, Gatekeeper, Kubewarden, Conftest and Terraform platforms. Bundle signing and the per-engine generators (Ansible, SCAP, InSpec, Wazuh, CEL/Kyverno, Azure Policy, AWS Config, Steampipe, Sentinel, Sigma, Prowler) are planned, not built.

## Requirements

- Open Policy Agent or Enterprise OPA. Tested in CI on OPA 1.10.0 (oldest supported) and 1.23.3 (newest) on every merge to main, plus a weekly run on the newest OPA release; the bundle published from main is built with 1.23.3 (release 2.8.0 was built with 1.23.2 and loads on 1.10.0). Other Rego engines are not supported ([docs/ENGINE_COMPATIBILITY.md](docs/ENGINE_COMPATIBILITY.md)).
- Nothing else. Policies use `import rego.v1` and standard built-ins only.

## Who uses it

The library is standalone and has no opinion about who calls it. Its first consumer is [Ansible Automated Compliance](https://github.com/Ansible-Automated-Compliance/aac), which gathers facts with Ansible, evaluates them here and stores the results. Framework-key aliases, routing tables and result schemas belong to the caller, not to this repo. Other Rego policy projects worth knowing: [docs/COMMUNITY.md](docs/COMMUNITY.md).

## Contributing

Put new `.rego` files on the right taxonomy path, start them with `import rego.v1`, expose `compliance_report` from a `.main` package that fails closed on empty input, add tests, and open a PR. [CONTRIBUTING.md](CONTRIBUTING.md) has the walk-through, including the rule that no benchmark text is copied verbatim.

## Security

A policy that passes when it should not is a security issue. How to report one: [SECURITY.md](SECURITY.md).

## Support

This is a community open-source project, maintained by Tim Coulter and its contributors. It is not a Red Hat product and is not supported by Red Hat; there is no warranty and no support contract. Questions go to [Discussions](https://github.com/ynotbhatc/rego_policy_libraries/discussions), defects to [Issues](https://github.com/ynotbhatc/rego_policy_libraries/issues).

## License

Apache 2.0. Every published copy (the bundle on GHCR and the archives attached to a release) carries the same [LICENSE](LICENSE) and [NOTICE](NOTICE).
