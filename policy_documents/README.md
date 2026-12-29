# Reference policy documents

Written policies of the kind an organisation adopts and prints: an Access Control Policy, an Incident Response Policy
and so on. They are reference documents. Each one is written to match what this library's Rego checks enforce, so an
organisation that adopts a policy has the written rule, and the automated evidence for it, in one place.

## Who they are for

- **Managers who must approve a policy** and want one written in plain English with the choices marked.
- **Security and compliance staff** who need a starting point that already lines up with NIST SP 800-53 and with the
  checks they run.
- **Auditors and assessors** who want to see, for each statement, which controls it carries out and what evidence the
  library holds for them.

## How the set is organised

By convention a policy set has one policy for each control family of NIST SP 800-53 Rev. 5, plus an umbrella
Information Security Policy that sets governance and points to the others. That is the set here. Each policy is one file
in [`policies/`](policies/) and follows [`TEMPLATE.md`](TEMPLATE.md): document control, purpose, scope, roles,
numbered policy statements, exceptions, compliance and enforcement, related documents, definitions and revision
history. The table at the end of this page lists every policy and its status. A `planned` policy has no file yet.

## How to adopt a policy

1. **Copy** the policy file you need into your own document system.
2. **Fill the bracketed parameters.** Wherever 800-53 leaves a value to the organisation, the statement shows a
   bracketed parameter with a recommended value, for example `[session lock: 10 minutes]`. Keep the recommendation or
   replace it with your own value, and change the same value in the Parameters table. Fill the bracketed date and
   check that the named owner and approver roles exist in your organisation, or rename them.
3. **Have it approved** by the approver role the document names, and set the effective date.
4. **Review it** on the stated cycle (the document control block gives it), and record each revision in the revision history.

Remove nothing silently. If your organisation does not do something a statement requires, that is an exception,
and the policy says how to record one. The recommended values are the library's own choices: where the library
checks a value, the Parameters table cites the check, and where two benchmarks differ the stricter value is
recommended. A value marked "convention, no library check" is a common practice, not something the library
measures.

## How a statement traces to the checks

Every statement lists the NIST SP 800-53 Rev. 5 controls it carries out, in the YAML front matter of the policy.
Those controls are the library's spine (see [`crosswalk/`](../crosswalk/) and
[`converters/exports/crosswalk_csv/dist/spine_800_53.csv`](../converters/exports/crosswalk_csv/dist/spine_800_53.csv)).
Through the spine each control reaches the checks that produce evidence for it: the DISA STIG rules mapped to the
control, the library's NIST SP 800-53 module, and the frameworks and maps that cite it. The last part of each policy,
Appendix A, shows this for every statement and is generated, so it cannot drift from the crosswalk data. A control
with no STIG rule and no evaluation from collected facts is marked "attestation only: no automated check in the
library"; such a control is met by a signed statement from the responsible person.

Coverage rule: every control of the policy's family that the NIST SP 800-53 Moderate baseline selects is referenced
by at least one statement, or is listed in the policy under "Controls not addressed by this policy" with the reason.
Controls that only the High baseline selects, and enhancements, are included where they are common practice.

`make policy-documents` regenerates the appendices, the table below and [`index.json`](index.json). `make check-generated`
(and so CI) runs `python3 scripts/gen_policy_traceability.py --check`, which fails when a generated part is stale, when a spine
id does not exist, when a statement list does not match the body, when a Moderate-baseline control is neither
referenced nor listed, or when a bracketed parameter has no row in the Parameters table.

## What these documents are not

- They are **not legal advice.** Have your own legal adviser review any policy before you adopt it, especially the
  statements about notices, retention, reporting deadlines and monitoring.
- They are **not a substitute for your own risk decisions.** The recommended values are starting points. Your risk
  assessment decides what is right for you.
- **Adopting a policy document does not make a system compliant.** A policy states what the organisation requires.
  The checks in this library measure whether systems meet the requirement.
- They are **not endorsed by, or copied from, any standards body.** They cite NIST SP 800-53 Rev. 5 control ids only.
  The wording is this library's own and reproduces no text of NIST, ISO, CIS or any other publisher.

## Word files

`make policy-documents-docx` converts each policy to a Word file under `dist/policy_documents/` with pandoc. The files
are not committed. If pandoc is not installed the target says so and stops.

## Licence

Apache-2.0, as the rest of this repository (see [LICENSE](../LICENSE) and [NOTICE](../NOTICE)). The text is the
library's own. You may copy, adapt and adopt it under that licence.

## Policies and status

<!-- BEGIN GENERATED POLICY TABLE: do not edit; run make policy-documents -->

| Policy | Families | Version | Status | Statements | Scope |
|---|---|---|---|---|---|
| [Information Security Policy](policies/information-security.md) | PL, PM | 1.1 | published | 29 | The umbrella policy. Governance, roles, risk acceptance, exceptions, review and how the topic policies fit together. |
| [Access Control Policy](policies/access-control.md) | AC | 1.0 | published | 55 | Who may have an account, what each account may do, and how access is limited, locked, ended and reviewed. |
| [Awareness and Training Policy](policies/awareness-and-training.md) | AT | 1.0 | published | 25 | Security and privacy awareness for everyone, extra training for people in security-relevant roles, and the training records that prove it. |
| [Audit and Accountability Policy](policies/audit-and-accountability.md) | AU | 1.0 | published | 27 | Which events systems record, what a record holds, how records are protected, reviewed and kept, and how clocks are kept in step. |
| [Assessment, Authorization and Monitoring Policy](policies/assessment-authorization-and-monitoring.md) | CA | 1.0 | published | 42 | How security controls are assessed and tested, how systems are authorised to run and to exchange data, how weaknesses are tracked to closure and how security is monitored between assessments. |
| [Configuration Management Policy](policies/configuration-management.md) | CM | 1.0 | published | 29 | Inventory, secure baselines, controlled change, least functionality and software use for every system. |
| [Contingency Planning Policy](policies/contingency-planning.md) | CP | 1.0 | published | 26 | Plans, alternate sites, backups, training and tests that keep essential services running or bring them back after a disruption. |
| [Identification and Authentication Policy](policies/identification-and-authentication.md) | IA | 1.0 | published | 39 | How people, devices and services prove who they are, and how passwords, keys and other authenticators are issued, protected and replaced. |
| [Incident Response Policy](policies/incident-response.md) | IR | 1.0 | published | 21 | How security incidents are prepared for, reported, handled, recorded and learned from, and how the response is trained and tested. |
| [Maintenance Policy](policies/maintenance.md) | MA | 1.0 | published | 36 | How systems are serviced and repaired, which tools and people may do the work, and how remote maintenance is approved, protected and ended. |
| [Media Protection Policy](policies/media-protection.md) | MP | 1.0 | published | 32 | How paper and digital media are accessed, marked, stored, transported, erased and destroyed, and which portable storage may be used. |
| [Physical and Environmental Protection Policy](policies/physical-and-environmental-protection.md) | PE | 1.0 | published | 54 | Who may enter the organisation's facilities, how entry and visitors are controlled and monitored, and how systems are protected from power loss, fire, heat, water and other hazards. |
| [Personnel Security Policy](policies/personnel-security.md) | PS | 1.0 | published | 33 | How the risk of each position is rated, how people are screened, what they agree to before they get access, what happens when they move or leave, and how breaches are dealt with. |
| [Personally Identifiable Information Processing and Transparency Policy](policies/pii-processing-and-transparency.md) | PT | 1.0 | published | 39 | Authority and purpose for processing personal data, consent, notices and data subject requests. |
| [Risk Assessment Policy](policies/risk-assessment.md) | RA | 1.0 | published | 33 | Security categorisation, risk assessment, vulnerability monitoring and scanning. |
| [System and Services Acquisition Policy](policies/system-and-services-acquisition.md) | SA | 1.0 | published | 46 | Acquisition, system development life cycle, developer testing and external services. |
| [System and Communications Protection Policy](policies/system-and-communications-protection.md) | SC | 1.0 | published | 69 | Boundary protection, transmission and storage protection, cryptography and network segmentation. |
| [System and Information Integrity Policy](policies/system-and-information-integrity.md) | SI | 1.0 | published | 33 | Patching of flaws, protection against malicious code, system monitoring, integrity checking and safe handling of input, errors and output. |
| [Supply Chain Risk Management Policy](policies/supply-chain-risk-management.md) | SR | 1.0 | published | 35 | Supply chain risk plan, supplier assessment, provenance and component authenticity. |

<!-- END GENERATED POLICY TABLE -->
