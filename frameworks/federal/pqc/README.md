# PQC readiness: one cryptographic inventory, several regulations

**Version:** v1.2
**Date:** 2026-12-26
**Authors:** Tim Coulter (Red Hat) with Claude (Anthropic)

The PQC readiness module (`pqc.main`, [`pqc_main.rego`](pqc_main.rego)) assesses a cryptographic inventory: every
algorithm in use, on which asset, for what purpose, and whether a migration is planned. Several financial-services
regulations ask for the same three things: an inventory of the cryptography in use, kept current, with a plan to
change it when it weakens. This page says which controls read the PQC module's input, what each one reads, and
what the input covers of CISA's inventory data items.

In an AAC deployment the inventory is scanned with Ansible. Fact gathering reads the TLS, SSH, certificate and
crypto-policy configuration of each technology component, and the collector writes the rows of
`input.pqc.crypto_inventory`. The program facts (plan, review date) come from program records.

## The evidence

Three facts, all under `input.pqc`. The input contract is in the header of [`pqc_main.rego`](pqc_main.rego).

| Evidence fact | Input | Met when |
|---|---|---|
| Inventory listed | `crypto_inventory` | A non-empty list, and every row states `asset`, `algorithm` and `usage` |
| Inventory reviewed within 12 months | `inventory.reviewed_date`, `assessment_date` | Both are `YYYY-MM-DD` dates, the review is on or before the assessment date and not more than 12 calendar months before it |
| Migration plan attested | `inventory.migration_plan_exists` | The boolean `true` |

Every fact fails closed. An absent, null, empty or wrongly typed value is not met, and the finding names it. No
policy reads the clock: the assessment date is supplied, so the same evidence always gives the same result.

**A PCI DSS assessment that does not supply the PQC inventory fails 12.3.3 as evidence missing.** That is what the
requirement asks for: it requires the inventory, so its absence is a finding and not a pass. **DORA and 23 NYCRR
Part 500 are different: their evidence checks are optional.** They run only when the caller supplies `input.pqc`.
Without it, neither module raises a violation for the inventory; each report lists the checks under
`not_evaluated` and counts them in `not_applicable_controls`, so they are neither a pass nor a fail. When
`input.pqc` is supplied and incomplete or malformed, they fail closed. A deployment that already runs `pqc.main`
sends the same `input.pqc` document to the other modules.

`inventory.reviewed_date` is new with this page. The PQC module's own controls do not read it (they read
`inventory.refreshed_within_year`); the regulation checks below do, because each of them sets or implies a review
interval that has to be checked against a date.

## Per-control results

`pqc.main.compliance_report.control_results` has one row per control the module defines, passes included, in id
order: `id`, `status`, `basis` (`evidence` or `attestation`), `in_scope`, `profile` (the PQC profiles that select
the control), `evidence` (the input paths it reads) and `findings` (the violations that cite it).
`control_result_counts` counts the rows per status.

| Status | When |
|---|---|
| `pass` | in scope, and no finding cites the control |
| `fail` | an attested `false`, a measured finding, or malformed evidence |
| `evidence_missing` | every finding says the evidence was not collected; every data-driven control when the inventory is missing, empty or not a list; every control when there is no input document |
| `not_attested` | an attested fact that is absent, null or not a boolean |
| `not_applicable` | not in `evaluated_control_ids`: another profile, or no host evidence |

The in-scope rows are `evaluated_control_ids`, the failing rows are `failed_control_ids`, and their numbers are
`total_controls` and `failed_controls`. When the AAC collector cannot read part of a host it sends no inventory row,
so every data-driven control is `evidence_missing`, never `pass`. An attested fact is a program record, not
collected evidence, and keeps its own result.

## Shielded components: a time-bound exception, never a migration

A component that cannot change (a legacy appliance, an embedded controller) can sit behind a PQC-capable gateway
that terminates hybrid TLS in front of it; the leg from the gateway to the component keeps the component's own
classical key exchange. The AAC collector names the shield beside each row it covers (`shielded_by`,
`shield_status`, `shield_expires`, `shield_owner`) and sends the shield records as `input.pqc.shielded_components`.

- **Never migrated, never a pass.** A quantum-vulnerable row whose shield is accepted has `migration_state`
  `shielded_exception`. It is not in `percent_migrated`, `migration_complete` stays false, and the shield clears no
  finding: every control still reads the row as the quantum-vulnerable row it is. Control
  `data.shielded_exception` (in scope only when shield input is supplied) has one finding per shielded
  quantum-vulnerable row and reads `fail`: like a POA&M item, an accepted exception is a requirement the component
  still does not meet. The finding says it is an exception, who owns it and until when.
- **Accepted only with an owner and an expiry, checked here.** The expiry is compared with `assessment_date` by the
  policy; `shield_status` alone is not trusted. The shield is active through its expiry date. A missing or empty
  owner, a missing or unparseable expiry, a missing assessment date (`evidence_missing`), a past expiry, a
  `shield_status` of `expired`, a row with no matching record, and a row whose expiry or owner differs from its
  record each stop the shield being accepted, and the finding says why.
- **A post-quantum or hybrid row that names a shield** contradicts it (the record says `component_pqc: false`): it
  is a finding, its `migration_state` is `shielded_exception`, and it is never in the post-quantum counts or
  `percent_migrated`. A symmetric or hash row on a shielded asset is not a public-key row and is left alone.
- **Records are checked.** Each record must name the component, the gateway listener, an owner and an expiry,
  carry `component_pqc: false`, give `matched_rows` equal to the rows that name it, and cover at least one row; its
  `status` must agree with the expiry. A record that fails is a finding of the same control.
- **Counts.** `shielded_components` in the report: `rows`, `active`, `expired`, `not_accepted`, `records` and the
  `exceptions` list; `migration_progress.shielded_exception` when shield input is supplied.

Without shield input the report is what it was: the control is not in scope and no field changes.

## Cryptographic libraries from SBOMs

The AAC collector reads the cryptographic libraries built into an application (a bundled OpenSSL, Bouncy Castle,
the Go standard library, rustls) from its software bill of materials and sends them as
`input.pqc.library_inventory`: `asset`, `library`, `component`, `version`, `pqc_capable` (`capable`, `not_capable`
or `unknown`), `pqc_bound_version`, `basis`, `ecosystem`, `sbom`, `purl`, and optionally `pqc_migration_planned`.
When an SBOM source is set for a host it adds `libraries` to `input.system_info.required_sections`.

| Case | Result (control `data.library_pqc_capability`, in scope only when the list is supplied or required) |
|---|---|
| `not_capable`, no plan (`pqc_migration_planned` is not the boolean `true`) | finding, `fail` |
| `unknown`, no plan | finding, `evidence_missing`: the SBOM cannot show whether the build provides a post-quantum algorithm, so it is never counted as capable |
| `not_capable` or `unknown` with a plan, `capable` | no finding |
| `libraries` required and `library_inventory` absent | finding, `evidence_missing`, decisive like any section the collector did not deliver |
| not a list, or a malformed record | finding, `fail`; the record is counted as malformed and not classified |

`capable` says what the release can do, as the collector's library table states with its source; it does not say
that a build enables it or that the application uses it. The report's `libraries` block counts the records by
capability (`capable`, `not_capable`, `unknown`, and those without a plan) and lists them with their state.

`agility.library_inventory_maintained`, when not attested, is met by a complete, current library inventory: the
section was required, the list has no malformed record, and the assessment is dated. The SBOM's own date does not
reach the policy; the collector refuses one older than its limit (`pqc_sbom_max_age_days`, 90 days by default). An
attested `false` is not overridden. The row then reads `basis: evidence` in `control_results`.

Without library input the report is what it was.

## Regulations that read the evidence

Each framework module evaluates the evidence itself, in its own report. `pqc.main.compliance_report` also carries
`regulation_evidence` ([`pqc_regulation_evidence.rego`](pqc_regulation_evidence.rego)), which lists the five
controls and whether the PQC evidence each needs is met. That view is not a verdict: the verdict is in the
framework's report. `tests/pqc_regulation_evidence/` runs all four modules on the same inputs and requires the same
answer from each.

| Regulation | Control | What the provision asks (paraphrase) | Evidence read | Where the verdict is |
|---|---|---|---|---|
| PCI DSS v4.0.1 | 12.3.3 | The cipher suites and protocols in use are documented and reviewed at least once every 12 months: a current inventory with purpose and place of use, active monitoring of industry trends on their continued viability, and a documented plan to respond to anticipated changes in cryptographic vulnerabilities | Inventory listed; reviewed within 12 months; migration plan attested; plus `input.pci.cryptography_review.industry_trends_monitored` | `pci_dss.main`, requirement 12, check `cryptographic_suites_reviewed` |
| DORA, Regulation (EU) 2022/2554 | Art.8(4), Art.8(6) | Information assets and ICT assets are identified, and the inventories are updated periodically and on every major change | Optional, when `input.pqc` is supplied: inventory listed; reviewed within 12 months (cryptographic assets are ICT assets, so this is a real check) | `dora.main` (`dora.crypto_inventory`) |
| DORA, Regulation (EU) 2022/2554 and Delegated Regulation (EU) 2024/1774 | Art.9(4)(d); RTS Art.6(1)-(3), Art.7(1)-(2) | Cryptographic keys are protected and data is encrypted according to the approved classification and risk assessment; a policy on encryption and cryptographic controls with criteria for selecting techniques; keys managed through their lifecycle | Optional, when `input.pqc` is supplied: inventory listed. This is evidence toward the provisions, not proof of key protection, an encryption policy or key lifecycle management; the finding says so and does not state the provisions met or failed | `dora.main` (`dora.crypto_inventory`) |
| DORA, Delegated Regulation (EU) 2024/1774 and Regulation (EU) 2022/2554 | RTS Art.6(4); Art.7 | Provisions for updating or changing the cryptographic technology on the basis of developments in cryptanalysis; ICT systems, protocols and tools kept updated | Optional, when `input.pqc` is supplied: inventory listed; migration plan attested. The plan answers RTS Art.6(4); Regulation Art.7 is context only and is not shown met by a plan | `dora.main` (`dora.crypto_inventory`) |
| 23 NYCRR Part 500 | 500.15(a) | A written policy requiring encryption that meets industry standards for nonpublic information in transit over external networks and at rest | Optional, when `input.pqc` is supplied: inventory listed; migration plan attested. This is evidence toward the provision, not the provision; a missing item is reported as missing evidence, not as deficient encryption | `ny_dfs.main` |

What these checks do and do not show:

- They are evidence checks beside the attested checks each framework already has, and they do not replace them.
  A listed and current inventory does not show that cardholder data or nonpublic information is encrypted. Those
  facts stay where they were: `pci_dss` requirements 3 and 4, the `dora.main` Level-1 checks on Articles 8 and 9
  and the `dora.rts_ict_risk` rows Art.6(1)-(5) and Art.7(1)-(5), and the `ny_dfs.main` 500.15 checks.
- The 12-month interval is the requirement's own in PCI DSS 12.3.3. DORA Art.8(6) says "periodically"; for it,
  12 months is the outer limit the module accepts.
- 23 NYCRR 500.13(a) is not read from `input.pqc`. It requires an inventory of information systems (owner,
  location, classification or sensitivity, support expiration, recovery time objectives), which `ny_dfs.main`
  checks from the attested `asset_inventory` facts. A list of algorithms is not that inventory.
- The inventory is not the register of certificates and certificate-storing devices of Delegated Regulation
  (EU) 2024/1774 Art.7(4). Rows with `protocol: "x509"` list certificate algorithms, not certificates.
- 23 NYCRR 500.15(a) says "industry standards" and does not name post-quantum cryptography. The library reads a
  migration plan as the evidence that encryption is kept to those standards while they change (NIST IR 8547
  deprecates the quantum-vulnerable public-key algorithms after 2030). That reading is the library's.
- Recital 9 of Delegated Regulation (EU) 2024/1774 names threats from quantum advancements among the reasons for
  Article 6(4).
- Scope is not narrowed. The DORA checks, when evaluated, apply to every entity, including those under the simplified
  framework (Article 16 of the Regulation), and the 23 NYCRR 500.19 exemptions are not modelled.

### How this sits beside the 800-53 spine

[`docs/SPINE.md`](../../../docs/SPINE.md) describes how one technical check is reported against several frameworks:
results join NIST SP 800-53 controls, and frameworks join those controls through maps their publishers issue. The
PQC report has its own lane there (`crosswalk/pqc_readiness.rego`): placed in the crosswalk's `input.reports`, it
shows post-quantum readiness beside each 800-53 control a finding concerns, for every framework that inherits the
control.

That lane does not reach PCI DSS, DORA or Part 500. No publisher issues a map from any of the three to SP 800-53,
so nothing on the spine can carry a result to them. The three modules therefore read the inventory evidence
directly and name it in their findings. The two mechanisms do not overlap: the lane reports readiness beside
800-53 controls and never changes a verdict, and the checks on this page decide their own controls.

### Sources checked

| Source | What was checked | Retrieved |
|---|---|---|
| PCI DSS v4.0.1, Requirements and Testing Procedures, June 2024 | Requirement 12.3.3: the three elements, the 12-month interval, required since 31 March 2025. Only the requirement number is cited; the text is not reproduced | 2026-12-07 |
| Regulation (EU) 2022/2554, Publications Office, CELEX 32022R2554 | Art.7, Art.8(1), (4), (6), Art.9(4)(d), Art.13(7), Art.15(a) | 2026-12-07 |
| Commission Delegated Regulation (EU) 2024/1774, Publications Office, CELEX 32024R1774 | Recital 9, Art.6(1)-(5), Art.7(1)-(5) | 2026-12-07 |
| 23 NYCRR Part 500, second amendment, text adopted 2023-11-01 (Department of Financial Services) | 500.13(a) (what the inventory covers; effective 2025-11-01), 500.15(a) and (b) | 2026-12-07 |
| CISA, Strategy for Migrating to Automated Post-Quantum Cryptography Discovery and Inventory Tools, 15 August 2024 | Scope, the nine inventory data items of OMB M-23-02 Section II and how each is collected | 2026-12-07 |

## CISA automated cryptography discovery and inventory strategy

CISA's strategy (15 August 2024) supports the assessment of federal civilian agencies' progress towards
post-quantum cryptography with automated cryptography discovery and inventory (ACDI) tools. It takes the nine
inventory data items of OMB M-23-02 Section II and says which can be collected automatically (items 4, 5 and 6)
and which are collected by hand (items 1, 2, 3, 7, 8 and 9). The strategy applies to federal civilian executive
branch systems; it is a reference for what an inventory should hold, not a requirement on a financial entity.
There is no rule for it in this library. The table states what the PQC module's input covers of each item.

| M-23-02 item (as the strategy lists it) | Collection, per the strategy | PQC module input | Covered |
|---|---|---|---|
| 1. FISMA system identifier | Manual | `crypto_inventory[].system` (a system identifier; not specifically a FISMA id) | Partly |
| 2. FIPS 199 system categorization (Low, Moderate, High) | Manual | `crypto_inventory[].criticality` (`low`, `moderate`, `high`, `hva`) | Yes |
| 3. High Value Asset identifier | Manual | `criticality: "hva"` marks the row; no HVA identifier field | Partly |
| 4. Algorithm | ACDI tools | `crypto_inventory[].algorithm`, classified by the module | Yes |
| 4. Service provided (key creation and exchange, encrypted connections, digital signatures) | ACDI tools | `crypto_inventory[].usage` (`key_establishment`, `signature`, `symmetric`, `hashing`) and `protocol` | Yes |
| 4. Length of the associated keys | ACDI tools | Carried in the algorithm token (`RSA-2048`, `ECDSA-P256`); a public-key row with no size is counted in `inventory_assets_public_key_size_not_collected` | Yes |
| 5. Software package: commercial, government or other, and the vendor or developer | ACDI tools or CDM | `crypto_inventory[].library` (library or vendor); no commercial / government / other category | Partly |
| 6. Operating system and version | ACDI tools or CDM | Not read by the module. Ansible fact gathering collects it (`ansible_distribution`, `ansible_distribution_version`) and it can be stored beside the inventory | No |
| 7. Hosting: on premises, commercial cloud, government cloud or hybrid, and the provider | Manual | Not read by the module | No |
| 8. Lifecycle of the data: type, and how long it needs protection | Manual | `crypto_inventory[].data_lifetime_years` and `inventory.hndl_data_identified`; no records-category field | Partly |
| 9. Additional notes | Manual | Not read by the module | No |

The strategy also notes that automated tools may not find algorithms embedded in software packages or custom
applications, and that those may have to be tracked by hand from vendor information. The module takes such rows
the same way as any other: a row is a row, whatever produced it.
