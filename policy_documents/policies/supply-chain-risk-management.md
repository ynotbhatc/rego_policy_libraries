---
id: POL-SR
title: Supply Chain Risk Management Policy
version: "1.0"
status: published
owner_role: Information Security Manager
approver_role: Chief Information Officer
effective_date: "[date of approval]"
families: [SR]
review_cycle_months: 12
scope: Supply chain risk plan, supplier assessment, provenance and component authenticity.
statements:
  - {id: SRP-01, spine: [SR-1], parameters: [policy review]}
  - {id: SRP-02, spine: [SR-2], parameters: []}
  - {id: SRP-03, spine: [SR-2], parameters: [supply chain plan review]}
  - {id: SRP-04, spine: [SR-2], parameters: []}
  - {id: SRP-05, spine: [SR-2], parameters: []}
  - {id: SRP-06, spine: [SR-2], parameters: []}
  - {id: SRP-07, spine: [SR-3], parameters: []}
  - {id: SRP-08, spine: [SR-3], parameters: []}
  - {id: SRP-09, spine: [SR-3], parameters: []}
  - {id: SRP-10, spine: [SR-3, SR-11], parameters: []}
  - {id: SRP-11, spine: [SR-3], parameters: []}
  - {id: SRP-12, spine: [SR-3], parameters: [software bill of materials refresh]}
  - {id: SRP-13, spine: [SR-3, SR-11], parameters: []}
  - {id: SRP-14, spine: [SR-5], parameters: []}
  - {id: SRP-15, spine: [SR-5], parameters: []}
  - {id: SRP-16, spine: [SR-5], parameters: []}
  - {id: SRP-17, spine: [SR-6], parameters: []}
  - {id: SRP-18, spine: [SR-6], parameters: []}
  - {id: SRP-19, spine: [SR-6], parameters: [supplier assessment]}
  - {id: SRP-20, spine: [SR-6, RA-7], parameters: []}
  - {id: SRP-21, spine: [SR-8], parameters: [supplier incident notice]}
  - {id: SRP-22, spine: [SR-8], parameters: []}
  - {id: SRP-23, spine: [SR-8, IR-6], parameters: []}
  - {id: SRP-24, spine: [SR-9], parameters: []}
  - {id: SRP-25, spine: [SR-10], parameters: []}
  - {id: SRP-26, spine: [SR-10], parameters: [component inspection]}
  - {id: SRP-27, spine: [SR-11], parameters: []}
  - {id: SRP-28, spine: [SR-11], parameters: []}
  - {id: SRP-29, spine: [SR-11], parameters: []}
  - {id: SRP-30, spine: [SR-11], parameters: [counterfeit training]}
  - {id: SRP-31, spine: [SR-11, CM-3], parameters: []}
  - {id: SRP-32, spine: [SR-11, CM-3], parameters: []}
  - {id: SRP-33, spine: [SR-12], parameters: []}
  - {id: SRP-34, spine: [SR-12, MP-6], parameters: []}
  - {id: SRP-35, spine: [SR-12], parameters: []}
---

# Supply Chain Risk Management Policy

<!-- BEGIN GENERATED DOCUMENT CONTROL: do not edit; run make policy-documents -->
| Field | Value |
|---|---|
| Title | Supply Chain Risk Management Policy |
| Policy id | POL-SR |
| Version | 1.0 |
| Status | published |
| Owner | Information Security Manager |
| Approver | Chief Information Officer |
| Effective date | [date of approval] |
| Review cycle | every 12 months |
| 800-53 families | SR |
<!-- END GENERATED DOCUMENT CONTROL -->

## 1. Purpose

This policy limits the harm that can reach the organisation through what it buys. It sets how suppliers are
assessed, how the origin of hardware and software is known, how counterfeit or altered components are kept out and
how components are disposed of safely.

## 2. Scope

The policy covers all hardware, software, firmware, cloud services and support services the organisation buys,
rents or receives free of charge, including open source software, and every supplier in the chain that the
organisation can reasonably identify. What a contract must contain and how purchased services are supervised are in
the System and Services Acquisition Policy.

## 3. Roles and responsibilities

- **Information Security Manager (policy owner).** Keeps this policy and the supply chain risk plan, leads the
  supply chain risk team and reports to the approver.
- **Supply chain risk team.** People from security, procurement, legal and operations who assess suppliers and
  advise on purchases.
- **Procurement manager.** Buys only as this policy allows and puts the required terms into each contract.
- **System owner.** Knows which suppliers and components the system depends on and acts on supplier risks.
- **Receiving and maintenance staff.** Inspect components and report any that look altered or counterfeit.
- **Chief Information Officer (approver).** Approves this policy and any exception.

## 4. Policy statements

### 4.1 Governance

**SRP-01** The policy owner shall review this policy and the supply chain risk procedures at least every [policy review: 12 months] and after any significant supplier incident.

### 4.2 The supply chain risk plan

**SRP-02** The policy owner shall keep a supply chain risk plan that states which systems, components and services it covers, the risks found and how each one is handled.

**SRP-03** The policy owner shall review and update the plan at least every [supply chain plan review: 12 months] and when a critical supplier changes.

**SRP-04** The policy owner shall limit access to the plan to the people who need it.

**SRP-05** The policy owner shall protect the plan against unauthorised change.

**SRP-06** The Chief Information Officer shall name a supply chain risk team with members from security, procurement, legal and operations.

### 4.3 Controls and origin

**SRP-07** The supply chain risk team shall run a process that finds weaknesses in the organisation's supply chain and follows each one until it is corrected.

**SRP-08** The policy owner shall record in the plan the controls chosen to protect against supply chain harm.

**SRP-09** The system owner shall keep a list of the suppliers and components of each system that an essential service depends on.

**SRP-10** The system owner shall record where each critical component came from and who has held or changed it since.

**SRP-11** The system owner shall hold a software bill of materials for each application the organisation builds or runs as critical.

**SRP-12** The system owner shall refresh each software bill of materials at least every [software bill of materials refresh: 30 days].

**SRP-13** Software shall be installed only after its signature or checksum has been verified against the one its publisher provides.

### 4.4 Buying safely

**SRP-14** The procurement manager shall buy hardware and software from the maker or from a reseller the maker has authorised.

**SRP-15** The procurement manager shall give a supplier only the details of the organisation's systems that the supplier needs in order to deliver.

**SRP-16** The supply chain risk team shall advise the system owner on a second source, or on a way to continue without the supplier, before the organisation depends on one critical supplier.

### 4.5 Assessing suppliers

**SRP-17** The supply chain risk team shall assess the risk of a supplier of critical components or services before the contract is signed.

**SRP-18** The assessment shall cover the supplier's own security, how it develops and delivers its product, its ownership and location, and the suppliers it depends on in turn.

**SRP-19** The supply chain risk team shall assess each of these suppliers again at least every [supplier assessment: 12 months] and after any serious incident at the supplier.

**SRP-20** The system owner shall act on each weakness a supplier assessment shows, or have the risk accepted under the Risk Assessment Policy.

### 4.6 Notice from suppliers

**SRP-21** The procurement manager shall make sure that each contract for a critical component or service requires the supplier to tell the organisation about a compromise of its supply chain within [supplier incident notice: 24 hours] of finding it.

**SRP-22** The same contracts shall require the supplier to share the results of security assessments and audits that affect what it delivers.

**SRP-23** A notice from a supplier shall be passed to the incident response team when it arrives.

### 4.7 Tampering, inspection and authenticity

**SRP-24** The system owner shall use packaging, seals, signatures or similar measures that show whether a critical component has been tampered with.

**SRP-25** Receiving staff shall inspect critical components for signs of tampering when they arrive and before they are installed.

**SRP-26** The system owner shall have critical components in use inspected at least every [component inspection: 12 months] and whenever there is reason to suspect tampering.

**SRP-27** The policy owner shall keep a procedure for detecting counterfeit components and keeping them out of the organisation's systems.

**SRP-28** A person who finds a suspected counterfeit component shall report it to the policy owner.

**SRP-29** The policy owner shall report a suspected counterfeit to the supplier and to any authority the law names.

**SRP-30** Staff who receive, install or repair hardware shall be trained to recognise counterfeit components at least every [counterfeit training: 12 months].

**SRP-31** The system owner shall keep control of the configuration of a component while it is away for service or repair.

**SRP-32** The system owner shall have a component that returns from service or repair checked before it is used again.

### 4.8 Disposal

**SRP-33** The system owner shall dispose of data, documents, tools and components only by a method the policy owner has approved.

**SRP-34** Any component that may hold the organisation's information shall be sanitised before it leaves the organisation's control.

**SRP-35** The system owner shall record each disposal of a critical component, with the method and the person who carried it out.

### Parameters

| Parameter | Recommended value | Source |
|---|---|---|
| policy review | 12 months | convention, no library check |
| supply chain plan review | 12 months | `frameworks/federal/govramp/govramp_parameters.rego` (SR-2: at least annually) |
| software bill of materials refresh | 30 days | `frameworks/sovereignty/digital_sovereignty/software_sovereignty.rego` (the software bill of materials is no more than 30 days old) |
| supplier assessment | 12 months | `frameworks/federal/govramp/govramp_parameters.rego` (SR-6: at least annually). An advisory in `frameworks/critical_infrastructure/nerc_cip/cip_013_supply_chain.rego` allows 3 years; the stricter value is recommended |
| supplier incident notice | 24 hours | convention, no library check of a fixed value; the library's NIST SP 800-53 module counts critical suppliers with no notice agreement (SR-8 in `frameworks/federal/nist/sp_800_53/supply_chain_risk/sr_controls.rego`) |
| component inspection | 12 months | convention, no library check of a fixed value; the library's NIST SP 800-53 module compares the days since the last inspection with the organisation's own value (SR-10 in `frameworks/federal/nist/sp_800_53/supply_chain_risk/sr_controls.rego`) |
| counterfeit training | 12 months | convention, no library check |

Two controls of this family are in no Low, Moderate or High baseline and so are not in the library's spine:
provenance (SR-4) and supply chain operations security (SR-7). The policy carries out their intent in the
statements on origin (4.3) and on what a supplier is told (4.4), traced to the nearest spine controls. The
library's NIST SP 800-53 module evaluates both.

Signed package sources, which support the statement on verifying software, are checked in
`benchmarks/stig/rhel_9/software_integrity.rego` (RHEL-09-214015, RHEL-09-214025).

## 5. Exceptions

Exceptions to this policy follow the process of the Information Security Policy: a written request, assessed by the
owner of this policy, approved or refused by the Chief Information Officer, limited in term and recorded in the
exception register. An exception to buy from a source the maker has not authorised names the component, the reason
and the inspection it will pass before use.

## 6. Compliance and enforcement

The policy owner reports for each compliance report of the Information Security Policy on the state of the plan,
critical suppliers without a current assessment or a notice agreement, suspected counterfeits and open weaknesses.
The information security function checks compliance using the automated checks cited in Appendix A where they exist
and signed attestation where they do not. A breach of this policy may lead to disciplinary action, and a
contractor's breach may end the contract.

## 7. Related documents

- Information Security Policy
- System and Services Acquisition Policy
- Risk Assessment Policy
- Configuration Management Policy
- Incident Response Policy
- Supply chain risk plan and supplier assessment procedures (the organisation's own)

## 8. Definitions

- **Supply chain.** All the organisations, people and steps through which a product or service reaches the
  organisation.
- **Critical supplier.** A supplier whose failure or compromise would stop or seriously harm an essential service.
- **Critical component.** A component identified as critical under the Risk Assessment Policy.
- **Counterfeit component.** A component that is not what it is sold as, or was not made or approved by the maker
  it names.
- **Software bill of materials.** A list of the parts, with versions and origins, that make up a piece of software.

## 9. Revision history

| Version | Date | Change |
|---|---|---|
| 1.0 | [date of approval] | First published version of the reference policy. |

<!-- BEGIN GENERATED TRACEABILITY: do not edit; run make policy-documents -->

## Appendix A. Traceability (generated)

Generated by `scripts/gen_policy_traceability.py` from the 800-53 spine (`converters/exports/crosswalk_csv/dist/spine_800_53.csv`) and the library's crosswalk data. Do not edit by hand: run `make policy-documents`. Baseline letters are L (Low), M (Moderate), H (High). "Evidence" says how the library checks the control: STIG rules mapped to it, and whether the library's NIST SP 800-53 module reads collected facts or takes a signed attestation. A control with no STIG rule and no evaluation from collected facts is marked "attestation only: no automated check in the library".

### A.1 Statements and the controls they carry out

| Statement | Spine controls (baseline) | Evidence in this library |
|---|---|---|
| SRP-01 | SR-1 (L M H) | SR-1: collected facts |
| SRP-02 | SR-2 (L M H) | SR-2: collected facts |
| SRP-03 | SR-2 (L M H) | SR-2: collected facts |
| SRP-04 | SR-2 (L M H) | SR-2: collected facts |
| SRP-05 | SR-2 (L M H) | SR-2: collected facts |
| SRP-06 | SR-2 (L M H) | SR-2: collected facts |
| SRP-07 | SR-3 (L M H) | SR-3: collected facts |
| SRP-08 | SR-3 (L M H) | SR-3: collected facts |
| SRP-09 | SR-3 (L M H) | SR-3: collected facts |
| SRP-10 | SR-3 (L M H); SR-11 (L M H) | SR-3: collected facts; SR-11: collected facts |
| SRP-11 | SR-3 (L M H) | SR-3: collected facts |
| SRP-12 | SR-3 (L M H) | SR-3: collected facts |
| SRP-13 | SR-3 (L M H); SR-11 (L M H) | SR-3: collected facts; SR-11: collected facts |
| SRP-14 | SR-5 (L M H) | SR-5: attestation only: no automated check in the library |
| SRP-15 | SR-5 (L M H) | SR-5: attestation only: no automated check in the library |
| SRP-16 | SR-5 (L M H) | SR-5: attestation only: no automated check in the library |
| SRP-17 | SR-6 (M H) | SR-6: collected facts |
| SRP-18 | SR-6 (M H) | SR-6: collected facts |
| SRP-19 | SR-6 (M H) | SR-6: collected facts |
| SRP-20 | RA-7 (L M H); SR-6 (M H) | RA-7: collected facts; SR-6: collected facts |
| SRP-21 | SR-8 (L M H) | SR-8: collected facts |
| SRP-22 | SR-8 (L M H) | SR-8: collected facts |
| SRP-23 | IR-6 (L M H); SR-8 (L M H) | IR-6: collected facts; SR-8: collected facts |
| SRP-24 | SR-9 (H) | SR-9: collected facts |
| SRP-25 | SR-10 (L M H) | SR-10: collected facts |
| SRP-26 | SR-10 (L M H) | SR-10: collected facts |
| SRP-27 | SR-11 (L M H) | SR-11: collected facts |
| SRP-28 | SR-11 (L M H) | SR-11: collected facts |
| SRP-29 | SR-11 (L M H) | SR-11: collected facts |
| SRP-30 | SR-11 (L M H) | SR-11: collected facts |
| SRP-31 | CM-3 (M H); SR-11 (L M H) | CM-3: 24 STIG rules, collected facts; SR-11: collected facts |
| SRP-32 | CM-3 (M H); SR-11 (L M H) | CM-3: 24 STIG rules, collected facts; SR-11: collected facts |
| SRP-33 | SR-12 (L M H) | SR-12: collected facts |
| SRP-34 | MP-6 (L M H); SR-12 (L M H) | MP-6: collected facts; SR-12: collected facts |
| SRP-35 | SR-12 (L M H) | SR-12: collected facts |

### A.2 Evidence for each control

| Spine control | Baseline | STIG rules and platforms, library module, citing frameworks |
|---|---|---|
| CM-3 | M H | 24 STIG rules (AZLX, OL08, OL09, RHEL, SLES, UBTU, WN22, WN25, almalinux_9); nist_800_53 module reads collected facts (configuration_management/cm_controls.rego); cited by cjis; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| IR-6 | L M H | nist_800_53 module reads collected facts (incident_response/ir_controls.rego); cited by cjis, irs_1075; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| MP-6 | L M H | nist_800_53 module reads collected facts (media_protection/mp_controls.rego); cited by cjis; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, txramp |
| RA-7 | L M H | nist_800_53 module reads collected facts (risk_assessment/ra_controls.rego); cited by irs_1075; selected by maps fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| SR-1 | L M H | nist_800_53 module reads collected facts (supply_chain_risk/sr_controls.rego); cited by govramp; selected by maps fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0 |
| SR-2 | L M H | nist_800_53 module reads collected facts (supply_chain_risk/sr_controls.rego); cited by govramp; selected by maps fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0 |
| SR-3 | L M H | nist_800_53 module reads collected facts (supply_chain_risk/sr_controls.rego); selected by maps fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0 |
| SR-5 | L M H | attestation only: no automated check in the library; nist_800_53 module takes a signed attestation (supply_chain_risk/sr_controls.rego); selected by maps fedramp, govramp, iso_27001_2022, nist_800_171_r3, nist_csf_2_0 |
| SR-6 | M H | nist_800_53 module reads collected facts (supply_chain_risk/sr_controls.rego); cited by govramp; selected by maps cmmc_l2_via_800_171_r3, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0 |
| SR-8 | L M H | nist_800_53 module reads collected facts (supply_chain_risk/sr_controls.rego); selected by maps fedramp, govramp, nist_csf_2_0 |
| SR-9 | H | nist_800_53 module reads collected facts (supply_chain_risk/sr_controls.rego); selected by maps fedramp, govramp |
| SR-10 | L M H | nist_800_53 module reads collected facts (supply_chain_risk/sr_controls.rego); selected by maps fedramp, govramp, irs_1075_2021, nist_csf_2_0 |
| SR-11 | L M H | nist_800_53 module reads collected facts (supply_chain_risk/sr_controls.rego); selected by maps fedramp, govramp, irs_1075_2021, nist_csf_2_0 |
| SR-12 | L M H | nist_800_53 module reads collected facts (supply_chain_risk/sr_controls.rego); selected by maps fedramp, govramp, nist_csf_2_0 |

### A.3 Moderate-baseline coverage

| Family | Moderate controls | Referenced | Not addressed here |
|---|---|---|---|
| SR | 9 | 9 | none |

<!-- END GENERATED TRACEABILITY -->
