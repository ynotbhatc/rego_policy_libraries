---
id: POL-CP
title: Contingency Planning Policy
version: "1.0"
status: published
owner_role: Information Security Manager
approver_role: Chief Information Officer
effective_date: "[date of approval]"
families: [CP]
review_cycle_months: 12
scope: Plans, alternate sites, backups, training and tests that keep essential services running or bring them back after a disruption.
statements:
  - {id: CPP-01, spine: [CP-1], parameters: [policy review]}
  - {id: CPP-02, spine: [CP-2], parameters: []}
  - {id: CPP-03, spine: [CP-2], parameters: [recovery objectives]}
  - {id: CPP-04, spine: [CP-2], parameters: [contingency plan review]}
  - {id: CPP-05, spine: [CP-2], parameters: []}
  - {id: CPP-06, spine: [CP-2], parameters: []}
  - {id: CPP-07, spine: [CP-3], parameters: [contingency training]}
  - {id: CPP-08, spine: [CP-4], parameters: [contingency test]}
  - {id: CPP-09, spine: [CP-4], parameters: []}
  - {id: CPP-10, spine: [CP-4], parameters: []}
  - {id: CPP-11, spine: [CP-6], parameters: []}
  - {id: CPP-12, spine: [CP-6], parameters: []}
  - {id: CPP-13, spine: [CP-6], parameters: []}
  - {id: CPP-14, spine: [CP-7], parameters: []}
  - {id: CPP-15, spine: [CP-8], parameters: []}
  - {id: CPP-16, spine: [CP-9], parameters: [backup frequency]}
  - {id: CPP-17, spine: [CP-9], parameters: []}
  - {id: CPP-18, spine: [CP-9], parameters: []}
  - {id: CPP-19, spine: [CP-9], parameters: []}
  - {id: CPP-20, spine: [CP-9], parameters: []}
  - {id: CPP-21, spine: [CP-9], parameters: [backup restore test]}
  - {id: CPP-22, spine: [CP-9], parameters: []}
  - {id: CPP-23, spine: [CP-9], parameters: []}
  - {id: CPP-24, spine: [CP-10], parameters: []}
  - {id: CPP-25, spine: [CP-10], parameters: []}
  - {id: CPP-26, spine: [CP-10], parameters: []}
---

# Contingency Planning Policy

<!-- BEGIN GENERATED DOCUMENT CONTROL: do not edit; run make policy-documents -->
| Field | Value |
|---|---|
| Title | Contingency Planning Policy |
| Policy id | POL-CP |
| Version | 1.0 |
| Status | published |
| Owner | Information Security Manager |
| Approver | Chief Information Officer |
| Effective date | [date of approval] |
| Review cycle | every 12 months |
| 800-53 families | CP |
<!-- END GENERATED DOCUMENT CONTROL -->

## 1. Purpose

This policy makes sure the organisation can keep its essential services running through a disruption, or restore
them quickly, and without losing more data than it can accept. It sets how recovery is planned, backed up, practised
and carried out.

## 2. Scope

The policy covers every system that supports an essential business function and the data, facilities, network
services and people those systems depend on. It covers disruption from any cause, including hardware failure,
loss of a site or provider, human error and malicious attack such as ransomware. The handling of a security incident
itself is in the Incident Response Policy.

## 3. Roles and responsibilities

- **Information Security Manager (policy owner).** Keeps this policy current, collects the plans and test results and
  reports gaps to the approver.
- **System owner.** Sets the recovery objectives for the system with the business, keeps its contingency plan and
  makes sure backups and recovery work.
- **Contingency coordinator.** Runs the plan during a disruption and keeps the contact list current.
- **Backup and recovery administrator.** Runs the backups, protects them and restores from them.
- **Business owner.** Says which functions are essential and how much downtime and data loss the business can accept.
- **Chief Information Officer (approver).** Approves this policy and any exception.

## 4. Policy statements

### 4.1 Governance

**CPP-01** The policy owner shall review this policy at least every [policy review: 12 months] and after any significant change to the organisation or its systems.

### 4.2 Contingency plans

**CPP-02** The system owner shall keep a contingency plan for each system that supports an essential function, naming the function, the people who recover it, their contacts and the steps to restore it.

**CPP-03** The business owner and system owner shall set the recovery objectives of each system, the longest outage and the longest span of lost data the business accepts, as [recovery objectives: set per system by a business impact analysis].

**CPP-04** The system owner shall review each plan at least every [contingency plan review: 12 months] and after a significant change, a test that showed a weakness or a disruption.

**CPP-05** The contingency coordinator shall give each plan to the people named in it.

**CPP-06** The contingency coordinator shall keep a copy of each plan that can be read when the organisation's own systems are down.

### 4.3 Training and testing

**CPP-07** People with a role in a plan shall be trained before taking the role, when the plan changes materially and at least every [contingency training: 12 months].

**CPP-08** The system owner shall test each plan at least every [contingency test: 12 months] and shall record the result.

**CPP-09** The system owner shall review each test with the contingency coordinator.

**CPP-10** The system owner shall correct the plan for every weakness a test shows.

### 4.4 Alternate sites and services

**CPP-11** The organisation shall hold a store for backups at an alternate site that is far enough from the primary site that one event is unlikely to reach both.

**CPP-12** The alternate storage site shall be reachable when it is needed.

**CPP-13** The alternate storage site shall give its contents the same protection as the primary site.

**CPP-14** The organisation shall arrange an alternate processing site, or an equivalent cloud capacity, that can resume each essential function within its recovery objectives.

**CPP-15** The organisation shall arrange alternate telecommunications services with providers that do not share a single point of failure with the primary services, so that essential functions can resume within their recovery objectives.

### 4.5 Backup

**CPP-16** The backup and recovery administrator shall back up user data, system configuration and the documentation needed to restore a system at least every [backup frequency: 1 day] where the data changes daily.

**CPP-17** The backup and recovery administrator shall back up all other data as often as the recovery objectives require.

**CPP-18** Backups shall be protected from unauthorised access and change.

**CPP-19** Backups shall be encrypted when stored and when sent.

**CPP-20** At least one copy of each backup shall be kept where a compromise of production credentials cannot alter or delete it.

**CPP-21** The backup and recovery administrator shall restore a sample of backups at least every [backup restore test: 3 months] to prove that they can be read and used.

**CPP-22** The backup and recovery administrator shall record which backup holds which data.

**CPP-23** The backup and recovery administrator shall keep each backup for the period its owner set.

### 4.6 Recovery

**CPP-24** After a disruption the system owner shall recover each system to a known, secure state, using the approved baseline, before it returns to service.

**CPP-25** The system owner shall check that recovered data is complete before the system is released for use.

**CPP-26** The system owner shall check that security settings have been restored before the system is released for use.

### Parameters

| Parameter | Recommended value | Source |
|---|---|---|
| policy review | 12 months | convention, no library check |
| recovery objectives | set per system by a business impact analysis | convention, no library check |
| contingency plan review | 12 months | convention, no library check |
| contingency training | 12 months | convention, no library check of a fixed value; the library's NIST SP 800-53 module compares the days since the last training with the organisation's own value (CP-3 in `frameworks/federal/nist/sp_800_53/contingency_planning/cp_controls.rego`) |
| contingency test | 12 months | convention, no library check of a fixed value; the library's NIST SP 800-53 module compares the days since the last test with the organisation's own value (CP-4 in `frameworks/federal/nist/sp_800_53/contingency_planning/cp_controls.rego`) |
| backup frequency | 1 day | convention, no library check |
| backup restore test | 3 months | convention, no library check |

## 5. Exceptions

Exceptions to this policy follow the process of the Information Security Policy: a written request, assessed by the owner of this policy, approved or refused by the Chief Information Officer, limited in term and recorded in the exception register. An exception for a system without a current, tested contingency plan states the interim arrangements for recovering it.

## 6. Compliance and enforcement

The policy owner reports for each compliance report of the Information Security Policy on plans that are out of date, tests that are overdue, restore test results and
open corrective actions. The information security function checks plans, tests and backups against this policy, using
the automated checks cited in Appendix A where they exist and signed attestation where they do not. A breach of this
policy may lead to disciplinary action, and a contractor's breach may end the contract.

## 7. Related documents

- Information Security Policy
- Incident Response Policy
- Configuration Management Policy
- Access Control Policy
- System contingency plans and the business impact analysis (the organisation's own)

## 8. Definitions

- **Alternate site.** A location, owned or rented, that can hold backups or run services when the primary site cannot.
- **Business impact analysis.** A study of how long each function can be down, and how much data it can lose, before the harm is unacceptable.
- **Recovery objectives.** The longest outage and the longest span of lost data the business accepts for a function.
- **Restore test.** Recovering data or a system from a backup to prove that the backup works.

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
| CPP-01 | CP-1 (L M H) | CP-1: collected facts |
| CPP-02 | CP-2 (L M H) | CP-2: collected facts |
| CPP-03 | CP-2 (L M H) | CP-2: collected facts |
| CPP-04 | CP-2 (L M H) | CP-2: collected facts |
| CPP-05 | CP-2 (L M H) | CP-2: collected facts |
| CPP-06 | CP-2 (L M H) | CP-2: collected facts |
| CPP-07 | CP-3 (L M H) | CP-3: collected facts |
| CPP-08 | CP-4 (L M H) | CP-4: collected facts |
| CPP-09 | CP-4 (L M H) | CP-4: collected facts |
| CPP-10 | CP-4 (L M H) | CP-4: collected facts |
| CPP-11 | CP-6 (M H) | CP-6: collected facts |
| CPP-12 | CP-6 (M H) | CP-6: collected facts |
| CPP-13 | CP-6 (M H) | CP-6: collected facts |
| CPP-14 | CP-7 (M H) | CP-7: collected facts |
| CPP-15 | CP-8 (M H) | CP-8: collected facts |
| CPP-16 | CP-9 (L M H) | CP-9: 5 STIG rules, collected facts |
| CPP-17 | CP-9 (L M H) | CP-9: 5 STIG rules, collected facts |
| CPP-18 | CP-9 (L M H) | CP-9: 5 STIG rules, collected facts |
| CPP-19 | CP-9 (L M H) | CP-9: 5 STIG rules, collected facts |
| CPP-20 | CP-9 (L M H) | CP-9: 5 STIG rules, collected facts |
| CPP-21 | CP-9 (L M H) | CP-9: 5 STIG rules, collected facts |
| CPP-22 | CP-9 (L M H) | CP-9: 5 STIG rules, collected facts |
| CPP-23 | CP-9 (L M H) | CP-9: 5 STIG rules, collected facts |
| CPP-24 | CP-10 (L M H) | CP-10: collected facts |
| CPP-25 | CP-10 (L M H) | CP-10: collected facts |
| CPP-26 | CP-10 (L M H) | CP-10: collected facts |

### A.2 Evidence for each control

| Spine control | Baseline | STIG rules and platforms, library module, citing frameworks |
|---|---|---|
| CP-1 | L M H | nist_800_53 module reads collected facts (contingency_planning/cp_controls.rego); cited by govramp; selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_csf_2_0, txramp |
| CP-2 | L M H | nist_800_53 module reads collected facts (contingency_planning/cp_controls.rego); cited by govramp; selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_csf_2_0, txramp |
| CP-3 | L M H | nist_800_53 module reads collected facts (contingency_planning/cp_controls.rego); cited by govramp; selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, txramp |
| CP-4 | L M H | nist_800_53 module reads collected facts (contingency_planning/cp_controls.rego); cited by govramp; selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_csf_2_0, txramp |
| CP-6 | M H | nist_800_53 module reads collected facts (contingency_planning/cp_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, iso_27001_2022, nist_csf_2_0, txramp |
| CP-7 | M H | nist_800_53 module reads collected facts (contingency_planning/cp_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, iso_27001_2022, nist_csf_2_0, txramp |
| CP-8 | M H | nist_800_53 module reads collected facts (contingency_planning/cp_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, iso_27001_2022, nist_csf_2_0, txramp |
| CP-9 | L M H | 5 STIG rules (CISC, cisco_asa_ndm, f5_big_ip_tmos_ndm, juniper_ex_switches_ndm, juniper_router_ndm); nist_800_53 module reads collected facts (contingency_planning/cp_controls.rego); cited by govramp; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| CP-10 | L M H | nist_800_53 module reads collected facts (contingency_planning/cp_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_csf_2_0, txramp |

### A.3 Moderate-baseline coverage

| Family | Moderate controls | Referenced | Not addressed here |
|---|---|---|---|
| CP | 9 | 9 | none |

<!-- END GENERATED TRACEABILITY -->
